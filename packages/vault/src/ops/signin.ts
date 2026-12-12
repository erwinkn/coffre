import { challengeFreshAt } from '@coffre/core/passkeys';
import { added, checkAssertion, checkRegistration, failed, keyPart, priorRegistration, type Checked } from './passkeys.ts';
import { randomUUID } from 'node:crypto';

import {
  allows,
  assignableToEnvironment,
  definitionOf,
  delegable,
  DEVICE_TTL_SECONDS,
  heldColumns,
  holds as holdsAt,
  isScope,
  issuedGrant,
  issuesCredential,
  managesService,
  MAX_PERSONAL_TOKEN_MINUTES,
  MAX_SCOPE_PLACES,
  ownsProject,
  PERMISSIONS,
  protectedWithin,
  ROLE_ID,
  ROLES,
  runsInstance,
  scopeDefinition,
  USER_CODE,
  type Holdings,
  type Permission,
  type Place,
  type Policy,
  type RoleDefinition,
  type Scope,
  type ScopeGrant,
  type ServiceAccount,
} from '@coffre/core/access';
import type { Account, AccountLink, AccountUnlink, Answers, Asked, CredentialEnd, DeviceDecide, Presented, SigninChanges, TokenCreate } from '@coffre/core/vault';
import { credentials, deviceLogins, environments, grants, identities, passkeys, policy, principals, projects, roles } from '@coffre/db/schema';
import { sql } from 'drizzle-orm';

import { callerFrom, callerParts, refusedTo, type Asking } from '../caller.ts';
import { hasEnrollment, targetAncestors } from '../credential-time.ts';
import { amended, part, put, WRITE_MS, type Operation, type Parts, type Refusal, type Seen, type Unsealed, type Write } from '../change.ts';
import type { Fresh, Row, Wire } from '../rows.ts';
import type { Deciding } from '../vault.ts';
import type { Operations } from './index.ts';
import { HASH, presented, text, traced } from './input.ts';
import { definitionsOf, manages, MAX_PARENTS, onSession, projectsOf, runs, sensitiveIn, serviceOf, serviceParts, settingOf, withheldOf } from './services.ts';

const PROVIDER = /^[a-z0-9][a-z0-9-]{0,31}$/;
const EMAIL = /^[^\s:@][^\s@]*@[^\s@]+$/;
const MOST_EMAILS = 20;
const BROWSER_MINUTES = 7 * 24 * 60;
export const VAULT = 'system:vault';

const email = (value: unknown): value is string => text(value) && EMAIL.test(value) && value === value.toLowerCase();

function verified(account: Account | undefined): string[] | undefined {
  const emails = Array.isArray(account?.emails) ? [...account.emails] : undefined;
  if (emails === undefined || emails.length > MOST_EMAILS || !emails.every(email) || new Set(emails).size !== emails.length
    || !text(account!.provider) || !PROVIDER.test(account!.provider) || !text(account!.issuer) || account!.issuer === '' || !text(account!.subject) || account!.subject === '') return undefined;
  return emails;
}

function signin(input: Asked<'signin'>, vault: Deciding): Operation<Parts, Answers['signin'], Checked> {
  const from = traced(input);
  const { account, session, replaces, passkey } = input;
  if (passkey !== undefined && (!passkey || typeof passkey !== 'object' || ('touch' in passkey) === ('add' in passkey))) {
    throw new TypeError('a passkey sign-in presents one assertion or registration');
  }
  const emails = verified(account);
  if (emails === undefined
    || !text(session?.token) || !HASH.test(session.token) || !Number.isInteger(session.minutes) || session.minutes < 1 || session.minutes > BROWSER_MINUTES || !(session.label === null || text(session.label))
    || !(replaces === null || (text(replaces) && HASH.test(replaces) && replaces !== session.token))) {
    throw new TypeError("a sign-in names an account by its provider, issuer and subject, with 20 verified emails at most, lowercase; a session by its token's SHA-256, for a week at most; and the session it replaces, if any, by its token's");
  }
  const { provider, issuer, subject } = account;
  const named = emails.map((address) => `user:${address}`);
  const keyId = randomUUID();
  const ids = { identity: randomUUID(), credential: randomUUID() };
  const bound = sql`i.provider = ${provider} AND i.issuer_hash = ${issuer} AND i.active_subject = ${subject}`;
  const read = {
    key: keyPart(passkey && ('touch' in passkey ? passkey.touch : passkey.add)),
    account: part(identities, sql`${identities.id} IN (SELECT i.id FROM identities i WHERE ${bound})`),
    holder: part(principals, sql`${principals.id} IN (SELECT i.principal FROM identities i WHERE ${bound})`),
    named: part(principals, sql`${principals.id} = ANY(${sql.param(named)}::text[])`),
    theirs: part(identities, sql`${identities.principal} = ANY(${sql.param(named)}::text[])`),
    replaced: part(credentials, replaces === null ? sql`false` : sql`${credentials.tokenHash} = decode(${replaces}, 'hex')`),
    instance: part(policy, sql`${policy.onlyRow}`),
  };
  return {
    read,
    beside: priorRegistration(passkey && 'add' in passkey ? passkey.add : undefined),
    async check(seen: Seen<typeof read>) {
      if (!passkey) return null;
      const accountId = `${provider}:${issuer}:${subject}`;
      return 'touch' in passkey
        ? checkAssertion(passkey.origin, 'signin:assert:' + accountId, passkey.touch, seen.key[0])
        : checkRegistration(passkey.origin, 'signin:enroll:' + accountId, passkey.add);
    },
    decide(seen: Seen<typeof read>, at: number, unsealed: Unsealed<typeof read>, proof: Checked, beside) {
      if (seen.instance.length === 0) return { refused: unsealed.instance > 0 ? 'tampered' : 'adopting' };
      if (unsealed.account + unsealed.holder > 0) return { refused: 'tampered' };
      const now = new Date(at);
      const writes: Write[] = [];
      const detail: Record<string, unknown> = { kind: 'browser', verified: 'app', provider, issuer, subject, emails };
      const members = [...seen.holder, ...seen.named];
      const memberOf = (id: string): Fresh<typeof principals> | undefined => {
        const row = members.find((other) => other.id === id);
        if (!vault.owners.includes(id.slice('user:'.length))) return row;
        if (row !== undefined && row.status === 'active' && row.role === 'owner' && row.scope === null) return row;
        const owner = { status: 'active', role: 'owner', scope: null, ...(row?.status === 'active' ? {} : { statusChangedAt: now, statusChangedBy: VAULT }) };
        const made: Fresh<typeof principals> = row === undefined ? { id, generation: 0, passkeys: null, passkeysResetAt: null, createdAt: now, createdBy: VAULT, frozenAt: null, statusChangedAt: now, statusChangedBy: VAULT, ...owner } : { ...row, ...owner };
        writes.push(row === undefined ? put(principals, made) : amended(principals, row, owner));
        detail.owner = row === undefined ? 'made' : 'restored';
        return made;
      };

      const [identity] = seen.account;
      let who: Fresh<typeof principals> | undefined;
      let identityId: string;
      if (identity !== undefined) {
        who = memberOf(identity.principal);
        if (who === undefined || who.status !== 'active' || who.generation !== identity.generation) return { refused: 'deactivated' };
        writes.push(amended(identities, identity, { lastSignInAt: now, email: emails[0] ?? identity.email }));
        identityId = identity.id;
      } else {
        if (unsealed.named + unsealed.theirs > 0) return { refused: 'tampered' };
        const id = named.find((other) => members.some((row) => row.id === other) || vault.owners.includes(other.slice('user:'.length)));
        if (id === undefined) return { refused: 'not_registered' };
        who = memberOf(id)!;
        if (who.status !== 'active') return { refused: 'deactivated' };
        if (seen.theirs.some((other) => other.principal === who!.id && other.generation === who!.generation && other.revokedAt === null)) return { refused: 'account_mismatch' };
        writes.push(put(identities, { id: ids.identity, provider, subject, issuerHash: issuer, generation: who.generation, principal: who.id, email: emails[0] ?? null, createdAt: now, createdBy: who.id, lastSignInAt: now, revokedAt: null, revokedBy: null }));
        identityId = ids.identity;
        detail.bound = id.slice('user:'.length);
      }

      if (!passkey && vault.passkeys !== 'off') {
        if (who.passkeys !== null) return { refused: 'touch_required' };
        if (vault.passkeys === 'required' || who.role === 'owner') return { refused: 'passkey_needed' };
      }
      if (passkey) {
        if (proof && 'name' in proof && challengeFreshAt(proof.drawnAt, at) && beside?.spent?.length) return { refused: 'replayed' };
        if ('add' in passkey && who.passkeys !== null) return { refused: 'touch_required' };
        if (!proof || !challengeFreshAt(proof.drawnAt, at)) return failed;
        const row = seen.key?.[0];
        if ('name' in proof) {
          if (row || unsealed.key) return { refused: 'exists' };
          const before = members.find(row => row.id === who.id);
          const index = writes.findIndex(write => write.table === principals);
          const write = put(principals, { ...who, passkeys: 1 }, before ?? null);
          if (index >= 0) writes[index] = write;
          else writes.push(write);
          detail.passkey = keyId;
          writes.push(added(keyId, who.id, who.generation, 'system:signin', now, proof));
        } else {
          if (!row || row.principal !== who.id || row.generation !== who.generation || row.removedAt !== null || !who.passkeys) return failed;
          writes.push(amended(passkeys, row, { lastTouchedAt: now }));
        }
      }
      const expiresAt = new Date(at + session.minutes * 60_000);
      writes.push(put(credentials, {
        id: ids.credential, kind: 'browser', tokenHash: Buffer.from(session.token, 'hex'), tokenHint: null, confirmedAt: passkey ? now : null, previousTokenHash: null, codeHash: null, generation: who.generation, principal: who.id, identityId,
        scope: null, places: null, label: session.label, createdAt: now, createdBy: who.id, expiresAt, lastUsedAt: null, lastUsedIp: null, frozenAt: null, revokedAt: null, revokedBy: null,
        jkt: null, notAfter: null, ancestors: null, constraints: null, enrollmentId: null, approvedAt: null, approvedBy: null, run: null, client: null, challenge: null,
      }));
      const [old] = seen.replaced;
      const ended = old !== undefined && old.kind === 'browser' && old.revokedAt === null ? old : undefined;
      if (ended !== undefined) {
        writes.push(amended(credentials, ended, { revokedAt: now, revokedBy: who.id }));
        detail.replaced = ended.id;
      }
      return {
        writes, once: proof?.challengeDigest,
        entry: {
          kept: detail.bound !== undefined || detail.owner !== undefined || detail.passkey !== undefined,
          action: 'sign_in', actor: who.id, credential: ids.credential, request: from.request, ip: from.ip,
          objects: [`principal:${who.id}`, `credential:${ids.credential}`, `identity:${identityId}`, ...(detail.passkey === undefined ? [] : [`passkey:${keyId}`]), ...(ended === undefined ? [] : [`credential:${ended.id}`])],
          detail: { ...detail, identity: identityId },
        },
        answer: { principal: who.id, credential: ids.credential, expiresAt: expiresAt.toISOString() },
      };
    },
  };
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const MEMBER = /^(user|token):[^\s:]\S*$/;
const NO_PROJECT = sql`(SELECT NULL::uuid WHERE false)`;
const TOKENS = ['service', 'personal', 'handle', 'workload'];

type Shown = ReturnType<typeof presented>;

function asking(seen: Seen<ReturnType<typeof callerParts>>, shown: Shown, vault: Deciding, at: number): Asking | Refusal {
  const caller = callerFrom(seen, shown, vault, at);
  if (caller === null) return { refused: 'unauthenticated' };
  if (caller.workload?.stop != null) return { refused: caller.workload.stop };
  if (caller.workload?.narrowed === true) return { refused: 'narrowed' };
  return caller;
}

export const by = (caller: Asking, shown: Shown) => ({ actor: caller.principal, credential: caller.credential.id, request: shown.request, ip: shown.ip });

function credentialEnd(input: Presented & CredentialEnd, vault: Deciding): Operation<Parts, Answers['credential.end']> {
  const shown = presented(input);
  const { credential: id, of } = input;
  const member = typeof of === 'object' && of !== null ? (of as { member: unknown }).member : null;
  if (id === null ? of !== null : !text(id) || !UUID.test(id) || !(of === null || of === 'handle' || (typeof member === 'string' && text(member) && MEMBER.test(member)))) {
    throw new TypeError("a credential is ended by its id, with what it is named as (none, a handle of the caller's, or a member's token), or by none for the one the request came in on");
  }
  const read = {
    ...callerParts(shown.token, projectsOf(member as string | null)),
    targetLineage: part(credentials, targetAncestors(id)),
    target: part(credentials, id === null ? sql`false` : sql`${credentials.id} = ${id}::uuid`),
    ...serviceParts(member as string | null),
  };
  const action = id === null ? 'sign_out' : 'token.revoke';
  return {
    read,
    databaseClock: (seen: Seen<typeof read>) => hasEnrollment(seen.target, seen.targetLineage),
    denied: refusedTo(action, shown, vault, { objects: (seen: Seen<typeof read>) => seen.target.map((row) => `credential:${row.id}`) }),
    decide(seen: Seen<typeof read>, at: number, unsealed: Unsealed<typeof read>, _checked, _beside, { caller: callerAt, target } = { caller: at, target: at }) {
      let caller: Asking | Refusal;
      let row: Row<typeof credentials> | undefined;
      const targetAt = id === null ? callerAt : target;
      if (id === null) {
        caller = callerFrom(seen, shown, vault, callerAt) ?? { refused: 'unauthenticated' };
        if ('refused' in caller) return caller;
        row = caller.credential;
      } else {
        caller = asking(seen, shown, vault, callerAt);
        if ('refused' in caller) return caller;
        row = seen.target.find((other) => other.revokedAt === null && other.expiresAt.getTime() > targetAt);
        const own = row?.principal === caller.principal;
        const reaches = of === 'handle' || (caller.credential.kind !== 'personal' && (of !== null || caller.credential.kind !== 'workload'));
        const theirs = row !== undefined && reaches && (of === 'handle'
          ? own && row.kind === 'handle'
          : of === null
            ? own || runs(caller)
            : row.principal === member && TOKENS.includes(row.kind) && (own || manages(caller, seen, unsealed, row.principal, callerAt)));
        if (theirs === 'tampered') return { refused: 'tampered' };
        if (!theirs) return { refused: 'unknown_credential' };
      }
      const ended = row!;
      const own = ended.principal === caller.principal;
      return {
        ...(ended.enrollmentId !== null && ended.ancestors === null && { finishBy: at + WRITE_MS }),
        writes: [amended(credentials, ended, { revokedAt: new Date(targetAt), revokedBy: caller.principal })],
        entry: {
          ...by(caller, shown),
          kept: action === 'token.revoke' && !(own && ['browser', 'cli', 'handle'].includes(ended.kind)),
          action,
          objects: [...new Set([`principal:${caller.principal}`, `credential:${caller.credential.id}`, `credential:${ended.id}`, `principal:${ended.principal}`])],
          detail: { credential: ended.id, kind: ended.kind, principal: ended.principal },
        },
        answer: { credential: ended.id },
      };
    },
  };
}

function accountLink(input: Presented & AccountLink, vault: Deciding): Operation<Parts, Answers['account.link']> {
  const shown = presented(input);
  const emails = verified(input.account);
  if (emails === undefined) throw new TypeError('an account is linked by its provider, issuer and subject, with 20 verified emails at most, lowercase');
  const { provider, issuer, subject } = input.account;
  const id = randomUUID();
  const read = {
    ...callerParts(shown.token, NO_PROJECT),
    bound: part(identities, sql`${identities.id} IN (SELECT i.id FROM identities i WHERE i.provider = ${provider} AND i.issuer_hash = ${issuer} AND i.active_subject = ${subject})`),
  };
  return {
    read,
    denied: refusedTo('account.link', shown, vault, { objects: (seen: Seen<typeof read>) => seen.bound.map((row) => `identity:${row.id}`) }),
    decide(seen: Seen<typeof read>, at: number, unsealed: Unsealed<typeof read>) {
      const caller = asking(seen, shown, vault, at);
      if ('refused' in caller) return caller;
      if (caller.credential.kind !== 'browser') return { refused: 'no_access' };
      if (seen.bound.some((row) => row.revokedAt === null)) return { refused: 'already_linked' };
      if (unsealed.bound > 0) return { refused: 'tampered' };
      const now = new Date(at);
      return {
        writes: [put(identities, { id, provider, subject, issuerHash: issuer, generation: caller.credential.generation, principal: caller.principal, email: emails[0] ?? null, createdAt: now, createdBy: caller.principal, lastSignInAt: now, revokedAt: null, revokedBy: null })],
        entry: {
          ...by(caller, shown),
          kept: true,
          action: 'account.link',
          objects: [`principal:${caller.principal}`, `credential:${caller.credential.id}`, `identity:${id}`],
          detail: { verified: 'app', provider, subject, emails, identity: id },
        },
        answer: { identity: id },
      };
    },
  };
}

function accountUnlink(input: Presented & AccountUnlink, vault: Deciding): Operation<Parts, Answers['account.unlink']> {
  const shown = presented(input);
  const { identity: id } = input;
  if (!text(id) || !UUID.test(id)) throw new TypeError("an account is unlinked by its identity's id");
  const read = {
    ...callerParts(shown.token, NO_PROJECT),
    target: part(identities, sql`${identities.id} = ${id}::uuid`),
  };
  return {
    read,
    denied: refusedTo('account.unlink', shown, vault, { objects: (seen: Seen<typeof read>) => seen.target.map((row) => `identity:${row.id}`) }),
    decide(seen: Seen<typeof read>, at: number) {
      const caller = asking(seen, shown, vault, at);
      if ('refused' in caller) return caller;
      if (!onSession(caller)) return { refused: 'no_access' };
      const row = seen.target.find((other) => other.principal === caller.principal && other.revokedAt === null);
      if (row === undefined) return { refused: 'unknown_identity' };
      return {
        writes: [amended(identities, row, { revokedAt: new Date(at), revokedBy: caller.principal })],
        entry: {
          ...by(caller, shown),
          kept: true,
          action: 'account.unlink',
          objects: [`principal:${caller.principal}`, `credential:${caller.credential.id}`, `identity:${id}`],
          detail: { identity: id, provider: row.provider, subject: row.subject },
        },
        answer: { identity: id },
      };
    },
  };
}

const SERVICE_MINUTES = 366 * 24 * 60;
export const SLUG = /^[a-z0-9][a-z0-9-]{0,62}$/;
const HANDLE_PATH = /^([a-z0-9][a-z0-9-]{0,62})\/([a-z0-9][a-z0-9-]{0,62})(@me)?$/;
const PREFIX = { personal: 'coffre_pat_', handle: 'coffre_use_', service: 'coffre_svc_' } as const;

export const labelled = (value: unknown): value is string => text(value) && value.length <= 120 && value !== '' && value === value.trim() && !/\p{Cc}/u.test(value);

const HANDLE_HOLDS: RoleDefinition = { name: 'Handle', description: 'Read and use, as its person does.', permissions: ['secret.read', 'secret.use'], protected: ['secret.read', 'secret.use'] };
const HANDLE_ROLES: Policy['roles'] = { viewer: HANDLE_HOLDS, contributor: HANDLE_HOLDS };

export type Wanted = { project: string; environment: string | null; role: string };

export function scopeAsked(value: unknown): Wanted[] | undefined {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return undefined;
  const entries = Object.entries(value as Record<string, unknown>);
  if (entries.length === 0 || entries.length > MAX_SCOPE_PLACES) return undefined;
  const wanted: Wanted[] = [];
  for (const [path, role] of entries) {
    const [project, environment, ...more] = path.split('/');
    if (more.length > 0 || !SLUG.test(project!) || !(environment === undefined || SLUG.test(environment)) || typeof role !== 'string' || !ROLE_ID.test(role)) return undefined;
    wanted.push({ project: project!, environment: environment ?? null, role });
  }
  return wanted;
}

function pathsAsked(value: unknown): { project: string; environment: string; personal: boolean }[] | undefined {
  if (!Array.isArray(value) || value.length === 0 || value.length > MAX_SCOPE_PLACES) return undefined;
  const paths = [...value].map((path: unknown) => (typeof path === 'string' ? HANDLE_PATH.exec(path) : null));
  if (!paths.every((match) => match !== null)) return undefined;
  return paths.map((match) => ({ project: match![1]!, environment: match![2]!, personal: match![3] !== undefined }));
}

export type Issued = { grant: ScopeGrant; path: string };

export function sealedScope(issued: readonly Issued[]): ScopeGrant[] {
  const key = (grant: ScopeGrant) => `${grant.projectId}/${grant.environmentId ?? ''}`;
  return issued
    .map(({ grant }) => grant)
    .sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0))
    .map((grant) => {
      const { permissions, protected: guarded } = scopeDefinition(grant);
      return { projectId: grant.projectId, environmentId: grant.environmentId, role: grant.role, permissions: { normal: [...permissions], protected: [...guarded] }, ...(grant.sensitive === undefined ? {} : { sensitive: grant.sensitive }) };
    });
}

function tokenCreate(input: Presented & TokenCreate, vault: Deciding): Operation<Parts, Answers['token.create']> {
  const shown = presented(input);
  const { kind, credential: token, hint } = input;
  const service = kind === 'service' ? (input as { member: unknown }).member : null;
  const forWhom = kind === 'personal' ? (input as { member: unknown }).member : null;
  const most = kind === 'service' ? SERVICE_MINUTES : MAX_PERSONAL_TOKEN_MINUTES;
  const wanted = kind === 'handle' || (kind === 'service' && (input as { scope: unknown }).scope === null) ? null : scopeAsked((input as { scope: unknown }).scope);
  const paths = kind === 'handle' ? pathsAsked((input as { paths: unknown }).paths) : null;
  if (!(kind === 'personal' || kind === 'handle' || kind === 'service')
    || !text(token?.token) || !HASH.test(token.token) || !Number.isInteger(token.minutes) || token.minutes < 1 || token.minutes > most
    || !(labelled(token.label) || (kind === 'service' && token.label === null))
    || !text(hint) || !new RegExp(`^${PREFIX[kind]}…[A-Za-z0-9_-]{4}$`).test(hint)
    || (kind === 'service' ? !(typeof service === 'string' && text(service) && MEMBER.test(service) && service.startsWith('token:')) || (wanted === undefined) : kind === 'handle' ? paths === undefined : wanted == null || !(typeof forWhom === 'string' && text(forWhom) && MEMBER.test(forWhom) && forWhom.startsWith('user:')))) {
    throw new TypeError("a token is made of a kind, personal, handle or service, from its token's SHA-256 and its hint; for a week at most, a service's 366 days; with a label, a service's or none; and a person and a scope of 1 to 1,000 places by path, a handle's environments, or a service account and its scope or none");
  }
  const id = randomUUID();
  const member = service as string | null;
  const asked: { project: string; environment: string | null }[] = paths ?? wanted ?? [];
  const slugs = [...new Set(asked.map((place) => place.project))];
  const pairs = asked.filter((place): place is { project: string; environment: string } => place.environment !== null);
  const named = sql`(SELECT p.id FROM projects p WHERE p.slug = ANY(${sql.param(slugs)}::text[]))`;
  const onEnvironments = sql`(SELECT e.id FROM unnest(${sql.param(pairs.map((place) => place.project))}::text[], ${sql.param(pairs.map((place) => place.environment))}::text[]) AS a(project, environment) JOIN projects p ON p.slug = a.project JOIN environments e ON e.project_id = p.id AND e.slug = a.environment)`;
  const chain = sql`(WITH RECURSIVE chain (id, parent_id, depth) AS (
    SELECT e.id, e.parent_id, 0 FROM environments e WHERE e.id IN ${onEnvironments}
    UNION SELECT e.id, e.parent_id, chain.depth + 1 FROM environments e JOIN chain ON e.id = chain.parent_id WHERE chain.depth < ${MAX_PARENTS}
  ) SELECT id FROM chain)`;
  const read = {
    ...callerParts(shown.token, member === null ? named : sql`(${named} UNION ${projectsOf(member)})`),
    project: part(projects, sql`${projects.slug} = ANY(${sql.param(slugs)}::text[])`),
    environment: part(environments, sql`${environments.id} IN ${kind === 'handle' ? chain : onEnvironments}`),
    asked: part(roles, sql`NOT ${roles.instance} AND ${roles.id} = ANY(${sql.param([...new Set((wanted ?? []).map((place) => place.role))])}::text[])`),
    ...serviceParts(member),
    holding: part(projects, member === null ? sql`false` : sql`${projects.id} IN ${projectsOf(member)}`),
  };
  type Read = Seen<typeof read>;
  const placeOf = (seen: Read, project: string, environment: string | null) => {
    const there = seen.project.find((row) => row.slug === project);
    if (there === undefined) return undefined;
    if (environment === null) return { place: { projectId: there.id } as Place, path: there.slug, object: `project:${there.id}` };
    const at = seen.environment.find((row) => row.projectId === there.id && row.slug === environment);
    return at && { place: { projectId: there.id, environmentId: at.id, environmentSlug: at.slug } as Place, path: `${there.slug}/${at.slug}`, object: `environment:${at.id}`, row: at };
  };
  const NO_ACCESS: Refusal = { refused: 'no_access' };
  return {
    read,
    ...(member === null ? {} : { beside: { sensitive: sensitiveIn(sql`(${named} UNION ${projectsOf(member)})`) } }),
    denied: refusedTo('token.create', shown, vault, {
      objects: (seen: Read) => [
        ...seen.account.map((row) => `principal:${row.id}`),
        ...asked.flatMap(({ project, environment }) => {
          const found = placeOf(seen, project, environment);
          return found === undefined ? [] : [found.object];
        }),
      ],
    }),
    decide(seen: Read, at: number, unsealed: Unsealed<typeof read>, _: undefined, beside?: Readonly<Record<string, readonly Wire[]>>) {
      const caller = asking(seen, shown, vault, at);
      if ('refused' in caller) return caller;
      if (caller.workload !== null) return { refused: 'workload_cannot_issue' };
      if (kind === 'personal' && caller.credential.kind === 'personal') return { refused: 'personal_token' };
      if (Object.values(unsealed).some((count) => count > 0)) return { refused: 'tampered' };
      const holder = caller.holds;
      let principal = caller.principal;
      let generation = caller.credential.generation;
      let ends = at + token.minutes * 60_000;
      let issued: Issued[];
      let places: { environmentId: string; personal: boolean }[] | null = null;

      if (kind === 'personal' || kind === 'handle') {
        if (!caller.principal.startsWith('user:')) return { refused: 'not_a_person' };
        if (!(onSession(caller) || (kind === 'handle' && caller.credential.kind === 'personal'))) return NO_ACCESS;
      }
      if (kind === 'personal') {
        if (forWhom !== caller.principal) return NO_ACCESS;
        const policy: Policy = { ...holder.policy, roles: { ...definitionsOf(seen.asked), ...holder.policy.roles } };
        const person: Holdings & { policy: Policy } = { ...holder, policy };
        if (!wanted!.every(({ role, environment }) => delegable(role, policy) && (environment === null || assignableToEnvironment(role, policy)))) return { refused: 'invalid' };
        const found = wanted!.map(({ project, environment, role }) => ({ role, at: placeOf(seen, project, environment) }));
        if (found.some(({ at: there }) => there === undefined)) return NO_ACCESS;
        issued = [];
        for (const { role, at: there } of found) {
          const { place, path } = there!;
          const definition = definitionOf(policy, role)!;
          const beyond = [place, ...protectedWithin(policy, place)].some((spot) => PERMISSIONS.some((permission) => holdsAt(definition, permission, spot, person) && !allows(person, permission, spot)));
          if (beyond) return NO_ACCESS;
          issued.push({ grant: issuedGrant({ projectId: place.projectId, environmentId: place.environmentId ?? null, role }, policy, heldColumns(person, place)), path });
        }
      } else if (kind === 'handle') {
        const reached = new Map<string, { place: Place; path: string; reads: boolean }>();
        places = [];
        for (const { project, environment, personal } of paths!) {
          const there = placeOf(seen, project, environment);
          if (there === undefined) return NO_ACCESS;
          reached.set(there.row!.id, { place: there.place, path: there.path, reads: allows(holder, 'secret.read', there.place) });
          if (!places.some((made) => made.environmentId === there.row!.id && made.personal === personal)) places.push({ environmentId: there.row!.id, personal });
          let child = there.row!;
          for (let depth = 0; child.parentId !== null && depth < MAX_PARENTS; depth += 1) {
            const parent = seen.environment.find((row) => row.id === child.parentId && !row.slug.includes('~'));
            if (parent === undefined) break;
            const place: Place = { projectId: parent.projectId, environmentId: parent.id, environmentSlug: parent.slug };
            const reads = allows(holder, 'secret.read', place);
            if (reads || allows(holder, 'secret.use', place)) reached.set(parent.id, { place, path: `${project}/${parent.slug}`, reads });
            child = parent;
          }
        }
        const policy: Policy = { ...holder.policy, roles: HANDLE_ROLES };
        issued = [];
        for (const { place, path, reads } of reached.values()) {
          const needs = reads ? PERMISSIONS.filter((permission) => holdsAt(ROLES.viewer, permission, place, holder)) : ['secret.use' as const];
          if (!needs.every((permission) => allows(holder, permission, place))) return NO_ACCESS;
          issued.push({ grant: issuedGrant({ projectId: place.projectId, environmentId: place.environmentId ?? null, role: reads ? 'viewer' : 'contributor' }, policy, heldColumns(holder, place)), path });
        }
        if (caller.credential.kind === 'personal') ends = Math.min(ends, caller.credential.expiresAt.getTime());
      } else {
        if (vault.workloads?.useOnly === true) return { refused: 'use_only' };
        const manager = manages(caller, seen, unsealed, member!, at);
        if (manager !== true) return manager === 'tampered' ? { refused: 'tampered' } : NO_ACCESS;
        const account = serviceOf(seen, member!, at);
        if (account === null) return { refused: 'unknown_principal' };
        const row = seen.account.find((other) => other.id === member)!;
        [principal, generation] = [row.id, row.generation];
        const policy: Policy = { ...holder.policy, roles: { ...definitionsOf(seen.heldAs), ...definitionsOf(seen.asked), ...holder.policy.roles } };
        const issuer: Holdings & { policy: Policy } = { ...holder, policy };
        const pathOf = (place: Place) => {
          const project = seen.holding.find((other) => other.id === place.projectId)?.slug ?? place.projectId;
          return place.environmentId == null ? project : `${project}/${place.environmentSlug}`;
        };
        let scope: { role: string; place: Place; path: string }[];
        if (wanted === null) {
          scope = account.grants.map(({ role, place }) => ({ role, place, path: pathOf(place) }));
        } else {
          if (!wanted!.every(({ role, environment }) => definitionOf(policy, role) !== undefined && (environment === null || assignableToEnvironment(role, policy)))) return { refused: 'invalid' };
          const found = wanted!.map(({ project, environment, role }) => ({ role, at: placeOf(seen, project, environment) }));
          if (found.some(({ at: there }) => there === undefined)) return NO_ACCESS;
          scope = found.map(({ role, at: there }) => ({ role, place: there!.place, path: there!.path }));
        }
        if (scope.length === 0) return { refused: 'no_grants' };
        if (!issuesCredential(issuer, settingOf(seen), caller.principal, account, scope)) return NO_ACCESS;
        issued = scope.map(({ role, place, path }) => ({
          grant: { ...issuedGrant({ projectId: place.projectId, environmentId: place.environmentId ?? null, role }, policy), sensitive: ownsProject(issuer, place.projectId) },
          path,
        }));
      }

      const now = new Date(at);
      const expiresAt = new Date(ends);
      const scope = sealedScope(issued);
      return {
        writes: [put(credentials, {
          id, kind, tokenHash: Buffer.from(token.token, 'hex'), tokenHint: hint, confirmedAt: null, previousTokenHash: null, codeHash: null, generation, principal, identityId: null,
          scope: JSON.stringify(scope), places: places === null ? null : JSON.stringify(places), label: token.label, createdAt: now, createdBy: caller.principal, expiresAt,
          lastUsedAt: null, lastUsedIp: null, frozenAt: null, revokedAt: null, revokedBy: null,
          jkt: null, notAfter: null, ancestors: kind === 'handle' ? JSON.stringify([caller.credential.id]) : null, constraints: null, enrollmentId: null, approvedAt: null, approvedBy: null, run: null, client: null, challenge: null,
        })],
        entry: {
          ...by(caller, shown),
          kept: kind !== 'handle',
          action: 'token.create',
          objects: [...new Set([`principal:${caller.principal}`, `credential:${caller.credential.id}`, `credential:${id}`, `principal:${principal}`, ...scope.map((grant) => (grant.environmentId === null ? `project:${grant.projectId}` : `environment:${grant.environmentId}`))])],
          detail: { credential: id, kind, principal, expiresAt: expiresAt.toISOString(), scope, ...(places === null ? {} : { places }) },
        },
        answer: {
          principal, credential: id, expiresAt: expiresAt.toISOString(), scope: Object.fromEntries(issued.map(({ grant, path }) => [path, grant.role]).sort(([a], [b]) => (a! < b! ? -1 : 1))),
          ...(member === null ? {} : { withheld: withheldOf(issued, beside?.sensitive) }),
        },
      };
    },
  };
}

const CLI_MINUTES = 365 * 24 * 60;

export const instancePart = () => part(policy, sql`${policy.onlyRow}`);

export const adopted = (rows: readonly unknown[], unsealed: number): Refusal | undefined => (rows.length === 0 ? { refused: unsealed > 0 ? 'tampered' : 'adopting' } : undefined);

function deviceStart(input: Asked<'device.start'>): Operation<Parts, Answers['device.start']> {
  const from = traced(input);
  const { code, userCode, label } = input;
  if (!text(code) || !HASH.test(code) || !text(userCode) || !USER_CODE.test(userCode) || !(label === null || labelled(label))) {
    throw new TypeError("a device login starts with its device code's SHA-256, a user code of eight letters, BCDF-GHJK, and the CLI's label or none");
  }
  const id = randomUUID();
  const read = {
    taken: part(deviceLogins, sql`${deviceLogins.deviceCodeHash} = decode(${code}, 'hex') OR ${deviceLogins.userCode} = ${userCode}`),
    instance: instancePart(),
  };
  return {
    read,
    decide(seen: Seen<typeof read>, at: number, unsealed: Unsealed<typeof read>) {
      const before = adopted(seen.instance, unsealed.instance);
      if (before !== undefined) return before;
      if (seen.taken.length > 0 || unsealed.taken > 0) return { refused: 'taken' };
      const now = new Date(at);
      const expiresAt = new Date(at + DEVICE_TTL_SECONDS * 1000);
      return {
        writes: [put(deviceLogins, {
          id, deviceCodeHash: Buffer.from(code, 'hex'), userCode, clientLabel: label, clientIp: from.ip, createdAt: now, expiresAt,
          decidedAt: null, decision: null, generation: 0, principal: null, consumedAt: null,
        })],
        entry: {
          kept: false,
          action: 'device.start', actor: null, credential: null, request: from.request, ip: from.ip,
          objects: [`device_login:${id}`],
          detail: { deviceLogin: id, userCode, label, expiresAt: expiresAt.toISOString() },
        },
        answer: { deviceLogin: id, expiresAt: expiresAt.toISOString() },
      };
    },
  };
}

function deviceDecide(input: Presented & DeviceDecide, vault: Deciding): Operation<Parts, Answers['device.decide']> {
  const shown = presented(input);
  const { userCode, approve } = input;
  if (!text(userCode) || !USER_CODE.test(userCode) || typeof approve !== 'boolean') throw new TypeError('a device login is approved or denied by its user code, BCDF-GHJK');
  const action = approve ? 'device.approve' : 'device.deny';
  const read = {
    ...callerParts(shown.token, NO_PROJECT),
    login: part(deviceLogins, sql`${deviceLogins.userCode} = ${userCode}`),
  };
  return {
    read,
    denied: refusedTo(action, shown, vault, { objects: (seen: Seen<typeof read>) => seen.login.map((row) => `device_login:${row.id}`) }),
    decide(seen: Seen<typeof read>, at: number, unsealed: Unsealed<typeof read>) {
      const caller = asking(seen, shown, vault, at);
      if ('refused' in caller) return caller;
      if (!onSession(caller)) return { refused: 'no_access' };
      if (unsealed.login > 0) return { refused: 'tampered' };
      const row = seen.login.find((other) => other.decidedAt === null && heldUntil(other) > at);
      if (row === undefined) return { refused: 'unknown_code' };
      const now = new Date(at);
      return {
        writes: [amended(deviceLogins, row, approve
          ? { decidedAt: now, decision: 'approved', principal: caller.principal, generation: caller.credential.generation }
          : { decidedAt: now, decision: 'denied' })],
        until: heldUntil(row),
        entry: {
          ...by(caller, shown),
          kept: false,
          action,
          objects: [`principal:${caller.principal}`, `credential:${caller.credential.id}`, `device_login:${row.id}`],
          detail: { deviceLogin: row.id, label: row.clientLabel, clientIp: row.clientIp },
        },
        answer: { deviceLogin: row.id },
      };
    },
  };
}

function heldUntil(login: { expiresAt: Date }): number {
  return login.expiresAt.getTime() - WRITE_MS;
}

function deviceRedeem(input: Asked<'device.redeem'>): Operation<Parts, Answers['device.redeem']> {
  const from = traced(input);
  const { code, session } = input;
  if (!text(code) || !HASH.test(code) || !text(session?.token) || !HASH.test(session.token) || !Number.isInteger(session.minutes) || session.minutes < 1 || session.minutes > CLI_MINUTES) {
    throw new TypeError("a device login is collected by its device code's SHA-256, for a session by its token's SHA-256, of 365 days at most");
  }
  const id = randomUUID();
  const of = sql`d.device_code_hash = decode(${code}, 'hex')`;
  const read = {
    login: part(deviceLogins, sql`${deviceLogins.deviceCodeHash} = decode(${code}, 'hex')`),
    approver: part(principals, sql`${principals.id} IN (SELECT d.principal FROM device_logins d WHERE ${of})`),
    instance: instancePart(),
  };
  return {
    read,
    decide(seen: Seen<typeof read>, at: number, unsealed: Unsealed<typeof read>) {
      const before = adopted(seen.instance, unsealed.instance);
      if (before !== undefined) return before;
      if (unsealed.login + unsealed.approver > 0) return { refused: 'tampered' };
      const [row] = seen.login;
      if (row === undefined || row.consumedAt !== null || heldUntil(row) <= at) return { refused: 'expired' };
      if (row.decision === null) return { refused: 'pending' };
      const who = seen.approver.find((other) => other.id === row.principal);
      if (row.decision !== 'approved' || who === undefined || who.status !== 'active' || who.generation !== row.generation) return { refused: 'denied' };
      const now = new Date(at);
      const expiresAt = new Date(at + session.minutes * 60_000);
      return {
        writes: [
          amended(deviceLogins, row, { consumedAt: now }),
          put(credentials, {
            id, kind: 'cli', tokenHash: Buffer.from(session.token, 'hex'), tokenHint: null, confirmedAt: null, previousTokenHash: null, codeHash: null, generation: who.generation, principal: who.id, identityId: null,
            scope: null, places: null, label: row.clientLabel, createdAt: now, createdBy: who.id, expiresAt, lastUsedAt: null, lastUsedIp: null, frozenAt: null, revokedAt: null, revokedBy: null,
            jkt: null, notAfter: null, ancestors: null, constraints: null, enrollmentId: null, approvedAt: null, approvedBy: null, run: null, client: null, challenge: null,
          }),
        ],
        until: heldUntil(row),
        entry: {
          kept: false,
          action: 'sign_in', actor: who.id, credential: id, request: from.request, ip: from.ip,
          objects: [`principal:${who.id}`, `credential:${id}`, `device_login:${row.id}`],
          detail: { kind: 'cli', deviceLogin: row.id, label: row.clientLabel, clientIp: row.clientIp },
        },
        answer: { principal: who.id, credential: id, expiresAt: expiresAt.toISOString() },
      };
    },
  };
}

export const signinOperations: Operations<SigninChanges> = {
  signin,
  'credential.end': credentialEnd,
  'account.link': accountLink,
  'account.unlink': accountUnlink,
  'token.create': tokenCreate,
  'device.start': deviceStart,
  'device.decide': deviceDecide,
  'device.redeem': deviceRedeem,
};
