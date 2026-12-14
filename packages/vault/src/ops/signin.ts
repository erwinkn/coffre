import {
  asUserPrincipalId, isServicePrincipal, isUserPrincipal, newCredentialId, newDeviceLoginId, newIdentityId,
  newPasskeyId, type IdentityId, type PrincipalId, type UserPrincipalId,
} from '@coffre/core/brands';
import {
  allows, definitionOf, DEVICE_TTL_SECONDS, heldColumns, holds as holdsAt, issuedGrant, issuesCredential,
  MAX_PERSONAL_TOKEN_MINUTES, MAX_SCOPE_PLACES, PERMISSIONS, protectedWithin, ROLES, USER_CODE,
  type Holdings, type Place, type Policy, type RoleDefinition,
} from '@coffre/core/access';
import { challengeFreshAt } from '@coffre/core/passkeys';
import { MEMBER, type JsonObject } from '@coffre/core/schemas';
import type { Account, Answers, Asked, CredentialEnd, Presented, SigninChanges } from '@coffre/core/vault';
import { credentials, deviceLogins, identities, passkeys, principals } from '@coffre/db/schema';
import { sql } from 'drizzle-orm';

import { callerFrom, callerParts, refusedTo, type Asking } from '../caller.ts';
import { amended, part, put, WRITE_MS, type Operation, type Parts, type Refusal, type Seen, type Unsealed, type Write } from '../change.ts';
import { heldUntil, targetAncestors } from '../credential-time.ts';
import type { Fresh, Row } from '../rows.ts';
import type { Deciding } from '../vault.ts';
import { adopted, asking, by, instancePart, issue, revoke } from './asking.ts';
import type { Operations } from './index.ts';
import { isHash, isIntIn, isUuid, labelled, presented, text, traced, unsealedAny } from './input.ts';
import { defineOp } from './op.ts';
import { added, checkAssertion, checkRegistration, failed, keyPart, priorRegistration, type Checked } from './passkeys.ts';
import { managedService, placeOf, resolveIssuedScope, scopeAsked, scopeIssuance, scopeObjects, scopeParts, sealedScope, shownScope, type Issued, type Wanted } from './scope.ts';
import { definitionsOf, manages, MAX_PARENTS, onSession, projectsOf, runs, serviceParts, settingOf } from './services.ts';

const PROVIDER = /^[a-z0-9][a-z0-9-]{0,31}$/;
const EMAIL = /^[^\s:@][^\s@]*@[^\s@]+$/;
const MOST_EMAILS = 20;
const BROWSER_MINUTES = 7 * 24 * 60;
export const VAULT = 'system:vault';

const email = (value: unknown): value is string => text(value) && EMAIL.test(value) && value === value.toLowerCase();

function verified(account: Account | undefined): string[] | undefined {
  if (account === undefined) return undefined;
  const emails = Array.isArray(account.emails) ? [...account.emails] : undefined;
  if (emails === undefined || emails.length > MOST_EMAILS || !emails.every(email) || new Set(emails).size !== emails.length
    || !text(account.provider) || !PROVIDER.test(account.provider) || !text(account.issuer) || account.issuer === '' || !text(account.subject) || account.subject === '') return undefined;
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
    || !isHash(session?.token) || !isIntIn(session.minutes, 1, BROWSER_MINUTES) || !(session.label === null || text(session.label))
    || !(replaces === null || (isHash(replaces) && replaces !== session.token))) {
    throw new TypeError("a sign-in names an account by its provider, issuer and subject, with 20 verified emails at most, lowercase; a session by its token's SHA-256, for a week at most; and the session it replaces, if any, by its token's");
  }
  const { provider, issuer, subject } = account;
  const named = emails.map((address) => asUserPrincipalId(`user:${address}`));
  const keyId = newPasskeyId();
  const ids = { identity: newIdentityId(), credential: newCredentialId() };
  const bound = sql`i.provider = ${provider} AND i.issuer_hash = ${issuer} AND i.active_subject = ${subject}`;
  const read = {
    key: keyPart(passkey && ('touch' in passkey ? passkey.touch : passkey.add)),
    account: part(identities, sql`${identities.id} IN (SELECT i.id FROM identities i WHERE ${bound})`),
    holder: part(principals, sql`${principals.id} IN (SELECT i.principal FROM identities i WHERE ${bound})`),
    named: part(principals, sql`${principals.id} = ANY(${sql.param(named)}::text[])`),
    theirs: part(identities, sql`${identities.principal} = ANY(${sql.param(named)}::text[])`),
    replaced: part(credentials, replaces === null ? sql`false` : sql`${credentials.tokenHash} = decode(${replaces}, 'hex')`),
    instance: instancePart(),
  };
  const prior = priorRegistration(passkey && 'add' in passkey ? passkey.add : undefined);
  return {
    read,
    ...(prior === undefined ? {} : { beside: prior }),
    async check(seen: Seen<typeof read>) {
      if (!passkey) return null;
      const accountId = `${provider}:${issuer}:${subject}`;
      return 'touch' in passkey
        ? checkAssertion(passkey.origin, 'signin:assert:' + accountId, passkey.touch, seen.key[0])
        : checkRegistration(passkey.origin, 'signin:enroll:' + accountId, passkey.add);
    },
    decide(seen: Seen<typeof read>, at: number, unsealed: Unsealed<typeof read>, proof: Checked, beside) {
      const before = adopted(seen.instance, unsealed.instance);
      if (before !== undefined) return before;
      if (unsealed.account + unsealed.holder > 0) return { refused: 'tampered' };
      const now = new Date(at);
      const writes: Write[] = [];
      const detail: JsonObject = { kind: 'browser', verified: 'app', provider, issuer, subject, emails };
      const members = [...seen.holder, ...seen.named];
      const memberOf = (id: UserPrincipalId): Fresh<typeof principals> | undefined => {
        const row = members.find((other) => other.id === id);
        if (!vault.owners.includes(id.slice('user:'.length))) return row;
        if (row !== undefined && row.status === 'active' && row.role === 'owner' && row.scope === null) return row;
        const owner = { status: 'active' as const, role: 'owner', scope: null, ...(row?.status === 'active' ? {} : { statusChangedAt: now, statusChangedBy: VAULT }) };
        const made: Fresh<typeof principals> = row === undefined ? { id, generation: 0, passkeys: null, passkeysResetAt: null, createdAt: now, createdBy: VAULT, frozenAt: null, statusChangedAt: now, statusChangedBy: VAULT, ...owner } : { ...row, ...owner };
        writes.push(row === undefined ? put(principals, made) : amended(principals, row, owner));
        detail.owner = row === undefined ? 'made' : 'restored';
        return made;
      };

      const [identity] = seen.account;
      let who: Fresh<typeof principals>;
      let whoId: UserPrincipalId;
      let identityId: IdentityId;
      if (identity !== undefined) {
        whoId = identity.principal;
        const found = memberOf(whoId);
        if (found === undefined || found.status !== 'active' || found.generation !== identity.generation) return { refused: 'deactivated' };
        who = found;
        writes.push(amended(identities, identity, { lastSignInAt: now, email: emails[0] ?? identity.email }));
        identityId = identity.id;
      } else {
        if (unsealed.named + unsealed.theirs > 0) return { refused: 'tampered' };
        const id = named.find((other) => members.some((row) => row.id === other) || vault.owners.includes(other.slice('user:'.length)));
        if (id === undefined) return { refused: 'not_registered' };
        whoId = id;
        const found = memberOf(id);
        if (found === undefined || found.status !== 'active') return { refused: 'deactivated' };
        who = found;
        if (seen.theirs.some((other) => other.principal === whoId && other.generation === who.generation && other.revokedAt === null)) return { refused: 'account_mismatch' };
        writes.push(put(identities, { id: ids.identity, provider, subject, issuerHash: issuer, generation: who.generation, principal: whoId, email: emails[0] ?? null, createdAt: now, createdBy: whoId, lastSignInAt: now, revokedAt: null, revokedBy: null }));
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
          const before = members.find((r) => r.id === whoId);
          const index = writes.findIndex((write) => write.table === principals);
          const write = put(principals, { ...who, passkeys: 1 }, before ?? null);
          if (index >= 0) writes[index] = write;
          else writes.push(write);
          detail.passkey = keyId;
          writes.push(added(keyId, whoId, who.generation, 'system:signin', now, proof));
        } else {
          if (!row || row.principal !== who.id || row.generation !== who.generation || row.removedAt !== null || !who.passkeys) return failed;
          writes.push(amended(passkeys, row, { lastTouchedAt: now }));
        }
      }
      const expiresAt = new Date(at + session.minutes * 60_000);
      writes.push(issue({
        id: ids.credential, kind: 'browser', tokenHash: Buffer.from(session.token, 'hex'), confirmedAt: passkey ? now : null, generation: who.generation, principal: who.id, identityId,
        scope: null, label: session.label, createdAt: now, createdBy: who.id, expiresAt,
      }));
      const [old] = seen.replaced;
      const ended = old !== undefined && old.kind === 'browser' && old.revokedAt === null ? old : undefined;
      if (ended !== undefined) {
        writes.push(revoke(ended, now, who.id));
        detail.replaced = ended.id;
      }
      return {
        writes,
        ...(proof === null ? {} : { once: proof.challengeDigest }),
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

const TOKENS = ['service', 'personal', 'handle', 'workload'];

function credentialEnd(input: Presented & CredentialEnd, vault: Deciding): Operation<Parts, Answers['credential.end']> {
  const shown = presented(input);
  const { credential: id, of } = input;
  const member = typeof of === 'object' && of !== null && 'member' in of && typeof of.member === 'string' ? of.member : null;
  if (id === null ? of !== null : !isUuid(id) || !(of === null || of === 'handle' || (member !== null && text(member) && MEMBER.test(member)))) {
    throw new TypeError("a credential is ended by its id, with what it is named as (none, a handle of the caller's, or a member's token), or by none for the one the request came in on");
  }
  const read = {
    ...callerParts(shown.token, projectsOf(member)),
    targetLineage: part(credentials, targetAncestors(id)),
    target: part(credentials, id === null ? sql`false` : sql`${credentials.id} = ${id}::uuid`),
    ...serviceParts(member),
  };
  const action = id === null ? 'sign_out' : 'token.revoke';
  return {
    read,
    denied: refusedTo(action, shown, vault, { objects: (seen: Seen<typeof read>) => seen.target.map((row) => `credential:${row.id}`) }),
    decide(seen: Seen<typeof read>, at: number, unsealed: Unsealed<typeof read>) {
      let caller: Asking | Refusal;
      let row: Row<typeof credentials> | undefined;
      if (id === null) {
        caller = callerFrom(seen, shown, vault, at) ?? { refused: 'unauthenticated' };
        if ('refused' in caller) return caller;
        row = caller.credential;
      } else {
        caller = asking(seen, shown, vault, at);
        if ('refused' in caller) return caller;
        row = seen.target.find((other) => other.revokedAt === null && other.expiresAt.getTime() > at);
        const own = row?.principal === caller.principal;
        const reaches = of === 'handle' || (caller.credential.kind !== 'personal' && (of !== null || caller.credential.kind !== 'workload'));
        const theirs = row !== undefined && reaches && (of === 'handle'
          ? own && row.kind === 'handle'
          : of === null
            ? own || runs(caller)
            : row.principal === member && TOKENS.includes(row.kind) && (own || manages(caller, seen, unsealed, row.principal, at)));
        if (theirs === 'tampered') return { refused: 'tampered' };
        if (!theirs) return { refused: 'unknown_credential' };
      }
      if (row === undefined) return { refused: 'unknown_credential' };
      const ended = row;
      const own = ended.principal === caller.principal;
      return {
        ...(ended.enrollmentId !== null && ended.ancestors === null && { finishBy: at + WRITE_MS }),
        writes: [revoke(ended, new Date(at), caller.principal)],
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

const accountLink = defineOp({
  action: 'account.link',
  parse(input: Asked<'account.link'>) {
    const emails = verified(input.account);
    if (emails === undefined) throw new TypeError('an account is linked by its provider, issuer and subject, with 20 verified emails at most, lowercase');
    const { provider, issuer, subject } = input.account;
    return { provider, issuer, subject, emails, id: newIdentityId() };
  },
  read: ({ provider, issuer, subject }) => ({
    bound: part(identities, sql`${identities.id} IN (SELECT i.id FROM identities i WHERE i.provider = ${provider} AND i.issuer_hash = ${issuer} AND i.active_subject = ${subject})`),
  }),
  denied: () => ({ objects: (seen) => seen.bound.map((row) => `identity:${row.id}`) }),
  decide({ parsed: { provider, issuer, subject, emails, id }, caller, seen, at, unsealed, audit }) {
    if (caller.credential.kind !== 'browser' || !isUserPrincipal(caller.principal)) return { refused: 'no_access' };
    if (seen.bound.some((row) => row.revokedAt === null)) return { refused: 'already_linked' };
    if (unsealed.bound > 0) return { refused: 'tampered' };
    const now = new Date(at);
    return {
      writes: [put(identities, { id, provider, subject, issuerHash: issuer, generation: caller.credential.generation, principal: caller.principal, email: emails[0] ?? null, createdAt: now, createdBy: caller.principal, lastSignInAt: now, revokedAt: null, revokedBy: null })],
      entry: audit([`identity:${id}`], { verified: 'app', provider, subject, emails, identity: id }),
      answer: { identity: id },
    };
  },
});

const accountUnlink = defineOp({
  action: 'account.unlink',
  parse(input: Asked<'account.unlink'>) {
    const { identity: id } = input;
    if (!isUuid(id)) throw new TypeError("an account is unlinked by its identity's id");
    return { id };
  },
  read: ({ id }) => ({
    target: part(identities, sql`${identities.id} = ${id}::uuid`),
  }),
  denied: () => ({ objects: (seen) => seen.target.map((row) => `identity:${row.id}`) }),
  decide({ parsed: { id }, caller, seen, at, audit }) {
    if (!onSession(caller)) return { refused: 'no_access' };
    const row = seen.target.find((other) => other.principal === caller.principal && other.revokedAt === null);
    if (row === undefined) return { refused: 'unknown_identity' };
    return {
      writes: [amended(identities, row, { revokedAt: new Date(at), revokedBy: caller.principal })],
      entry: audit([`identity:${id}`], { identity: id, provider: row.provider, subject: row.subject }),
      answer: { identity: id },
    };
  },
});

const SERVICE_MINUTES = 366 * 24 * 60;
const HANDLE_PATH = /^([a-z0-9][a-z0-9-]{0,62})\/([a-z0-9][a-z0-9-]{0,62})(@me)?$/;
const PREFIX = { personal: 'coffre_pat_', handle: 'coffre_use_', service: 'coffre_svc_' } as const;

const HANDLE_HOLDS: RoleDefinition = { name: 'Handle', description: 'Read and use, as its person does.', permissions: ['secret.read', 'secret.use'], protected: ['secret.read', 'secret.use'] };
const HANDLE_ROLES: Policy['roles'] = { viewer: HANDLE_HOLDS, contributor: HANDLE_HOLDS };

type HandlePath = { project: string; environment: string; personal: boolean };

function pathsAsked(value: unknown): HandlePath[] | undefined {
  if (!Array.isArray(value) || value.length === 0 || value.length > MAX_SCOPE_PLACES) return undefined;
  const parsed: HandlePath[] = [];
  for (const path of value) {
    const match = typeof path === 'string' ? HANDLE_PATH.exec(path) : null;
    if (match?.[1] === undefined || match[2] === undefined) return undefined;
    parsed.push({ project: match[1], environment: match[2], personal: match[3] !== undefined });
  }
  return parsed;
}

type ParsedTokenKind =
  | { kind: 'personal'; forWhom: string; wanted: Wanted[] }
  | { kind: 'handle'; paths: HandlePath[] }
  | { kind: 'service'; member: PrincipalId; wanted: Wanted[] | null };

const TOKEN_CREATE_ERROR = "a token is made of a kind, personal, handle or service, from its token's SHA-256 and its hint; for a week at most, a service's 366 days; with a label, a service's or none; and a person and a scope of 1 to 1,000 places by path, a handle's environments, or a service account and its scope or none";

const tokenCreate = defineOp({
  action: 'token.create',
  guard: 'managing',
  parse(input: Asked<'token.create'>) {
    const { kind, credential: token, hint } = input;
    if (kind !== 'personal' && kind !== 'handle' && kind !== 'service') throw new TypeError(TOKEN_CREATE_ERROR);
    const most = kind === 'service' ? SERVICE_MINUTES : MAX_PERSONAL_TOKEN_MINUTES;
    if (!isHash(token?.token) || !isIntIn(token.minutes, 1, most)
      || !(labelled(token.label) || (kind === 'service' && token.label === null))
      || !text(hint) || !new RegExp(`^${PREFIX[kind]}…[A-Za-z0-9_-]{4}$`).test(hint)) {
      throw new TypeError(TOKEN_CREATE_ERROR);
    }
    let parsed: ParsedTokenKind;
    if (kind === 'service') {
      const service = input.member;
      const wanted = input.scope === null ? null : scopeAsked(input.scope);
      if (!text(service) || !MEMBER.test(service) || !isServicePrincipal(service) || wanted === undefined) throw new TypeError(TOKEN_CREATE_ERROR);
      parsed = { kind: 'service', member: service, wanted };
    } else if (kind === 'handle') {
      const paths = pathsAsked(input.paths);
      if (paths === undefined) throw new TypeError(TOKEN_CREATE_ERROR);
      parsed = { kind: 'handle', paths };
    } else {
      const forWhom = input.member;
      const wanted = scopeAsked(input.scope);
      if (!text(forWhom) || !MEMBER.test(forWhom) || !forWhom.startsWith('user:') || wanted === undefined) throw new TypeError(TOKEN_CREATE_ERROR);
      parsed = { kind: 'personal', forWhom, wanted };
    }
    const member = parsed.kind === 'service' ? parsed.member : null;
    const wantedList = parsed.kind === 'handle' ? [] : (parsed.wanted ?? []);
    const asked: { project: string; environment: string | null }[] = parsed.kind === 'handle' ? parsed.paths : wantedList;
    const scopeRead = scopeParts(member, wantedList, asked, kind);
    return { parsed, token, hint, id: newCredentialId(), member, asked, scopeRead };
  },
  projects: ({ scopeRead }) => scopeRead.projects,
  read: ({ scopeRead }) => scopeRead.read,
  beside: ({ scopeRead }) => scopeRead.beside,
  denied: ({ asked }) => ({
    objects: (seen) => [
      ...seen.account.map((row) => `principal:${row.id}`),
      ...asked.flatMap(({ project, environment }) => {
        const found = placeOf(seen, project, environment);
        return found === undefined ? [] : [found.object];
      }),
    ],
  }),
  decide({ parsed: { parsed, token, hint, id, member }, caller, seen, at, unsealed, beside, shown, vault }) {
    const NO_ACCESS: Refusal = { refused: 'no_access' };
    if (parsed.kind === 'personal' && caller.credential.kind === 'personal') return { refused: 'personal_token' };
    if (unsealedAny(unsealed)) return { refused: 'tampered' };
    const holder = caller.holds;
    let principal: PrincipalId = caller.principal;
    let generation = caller.credential.generation;
    let ends = at + token.minutes * 60_000;
    let issued: Issued[];
    let places: { environmentId: string; personal: boolean }[] | null = null;

    if (parsed.kind === 'personal' || parsed.kind === 'handle') {
      if (!caller.principal.startsWith('user:')) return { refused: 'not_a_person' };
      if (!(onSession(caller) || (parsed.kind === 'handle' && caller.credential.kind === 'personal'))) return NO_ACCESS;
    }
    if (parsed.kind === 'personal') {
      if (parsed.forWhom !== caller.principal) return NO_ACCESS;
      const policy: Policy = { ...holder.policy, roles: { ...definitionsOf(seen.asked), ...holder.policy.roles } };
      const person: Holdings & { policy: Policy } = { ...holder, policy };
      const found = resolveIssuedScope(seen, parsed.wanted, policy, true);
      if ('refused' in found) return found;
      issued = [];
      for (const { role, place, path } of found) {
        const definition = definitionOf(policy, role);
        if (definition === undefined) return { refused: 'invalid' };
        const beyond = [place, ...protectedWithin(policy, place)].some((spot) => PERMISSIONS.some((permission) => holdsAt(definition, permission, spot, person) && !allows(person, permission, spot)));
        if (beyond) return NO_ACCESS;
        issued.push({ grant: issuedGrant({ projectId: place.projectId, environmentId: place.environmentId ?? null, role }, policy, heldColumns(person, place)), path });
      }
    } else if (parsed.kind === 'handle') {
      const reached = new Map<string, { place: Place; path: string; reads: boolean }>();
      places = [];
      for (const { project, environment, personal } of parsed.paths) {
        const there = placeOf(seen, project, environment);
        if (there?.row === undefined) return NO_ACCESS;
        const envRow = there.row;
        reached.set(envRow.id, { place: there.place, path: there.path, reads: allows(holder, 'secret.read', there.place) });
        if (!places.some((made) => made.environmentId === envRow.id && made.personal === personal)) places.push({ environmentId: envRow.id, personal });
        let child = envRow;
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
      const managed = managedService(caller, seen, unsealed, parsed.member, at);
      if ('refused' in managed) return managed;
      const { account, row } = managed;
      [principal, generation] = [row.id, row.generation];
      const { policy, issuer, anew } = scopeIssuance(caller, seen);
      const pathOf = (place: Place) => {
        const project = seen.holding.find((other) => other.id === place.projectId)?.slug ?? place.projectId;
        return place.environmentId == null ? project : `${project}/${place.environmentSlug}`;
      };
      const scope = parsed.wanted === null
        ? account.grants.map(({ role, place }) => ({ role, place, path: pathOf(place) }))
        : resolveIssuedScope(seen, parsed.wanted, policy);
      if ('refused' in scope) return scope;
      if (scope.length === 0) return { refused: 'no_grants' };
      if (!issuesCredential(issuer, settingOf(seen), caller.principal, account, scope)) return NO_ACCESS;
      issued = scope.map(({ role, place, path }) => ({ grant: anew(role, place), path }));
    }

    const now = new Date(at);
    const expiresAt = new Date(ends);
    const scope = sealedScope(issued);
    const shownScopeOfToken = shownScope(issued, beside?.sensitive);
    return {
      writes: [issue({
        id, kind: parsed.kind, tokenHash: Buffer.from(token.token, 'hex'), tokenHint: hint, generation, principal,
        scope: JSON.stringify(scope), places: places === null ? null : JSON.stringify(places), label: token.label, createdAt: now, createdBy: caller.principal, expiresAt,
        ancestors: parsed.kind === 'handle' ? JSON.stringify([caller.credential.id]) : null,
      })],
      entry: {
        ...by(caller, shown),
        kept: parsed.kind !== 'handle',
        action: 'token.create',
        objects: [...new Set([`principal:${caller.principal}`, `credential:${caller.credential.id}`, `credential:${id}`, `principal:${principal}`, ...scopeObjects(scope)])],
        detail: { credential: id, kind: parsed.kind, principal, expiresAt: expiresAt.toISOString(), scope, ...(places === null ? {} : { places }) },
      },
      answer: {
        principal, credential: id, expiresAt: expiresAt.toISOString(), scope: shownScopeOfToken.scope,
        ...(member === null ? {} : { withheld: shownScopeOfToken.withheld }),
      },
    };
  },
});

const CLI_MINUTES = 365 * 24 * 60;

function deviceStart(input: Asked<'device.start'>): Operation<Parts, Answers['device.start']> {
  const from = traced(input);
  const { code, userCode, label } = input;
  if (!isHash(code) || !text(userCode) || !USER_CODE.test(userCode) || !(label === null || labelled(label))) {
    throw new TypeError("a device login starts with its device code's SHA-256, a user code of eight letters, BCDF-GHJK, and the CLI's label or none");
  }
  const id = newDeviceLoginId();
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

const deviceDecide = defineOp({
  parse(input: Asked<'device.decide'>) {
    const { userCode, approve } = input;
    if (!text(userCode) || !USER_CODE.test(userCode) || typeof approve !== 'boolean') throw new TypeError('a device login is approved or denied by its user code, BCDF-GHJK');
    return { userCode, approve };
  },
  action: ({ approve }) => (approve ? 'device.approve' : 'device.deny'),
  read: ({ userCode }) => ({
    login: part(deviceLogins, sql`${deviceLogins.userCode} = ${userCode}`),
  }),
  denied: () => ({ objects: (seen) => seen.login.map((row) => `device_login:${row.id}`) }),
  decide({ parsed: { approve }, caller, seen, at, unsealed, audit }) {
    if (!onSession(caller) || !isUserPrincipal(caller.principal)) return { refused: 'no_access' };
    if (unsealed.login > 0) return { refused: 'tampered' };
    const row = seen.login.find((other) => other.decidedAt === null && heldUntil(other) > at);
    if (row === undefined) return { refused: 'unknown_code' };
    const now = new Date(at);
    return {
      writes: [amended(deviceLogins, row, approve
        ? { decidedAt: now, decision: 'approved', principal: caller.principal, generation: caller.credential.generation }
        : { decidedAt: now, decision: 'denied' })],
      until: heldUntil(row),
      entry: { ...audit([`device_login:${row.id}`], { deviceLogin: row.id, label: row.clientLabel, clientIp: row.clientIp }), kept: false },
      answer: { deviceLogin: row.id },
    };
  },
});

function deviceRedeem(input: Asked<'device.redeem'>): Operation<Parts, Answers['device.redeem']> {
  const from = traced(input);
  const { code, session } = input;
  if (!isHash(code) || !isHash(session?.token) || !isIntIn(session.minutes, 1, CLI_MINUTES)) {
    throw new TypeError("a device login is collected by its device code's SHA-256, for a session by its token's SHA-256, of 365 days at most");
  }
  const id = newCredentialId();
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
          issue({
            id, kind: 'cli', tokenHash: Buffer.from(session.token, 'hex'), generation: who.generation, principal: who.id,
            scope: null, label: row.clientLabel, createdAt: now, createdBy: who.id, expiresAt,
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
