import { asServicePrincipalId, newBindingId } from '@coffre/core/brands';
import { allows, isCredentialScope, issuesCredential, narrowest, scopeDefinition, scopeWithReads, serviceHoldings, type Place, type ScopeGrant } from '@coffre/core/access';
import {
  BindingInvalid, CARRIED, canonicalClaims, checkBinding, checkPolicy, isBindingClaims, KeysInvalid, MAX_BINDINGS,
  MAX_READ_KEYS, MAX_READ_PLACES, policyText, PROFILE_SPECS, uploadedKeys, type BindingPolicy,
  type CheckedBinding, type UploadedKeys,
} from '@coffre/core/identity';
import { parsePlacePath, SERVICE_MEMBER as SERVICE } from '@coffre/core/schemas';
import type { Answers, Asked, NewBinding, TokenBind, TokenUnbind } from '@coffre/core/vault';
import { bindings, secrets } from '@coffre/db/schema';
import { sql } from 'drizzle-orm';

import { amended, part, put, type Plan, type Refusal, type Write } from '../change.ts';
import type { Row } from '../rows.ts';
import { by } from './asking.ts';
import type { Operations } from './index.ts';
import { isPlainObject, isUuid, labelled, long, parseJsonSafe, stringProp, text, unsealedAny } from './input.ts';
import { defineOp } from './op.ts';
import { managedService, placeOf, resolveIssuedScope, scopeAsked, scopeIssuance, scopeObjects, scopeParts, sealedScope, shownScope, type Wanted } from './scope.ts';
import { manages, projectsOf, serviceParts, settingOf } from './services.ts';

const MOST_URL = 2048;
const MOST_KEY = 256;

const NO_ACCESS: Refusal = { refused: 'no_access' };
const INVALID: Refusal = { refused: 'invalid' };

type ReadAsked = { project: string; environment: string; keys: string[] | '*' };

function readsAsked(value: unknown): ReadAsked[] | undefined {
  if (!isPlainObject(value)) return undefined;
  const entries = Object.entries(value);
  if (entries.length > MAX_READ_PLACES) return undefined;
  const asked: ReadAsked[] = [];
  for (const [path, keys] of entries) {
    const place = parsePlacePath(path);
    if (place?.environment == null) return undefined;
    if (keys === '*') {
      asked.push({ project: place.project, environment: place.environment, keys: '*' });
      continue;
    }
    if (!Array.isArray(keys) || keys.length > MAX_READ_KEYS) return undefined;
    const validKeys: string[] = [];
    for (const key of keys) {
      if (!text(key) || key === '' || key.length > MOST_KEY) return undefined;
      validKeys.push(key);
    }
    asked.push({ project: place.project, environment: place.environment, keys: [...new Set(validKeys)] });
  }
  return asked;
}

const url = (value: unknown): value is string => long(value, MOST_URL) && value !== '';

type Checked = {
  binding: CheckedBinding;
  uri: string | null;
  jwks: unknown;
  rules: BindingPolicy | null;
  reads: ReadAsked[];
  scope: Wanted[] | null;
  label: string | null;
  replaces: string[];
  only: boolean;
};

function bindingAsked(given: NewBinding, member: string, useOnly: boolean): Checked | undefined {
  if (typeof given !== 'object' || given === null || typeof given.profile !== 'string' || !(given.issuer === null || url(given.issuer))
    || typeof given.claims !== 'object' || given.claims === null || Array.isArray(given.claims)
    || typeof given.keys !== 'object' || given.keys === null) return undefined;
  const uploaded = 'jwks' in given.keys;
  const uri = uploaded ? null : stringProp(given.keys, 'uri') ?? null;
  if (!uploaded && !url(uri)) return undefined;
  if (!(given.policy === null || (typeof given.policy === 'object' && !Array.isArray(given.policy)))) return undefined;
  const scope = given.scope === null ? null : scopeAsked(given.scope);
  if (scope === undefined || !(given.label === null || labelled(given.label))) return undefined;
  if (!Array.isArray(given.replaces) || given.replaces.length > MAX_BINDINGS) return undefined;
  const replaces: string[] = [];
  for (const id of given.replaces) {
    if (!isUuid(id)) return undefined;
    replaces.push(id);
  }
  if (new Set(replaces).size !== replaces.length || !(given.only === undefined || typeof given.only === 'boolean')) return undefined;
  try {
    const binding = checkBinding({ profile: given.profile, issuer: given.issuer, claims: { ...given.claims } }, { allowLoopback: true, uploaded });
    const spec = PROFILE_SPECS[binding.profile];
    if (uri !== null && spec.issuer.kind === 'urn' && uri !== binding.issuer) return undefined;
    let rules: BindingPolicy | null = null;
    let reads: ReadAsked[] = [];
    if (!spec.bearer || given.policy !== null || useOnly) {
      const { reads: listed, ...rest } = given.policy ?? {};
      rules = checkPolicy(binding.profile, rest, { service: member, uploaded });
      spec.checkBinding?.(binding, rules);
      if (listed !== undefined) {
        const asked = readsAsked(listed);
        if (asked === undefined) return undefined;
        reads = asked;
      }
    }
    return { binding, uri, jwks: 'jwks' in given.keys ? given.keys.jwks : null, rules, reads, scope, label: given.label, replaces, only: given.only ?? false };
  } catch (error) {
    if (error instanceof BindingInvalid) return undefined;
    throw error;
  }
}

function scopeOf(row: Row<typeof bindings>): ScopeGrant[] {
  if (row.scope === null) return [];
  const parsed = parseJsonSafe(row.scope);
  return isCredentialScope(parsed) ? [...parsed] : [];
}

const tokenBind = defineOp({
  action: 'token.bind',
  parse(input: Asked<'token.bind'>, vault) {
    const { member } = input;
    const asked = Object.hasOwn(input, 'binding') && 'binding' in input ? bindingAsked(input.binding, member, vault.workloads?.useOnly === true) : undefined;
    const rekeyed = Object.hasOwn(input, 'keys') && 'keys' in input ? input.keys : undefined;
    if (!(text(member) && SERVICE.test(member))
      || (Object.hasOwn(input, 'binding') === Object.hasOwn(input, 'keys'))
      || (rekeyed === undefined ? asked === undefined : typeof rekeyed !== 'object' || rekeyed === null || !url(rekeyed.issuer))) {
      throw new TypeError("a binding is made for a service account (token:<name>) of a profile, an issuer, its claims, its keys' address or the keys, a policy or none, a scope or none, a label or none and the bindings it replaces; or a service's bindings on an issuer are given new keys");
    }
    const mode = rekeyed !== undefined
      ? { kind: 'rekey' as const, rekeyed, uploads: true, jwks: rekeyed.jwks }
      : asked !== undefined
        ? { kind: 'create' as const, asked, uploads: asked.uri === null, jwks: asked.jwks }
        : undefined;
    if (mode === undefined) throw new TypeError('invalid binding input');
    const ids = Array.from({ length: mode.kind === 'create' ? 1 : MAX_BINDINGS }, () => newBindingId());
    const wanted = mode.kind === 'create' ? (mode.asked.scope ?? []) : [];
    const reads = mode.kind === 'create' ? mode.asked.reads : [];
    const scopeRead = scopeParts(member, wanted, [...wanted, ...reads], 'binding');
    return { member, serviceMember: asServicePrincipalId(member), mode, ids, wanted, reads, scopeRead };
  },
  projects: ({ scopeRead }) => scopeRead.projects,
  read({ member, reads, scopeRead }) {
    const listed = reads.flatMap((read) => (read.keys === '*' ? [] : read.keys.map((key) => ({ ...read, key }))));
    const onKeys = sql`(SELECT s.id FROM unnest(${sql.param(listed.map((read) => read.project))}::text[], ${sql.param(listed.map((read) => read.environment))}::text[], ${sql.param(listed.map((read) => read.key))}::text[]) AS a(project, environment, key)
      JOIN projects p ON p.slug = a.project JOIN environments e ON e.project_id = p.id AND e.slug = a.environment JOIN secrets s ON s.project_id = p.id AND s.environment_id = e.id AND s.key = a.key)`;
    return {
      ...scopeRead.read,
      live: part(bindings, sql`${bindings.id} IN (SELECT b.id FROM bindings b WHERE b.principal = ${member} AND b.revoked_at IS NULL
        AND b.generation = (SELECT p.generation FROM principals p WHERE p.id = ${member}) ORDER BY b.created_at, b.id LIMIT ${MAX_BINDINGS + 1})`),
      keys: part(secrets, sql`${secrets.id} IN ${onKeys}`),
    };
  },
  beside: ({ scopeRead }) => scopeRead.beside,
  denied: () => ({ objects: (seen) => seen.account.map((row) => `principal:${row.id}`) }),
  async check(_seen, { mode }): Promise<UploadedKeys | 'invalid' | null> {
    if (!mode.uploads) return null;
    try {
      return await uploadedKeys(mode.jwks);
    } catch (error) {
      if (error instanceof KeysInvalid) return 'invalid';
      throw error;
    }
  },
  decide({ parsed: { member, serviceMember, mode, ids, wanted, reads }, caller, seen, at, unsealed, checked: keys, beside, shown, vault }): Plan<Answers['token.bind']> | Refusal {
    if (unsealedAny(unsealed)) return { refused: 'tampered' };
    const managed = managedService(caller, seen, unsealed, member, at);
    if ('refused' in managed) return managed;
    if (keys === 'invalid') return INVALID;
    const { account, row } = managed;
    if (seen.live.length > MAX_BINDINGS) return { refused: 'too_many_bindings' };
    const live = seen.live.filter((binding) => binding.principal === member && binding.generation === row.generation && binding.revokedAt === null)
      .sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime() || (a.id < b.id ? -1 : 1));
    const { policy, issuer, anew } = scopeIssuance(caller, seen);
    const setting = settingOf(seen);
    const holds = serviceHoldings(account, policy);

    const found = (grant: { projectId: string | null; environmentId?: string | null }): { place: Place; path: string } | undefined => {
      const project = [...seen.holding, ...seen.project].find((other) => other.id === grant.projectId);
      if (project === undefined || project.slug.includes('~')) return undefined;
      if (grant.environmentId == null) return { place: { projectId: project.id }, path: project.slug };
      const environment = [...seen.beside, ...seen.environment].find((other) => other.id === grant.environmentId && other.projectId === project.id);
      if (environment === undefined || environment.slug.includes('~')) return undefined;
      return { place: { projectId: project.id, environmentId: environment.id, environmentSlug: environment.slug }, path: `${project.slug}/${environment.slug}` };
    };
    const inherited = (replaced: readonly Row<typeof bindings>[]): { grant: ScopeGrant; path: string; place: Place }[] | undefined => {
      const byPlace = new Map<string, ScopeGrant>();
      for (const grant of replaced.flatMap(scopeOf)) {
        const key = `${grant.projectId}/${grant.environmentId ?? ''}`;
        const before = byPlace.get(key);
        if (before !== undefined && before.role !== grant.role) return undefined;
        byPlace.set(key, before === undefined ? grant : narrowest(grant, before));
      }
      return [...byPlace.values()].flatMap((was) => {
        const there = found(was);
        if (there === undefined) return [];
        const grant = narrowest(anew(was.role, there.place), was);
        const { permissions } = scopeDefinition(grant);
        return permissions.length > 0 && permissions.every((permission) => allows(holds, permission, there.place)) ? [{ grant, ...there }] : [];
      });
    };
    const gives = (scope: readonly { grant: ScopeGrant; place: Place }[]) =>
      issuesCredential(issuer, setting, caller.principal, account, scope.map(({ grant, place }) => ({ role: grant.role, place, kept: scopeDefinition(grant) })));
    const paths = (scope: readonly ScopeGrant[]) => scope.map((grant) => ({ grant, path: found(grant)?.path ?? grant.environmentId ?? grant.projectId ?? '' }));
    const shownAs = (id: string, scope: readonly ScopeGrant[]) => ({ id, ...shownScope(paths(scope), beside?.sensitive) });
    const now = new Date(at);
    const revoked = (old: Row<typeof bindings>) => amended(bindings, old, { revokedAt: now, revokedBy: caller.principal });

    if (mode.kind === 'rekey') {
      if (keys === null) return INVALID;
      const uploaded = keys;
      const jwksUri = `${CARRIED}${uploaded.digest}`;
      const on = live.filter((binding) => binding.issuer === mode.rekeyed.issuer);
      if (on.length === 0) return { refused: 'unknown_binding' };
      if (on.every((binding) => binding.jwksUri === jwksUri)) return { refused: 'same_keys' };
      const made: { id: string; scope: ScopeGrant[]; replaces: string }[] = [];
      const writes: Write[] = [];
      for (const [i, old] of on.entries()) {
        const parsedClaims = parseJsonSafe(old.claims);
        if (!isBindingClaims(parsedClaims)) return INVALID;
        try {
          checkBinding({ profile: old.profile, issuer: old.issuer, claims: parsedClaims }, { uploaded: true });
        } catch (error) {
          if (error instanceof BindingInvalid) return INVALID;
          throw error;
        }
        const scope = inherited([old]);
        if (scope === undefined || scope.length === 0) return INVALID;
        if (!gives(scope)) return NO_ACCESS;
        const sealed = sealedScope(scope);
        const id = ids[i];
        if (id === undefined) return { refused: 'too_many_bindings' };
        writes.push(put(bindings, {
          id, principal: serviceMember, generation: row.generation, profile: old.profile, issuer: old.issuer, jwksUri, jwks: uploaded.jwks, claims: old.claims,
          scope: JSON.stringify(sealed), policy: old.policy, label: old.label, createdAt: new Date(at + i), createdBy: caller.principal,
          lastUsedAt: null, frozenAt: null, revokedAt: null, revokedBy: null,
        }), revoked(old));
        made.push({ id, scope: sealed, replaces: old.id });
      }
      return {
        writes,
        entry: {
          ...by(caller, shown),
          action: 'token.bind',
          objects: [...new Set([`principal:${caller.principal}`, `credential:${caller.credential.id}`, `principal:${member}`, ...made.flatMap((binding) => [`binding:${binding.id}`, `binding:${binding.replaces}`]), ...made.flatMap((binding) => scopeObjects(binding.scope))])],
          detail: { principal: member, reason: 'keys_replaced', issuer: mode.rekeyed.issuer, jwksUri, keys: uploaded.keys, bindings: made.map(({ id, scope, replaces }) => ({ binding: id, scope, replaces: [replaces] })) },
        },
        answer: { bindings: made.map(({ id, scope }) => shownAs(id, scope)), replaced: made.map((binding) => binding.replaces) },
      };
    }

    const { asked } = mode;
    const { binding, uri, label } = asked;
    let { rules } = asked;
    const uploaded = keys;
    const jwksUri = uploaded === null ? uri : `${CARRIED}${uploaded.digest}`;
    if (jwksUri === null) return INVALID;
    if (!asked.replaces.every((id) => live.some((other) => other.id === id))) return { refused: 'unknown_binding' };
    const replaces = live.flatMap((other): { row: Row<typeof bindings>; why: 'asked' | 'keys_moved' }[] => {
      if (asked.replaces.includes(other.id)) return [{ row: other, why: 'asked' }];
      return other.issuer === binding.issuer && other.jwksUri !== jwksUri ? [{ row: other, why: 'keys_moved' }] : [];
    });
    if (asked.only && replaces.some(({ why }) => why === 'keys_moved')) return { refused: 'stale' };
    if (replaces.some(({ row: other, why }) => why === 'keys_moved' && (other.jwksUri.startsWith(CARRIED) || jwksUri.startsWith(CARRIED)))) return { refused: 'keys_differ' };
    if (live.length - replaces.length + 1 > MAX_BINDINGS) return { refused: 'too_many_bindings' };
    if (reads.length > 0 && vault.workloads?.noReads === true) return { refused: 'no_reads' };

    let scope: { grant: ScopeGrant; path: string; place: Place }[];
    if (asked.scope !== null) {
      const places = resolveIssuedScope(seen, wanted, policy);
      if ('refused' in places) return places;
      scope = places.map(({ role, place, path }) => ({ grant: anew(role, place), path, place }));
    } else if (replaces.length > 0) {
      const kept = inherited(replaces.map(({ row: other }) => other));
      if (kept === undefined || kept.length === 0) return INVALID;
      scope = kept;
    } else {
      scope = account.grants.flatMap(({ role, place }) => {
        const there = found({ projectId: place.projectId, environmentId: place.environmentId ?? null });
        return there === undefined ? [] : [{ grant: anew(role, there.place), ...there }];
      });
    }
    if (scope.length === 0) return { refused: 'no_grants' };
    if (!gives(scope)) return NO_ACCESS;
    let grants = scope.map(({ grant }) => grant);

    if (reads.length > 0) {
      const byId: Record<string, { keys: string[] | '*' }> = {};
      const projectOf = new Map<string, string>();
      for (const listing of reads) {
        const there = placeOf(seen, listing.project, listing.environment);
        const environmentId = there?.place.environmentId;
        if (there === undefined || environmentId == null || there.row?.owner !== null) return NO_ACCESS;
        const covering = grants.find((grant) => grant.environmentId === environmentId) ?? grants.find((grant) => grant.environmentId === null && grant.projectId === there.place.projectId);
        if (covering === undefined) return INVALID;
        if (listing.keys !== '*') {
          const foundRows: Row<typeof secrets>[] = [];
          for (const key of listing.keys) {
            const secret = seen.keys.find((s) => s.environmentId === environmentId && s.key === key);
            if (secret === undefined || secret.archivedAt !== null || secret.currentVersion === null) return INVALID;
            foundRows.push(secret);
          }
          if (foundRows.some((secret) => secret.nature === 'sensitive') && covering.sensitive !== true) return { refused: 'not_owner_issued' };
          byId[environmentId] = { keys: foundRows.map((secret) => secret.id).sort() };
        } else {
          byId[environmentId] = { keys: '*' };
        }
        projectOf.set(environmentId, there.place.projectId);
      }
      try {
        rules = checkPolicy(binding.profile, { ...rules, reads: byId }, { service: member, uploaded: uploaded !== null });
      } catch (error) {
        if (error instanceof BindingInvalid) return INVALID;
        throw error;
      }
      grants = scopeWithReads(grants, rules.reads, projectOf).map(({ reads: _, ...grant }) => grant);
    }
    const sealed = sealedScope(grants.map((grant) => ({ grant, path: '' })));
    const [id] = ids;
    if (id === undefined) return INVALID;
    return {
      writes: [
        put(bindings, {
          id, principal: serviceMember, generation: row.generation, profile: binding.profile, issuer: binding.issuer, jwksUri, jwks: uploaded?.jwks ?? null,
          claims: canonicalClaims(binding.claims), scope: JSON.stringify(sealed), policy: rules === null ? null : policyText(rules), label,
          createdAt: now, createdBy: caller.principal, lastUsedAt: null, frozenAt: null, revokedAt: null, revokedBy: null,
        }),
        ...replaces.map(({ row: other }) => revoked(other)),
      ],
      entry: {
        ...by(caller, shown),
        action: 'token.bind',
        objects: [...new Set([`principal:${caller.principal}`, `credential:${caller.credential.id}`, `principal:${member}`, `binding:${id}`, ...replaces.map(({ row: other }) => `binding:${other.id}`), ...scopeObjects(sealed)])],
        detail: {
          binding: id, principal: member, profile: binding.profile, issuer: binding.issuer, jwksUri, ...(uploaded === null ? {} : { keys: uploaded.keys }),
          claims: binding.claims, scope: sealed, ...(rules === null ? {} : { policy: rules }), replaces: replaces.map(({ row: other, why }) => ({ binding: other.id, why })),
        },
      },
      answer: { bindings: [shownAs(id, sealed)], replaced: replaces.map(({ row: other }) => other.id) },
    };
  },
});

const tokenUnbind = defineOp({
  action: 'token.unbind',
  parse(input: Asked<'token.unbind'>) {
    const { member, binding: id } = input;
    if (!(text(member) && SERVICE.test(member)) || !isUuid(id)) throw new TypeError('a binding is removed by its service account (token:<name>) and its id');
    return { member, id };
  },
  projects: ({ member }) => projectsOf(member),
  read: ({ member, id }) => ({
    ...serviceParts(member),
    unbound: part(bindings, sql`${bindings.id} = ${id}::uuid`),
  }),
  denied: ({ member, id }) => ({ objects: () => [`principal:${member}`, `binding:${id}`] }),
  decide({ parsed: { member, id }, caller, seen, at, unsealed, audit }) {
    if (unsealedAny(unsealed)) return { refused: 'tampered' };
    const manager = manages(caller, seen, unsealed, member, at);
    if (manager !== true) return manager === 'tampered' ? { refused: 'tampered' } : NO_ACCESS;
    const [row] = seen.unbound;
    const account = seen.account.find((other) => other.id === member);
    if (row === undefined || row.principal !== member || row.revokedAt !== null || (account !== undefined && row.generation !== account.generation)) return { refused: 'unknown_binding' };
    return {
      writes: [amended(bindings, row, { revokedAt: new Date(at), revokedBy: caller.principal })],
      entry: audit([`principal:${member}`, `binding:${id}`], { binding: id, principal: member, reason: 'removed' }),
      answer: { binding: id },
    };
  },
});

export const bindingOperations: Operations<TokenBind | TokenUnbind> = { 'token.bind': tokenBind, 'token.unbind': tokenUnbind };
