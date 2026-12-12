import type { JsonObject } from '@coffre/client';
import { isCredentialScope, isScope, managesService, MAX_SCOPE_PLACES, ROLE_ID, runsInstance, type Permission, type Place, type RoleDefinition } from '@coffre/core/access';
import {
  BindingInvalid,
  CARRIED,
  checkBinding,
  checkPolicy,
  isBearerProfile,
  keySummaries,
  KeysInvalid,
  PROFILE_RULES,
  PROFILE_URNS,
  uploadedKeys,
  type BindingClaims,
  type BindingPolicy,
  type CheckedBinding,
  type KeySummary,
  type UploadedKeys,
  type WorkloadProfile,
  type WorkloadsConfig,
} from '@coffre/core/identity';
import { isServiceMember, rowId, shownMember, slug } from '@coffre/core/schemas';
import type { Answers, Called, Change } from '@coffre/core/vault';
import { z } from 'zod';

import { mayMintFromSession, serviceBindings, type BindingRow, type ServiceBindings } from '../../db/queries/bindings.ts';
import { discoverKeys, DiscoveryFailed } from '../../workloads/discovery.ts';
import { changed, weighed } from '../change.ts';
import type { ApiContext } from '../context.ts';
import { ApiError, badRequest, notFound, refusal } from '../errors.ts';
import { route } from '../route.ts';

export type PolicyView = Omit<BindingPolicy, 'reads'> & { reads?: Record<string, readonly string[] | '*'> };

export type BindingView = {
  id: string;
  profile: WorkloadProfile;
  issuer: string;
  jwksUri: string;
  keys: KeySummary[] | null;
  claims: BindingClaims;
  scope: Record<string, string> | null;
  policy: PolicyView | null;
  label: string | null;
  createdAt: string;
  createdBy: string;
  lastUsedAt: string | null;
};

export type BindingPlan = {
  profile: WorkloadProfile;
  issuer: string;
  jwksUri: string;
  keys: KeySummary[] | null;
  claims: BindingClaims;
  scope: Record<string, string>;
  policy: PolicyView | null;
  withheld: string[];
  replaces: { id: string; why: 'asked' | 'keys_moved' }[];
};

export type KeysPlan = { issuer: string; jwksUri: string; keys: KeySummary[]; replaces: string[]; withheld: string[] };

export type BindingMade = { id: string; scope: Record<string, string> };

export function serviceIn(raw: string): string {
  if (!isServiceMember(raw)) throw badRequest('a trust binding is a service account\'s: name it token:<name>');
  return raw;
}

export function workloadsOf(ctx: ApiContext): WorkloadsConfig {
  const workloads = ctx.auth.mode === 'signin' ? ctx.auth.signin.workloads : null;
  if (workloads === null) throw notFound('this instance trusts no workloads: its configuration turns them on, signin({ workloads: { limits } })');
  return workloads;
}

const INVALID = 'a role the instance does not have, a read outside its scope or of a key its environment does not hold, a policy its reads break, keys that are no JWKS, or bindings replaced that reach nothing the service still holds';

async function bindingChange<O extends 'token.bind' | 'token.unbind'>(ctx: ApiContext, change: Extract<Change, { op: O }>, member: string, ask: 'change' | 'weigh' = 'change'): Promise<Answers[O]> {
  try {
    return ask === 'weigh' ? await weighed<O>(ctx, change, shownMember(member)) : await changed<O>(ctx, change, shownMember(member));
  } catch (error) {
    if (error instanceof ApiError && error.reason === 'invalid') throw new ApiError('conflict', `${shownMember(member)}: ${INVALID}`, 'invalid');
    throw error;
  }
}

export async function visibleBindings(ctx: ApiContext, member: string) {
  const who = await ctx.caller();
  const found = await serviceBindings(ctx.db, member, new Date());
  const all = who.principal === member || manages(who, found);
  const bindings = all ? found?.bindings : found?.bindings.filter(row => who.holds.service && row.profile === 'enrollment'
    && parsed<BindingPolicy | null>(row.policy, null)?.mintedBy === who.principal);
  if (!all && (!bindings?.length || (who.credential.kind === 'workload' && !await mayMintFromSession(ctx.db, who.credential.id)))) {
    throw refusal('no_access', shownMember(member));
  }
  if (found === null || found.status !== 'active') throw refusal('unknown_principal', shownMember(member));
  return { bindings: bindings ?? [], paths: found.paths, keys: found.keys };
}

export const managesAny = (who: Called): boolean => runsInstance(who.holds) || (who.principal.startsWith('user:') && who.holds.credentialScope == null);

export function manages(who: Called, found: Pick<ServiceBindings, 'status' | 'admittedBy' | 'setting' | 'grants'> | null): boolean {
  if (runsInstance(who.holds)) return true;
  if (!managesAny(who) || found === null || found.status !== 'active') return false;
  let setting: unknown = null;
  try {
    setting = found.setting === null ? null : JSON.parse(found.setting);
  } catch {
  }
  if (!isScope(setting)) return false;
  const grants: { role: string; place: Place }[] = [];
  for (const grant of found.grants) {
    if (grant.project === null || (grant.environmentId !== null && grant.environment === null)) return false;
    if ((grant.environment ?? grant.project ?? '').includes('~')) continue;
    grants.push({ role: grant.role, place: grant.environmentId === null ? { projectId: grant.projectId } : { projectId: grant.projectId, environmentId: grant.environmentId, environmentSlug: grant.environment! } });
  }
  const named = Object.fromEntries(found.grants.flatMap((grant) => (grant.definition === null ? [] : [[grant.role, { name: grant.definition.name, description: '', permissions: grant.definition.permissions as Permission[], protected: grant.definition.protected as Permission[] } satisfies RoleDefinition]])));
  const holds = { ...who.holds, policy: { ...who.holds.policy, roles: { ...named, ...who.holds.policy.roles } } };
  return managesService(holds, setting, who.principal, { grants, admittedBy: found.admittedBy });
}

function parsed<T>(text: string | null, fallback: T): T {
  if (text === null) return fallback;
  try {
    return JSON.parse(text) as T;
  } catch {
    return fallback;
  }
}

const isRecord = (value: unknown): value is JsonObject => typeof value === 'object' && value !== null && !Array.isArray(value);

function readsShown(reads: unknown, pathOf: (id: string) => string, keys: Readonly<Record<string, string>>): Record<string, readonly string[] | '*'> {
  if (!isRecord(reads)) return {};
  const shown: Record<string, readonly string[] | '*'> = {};
  for (const [id, read] of Object.entries(reads)) {
    if (!isRecord(read)) continue;
    if (read.keys === '*') shown[pathOf(id)] = '*';
    else if (read.keys === undefined || Array.isArray(read.keys)) shown[pathOf(id)] = (read.keys ?? []).filter((key): key is string => typeof key === 'string').map((key) => keys[key] ?? key).sort();
  }
  return shown;
}

function view(row: BindingRow, paths: Readonly<Record<string, string>>, keys: Readonly<Record<string, string>>): BindingView {
  const scope = parsed<unknown>(row.scope, null);
  const policy = row.policy === null ? null : parsed<unknown>(row.policy, {});
  let carried: KeySummary[] | null = null;
  if (row.jwks !== null) {
    try {
      carried = keySummaries(row.jwks);
    } catch {
      carried = [];
    }
  }
  const pathOf = (id: string) => paths[id] ?? id;
  let shownPolicy: PolicyView | null = null;
  if (row.policy !== null) {
    const { reads, ...rest } = isRecord(policy) ? policy : {};
    shownPolicy = (reads === undefined ? rest : { ...rest, reads: readsShown(reads, pathOf, keys) }) as PolicyView;
  }
  return {
    id: row.id,
    profile: row.profile as WorkloadProfile,
    issuer: row.issuer,
    jwksUri: row.jwksUri,
    keys: carried,
    claims: parsed<BindingClaims>(row.claims, {}),
    scope: isCredentialScope(scope) ? Object.fromEntries(scope.map((grant) => [pathOf(grant.environmentId ?? grant.projectId ?? ''), grant.role]).sort(([a], [b]) => (a! < b! ? -1 : 1))) : null,
    policy: shownPolicy,
    label: row.label,
    createdAt: row.createdAt,
    createdBy: row.createdBy,
    lastUsedAt: row.lastUsedAt,
  };
}

const jwks = z.object({ keys: z.array(z.record(z.string(), z.unknown())).max(64) }).passthrough();

const kept = (most: number) => z.string().max(most).refine((value) => !value.includes('\0') && Buffer.from(value).toString() === value, 'well-formed text, with no NUL');
const placePath = z.string().refine((path) => {
  const [project, environment, ...more] = path.split('/');
  return more.length === 0 && slug.safeParse(project).success && (environment === undefined || slug.safeParse(environment).success);
}, 'a place is named by its path: <project> or <project>/<environment>');
const environmentPath = z.string().refine((path) => /^[a-z0-9][a-z0-9-]{0,62}\/[a-z0-9][a-z0-9-]{0,62}$/.test(path), 'an environment is named by its path: <project>/<environment>');
const scopeByPath = z.record(placePath, z.string().regex(ROLE_ID, 'a role is named by its id')).refine((scope) => {
  const size = Object.keys(scope).length;
  return size > 0 && size <= MAX_SCOPE_PLACES;
}, `a scope names 1 to ${MAX_SCOPE_PLACES} places`);
const readsByPath = z.record(environmentPath, z.union([z.literal('*'), z.array(kept(256).refine((key) => key !== '', 'a key has a name')).max(256)])).refine((reads) => Object.keys(reads).length <= 64, 'a binding reads in 64 environments at most');
const label = kept(120).refine((value) => value !== '' && value === value.trim() && !/\p{Cc}/u.test(value), 'a label is 1 to 120 characters, with no control character and no space around it');

async function checkedKeys(value: unknown): Promise<UploadedKeys> {
  try {
    return await uploadedKeys(value);
  } catch (error) {
    if (error instanceof KeysInvalid) throw badRequest(error.message);
    throw error;
  }
}

async function mayBind(ctx: ApiContext, member: string): Promise<void> {
  const who = await ctx.caller();
  if (!manages(who, await serviceBindings(ctx.db, member, new Date()))) throw refusal('no_access', shownMember(member));
}

async function discovered(ctx: ApiContext, issuer: string, workloads: WorkloadsConfig): Promise<string> {
  try {
    return await discoverKeys(ctx.transport, issuer, { allowLoopback: workloads.allowLoopback });
  } catch (error) {
    if (error instanceof DiscoveryFailed) throw badRequest(`coffre could not use ${issuer}: ${error.message}`);
    throw error;
  }
}

const dryRun = z.object({ dryRun: z.string().optional() }).passthrough();

export const newBinding = z.object({
  profile: z.string().max(64),
  issuer: kept(2048).min(1).nullable().optional(),
  claims: z.record(z.string(), z.unknown()),
  scope: scopeByPath.optional(),
  label: label.nullable().optional(),
  replaces: z.array(rowId).max(16).refine((ids) => new Set(ids).size === ids.length, 'each binding replaced once').optional(),
  jwks: jwks.optional(),
  policy: z.record(z.string(), z.unknown()).refine((policy) => policy.reads === undefined || readsByPath.safeParse(policy.reads).success, 'a policy\'s reads name environments by path, and each its keys by name, or "*"').optional(),
}).strict();

export async function bind(ctx: ApiContext, raw: string, input: z.output<typeof newBinding>, { dryRun, only = false }: { dryRun: boolean; only?: boolean }): Promise<{ binding: BindingMade; replaced: string[] } | BindingPlan> {
  const workloads = workloadsOf(ctx);
  const member = serviceIn(raw);
  const uploaded = input.jwks !== undefined;
  let checked: CheckedBinding;
  try {
    checked = checkBinding({ profile: input.profile, issuer: input.issuer ?? null, claims: input.claims }, { allowLoopback: workloads.allowLoopback, uploaded });
    if (!isBearerProfile(checked.profile) || input.policy !== undefined || workloads.useOnly) {
      const { reads, ...rest } = input.policy ?? {};
      if (reads !== undefined && workloads.noReads) throw refusal('no_reads');
      const rules = checkPolicy(checked.profile, rest, { service: member, uploaded });
      PROFILE_RULES[checked.profile]?.binding(checked, rules);
    }
  } catch (error) {
    if (error instanceof BindingInvalid) throw badRequest(error.message);
    throw error;
  }
  const { issuer } = checked;
  const carried = uploaded ? await checkedKeys(input.jwks) : null;
  const urn = Object.hasOwn(PROFILE_URNS, input.profile);
  const binding = (keys: { uri: string } | { jwks: unknown }) => ({ profile: input.profile, issuer, claims: input.claims, keys, policy: input.policy ?? null, scope: input.scope ?? null, label: input.label ?? null, replaces: input.replaces ?? [], ...(only ? { only } : {}) });
  let keys: { uri: string } | { jwks: unknown };
  if (uploaded) keys = { jwks: input.jwks };
  else if (urn) keys = { uri: issuer };
  else {
    await mayBind(ctx, member);
    keys = { uri: await discovered(ctx, issuer, workloads) };
  }
  const change = { op: 'token.bind', member, binding: binding(keys) } as const;
  if (dryRun) {
    const plan = await bindingChange<'token.bind'>(ctx, change, member, 'weigh');
    const asked = new Set(input.replaces ?? []);
    return {
      profile: checked.profile,
      issuer,
      jwksUri: 'uri' in keys ? keys.uri : `${CARRIED}${carried!.digest}`,
      keys: carried?.keys ?? null,
      claims: checked.claims,
      scope: plan.bindings[0]!.scope,
      policy: (input.policy as PolicyView | undefined) ?? null,
      withheld: plan.bindings[0]!.withheld,
      replaces: plan.replaced.map((id) => ({ id, why: asked.has(id) ? ('asked' as const) : ('keys_moved' as const) })),
    };
  }
  const bound = await bindingChange<'token.bind'>(ctx, change, member);
  const { id, scope } = bound.bindings[0]!;
  return { binding: { id, scope }, replaced: bound.replaced };
}

export const bindingRoutes = {
  ...route('GET /members/:member/bindings', {
    run: async (ctx, { params }): Promise<{ bindings: BindingView[]; useOnly: boolean }> => {
      const { useOnly } = workloadsOf(ctx);
      const member = serviceIn(params.member);
      const { bindings, paths, keys } = await visibleBindings(ctx, member);
      return { useOnly, bindings: bindings.map(row => view(row, paths, keys)) };
    },
  }),

  ...route('POST /members/:member/bindings', {
    input: newBinding,
    query: dryRun,
    run: async (ctx, { params, input, query }) => bind(ctx, params.member, input, { dryRun: query.dryRun !== undefined }),
  }),

  ...route('POST /members/:member/bindings/keys', {
    input: z.object({ issuer: kept(2048).min(1), jwks }).strict(),
    query: dryRun,
    run: async (ctx, { params, input, query }): Promise<KeysPlan | { bindings: BindingMade[]; replaced: string[] }> => {
      workloadsOf(ctx);
      const member = serviceIn(params.member);
      const carried = await checkedKeys(input.jwks);
      const change = { op: 'token.bind', member, keys: { issuer: input.issuer, jwks: input.jwks } } as const;
      if (query.dryRun !== undefined) {
        const plan = await bindingChange<'token.bind'>(ctx, change, member, 'weigh');
        const withheld = [...new Set(plan.bindings.flatMap((made) => made.withheld))].sort();
        return { issuer: input.issuer, jwksUri: `${CARRIED}${carried.digest}`, keys: carried.keys, replaces: plan.replaced, withheld };
      }
      const bound = await bindingChange<'token.bind'>(ctx, change, member);
      return { bindings: bound.bindings.map(({ id, scope }) => ({ id, scope })), replaced: bound.replaced };
    },
  }),

  ...route('DELETE /members/:member/bindings/:id', {
    run: async (ctx, { params }): Promise<{ unbound: true }> => {
      workloadsOf(ctx);
      const member = serviceIn(params.member);
      await bindingChange<'token.unbind'>(ctx, { op: 'token.unbind', member, binding: params.id }, member);
      return { unbound: true };
    },
  }),
};
