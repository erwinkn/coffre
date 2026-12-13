import type { JsonObject } from '@coffre/client';
import { isCredentialScope } from '@coffre/core/access';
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
  type KeySummary,
  type UploadedKeys,
  type WorkloadProfile,
  type WorkloadsConfig,
} from '@coffre/core/identity';
import { bindingFields, decodeJson, isServiceMember, labelText, projectEnvironmentPath, rowId, scopeByPath, shownMember, wellFormedText } from '@coffre/core/schemas';
import type { Answers, Change } from '@coffre/core/vault';
import { z } from 'zod';

import { mayMintFromSession, serviceBindings, type BindingRow } from '../../db/queries/bindings.ts';
import { discoverKeys, DiscoveryFailed } from '../../workloads/discovery.ts';
import { checkManagesService, requireServiceManager, requireWorkloads } from '../authority.ts';
import { reviewed } from '../change.ts';
import type { ApiContext } from '../context.ts';
import { ApiError, badRequest, refusal } from '../errors.ts';
import { dryRunAny, route } from '../route.ts';

export { requireWorkloads as workloadsOf } from '../authority.ts';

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

export function checkedBinding<T>(check: () => T): T {
  try {
    return check();
  } catch (error) {
    if (error instanceof BindingInvalid) throw badRequest(error.message);
    throw error;
  }
}

export function serviceIn(raw: string): string {
  if (!isServiceMember(raw)) throw badRequest("a trust binding is a service account's: name it token:<name>");
  return raw;
}

const INVALID = 'a role the instance does not have, a read outside its scope or of a key its environment does not hold, a policy its reads break, keys that are no JWKS, or bindings replaced that reach nothing the service still holds';

function bindingChange<O extends 'token.bind' | 'token.unbind'>(ctx: ApiContext, change: Extract<Change, { op: O }>, member: string, dryRun = false): Promise<Answers[O]> {
  return reviewed<O>(ctx, change, shownMember(member), dryRun, {
    invalid: (name) => new ApiError('conflict', `${name}: ${INVALID}`, 'invalid'),
  });
}

function parsed<T>(text: string | null, fallback: T): T {
  if (text === null) return fallback;
  const decoded = decodeJson(text);
  return decoded.ok ? (decoded.value as T) : fallback;
}

const isRecord = (value: unknown): value is JsonObject => typeof value === 'object' && value !== null && !Array.isArray(value);

export async function visibleBindings(ctx: ApiContext, member: string) {
  const who = await ctx.caller();
  const found = await serviceBindings(ctx.db, member, new Date());
  const all = who.principal === member || checkManagesService(who, found);
  const bindings = all ? found?.bindings : found?.bindings.filter((row) => who.holds.service && row.profile === 'enrollment'
    && parsed<BindingPolicy | null>(row.policy, null)?.mintedBy === who.principal);
  if (!all && (!bindings?.length || (who.credential.kind === 'workload' && !await mayMintFromSession(ctx.db, who.credential.id)))) {
    throw refusal('no_access', shownMember(member));
  }
  if (found === null || found.status !== 'active') throw refusal('unknown_principal', shownMember(member));
  return { bindings: bindings ?? [], paths: found.paths, keys: found.keys };
}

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
const readsByPath = z.record(projectEnvironmentPath, z.union([z.literal('*'), z.array(wellFormedText(256).refine((key) => key !== '', 'a key has a name')).max(256)])).refine((reads) => Object.keys(reads).length <= 64, 'a binding reads in 64 environments at most');

async function checkedKeys(value: unknown): Promise<UploadedKeys> {
  try {
    return await uploadedKeys(value);
  } catch (error) {
    if (error instanceof KeysInvalid) throw badRequest(error.message);
    throw error;
  }
}

async function discovered(ctx: ApiContext, issuer: string, workloads: WorkloadsConfig): Promise<string> {
  try {
    return await discoverKeys(ctx.transport, issuer, { allowLoopback: workloads.allowLoopback });
  } catch (error) {
    if (error instanceof DiscoveryFailed) throw badRequest(`coffre could not use ${issuer}: ${error.message}`);
    throw error;
  }
}

const dryRun = dryRunAny.passthrough();

export const newBinding = z.object({
  profile: z.string().max(64),
  issuer: wellFormedText(2048).min(1).nullable().optional(),
  claims: bindingFields,
  scope: scopeByPath.optional(),
  label: labelText.nullable().optional(),
  replaces: z.array(rowId).max(16).refine((ids) => new Set(ids).size === ids.length, 'each binding replaced once').optional(),
  jwks: jwks.optional(),
  policy: bindingFields.refine((policy) => policy.reads === undefined || readsByPath.safeParse(policy.reads).success, "a policy's reads name environments by path, and each its keys by name, or \"*\"").optional(),
}).strict();

export async function bind(ctx: ApiContext, raw: string, input: z.output<typeof newBinding>, { dryRun, only = false }: { dryRun: boolean; only?: boolean }): Promise<{ binding: BindingMade; replaced: string[] } | BindingPlan> {
  const workloads = requireWorkloads(ctx);
  const member = serviceIn(raw);
  const uploaded = input.jwks !== undefined;
  const checked = checkedBinding(() => {
    const checked = checkBinding({ profile: input.profile, issuer: input.issuer ?? null, claims: input.claims }, { allowLoopback: workloads.allowLoopback, uploaded });
    if (!isBearerProfile(checked.profile) || input.policy !== undefined || workloads.useOnly) {
      const { reads, ...rest } = input.policy ?? {};
      if (reads !== undefined && workloads.noReads) throw refusal('no_reads');
      const rules = checkPolicy(checked.profile, rest, { service: member, uploaded });
      PROFILE_RULES[checked.profile]?.binding(checked, rules);
    }
    return checked;
  });
  const { issuer } = checked;
  const carried = uploaded ? await checkedKeys(input.jwks) : null;
  let keys: { uri: string } | { jwks: unknown };
  if (uploaded) keys = { jwks: input.jwks };
  else if (Object.hasOwn(PROFILE_URNS, input.profile)) keys = { uri: issuer };
  else {
    await requireServiceManager(ctx, member);
    keys = { uri: await discovered(ctx, issuer, workloads) };
  }
  const change = {
    op: 'token.bind',
    member,
    binding: { profile: input.profile, issuer, claims: input.claims, keys, policy: input.policy ?? null, scope: input.scope ?? null, label: input.label ?? null, replaces: input.replaces ?? [], ...(only ? { only } : {}) },
  } as const;
  const plan = await bindingChange<'token.bind'>(ctx, change, member, dryRun);
  if (dryRun) {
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
  const { id, scope } = plan.bindings[0]!;
  return { binding: { id, scope }, replaced: plan.replaced };
}

export const bindingRoutes = {
  ...route('GET /members/:member/bindings', {
    run: async (ctx, { params }): Promise<{ bindings: BindingView[]; useOnly: boolean }> => {
      const { useOnly } = requireWorkloads(ctx);
      const { bindings, paths, keys } = await visibleBindings(ctx, serviceIn(params.member));
      return { useOnly, bindings: bindings.map((row) => view(row, paths, keys)) };
    },
  }),

  ...route('POST /members/:member/bindings', {
    input: newBinding,
    query: dryRun,
    run: async (ctx, { params, input, query }) => bind(ctx, params.member, input, { dryRun: query.dryRun !== undefined }),
  }),

  ...route('POST /members/:member/bindings/keys', {
    input: z.object({ issuer: wellFormedText(2048).min(1), jwks }).strict(),
    query: dryRun,
    run: async (ctx, { params, input, query }): Promise<KeysPlan | { bindings: BindingMade[]; replaced: string[] }> => {
      requireWorkloads(ctx);
      const member = serviceIn(params.member);
      const carried = await checkedKeys(input.jwks);
      const plan = await bindingChange<'token.bind'>(ctx, { op: 'token.bind', member, keys: { issuer: input.issuer, jwks: input.jwks } }, member, query.dryRun !== undefined);
      if (query.dryRun !== undefined) {
        const withheld = [...new Set(plan.bindings.flatMap((made) => made.withheld))].sort();
        return { issuer: input.issuer, jwksUri: `${CARRIED}${carried.digest}`, keys: carried.keys, replaces: plan.replaced, withheld };
      }
      return { bindings: plan.bindings.map(({ id, scope }) => ({ id, scope })), replaced: plan.replaced };
    },
  }),

  ...route('DELETE /members/:member/bindings/:id', {
    run: async (ctx, { params }): Promise<{ unbound: true }> => {
      requireWorkloads(ctx);
      const member = serviceIn(params.member);
      await bindingChange<'token.unbind'>(ctx, { op: 'token.unbind', member, binding: params.id }, member);
      return { unbound: true };
    },
  }),
};
