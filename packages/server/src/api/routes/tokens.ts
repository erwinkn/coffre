import type { JsonObject } from '@coffre/client';
import { isScope, MAX_PERSONAL_TOKEN_MINUTES, MAX_SCOPE_PLACES, managesService, runsInstance, type Permission, type Place, type RoleDefinition, type Scope, type ServiceAccount } from '@coffre/core/access';
import { generateToken, hashToken, tokenHint } from '@coffre/core/identity';
import { roleId, slug } from '@coffre/core/schemas';
import type { Answers, Called, TokenCreate } from '@coffre/core/vault';
import { z } from 'zod';

import { memberTokens, type MemberTokens, type TokenRow } from '../../db/queries/tokens.ts';
import { changed, weighed } from '../change.ts';
import type { ApiContext } from '../context.ts';
import { ApiError, badRequest, forbidden, notFound } from '../errors.ts';
import { route } from '../route.ts';
import { memberOf } from './members.ts';

export type TokenView = {
  id: string;
  label: string | null;
  hint: string;
  createdAt: string;
  createdBy: string;
  expiresAt: string;
  lastUsedAt: string | null;
  lastUsedIp: string | null;
  scope: Record<string, string> | null;
  session?: { bindingId: string | null };
};

export type IssuedToken = { id: string; token: string; expiresAt: string; scope: Record<string, string>; withheld?: string[] };

export type TokenPlan = { scope: Record<string, string>; withheld?: string[] };

const SERVICE_TOKEN_DAYS = 366;

const HANDLE_PATH = /^[a-z0-9][a-z0-9-]{0,62}\/[a-z0-9][a-z0-9-]{0,62}(@me)?$/;

const label = z
  .string()
  .trim()
  .min(1)
  .max(120)
  .refine((text) => !/\p{Cc}/u.test(text) && Buffer.from(text).toString() === text, 'a label is text, with no control character');

const scope = z
  .record(z.string().max(200), roleId)
  .refine((asked) => Object.keys(asked).length >= 1 && Object.keys(asked).length <= MAX_SCOPE_PLACES, `a scope names 1 to ${MAX_SCOPE_PLACES} places`)
  .refine((asked) => Object.keys(asked).every((path) => {
    const [project, environment, ...more] = path.split('/');
    return more.length === 0 && slug.safeParse(project).success && (environment === undefined || slug.safeParse(environment).success);
  }), 'a scope names each place by path: a project, or one of its environments, by slug');

const tokenInput = z.object({
  label: label.nullable().default(null),
  expiresInDays: z.number().int().min(1).max(SERVICE_TOKEN_DAYS).optional(),
  expiresInMinutes: z.number().int().min(1).max(MAX_PERSONAL_TOKEN_MINUTES).optional(),
  scope: scope.optional(),
});

export function signsIn(ctx: ApiContext): void {
  if (ctx.auth.mode !== 'signin') throw notFound('this instance has no sign-in of its own');
}

function drawn(kind: 'personal' | 'handle' | 'service', minutes: number, named: string | null) {
  const token = generateToken(kind);
  return { token, credential: { token: hashToken(token).toString('hex'), minutes, label: named }, hint: tokenHint(token) };
}

function worded<E>(error: E): ApiError | E {
  if (error instanceof ApiError && error.reason === 'not_a_person') {
    return new ApiError('forbidden', 'only a person makes a personal token or a handle: a service account reads its values', 'not_a_person');
  }
  if (error instanceof ApiError && error.reason === 'use_only') {
    return new ApiError('forbidden', 'this instance issues no service token (useOnly): trust the workload with a binding, and it signs in with its key', 'use_only');
  }
  return error;
}

async function made(ctx: ApiContext, change: TokenCreate, token: string, what: string): Promise<IssuedToken> {
  let answer: Answers['token.create'];
  try {
    answer = await changed(ctx, change, what);
  } catch (error) {
    throw worded(error);
  }
  return { id: answer.credential, token, expiresAt: answer.expiresAt, scope: answer.scope, ...(answer.withheld === undefined ? {} : { withheld: answer.withheld }) };
}

async function planned(ctx: ApiContext, change: TokenCreate, what: string): Promise<TokenPlan> {
  try {
    const { scope: reached, withheld } = await weighed(ctx, change, what);
    return { scope: reached, ...(withheld === undefined ? {} : { withheld }) };
  } catch (error) {
    throw worded(error);
  }
}

export function tokenScope(stored: string | null, slugs: Record<string, string>): Record<string, string> | null {
  if (stored === null) return null;
  let grants: unknown;
  try {
    grants = JSON.parse(stored);
  } catch {
    return {};
  }
  return Array.isArray(grants) ? scopePaths(grants as unknown[], slugs) : {};
}

export function scopePaths(grants: readonly unknown[], slugs: Record<string, string>): Record<string, string> {
  const shown: [string, string][] = [];
  for (const grant of grants) {
    if (typeof grant !== 'object' || grant === null) continue;
    const { projectId, environmentId, role } = grant as JsonObject;
    if (typeof projectId !== 'string' || typeof role !== 'string' || !Object.hasOwn(slugs, projectId)) continue;
    if (environmentId == null) shown.push([slugs[projectId]!, role]);
    else if (typeof environmentId === 'string' && Object.hasOwn(slugs, environmentId)) shown.push([`${slugs[projectId]}/${slugs[environmentId]}`, role]);
  }
  return Object.fromEntries(shown.sort(([a], [b]) => (a < b ? -1 : 1)));
}

const bindingOf = (createdBy: string) => (createdBy.startsWith('binding:') ? createdBy.slice('binding:'.length) : null);

export function tokenView(row: TokenRow, slugs: Record<string, string>): TokenView {
  return {
    id: row.id,
    label: row.label,
    hint: row.hint ?? '',
    createdAt: row.createdAt,
    createdBy: row.createdBy,
    expiresAt: row.expiresAt,
    lastUsedAt: row.lastUsedAt,
    lastUsedIp: row.lastUsedIp,
    scope: tokenScope(row.scope, slugs),
    ...(row.kind === 'workload' ? { session: { bindingId: bindingOf(row.createdBy) } } : {}),
  };
}

function manages(who: Called, read: MemberTokens): boolean {
  if (runsInstance(who.holds)) return true;
  if (who.holds.credentialScope != null || read.member === null) return false;
  let setting: Scope | null = null;
  try {
    const parsed: unknown = read.setting === null ? null : JSON.parse(read.setting);
    if (isScope(parsed)) setting = parsed;
  } catch {
    return false;
  }
  if (setting === null || read.member.grants.some((grant) => !grant.found)) return false;
  const kept = read.member.grants.filter((grant) => !grant.tombstone);
  const account: ServiceAccount = {
    grants: kept.map(({ projectId, environmentId, environmentSlug, role }) => ({ role, place: (environmentId === null ? { projectId } : { projectId, environmentId, environmentSlug: environmentSlug! }) as Place })),
    admittedBy: read.member.admittedBy,
  };
  const named = Object.fromEntries(kept.flatMap(({ role, definition }) => (definition === null ? [] : [[role, { name: definition.name, description: '', permissions: definition.permissions as Permission[], protected: definition.protected as Permission[] } satisfies RoleDefinition]])));
  return managesService({ ...who.holds, policy: { ...who.holds.policy, roles: { ...named, ...who.holds.policy.roles } } }, setting, who.principal, account);
}

export const tokenRoutes = {
  ...route('GET /members/:member/tokens', {
    run: async (ctx, { params }): Promise<{ tokens: TokenView[] }> => {
      signsIn(ctx);
      const member = memberOf(params.member);
      const who = await ctx.caller();
      const read = await memberTokens(ctx.db, member, new Date());
      const self = who.principal === member;
      if (member.startsWith('user:')) {
        if (!(self && who.holds.credentialScope == null) && !runsInstance(who.holds)) throw forbidden("only admins and owners of the whole instance may see other people's tokens");
      } else if (!self && !manages(who, read)) {
        throw forbidden('only those who manage this service account may see its tokens');
      }
      return { tokens: read.tokens.map((row) => tokenView(row, read.slugs)) };
    },
  }),

  ...route('POST /members/:member/tokens', {
    input: tokenInput,
    query: z.object({ dryRun: z.string().optional() }),
    run: async (ctx, { params, input, query }): Promise<IssuedToken | TokenPlan> => {
      signsIn(ctx);
      const member = memberOf(params.member);
      const make = (change: TokenCreate, token: string) => (query.dryRun !== undefined ? planned(ctx, change, member) : made(ctx, change, token, member));
      if (member.startsWith('user:')) {
        if (input.label === null) throw badRequest('a personal token needs a label, which every entry it makes names');
        if (input.expiresInMinutes === undefined || input.expiresInDays !== undefined) throw badRequest('a personal token lasts expiresInMinutes, not days');
        if (input.scope === undefined) throw badRequest('a personal token needs a scope: what it reaches, by path');
        const { token, credential, hint } = drawn('personal', input.expiresInMinutes, input.label);
        return make({ op: 'token.create', kind: 'personal', member, credential, hint, scope: input.scope }, token);
      }
      if (input.expiresInDays === undefined || input.expiresInMinutes !== undefined) throw badRequest('a service token lasts expiresInDays');
      const { token, credential, hint } = drawn('service', input.expiresInDays * 24 * 60, input.label);
      return make({ op: 'token.create', kind: 'service', member, credential, hint, scope: input.scope ?? null }, token);
    },
  }),

  ...route('DELETE /members/:member/tokens/:id', {
    run: async (ctx, { params }): Promise<{ revoked: true }> => {
      signsIn(ctx);
      const member = memberOf(params.member);
      await changed(ctx, { op: 'credential.end', credential: params.id, of: { member } }, 'that token');
      return { revoked: true };
    },
  }),

  ...route('POST /handles', {
    input: z.object({
      label,
      expiresInMinutes: z.number().int().min(1).max(MAX_PERSONAL_TOKEN_MINUTES).default(12 * 60),
      paths: z.array(z.string().max(200).regex(HANDLE_PATH, 'a handle names environments by path: project/environment, or project/environment@me')).min(1).max(MAX_SCOPE_PLACES),
    }),
    run: async (ctx, { input }): Promise<IssuedToken> => {
      signsIn(ctx);
      const { token, credential, hint } = drawn('handle', input.expiresInMinutes, input.label);
      return made(ctx, { op: 'token.create', kind: 'handle', credential, hint, paths: input.paths }, token, 'that handle');
    },
  }),

  ...route('DELETE /handles/:id', {
    run: async (ctx, { params }): Promise<{ revoked: true }> => {
      signsIn(ctx);
      await changed(ctx, { op: 'credential.end', credential: params.id, of: 'handle' }, 'that handle');
      return { revoked: true };
    },
  }),

  ...route('DELETE /sessions/:id', {
    run: async (ctx, { params }): Promise<{ revoked: true }> => {
      signsIn(ctx);
      await changed(ctx, { op: 'credential.end', credential: params.id, of: null }, 'that session');
      return { revoked: true };
    },
  }),
};
