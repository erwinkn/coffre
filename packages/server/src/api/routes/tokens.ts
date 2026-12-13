import type { JsonObject } from '@coffre/client';
import { MAX_PERSONAL_TOKEN_MINUTES, MAX_SCOPE_PLACES, runsInstance } from '@coffre/core/access';
import { generateToken, hashToken, tokenHint } from '@coffre/core/identity';
import { decodeJson, isWellFormedText, scopeByPath } from '@coffre/core/schemas';
import type { Answers, CredentialEnd, TokenCreate } from '@coffre/core/vault';
import { z } from 'zod';

import { memberTokens, type TokenRow } from '../../db/queries/tokens.ts';
import { checkManagesService, requireSignin } from '../authority.ts';
import { changed, reviewed } from '../change.ts';
import type { ApiContext } from '../context.ts';
import { ApiError, badRequest, forbidden } from '../errors.ts';
import { memberOf } from '../paths.ts';
import { dryRunAny, route } from '../route.ts';

export { requireSignin as signsIn } from '../authority.ts';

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

const label = z.string().trim().min(1).max(120)
  .refine((text) => isWellFormedText(text, 120) && !/\p{Cc}/u.test(text), 'a label is text, with no control character');

const tokenInput = z.object({
  label: label.nullable().default(null),
  expiresInDays: z.number().int().min(1).max(SERVICE_TOKEN_DAYS).optional(),
  expiresInMinutes: z.number().int().min(1).max(MAX_PERSONAL_TOKEN_MINUTES).optional(),
  scope: scopeByPath.optional(),
});

function drawn(kind: 'personal' | 'handle' | 'service', minutes: number, named: string | null) {
  const token = generateToken(kind);
  return { token, credential: { token: hashToken(token).toString('hex'), minutes, label: named }, hint: tokenHint(token) };
}

const tokenErrors = {
  not_a_person: () => new ApiError('forbidden', 'only a person makes a personal token or a handle: a service account reads its values', 'not_a_person'),
  use_only: () => new ApiError('forbidden', 'this instance issues no service token (useOnly): trust the workload with a binding, and it signs in with its key', 'use_only'),
};

const tokenPlan = ({ scope, withheld }: Answers['token.create']): TokenPlan => ({ scope, ...(withheld === undefined ? {} : { withheld }) });
const issued = (token: string, answer: Answers['token.create']): IssuedToken => ({ id: answer.credential, token, expiresAt: answer.expiresAt, ...tokenPlan(answer) });

function memberToken(member: string, input: z.output<typeof tokenInput>): { change: TokenCreate; token: string } {
  if (member.startsWith('user:')) {
    if (input.label === null) throw badRequest('a personal token needs a label, which every entry it makes names');
    if (input.expiresInMinutes === undefined || input.expiresInDays !== undefined) throw badRequest('a personal token lasts expiresInMinutes, not days');
    if (input.scope === undefined) throw badRequest('a personal token needs a scope: what it reaches, by path');
    const { token, credential, hint } = drawn('personal', input.expiresInMinutes, input.label);
    return { token, change: { op: 'token.create', kind: 'personal', member, credential, hint, scope: input.scope } };
  }
  if (input.expiresInDays === undefined || input.expiresInMinutes !== undefined) throw badRequest('a service token lasts expiresInDays');
  const { token, credential, hint } = drawn('service', input.expiresInDays * 24 * 60, input.label);
  return { token, change: { op: 'token.create', kind: 'service', member, credential, hint, scope: input.scope ?? null } };
}

export function tokenScope(stored: string | null, slugs: Record<string, string>): Record<string, string> | null {
  if (stored === null) return null;
  const decoded = decodeJson(stored);
  return decoded.ok && Array.isArray(decoded.value) ? scopePaths(decoded.value, slugs) : {};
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
    ...(row.kind === 'workload' ? { session: { bindingId: row.createdBy.startsWith('binding:') ? row.createdBy.slice('binding:'.length) : null } } : {}),
  };
}

async function revoke(ctx: ApiContext, id: string, of: CredentialEnd['of'], what: string): Promise<{ revoked: true }> {
  requireSignin(ctx);
  await changed(ctx, { op: 'credential.end', credential: id, of }, what);
  return { revoked: true };
}

export const tokenRoutes = {
  ...route('GET /members/:member/tokens', {
    run: async (ctx, { params }): Promise<{ tokens: TokenView[] }> => {
      requireSignin(ctx);
      const member = memberOf(params.member);
      const who = await ctx.caller();
      const read = await memberTokens(ctx.db, member, new Date());
      const self = who.principal === member;
      if (member.startsWith('user:')) {
        if (!(self && who.holds.credentialScope == null) && !runsInstance(who.holds)) throw forbidden("only admins and owners of the whole instance may see other people's tokens");
      } else if (!self && !checkManagesService(who, read.member === null ? null : { ...read.member, setting: read.setting })) {
        throw forbidden('only those who manage this service account may see its tokens');
      }
      return { tokens: read.tokens.map((row) => tokenView(row, read.slugs)) };
    },
  }),

  ...route('POST /members/:member/tokens', {
    input: tokenInput,
    query: dryRunAny,
    run: async (ctx, { params, input, query }): Promise<IssuedToken | TokenPlan> => {
      requireSignin(ctx);
      const member = memberOf(params.member);
      const { token, change } = memberToken(member, input);
      const dryRun = query.dryRun !== undefined;
      const answer = await reviewed(ctx, change, member, dryRun, tokenErrors);
      return dryRun ? tokenPlan(answer) : issued(token, answer);
    },
  }),

  ...route('DELETE /members/:member/tokens/:id', {
    run: (ctx, { params }) => revoke(ctx, params.id, { member: memberOf(params.member) }, 'that token'),
  }),

  ...route('POST /handles', {
    input: z.object({
      label,
      expiresInMinutes: z.number().int().min(1).max(MAX_PERSONAL_TOKEN_MINUTES).default(12 * 60),
      paths: z.array(z.string().max(200).regex(HANDLE_PATH, 'a handle names environments by path: project/environment, or project/environment@me')).min(1).max(MAX_SCOPE_PLACES),
    }),
    run: async (ctx, { input }): Promise<IssuedToken> => {
      requireSignin(ctx);
      const { token, credential, hint } = drawn('handle', input.expiresInMinutes, input.label);
      const answer = await changed(ctx, { op: 'token.create', kind: 'handle', credential, hint, paths: input.paths }, 'that handle', tokenErrors);
      return issued(token, answer);
    },
  }),

  ...route('DELETE /handles/:id', {
    run: (ctx, { params }) => revoke(ctx, params.id, 'handle', 'that handle'),
  }),

  ...route('DELETE /sessions/:id', {
    run: (ctx, { params }) => revoke(ctx, params.id, null, 'that session'),
  }),
};
