import { managesService, runsInstance, type Place } from '@coffre/core/access';
import { hashToken, type AuthConfig, type McpConfig, type RateLimiter, type SigninConfig, type WorkloadsConfig } from '@coffre/core/identity';
import { shownMember } from '@coffre/core/schemas';
import type { Called, RefusalCode } from '@coffre/core/vault';

import { placesWithSetup } from '../db/queries/places.ts';
import { liveServiceGrants, type ServiceAuthorityRow } from '../db/queries/sql.ts';
import { grantRoles, projectsReached, setsUpAnywhere, settingOf } from './caller.ts';
import type { ApiContext } from './context.ts';
import { forbidden, noteTampered, notFound, refusal, type ApiError } from './errors.ts';

export type ServiceAuthorityTarget = ServiceAuthorityRow;

export const hashedToken = (token: string): string => hashToken(token).toString('hex');
export const traceOf = (ip: string | null): { request: string; ip: string | null } => ({ request: crypto.randomUUID(), ip });

export function vaultFault(route: string, request: string | null, code: RefusalCode): ApiError {
  const error = refusal(code);
  noteTampered(error, route, request);
  return error;
}

export async function checkRateLimits<T>(
  limits: { perSource: RateLimiter; total: RateLimiter },
  sourceIp: string | null,
  onLimited: () => T,
  onError: (error: unknown) => T,
): Promise<T | null> {
  try {
    const [source, total] = await Promise.all([
      limits.perSource.limit({ key: `source:${sourceIp ?? 'unknown'}` }),
      limits.total.limit({ key: 'total' }),
    ]);
    return source.success && total.success ? null : onLimited();
  } catch (error) {
    return onError(error);
  }
}

export function mcpOf(auth: AuthConfig): (SigninConfig & { mcp: McpConfig }) | null {
  return auth.mode === 'signin' && auth.signin.mcp !== null ? (auth.signin as SigninConfig & { mcp: McpConfig }) : null;
}

export const isOwnSession = (who: Called): boolean => who.principal.startsWith('user:') && who.holds.credentialScope == null;

export const managesAnyService = (who: Called): boolean => runsInstance(who.holds) || isOwnSession(who);

export function checkManagesService(who: Called, found: ServiceAuthorityTarget | null): boolean {
  if (runsInstance(who.holds)) return true;
  if (!managesAnyService(who) || found === null || found.status !== 'active') return false;
  const setting = settingOf(found.setting);
  if (setting === null) return false;
  const grants: { role: string; place: Place }[] = [];
  for (const grant of found.grants) {
    if (grant.project === null || (grant.environmentId !== null && grant.environment === null)) return false;
    if ((grant.environment ?? grant.project ?? '').includes('~')) continue;
    grants.push({
      role: grant.role,
      place: grant.environmentId === null
        ? { projectId: grant.projectId }
        : { projectId: grant.projectId, environmentId: grant.environmentId, environmentSlug: grant.environment! },
    });
  }
  return managesService(grantRoles(who, found.grants), setting, who.principal, { grants, admittedBy: found.admittedBy });
}

export async function requireServiceManager(ctx: ApiContext, member: string, message?: string): Promise<void> {
  const who = await ctx.caller();
  if (runsInstance(who.holds)) return;
  const found = await liveServiceGrants(ctx.db, member, new Date());
  if (!checkManagesService(who, found)) throw message === undefined ? refusal('no_access', shownMember(member)) : forbidden(message);
}

export function requireSignin(ctx: ApiContext): void {
  if (ctx.auth.mode !== 'signin') throw notFound('this instance has no sign-in of its own');
}

export function requireWorkloads(ctx: ApiContext): WorkloadsConfig {
  const workloads = ctx.auth.mode === 'signin' ? ctx.auth.signin.workloads : null;
  if (workloads === null) throw notFound('this instance trusts no workloads: its configuration turns them on, signin({ workloads: { limits } })');
  return workloads;
}

export function requireMcp(ctx: ApiContext): SigninConfig & { mcp: McpConfig } {
  const mcp = mcpOf(ctx.auth);
  if (mcp === null) throw notFound("this instance serves no MCP: the deployment's signin({ mcp }) turns it on");
  return mcp;
}

export async function requireOwnSession(ctx: ApiContext, message = 'only a person, signed in as themselves, lists their sessions and accounts'): Promise<Called> {
  requireSignin(ctx);
  const who = await ctx.caller();
  if (!isOwnSession(who)) throw forbidden(message);
  return who;
}

export async function requireSetsUpServices(ctx: ApiContext, message: string): Promise<void> {
  const who = await ctx.caller();
  if (runsInstance(who.holds)) return;
  if (isOwnSession(who)) {
    const { places: known, setting, roles } = await placesWithSetup(ctx.db, projectsReached(who), true);
    if (setsUpAnywhere(who, settingOf(setting), roles, known)) return;
  }
  throw forbidden(message);
}
