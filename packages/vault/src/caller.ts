import { isServicePrincipal, type PrincipalId } from '@coffre/core/brands';
import type { JsonObject, JsonValue } from '@coffre/core/schemas';
import { browserSessionStands, nonBrowserCredentialStands, type PasskeyPolicy } from '@coffre/core/passkeys';
import { allows, commonCredentialScope, EVERYWHERE, isCredentialScope, isInstanceRole, isScope, scopeWithReads, type CredentialScope, type Holdings, type Permission, type Policy, type RoleDefinition } from '@coffre/core/access';
import { addressWithin, checkConstraints, type BindingPolicy, type Constraints } from '@coffre/core/identity';
import { bindings, credentials, environments, grants, identities, policy, principals, roles } from '@coffre/db/schema';
import { parseScopes, type McpScope } from '@coffre/core/mcp';
import type { Called, LogAction, SignedHead } from '@coffre/core/vault';
import { sql, type SQL } from 'drizzle-orm';

import { endOf, databaseNow, hasEnrollment, ID, type DatabaseTime } from './credential-time.ts';
import { keep, part, readParts, type Denied, type Refusal, type Running, type Seen } from './change.ts';
import { resolveEnv } from './env.ts';
import { checked, type Key, type Row, type Wire } from './rows.ts';
import { headText } from './signer.ts';
import type { Memory } from './use.ts';

export { ID };

export type CallerRows = {
  credential: readonly Row<typeof credentials>[];
  principal: readonly Row<typeof principals>[];
  identity: readonly Row<typeof identities>[];
  grants: readonly Row<typeof grants>[];
  roles: readonly Row<typeof roles>[];
  environments: readonly Row<typeof environments>[];
  binding: readonly Row<typeof bindings>[];
  ancestors: readonly Row<typeof credentials>[];
  policy: readonly Row<typeof policy>[];
};

export type Shown = {
  proof: string | null;
  ip: string | null;
};

type CallerConfig = { workloads: Workloads; passkeys: PasskeyPolicy };

export type Workloads = {
  noReads: boolean;
  useOnly: boolean;
} | null;

export type Stop = 'pending' | 'no_reads' | 'source' | 'frozen';

export type Workload = {
  binding: Row<typeof bindings>;
  policy: BindingPolicy;
  narrowed: boolean;
  constraints: Constraints | null;
  stop: Stop | null;
};

export type Mcp = { connection: Row<typeof credentials>; client: string; scopes: McpScope[] };

export type Caller = {
  principal: PrincipalId;
  credential: Row<typeof credentials>;
  holds: Holdings & { policy: Policy };
  workload: Workload | null;
  mcp: Mcp | null;
};

const ISSUED = 'binding:';
const MAX_ANCESTORS = 4;

function parsed(json: string | null): JsonValue | undefined {
  if (json === null) return null;
  try {
    return JSON.parse(json);
  } catch {
    return undefined;
  }
}

export function mcpClientOf(stored: string | null): { id: string; host: string | null; registration: 'cimd' | 'dcr'; redirectUri: string; scopes: McpScope[] } | undefined {
  const client = parsed(stored);
  if (typeof client !== 'object' || client === null || Array.isArray(client)) return undefined;
  const { id, host, registration, redirectUri, scopes } = client as JsonObject;
  if (typeof id !== 'string' || !(host === null || typeof host === 'string') || (registration !== 'cimd' && registration !== 'dcr') || typeof redirectUri !== 'string' || typeof scopes !== 'string') return undefined;
  const read = parseScopes(scopes);
  return read.unknown.length > 0 ? undefined : { id, host, registration, redirectUri, scopes: read.scopes };
}

function capOf(stored: string | null): CredentialScope {
  const cap = parsed(stored);
  return isCredentialScope(cap) ? cap : [];
}

function sessionOf(rows: CallerRows, session: Row<typeof credentials>, binding: Row<typeof bindings>, shown: Shown, workloads: NonNullable<Workloads>, at: number): Workload | null {
  const live = (row: Row<typeof credentials>) => row.kind === 'workload' && row.revokedAt === null && row.notAfter !== null && endOf(row) > at;
  if (!live(session) || session.jkt === null || shown.proof !== session.jkt) return null;
  const policy = parsed(binding.policy);
  if (typeof policy !== 'object' || policy === null || Array.isArray(policy)) return null;
  const says = policy as BindingPolicy;

  const ids = session.ancestors === null ? [] : parsed(session.ancestors);
  if (!Array.isArray(ids) || ids.length > MAX_ANCESTORS) return null;
  const lineage = ids.map((id: unknown) => rows.ancestors.find((row) => row.id === id && row.principal === session.principal && live(row)));
  if (lineage.includes(undefined)) return null;
  let constraints: Constraints | null = null;
  try {
    if (session.constraints !== null) constraints = checkConstraints(JSON.parse(session.constraints));
  } catch {
    return null;
  }

  const [instance] = rows.policy;
  const frozen = instance?.workloadsFrozenAt !== null || rows.principal.some((row) => row.frozenAt !== null) || binding.frozenAt !== null || session.frozenAt !== null || lineage.some((row) => row!.frozenAt !== null);
  const stop = says.approve === true && session.approvedAt === null ? 'pending'
    : workloads.noReads && says.reads !== undefined ? 'no_reads'
    : says.sources !== undefined && (shown.ip === null || !addressWithin(shown.ip, says.sources)) ? 'source'
    : frozen ? 'frozen' : null;
  return { binding, policy: says, narrowed: ids.length > 0 || constraints !== null, constraints, stop };
}

export function callerOf(rows: CallerRows, shown: Shown, { workloads, passkeys: policy }: CallerConfig, at: number): Caller | null {
  const [credential] = rows.credential;
  const [principal] = rows.principal;
  if (credential === undefined || principal === undefined) return null;
  if (credential.revokedAt !== null || endOf(credential) <= at) return null;
  if (credential.frozenAt !== null && credential.kind !== 'workload') return null;
  if (principal.id !== credential.principal || principal.status !== 'active' || principal.generation !== credential.generation) return null;
  if (credential.identityId === null ? credential.kind === 'browser' : !rows.identity.some((identity) => identity.id === credential.identityId && identity.revokedAt === null)) return null;

  const enrolled = principal.passkeys !== null;
  const stands = (row: Row<typeof credentials>) => row.kind === 'browser'
    ? browserSessionStands({ policy, enrolled, createdAt: row.createdAt, confirmedAt: row.confirmedAt, passkeysResetAt: principal.passkeysResetAt })
    : nonBrowserCredentialStands({ policy, enrolled });
  if (['browser', 'cli', 'personal'].includes(credential.kind) && !stands(credential)) return null;
  const scope = principal.scope === null ? EVERYWHERE : parsed(principal.scope);
  if (!isScope(scope)) return null;

  const issued = credential.createdBy.startsWith(ISSUED);
  const binding = issued ? rows.binding.find((row) => row.id === credential.createdBy.slice(ISSUED.length) && row.revokedAt === null && row.principal === principal.id && row.generation === credential.generation) : undefined;
  let credentialScope: CredentialScope | null;
  let workload: Workload | null = null;
  let mcp: Mcp | null = null;
  switch (credential.kind) {
    case 'browser':
    case 'cli':
      if (issued) return null;
      credentialScope = null;
      break;
    case 'personal':
    case 'handle': {
      if (issued) return null;
      const above = credential.kind === 'handle' && credential.ancestors !== null ? parsed(credential.ancestors) : [];
      if (!Array.isArray(above) || above.length > 1) return null;
      const maker = above.length === 0 ? null : rows.ancestors.find((row) => row.id === above[0]);
      if (credential.kind === 'handle' && maker === null && !(policy === 'off' || (policy === 'optional' && !enrolled))) return null;
      if (maker !== null && (maker === undefined || !stands(maker) || !['browser', 'cli', 'personal'].includes(maker.kind) || maker.principal !== credential.principal || maker.generation !== credential.generation
        || maker.revokedAt !== null || maker.frozenAt !== null || endOf(maker) <= at
        || (maker.identityId === null ? maker.kind === 'browser' : !rows.identity.some((identity) => identity.id === maker.identityId && identity.revokedAt === null)))) return null;
      credentialScope = capOf(credential.scope);
      break;
    }
    case 'service':
      if (workloads?.useOnly === true || (issued && (binding === undefined || binding.policy !== null))) return null;
      credentialScope = capOf(binding === undefined ? credential.scope : binding.scope);
      break;
    case 'workload': {
      if (workloads === null || binding === undefined) return null;
      workload = sessionOf(rows, credential, binding, shown, workloads, at);
      if (workload === null) return null;
      if (binding.profile === 'enrollment' || hasEnrollment(rows.credential, rows.ancestors)) {
        const lineage = [credential, ...rows.ancestors];
        const root = lineage.find(row => row.ancestors === null && row.enrollmentId !== null && row.createdBy === credential.createdBy);
        if (!root || root.scope === null) return null;
        const scopes = new Set([root.scope, ...lineage.flatMap(row => row.scope === null ? [] : [row.scope])]);
        credentialScope = commonCredentialScope([...scopes].map(capOf));
      } else {
        const cap = capOf(credential.scope ?? binding.scope);
        const listed = new Map(cap.flatMap((grant): [string, string][] => (grant.environmentId != null && grant.projectId !== null ? [[grant.environmentId, grant.projectId]] : [])));
        credentialScope = scopeWithReads(cap, workload.policy.reads, listed);
      }
      break;
    }
    case 'mcp': {
      if (issued) return null;
      const above = parsed(credential.ancestors);
      if (!Array.isArray(above) || above.length !== 1) return null;
      const connection = rows.ancestors.find((row) => row.id === above[0] && row.kind === 'mcp' && row.ancestors === null && row.challenge === null && row.principal === credential.principal
        && row.generation === credential.generation && row.revokedAt === null && row.frozenAt === null && endOf(row) > at);
      const own = mcpClientOf(credential.client);
      const held = connection && mcpClientOf(connection.client);
      if (own === undefined || held === undefined || own.id !== held.id) return null;
      mcp = { connection: connection!, client: own.id, scopes: own.scopes.filter((scope) => held.scopes.includes(scope)) };
      credentialScope = null;
      break;
    }
    default:
      return null;
  }

  return { principal: principal.id, credential, workload, mcp, holds: holdingsOf(rows, principal, scope, credentialScope, workload, at) };
}

function holdingsOf(rows: Pick<CallerRows, 'grants' | 'roles' | 'environments'>, principal: Row<typeof principals>, scope: Holdings['scope'], credentialScope: CredentialScope | null, workload: Workload | null, at: number): Caller['holds'] {
  const service = principal.id.startsWith('token:');
  const projectOf = new Map(rows.environments.map((environment) => [environment.id, environment.projectId]));
  const definitions = (instance: boolean) =>
    Object.fromEntries(rows.roles.filter((role) => role.instance === instance).map((role): [string, RoleDefinition] => [role.id, { name: role.name, description: role.description, permissions: role.permissions as Permission[], protected: role.protected as Permission[] }]));
  const instanceRoles = definitions(true) as Policy['instanceRoles'];
  return {
    role: !service && isInstanceRole(principal.role) && Object.hasOwn(instanceRoles, principal.role) ? principal.role : 'member',
    scope,
    grants: rows.grants
      .filter((grant) => grant.principal === principal.id && grant.generation === principal.generation && (grant.expiresAt === null || grant.expiresAt.getTime() > at))
      .map((grant) => ({ projectId: grant.projectId ?? projectOf.get(grant.environmentId!) ?? null, environmentId: grant.environmentId, role: grant.role })),
    credentialScope,
    policy: { roles: definitions(false), instanceRoles, protected: rows.environments.filter((environment) => environment.protected).map((environment) => environment.id), protectedIn: {} },
    service,
    kind: workload !== null ? 'workload' : service ? 'bearer' : 'person',
  };
}

export type BoundCaller = Omit<Caller, 'credential' | 'mcp' | 'workload'> & {
  credential: null;
  mcp: null;
  workload: Workload;
  bindings: readonly Row<typeof bindings>[];
};

export function boundCallerOf(rows: Pick<CallerRows, 'principal' | 'grants' | 'roles' | 'environments' | 'binding' | 'policy'>, service: string, workloads: Workloads, at: number): BoundCaller | { refused: Stop } | null {
  const [principal] = rows.principal;
  if (workloads === null || principal === undefined || !isServicePrincipal(service) || principal.id !== service || principal.status !== 'active') return null;
  const scope = principal.scope === null ? EVERYWHERE : parsed(principal.scope);
  if (!isScope(scope)) return null;
  const live = rows.binding
    .filter((row) => row.profile === 'cloudflare' && row.revokedAt === null && row.principal === principal.id && row.generation === principal.generation)
    .flatMap((row) => {
      const policy = parsed(row.policy);
      return typeof policy === 'object' && policy !== null && !Array.isArray(policy) ? [{ row, policy: policy as BindingPolicy }] : [];
    })
    .sort((a, b) => (a.row.id < b.row.id ? -1 : 1));
  if (live.length === 0) return null;
  const [instance] = rows.policy;
  if (instance?.workloadsFrozenAt !== null || principal.frozenAt !== null) return { refused: 'frozen' };
  const serving = live.filter(({ row, policy }) => row.frozenAt === null && !(workloads.noReads && policy.reads !== undefined));
  if (serving.length === 0) return { refused: live.some(({ row }) => row.frozenAt !== null) ? 'frozen' : 'no_reads' };
  const [first] = serving;
  const workload = { binding: first!.row, policy: first!.policy, narrowed: false, constraints: null, stop: null };
  const credentialScope = serving.flatMap(({ row }) => capOf(row.scope));
  return {
    principal: principal.id,
    credential: null,
    mcp: null,
    workload,
    bindings: serving.map(({ row }) => row),
    holds: holdingsOf(rows, principal, scope, credentialScope, workload, at),
  };
}

export const live = (row: { slug: string; archivedAt: Date | null }) => row.archivedAt === null && !row.slug.includes('~');

export function callerParts(token: Buffer, projects: SQL | null) {
  const hash = sql`decode(${token.toString('hex')}, 'hex')`;
  const own = (column: string) => sql`(SELECT c.${sql.identifier(column)} FROM credentials c WHERE c.token_hash = ${hash})`;
  const here = projects === null ? sql`true` : sql`(g.project_id IN ${projects} OR g.environment_id IN (SELECT e.id FROM environments e WHERE e.project_id IN ${projects}))`;
  const within = projects === null ? sql`true` : sql`${environments.projectId} IN ${projects}`;
  return {
    credential: part(credentials, sql`${credentials.tokenHash} = ${hash}`),
    principal: part(principals, sql`${principals.id} = ${own('principal')}`),
    identity: part(identities, sql`${identities.id} = ${own('identity_id')}`),
    grant: part(grants, sql`${grants.id} IN (SELECT g.id FROM grants g WHERE g.principal = ${own('principal')} AND ${here})`),
    role: part(roles, sql`(NOT ${roles.instance} AND ${roles.id} IN (SELECT g.role FROM grants g WHERE g.principal = ${own('principal')} AND ${here})) OR (${roles.instance} AND ${roles.id} = (SELECT p.role FROM principals p WHERE p.id = ${own('principal')}))`),
    places: part(environments, sql`(${within} AND ${environments.protected} AND strpos(${environments.slug}, '~') = 0) OR ${environments.id} IN (SELECT g.environment_id FROM grants g WHERE g.principal = ${own('principal')} AND ${here})`),
    binding: part(bindings, sql`${bindings.id} = (SELECT CASE WHEN c.created_by ~ '^binding:${ID}$' THEN substr(c.created_by, 9)::uuid END FROM credentials c WHERE c.token_hash = ${hash})`),
    ancestor: part(credentials, sql`${credentials.id} = ANY(ARRAY(SELECT above.id::uuid FROM credentials c, jsonb_array_elements_text(CASE WHEN c.kind IN ('workload', 'mcp') AND c.ancestors ~ '^[[]("${ID}"(,"${ID}")*)?[]]$' THEN c.ancestors::jsonb END) AS above(id) WHERE c.token_hash = ${hash}))`),
    policy: part(policy, sql`${own('kind')} = 'workload'`),
  };
}

export type Asking = Caller & { may(permission: Permission, environment: Row<typeof environments>): boolean };

export function callerFrom(seen: Seen<ReturnType<typeof callerParts>>, shown: Shown, vault: CallerConfig, at: number): Asking | null {
  const caller = standing(seen, shown, vault, at);
  return caller?.mcp != null ? null : caller;
}

export function mcpCallerFrom(seen: Seen<ReturnType<typeof callerParts>>, shown: Shown, vault: CallerConfig, at: number): (Asking & { mcp: Mcp }) | null {
  const caller = standing(seen, shown, vault, at);
  return caller?.mcp != null ? (caller as Asking & { mcp: Mcp }) : null;
}

function standing(seen: Seen<ReturnType<typeof callerParts>>, shown: Shown, vault: CallerConfig, at: number): Asking | null {
  const caller = callerOf({ credential: seen.credential, principal: seen.principal, identity: seen.identity, grants: seen.grant, roles: seen.role, environments: seen.places, binding: seen.binding, ancestors: seen.ancestor, policy: seen.policy }, shown, vault, at);
  if (caller === null || caller.credential.kind === 'handle') return null;
  const protectedIn: Record<string, { environmentId: string; slug: string | null }[]> = {};
  for (const row of seen.places) if (row.protected && !row.slug.includes('~')) (protectedIn[row.projectId] ??= []).push({ environmentId: row.id, slug: row.slug });
  const holds = { ...caller.holds, policy: { ...caller.holds.policy, protectedIn } };
  return {
    ...caller,
    holds,
    may: (permission, environment) =>
      allows(environment.protected ? { ...holds, policy: { ...holds.policy, protected: [...holds.policy.protected, environment.id] } } : holds, permission, { projectId: environment.projectId, environmentId: environment.id, environmentSlug: environment.slug }),
  };
}

const SLUG = /^[a-z0-9][a-z0-9-]{0,62}$/;

export function refusedTo<S extends Seen<ReturnType<typeof callerParts>>>(
  action: LogAction,
  shown: Shown & { request: string | null },
  vault: CallerConfig,
  about: { where?: Record<string, string>; objects?(seen: S): string[] } = {},
) {
  return (seen: S, at: number, refusal: Refusal): Denied | null => {
    const caller = callerFrom(seen, shown, vault, at);
    if (caller === null) return null;
    const where = Object.fromEntries(Object.entries(about.where ?? {}).map(([name, slug]) => [name, SLUG.test(slug) ? slug : null]));
    return {
      action,
      actor: caller.principal,
      credential: caller.credential.id,
      request: shown.request,
      ip: shown.ip,
      objects: [`principal:${caller.principal}`, `credential:${caller.credential.id}`, ...(about.objects?.(seen) ?? [])],
      detail: { ...where, refused: refusal.refused },
    };
  };
}

const TOUCHED_MS = 5 * 60_000;

export function touching(memory: Memory, credential: Row<typeof credentials>, ip: string | null, at: number, only: SQL = sql`true`): SQL | undefined {
  if (Math.max(credential.lastUsedAt?.getTime() ?? -Infinity, memory.touched.get(credential.id)?.at ?? -Infinity) + TOUCHED_MS > at) return undefined;
  const when = sql`${new Date(at).toISOString()}::timestamptz`;
  const free = sql`SELECT id FROM credentials WHERE ${only} AND id = ${credential.id} AND (last_used_at IS NULL OR last_used_at < ${when}) FOR NO KEY UPDATE SKIP LOCKED`;
  return sql`UPDATE credentials SET last_used_at = ${when}, last_used_ip = ${ip} WHERE id IN (${free})`;
}

export const touched = (memory: Memory, credential: Row<typeof credentials>, at: number) => keep(memory.touched, credential.id, { at }, at - TOUCHED_MS);

export async function touch(vault: Pick<Running, 'db'> & { memory: Memory }, credential: Row<typeof credentials>, ip: string | null, at: number): Promise<void> {
  const statement = touching(vault.memory, credential, ip, at);
  if (statement !== undefined) await vault.db.execute(statement).then(() => touched(vault.memory, credential, at), () => {});
}

const HEAD = sql`
  SELECT jsonb_build_object('size', size, 'keptSize', kept_size, 'keptRoot', encode(kept_root, 'hex'), 'agingSize', aging_size, 'agingRoot', encode(aging_root, 'hex'),
    'agingFrom', aging_from, 'signedAt', CASE WHEN isfinite(signed_at) THEN round(extract(epoch FROM signed_at) * 1000)::bigint END, 'mac', encode(mac, 'hex')) AS row
  FROM log_head`;

function headOf(keys: readonly Key[], wire: Wire | undefined): SignedHead | null {
  if (wire === undefined) return null;
  const { mac, ...head } = wire as Parameters<typeof headText>[0] & { mac: string };
  if (checked(keys, (key) => key.entries, headText(head), Buffer.from(mac, 'hex')) === undefined) return null;
  const { size, keptSize, keptRoot, agingSize, agingRoot, agingFrom, signedAt } = head;
  return { size, keptSize, keptRoot, agingSize, agingRoot, agingFrom, signedAt: new Date(signedAt).toISOString() };
}

export type CallerRead = { at: number; databaseTime: DatabaseTime; seen: Seen<ReturnType<typeof callerParts>> };

export async function caller(vault: Pick<Running, 'db' | 'keys' | 'now' | 'env'> & { memory: Memory } & CallerConfig, shown: Shown & { token: Buffer; head?: boolean }): Promise<Called | Refusal> {
  const { memory } = vault;
  const env = resolveEnv(vault);
  const generation = memory.callers.generation;
  const key = shown.token.toString('hex');
  const now = vault.now();
  let found = memory.callers.get(key);
  let head: SignedHead | null | undefined;
  if (found !== undefined && !(now >= found.at && now < found.at + memory.seconds * 1000)) found = undefined;
  if (found === undefined || shown.head === true) {
    const started = env.monotonic();
    const read = await readParts(vault, callerParts(shown.token, null), shown.head === true ? { head: HEAD } : undefined);
    found = { at: now, seen: read.seen, databaseTime: { timestamp: read.readAt, started } };
    if (shown.head === true) head = headOf(vault.keys, read.beside.head[0]);
  }
  const at = vault.now();
  const decisionAt = env.databaseClock === undefined ? databaseNow(found.databaseTime, env.monotonic) : env.databaseClock();
  const asking = standing(found.seen, shown, vault, decisionAt);
  const refused = asking === null ? 'unauthenticated' : (asking.workload?.stop ?? (asking.workload?.narrowed === true ? 'narrowed' : null));
  if (asking === null || refused !== null) {
    memory.callers.delete(key);
    return { refused: refused ?? 'unauthenticated' };
  }
  await touch(vault, asking.mcp?.connection ?? asking.credential, shown.ip, at);
  if (memory.seconds > 0 && generation === memory.callers.generation && (memory.callers.get(key)?.at ?? -Infinity) <= found.at) {
    memory.callers.replace(key, found, (row) => row.at < at - memory.seconds * 1000);
  }
  const { id, kind, expiresAt, label } = asking.credential;
  const mcp = asking.mcp === null ? {} : { connection: asking.mcp.connection.id, scopes: asking.mcp.scopes };
  const [principalRow] = found.seen.principal;
  return { passkeys: { policy: vault.passkeys, enrolled: principalRow !== undefined && principalRow.passkeys !== null, confirmedAt: asking.credential.confirmedAt?.toISOString() ?? null }, principal: asking.principal, credential: { id, kind, expiresAt: expiresAt.toISOString(), label, ...mcp }, holds: asking.holds, ...(head === undefined ? {} : { head }) };
}
