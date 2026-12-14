import {
  isScope, managesService, PERMISSIONS, runsInstance,
  type Holdings, type Permission, type Place, type RoleDefinition, type Scope, type ScopeGrant, type ServiceAccount,
} from '@coffre/core/access';
import { environments, grants, policy, principals, projects, roles } from '@coffre/db/schema';
import { sql, type SQL } from 'drizzle-orm';

import type { Asking, callerParts } from '../caller.ts';
import { part, type Seen, type Unsealed } from '../change.ts';
import type { Row, Wire } from '../rows.ts';
import { NOWHERE } from './asking.ts';

const PERMISSION_SET: ReadonlySet<string> = new Set(PERMISSIONS);

function toPermissions(list: readonly string[]): Permission[] {
  const out: Permission[] = [];
  for (const item of list) {
    if (PERMISSION_SET.has(item)) {
      const found = PERMISSIONS.find((p) => p === item);
      if (found !== undefined) out.push(found);
    }
  }
  return out;
}

export const onSession = (caller: Asking) => caller.holds.credentialScope == null;

export const runs = (caller: Asking) => runsInstance(caller.holds);

export type ServiceIn = string | SQL | null;

export const serviceNamed = (member: ServiceIn) => (typeof member === 'string' ? (member.startsWith('token:') ? member : null) : member);

export function projectsOf(member: ServiceIn) {
  const service = serviceNamed(member);
  return service === null ? NOWHERE : sql`(SELECT coalesce(g.project_id, e.project_id) FROM grants g LEFT JOIN environments e ON e.id = g.environment_id WHERE g.principal = ${service})`;
}

export function serviceParts(member: ServiceIn) {
  const service = serviceNamed(member);
  const of = (where: (id: string | SQL) => SQL) => (service === null ? sql`false` : where(service));
  return {
    account: part(principals, of((id) => sql`${principals.id} = ${id}`)),
    held: part(grants, of((id) => sql`${grants.principal} = ${id}`)),
    heldIn: part(projects, of((id) => sql`${projects.id} IN (SELECT g.project_id FROM grants g WHERE g.principal = ${id})`)),
    heldAt: part(environments, of((id) => sql`${environments.id} IN (SELECT g.environment_id FROM grants g WHERE g.principal = ${id})`)),
    heldAs: part(roles, of((id) => sql`NOT ${roles.instance} AND ${roles.id} IN (SELECT g.role FROM grants g WHERE g.principal = ${id})`)),
    beside: part(environments, service === null ? sql`false` : sql`${environments.projectId} IN ${projectsOf(service)}`),
    setting: part(policy, service === null ? sql`false` : sql`${policy.onlyRow}`),
  };
}

export type ServiceSeen = Seen<ReturnType<typeof serviceParts>>;

export function serviceOf(seen: ServiceSeen, member: string, at: number): ServiceAccount | null {
  const row = seen.account.find((other) => other.id === member);
  if (row === undefined || row.status !== 'active') return null;
  const held: { role: string; place: Place }[] = [];
  for (const grant of seen.held) {
    if (grant.generation !== row.generation || (grant.expiresAt !== null && grant.expiresAt.getTime() <= at)) continue;
    if (grant.environmentId !== null) {
      const there = seen.heldAt.find((environment) => environment.id === grant.environmentId);
      if (there === undefined) return null;
      if (!there.slug.includes('~')) held.push({ role: grant.role, place: { projectId: there.projectId, environmentId: there.id, environmentSlug: there.slug } });
    } else {
      const there = seen.heldIn.find((project) => project.id === grant.projectId);
      if (there === undefined) return null;
      if (!there.slug.includes('~')) held.push({ role: grant.role, place: { projectId: there.id } });
    }
  }
  return { grants: held, admittedBy: row.statusChangedBy };
}

export function settingOf(seen: Pick<ServiceSeen, 'setting'>): Scope | null {
  const [row] = seen.setting;
  if (row === undefined) return null;
  try {
    const setting: unknown = JSON.parse(row.serviceAccounts);
    return isScope(setting) ? setting : null;
  } catch {
    return null;
  }
}

export function manages(caller: Asking, seen: ServiceSeen, unsealed: Unsealed<ReturnType<typeof serviceParts> & ReturnType<typeof callerParts>>, member: string, at: number): boolean | 'tampered' {
  if (runs(caller)) return true;
  if (!onSession(caller)) return false;
  if (unsealed.held + unsealed.places + unsealed.beside > 0) return 'tampered';
  return managesSealed(caller, seen, member, at);
}

export function managesSealed(caller: Asking, seen: ServiceSeen, member: string, at: number): boolean {
  if (runs(caller)) return true;
  if (!onSession(caller)) return false;
  const account = serviceOf(seen, member, at);
  const setting = settingOf(seen);
  if (account === null || setting === null) return false;
  return managesService(withRoles(caller, seen.heldAs), setting, caller.principal, account);
}

export const definitionIn = (row: Row<typeof roles>): RoleDefinition => ({
  name: row.name, description: row.description, permissions: toPermissions(row.permissions), protected: toPermissions(row.protected),
});

export function withRoles(caller: Asking, defined: readonly Row<typeof roles>[]): Holdings {
  const own = caller.holds;
  return { ...own, policy: { ...own.policy, roles: { ...definitionsOf(defined), ...own.policy.roles } } };
}

export const definitionsOf = (rows: readonly Row<typeof roles>[]) =>
  Object.fromEntries(rows.filter((row) => !row.instance).map((row): [string, RoleDefinition] => [row.id, definitionIn(row)]));

export function issuancePolicy(holder: Asking['holds'], seen: Pick<ServiceSeen, 'heldAs'> & { asked: Row<typeof roles>[] }) {
  return { ...holder.policy, roles: { ...definitionsOf(seen.heldAs), ...definitionsOf(seen.asked), ...holder.policy.roles } };
}

export const MAX_PARENTS = 3;

export const sensitiveIn = (projects: SQL): SQL => sql`
  SELECT jsonb_build_object('environment', environment, 'project', project) AS row
  FROM (${sensitivePlaces(projects)}) places`;

export const sensitivePlaces = (projects: SQL): SQL => sql`WITH RECURSIVE lineage (environment, project, at, depth) AS (
    SELECT e.id, e.project_id, e.id, 0 FROM environments e WHERE e.project_id IN ${projects} AND e.owner IS NULL AND e.slug NOT LIKE '%~%'
    UNION ALL SELECT l.environment, l.project, e.parent_id, l.depth + 1 FROM lineage l JOIN environments e ON e.id = l.at WHERE e.parent_id IS NOT NULL AND l.depth < ${MAX_PARENTS}
  ), events AS (
    SELECT l.environment, l.project, l.depth, s.key, s.nature, s.source_id, 0 AS removed
    FROM lineage l JOIN secrets s ON s.project_id = l.project AND s.environment_id = l.at AND s.archived_at IS NULL
    UNION ALL
    SELECT l.environment, l.project, l.depth, d.key, NULL, NULL, 1
    FROM lineage l JOIN dismissed_keys d ON d.environment_id = l.at AND d.restored_at IS NULL
  ), ranked AS (
    SELECT *, row_number() OVER (PARTITION BY environment, key ORDER BY depth, removed) AS position FROM events
  )
  SELECT DISTINCT r.environment, r.project
  FROM ranked r LEFT JOIN secrets src ON src.id = r.source_id AND src.archived_at IS NULL
  WHERE r.position = 1 AND (CASE WHEN r.source_id IS NULL THEN r.nature ELSE src.nature END) = 'sensitive'`;

export function withheldOf(scope: readonly { grant: ScopeGrant; path: string }[], found: readonly Wire[] | undefined): string[] {
  const owned = new Set(scope.flatMap(({ grant }) => (grant.sensitive === true ? [grant.projectId] : [])));
  const held = (found ?? []).filter((row) => typeof row.project === 'string' && !owned.has(row.project));
  return scope
    .filter(({ grant }) => held.some((row) => (grant.environmentId === null ? row.project === grant.projectId : row.environment === grant.environmentId)))
    .map(({ path }) => path)
    .sort();
}
