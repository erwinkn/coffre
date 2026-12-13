import { allows, grantDefinition, instanceRoleGrants, isScope, PERMISSIONS, runsInstance, scopeDefinition, setsUpServices, withinCredential, type Holdings, type Permission, type Place as CorePlace, type Policy, type RoleDefinition, type Scope, type ServiceSetting } from '@coffre/core/access';
import { decodeJson } from '@coffre/core/schemas';
import type { Called } from '@coffre/core/vault';

import type { Definition } from '../db/queries/sql.ts';
import type { PlaceRow } from '../db/queries/places.ts';
import type { RoleRow } from '../db/queries/policy.ts';

export type Place = CorePlace & {
  protected?: readonly string[];
  personal?: { owner: string; parent: { environmentId: string; environmentSlug: string | null } };
};

type Row = { id: string; slug: string; protected: boolean };

export function placeOf(project: { id: string }, environment: (Row & { owner: string | null; parent: Row | null }) | null): Place {
  if (environment === null) return { projectId: project.id };
  const { parent } = environment;
  const place = { projectId: project.id, environmentId: environment.id, environmentSlug: environment.slug, protected: [environment, ...(environment.owner === null ? [] : [parent])].flatMap((row) => (row?.protected === true ? [row.id] : [])) };
  if (environment.owner === null) return place;
  return { ...place, personal: { owner: environment.owner, parent: { environmentId: parent?.id ?? '', environmentSlug: parent?.slug ?? null } } };
}

const SECRET_PERMISSIONS: readonly Permission[] = ['secret.read', 'secret.use', 'secret.write', 'secret.archive'];

export function can(who: Pick<Called, 'principal' | 'holds'>, permission: Permission, place: Place): boolean {
  const { holds } = who;
  const held: Holdings & { policy: Policy } =
    place.protected === undefined || place.protected.length === 0 ? holds : { ...holds, policy: { ...holds.policy, protected: [...holds.policy.protected, ...place.protected] } };
  const { protected: _, personal, ...at } = place;
  if (personal === undefined) return allows(held, permission, at as CorePlace);
  const parent = { projectId: place.projectId, ...personal.parent };
  if (SECRET_PERMISSIONS.includes(permission)) {
    return who.principal === personal.owner
      && (allows(held, 'secret.read', parent) || allows(held, 'secret.use', parent))
      && withinCredential(held, permission === 'secret.read' ? 'secret.use' : permission, parent);
  }
  return allows(held, permission, parent);
}

export const lists = (who: Called, place: Place): boolean => can(who, 'secret.read', place) || can(who, 'secret.use', place);

export const guarded = (who: Called, row: { id: string; protected: boolean }): boolean => row.protected || who.holds.policy.protected.includes(row.id);

export function permissionsAt(who: Called, place: Place): Permission[] {
  return PERMISSIONS.filter((permission) => can(who, permission, place));
}

export function seesProject(who: Called, project: PlaceRow): boolean {
  if (permissionsAt(who, placeOf(project, null)).length > 0) return true;
  return project.environments.some((environment) => (environment.owner === null || environment.owner === who.principal) && permissionsAt(who, placeOf(project, environment)).length > 0);
}

export function projectsReached({ holds }: Called): string[] | null {
  const { projects } = holds.scope;
  const listed = projects === 'all' ? [] : 'only' in projects ? projects.only : projects.except;
  const among = (grants: readonly { projectId?: string | null }[]) => [...new Set([...grants.flatMap((grant) => grant.projectId ?? []), ...listed])];
  if (holds.credentialScope != null) return among(holds.credentialScope);
  if (runsInstance(holds)) return null;
  const role = holds.policy.instanceRoles[holds.role];
  const holdsAnything = role !== undefined && (role.permissions.length > 0 || role.protected.length > 0);
  if (holdsAnything && (projects === 'all' || 'except' in projects)) return null;
  return among(holds.grants);
}

export function canAnywhere({ holds }: Called, permission: Permission): boolean {
  if (holds.credentialScope != null && !holds.credentialScope.some((grant) => scopeDefinition(grant).permissions.includes(permission))) return false;
  return instanceRoleGrants(holds.role, permission, holds.policy) || holds.grants.some((grant) => grantDefinition(holds.policy, grant)?.permissions.includes(permission) ?? false);
}

export function definitionOf(row: Definition & { description?: string }): RoleDefinition {
  return { name: row.name, description: row.description ?? '', permissions: row.permissions as Permission[], protected: row.protected as Permission[] };
}

export function grantRoles(who: Called, grants: readonly { role: string; definition: Definition | null }[]) {
  const named = Object.fromEntries(grants.flatMap(({ role, definition }) => definition === null ? [] : [[role, definitionOf(definition)]]));
  return { ...who.holds, policy: { ...who.holds.policy, roles: { ...named, ...who.holds.policy.roles } } };
}

export const EMPTY_SCOPE: Scope = { projects: { only: [] }, environments: { only: [] } };

export function parseScope(text: string | null, fallback: Scope): Scope {
  if (text === null) return fallback;
  const decoded = decodeJson(text);
  return decoded.ok && isScope(decoded.value) ? decoded.value : fallback;
}

export function settingOf(text: string | null): ServiceSetting | null {
  if (text === null) return null;
  const decoded = decodeJson(text);
  return decoded.ok && isScope(decoded.value) ? decoded.value : null;
}

export function setsUpAnywhere(who: Called, setting: ServiceSetting | null, roles: readonly RoleRow[], known: readonly PlaceRow[]): boolean {
  if (runsInstance(who.holds)) return true;
  if (!who.principal.startsWith('user:') || who.holds.credentialScope != null) return false;
  const defined = Object.fromEntries(roles.map((row): [string, RoleDefinition] => [row.id, definitionOf(row)]));
  const holder = { ...who.holds, policy: { ...who.holds.policy, roles: { ...defined, ...who.holds.policy.roles } } };
  const reached = known.flatMap((project) => [placeOf(project, null), ...project.environments.filter((environment) => environment.owner === null).map((environment) => placeOf(project, environment))]);
  return setsUpServices(holder, setting, reached);
}
