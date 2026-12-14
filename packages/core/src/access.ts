import type { JsonObject } from '@coffre/client';
export const PERMISSIONS = [
  'secret.read',
  'secret.use',
  'secret.write',
  'secret.archive',
  'audit.read',
  'environment.manage',
  'grant.manage',
  'project.manage',
] as const;

export type Permission = (typeof PERMISSIONS)[number];

export const PROJECT_ONLY_PERMISSIONS: readonly Permission[] = [
  'environment.manage',
  'grant.manage',
  'project.manage',
];

export type RoleDefinition = {
  name: string;
  description: string;
  permissions: readonly Permission[];
  protected: readonly Permission[];
};

export const ROLES = {
  viewer: {
    name: 'Viewer',
    description: 'Read and use secret values.',
    permissions: ['secret.read', 'secret.use'],
    protected: ['secret.use'],
  },
  contributor: {
    name: 'Contributor',
    description: 'Use and write secrets, never read them: apps get placeholders through the credential proxy.',
    permissions: ['secret.use', 'secret.write'],
    protected: ['secret.use', 'secret.write'],
  },
  developer: {
    name: 'Developer',
    description: 'Read, use and write secrets.',
    permissions: ['secret.read', 'secret.use', 'secret.write'],
    protected: ['secret.use', 'secret.write'],
  },
  maintainer: {
    name: 'Maintainer',
    description: 'Read, use, write and retire secrets, and manage environments.',
    permissions: ['secret.read', 'secret.use', 'secret.write', 'secret.archive', 'environment.manage'],
    protected: ['secret.use', 'secret.write', 'secret.archive'],
  },
  'access-manager': {
    name: 'Access manager',
    description: 'Manage who has access. Cannot read secret values.',
    permissions: ['grant.manage'],
    protected: [],
  },
  auditor: {
    name: 'Auditor',
    description: 'Read the audit log. Cannot read secret values.',
    permissions: ['audit.read'],
    protected: ['audit.read'],
  },
  owner: {
    name: 'Owner',
    description: 'Everything, including reading secret values.',
    permissions: [...PERMISSIONS],
    protected: [...PERMISSIONS].filter((permission) => !PROJECT_ONLY_PERMISSIONS.includes(permission)),
  },
} as const satisfies Record<string, RoleDefinition>;

export type BuiltinRole = keyof typeof ROLES;

export type Role = string;

export const ROLE_NAMES = Object.keys(ROLES) as BuiltinRole[];

export const ROLE_ID = /^[a-z][a-z0-9-]{1,31}$/;

export function isRole(value: string, policy: Policy = DEFAULT_POLICY): value is Role {
  return Object.hasOwn(policy.roles, value);
}

export function isBuiltinRole(value: string): value is BuiltinRole {
  return Object.hasOwn(ROLES, value);
}

export function roleGrants(role: Role, permission: Permission, policy: Policy = DEFAULT_POLICY): boolean {
  return definitionOf(policy, role)?.permissions.includes(permission) ?? false;
}

export function assignableToEnvironment(role: Role, policy: Policy = DEFAULT_POLICY): boolean {
  const definition = definitionOf(policy, role);
  return definition !== undefined && !definition.permissions.some((permission) => PROJECT_ONLY_PERMISSIONS.includes(permission));
}

export function definitionOf(policy: Policy, role: Role): RoleDefinition | undefined {
  return own(policy.roles, role);
}

export function grantDefinition(policy: Policy, grant: GrantPlace & { role: Role }): RoleDefinition | undefined {
  if (grant.environmentId != null && !assignableToEnvironment(grant.role, policy)) return undefined;
  return definitionOf(policy, grant.role);
}

function own<T>(record: Readonly<Record<string, T>>, key: string): T | undefined {
  return Object.hasOwn(record, key) ? record[key] : undefined;
}

export const INSTANCE_ROLES = {
  member: {
    name: 'Member',
    description: 'None.',
    permissions: [],
    protected: [],
  },
  auditor: {
    name: 'Auditor',
    description: 'Read the audit log. No secret values.',
    permissions: ['audit.read'],
    protected: ['audit.read'],
  },
  developer: {
    ...ROLES.developer,
    permissions: [...ROLES.developer.permissions],
    protected: [...ROLES.developer.protected],
  },
  admin: {
    name: 'Admin',
    description: 'Manage people, service accounts, projects and access. No secret values.',
    permissions: ['audit.read', 'environment.manage', 'grant.manage', 'project.manage'],
    protected: ['audit.read'],
  },
  owner: {
    name: 'Owner',
    description: 'Everything, every secret included.',
    permissions: [...PERMISSIONS],
    protected: [...PERMISSIONS].filter((permission) => !PROJECT_ONLY_PERMISSIONS.includes(permission)),
  },
} as const satisfies Record<string, RoleDefinition>;

export type InstanceRole = keyof typeof INSTANCE_ROLES;

export const INSTANCE_ROLE_NAMES = Object.keys(INSTANCE_ROLES) as InstanceRole[];

export function isInstanceRole(value: string): value is InstanceRole {
  return Object.hasOwn(INSTANCE_ROLES, value);
}

export function instanceRoleGrants(role: InstanceRole, permission: Permission, policy: Policy = DEFAULT_POLICY): boolean {
  return (own(policy.instanceRoles, role)?.permissions ?? []).includes(permission);
}

export type Policy = {
  roles: Readonly<Record<Role, RoleDefinition>>;
  instanceRoles: Readonly<Record<InstanceRole, RoleDefinition>>;
  protected: readonly string[];
  protectedIn: Readonly<Record<string, readonly { environmentId: string; slug: string | null }[]>>;
};

export const DEFAULT_POLICY: Policy = { roles: ROLES, instanceRoles: INSTANCE_ROLES, protected: [], protectedIn: {} };

export const UNWRITTEN_FORK_MS = 10 * 60 * 1000;

export const FIXED_ROLES = { roles: ['owner'] as readonly string[], instanceRoles: ['owner', 'member'] as readonly InstanceRole[] };

export function definitionProblem(definition: RoleDefinition): string | null {
  const { name, description, permissions } = definition;
  if (typeof name !== 'string' || name.trim() === '' || name.length > 40 || /[\u0000-\u001f\u007f]/.test(name)) return 'a role needs a name of 1 to 40 characters';
  if (typeof description !== 'string' || description.length > 200 || /[\u0000-\u001f\u007f]/.test(description)) return 'a description is 200 characters at most';
  for (const column of [permissions, definition.protected]) {
    if (!Array.isArray(column) || column.some((permission) => !PERMISSIONS.includes(permission)) || new Set(column).size !== column.length) {
      return `a role holds permissions from ${PERMISSIONS.join(', ')}, each once`;
    }
    if (column.includes('secret.read') && !column.includes('secret.use')) return 'a role that reads values uses them too: add secret.use';
  }
  if (definition.protected.some((permission) => PROJECT_ONLY_PERMISSIONS.includes(permission))) return 'a project-wide permission has one column: a project is never protected';
  if (definition.protected.some((permission) => !permissions.includes(permission))) return 'a role holds no more in a protected environment than in one that is not';
  return null;
}

export function normalDefinition(definition: RoleDefinition): RoleDefinition {
  const ordered = (column: readonly Permission[]) => PERMISSIONS.filter((permission) => column.includes(permission));
  return { name: definition.name.trim(), description: definition.description, permissions: ordered(definition.permissions), protected: ordered(definition.protected) };
}

export function holds(definition: RoleDefinition | undefined, permission: Permission, place: Place, holder: Pick<Holdings, 'policy' | 'service'>): boolean {
  if (definition === undefined) return false;
  if (PROJECT_ONLY_PERMISSIONS.includes(permission)) return definition.permissions.includes(permission);
  return (guarded(holder, place) ? definition.protected : definition.permissions).includes(permission);
}

export const EVERY_ENVIRONMENT = '*';

export function guarded(holder: Pick<Holdings, 'policy' | 'service'>, place: Place): boolean {
  if (holder.service === true || place.environmentId == null) return false;
  return protects(holder.policy ?? DEFAULT_POLICY, place.environmentId);
}

export function protects(policy: Policy, environmentId: string): boolean {
  return policy.protected.includes(environmentId) || policy.protected.includes(EVERY_ENVIRONMENT);
}

export function administers(role: InstanceRole): boolean {
  return role === 'admin' || role === 'owner';
}

export function ownsInstance(standing: { role: InstanceRole; scope: Scope }): boolean {
  return standing.role === 'owner' && unscoped(standing.scope);
}

export function ownsProject(holder: Holdings, projectId: string): boolean {
  if (holder.credentialScope != null || holder.service === true) return false;
  const place = { projectId };
  return (holder.role === 'owner' && inScope(holder.scope, place)) || holder.grants.some((grant) => grant.role === 'owner' && covers(grant, place));
}

export type Filter = 'all' | { only: string[] } | { except: string[] };

export type Scope = { projects: Filter; environments: Filter };

export const EVERYWHERE: Scope = { projects: 'all', environments: 'all' };

export function unscoped(scope: Scope): boolean {
  return scope.projects === 'all' && scope.environments === 'all';
}

export function admits(filter: Filter, value: string | null | undefined): boolean {
  if (filter === 'all') return true;
  if (value == null) return false;
  return 'only' in filter ? filter.only.includes(value) : !filter.except.includes(value);
}

export function normalScope(scope: Scope): Scope {
  const normal = (filter: Filter): Filter => {
    if (filter === 'all') return 'all';
    if ('only' in filter) return { only: [...new Set(filter.only)].sort() };
    return filter.except.length === 0 ? 'all' : { except: [...new Set(filter.except)].sort() };
  };
  return { projects: normal(scope.projects), environments: normal(scope.environments) };
}

export function isScope(value: unknown): value is Scope {
  const isFilter = (filter: unknown): filter is Filter => {
    if (filter === 'all') return true;
    if (typeof filter !== 'object' || filter === null || Array.isArray(filter)) return false;
    const keys = Object.keys(filter);
    if (keys.length !== 1 || (keys[0] !== 'only' && keys[0] !== 'except')) return false;
    const list = (filter as JsonObject)[keys[0]];
    return Array.isArray(list) && list.every((item) => typeof item === 'string' && item.length > 0);
  };
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const { projects, environments, ...rest } = value as JsonObject;
  return Object.keys(rest).length === 0 && isFilter(projects) && isFilter(environments);
}

export function scopeInWords(scope: Scope): string {
  const list = (names: string[]) => names.join(', ');
  const { projects, environments } = scope;
  const where = projects === 'all'
    ? 'All projects'
    : 'only' in projects
      ? (projects.only.length === 0 ? 'No projects' : list(projects.only))
      : `All projects but ${list(projects.except)}`;
  if (environments === 'all') return where;
  if ('only' in environments) return `${where} · ${environments.only.length === 0 ? 'no environments' : `${list(environments.only)} only`}`;
  return `${where} · all but ${list(environments.except)}`;
}

export type Place =
  | { projectId: string; environmentId?: null }
  | { projectId: string; environmentId: string; environmentSlug: string | null };

export function inScope(scope: Scope, place: Place): boolean {
  if (!admits(scope.projects, place.projectId)) return false;
  if (place.environmentId == null) return scope.environments === 'all';
  return admits(scope.environments, place.environmentSlug);
}

export type GrantPlace = {
  projectId: string | null;
  environmentId: string | null;
};

export function grantKind(grant: GrantPlace): 'project' | 'environment' | null {
  if (grant.projectId === null) return null;
  return grant.environmentId === null ? 'project' : 'environment';
}

export type CredentialScope = readonly ScopeGrant[];

export type Columns = { normal: readonly Permission[]; protected: readonly Permission[] };

export type ScopeGrant = GrantPlace & { role: Role; permissions?: Columns; sensitive?: boolean; reads?: readonly string[] | '*' };

export function issuedGrant(grant: GrantPlace & { role: Role }, policy: Policy = DEFAULT_POLICY, held?: Columns): ScopeGrant {
  const definition = grantDefinition(policy, grant);
  const within = (column: readonly Permission[] = [], cap?: readonly Permission[]) => (cap === undefined ? [...column] : column.filter((permission) => cap.includes(permission)));
  return {
    projectId: grant.projectId,
    environmentId: grant.environmentId,
    role: grant.role,
    permissions: { normal: within(definition?.permissions, held?.normal), protected: within(definition?.protected, held?.protected) },
  };
}

export function narrowest(now: ScopeGrant, before: ScopeGrant): ScopeGrant {
  const both = (a: readonly Permission[], b: readonly Permission[]) => a.filter((permission) => b.includes(permission));
  const [a, b] = [scopeDefinition(now), scopeDefinition(before)];
  return {
    ...now,
    permissions: { normal: both(a.permissions, b.permissions), protected: both(a.protected, b.protected) },
    ...(now.sensitive === undefined ? {} : { sensitive: now.sensitive && before.sensitive === true }),
  };
}

export function commonCredentialScope(scopes: readonly CredentialScope[]): CredentialScope {
  if (scopes.length < 2) return scopes[0] ?? [];
  const key = (project: string | null, env: string | null) => JSON.stringify([project, env]);
  const places = new Map<string, ScopeGrant>();
  const sensitiveProjects = scopes.map(scope => new Set(scope.filter(g => g.sensitive).map(g => g.projectId)));
  const indexes = scopes.map(scope => {
    const index = new Map<string, ScopeGrant>();
    for (const grant of scope) {
      const id = key(grant.projectId, grant.environmentId);
      places.set(id, grant);
      index.set(id, grant);
    }
    return index;
  });
  const result: ScopeGrant[] = [];
  for (const [id, grant] of places) {
    const project = key(grant.projectId, null);
    const matching = indexes.map(index => [index.get(project), ...(id === project ? [] : [index.get(id)])].filter(g => g !== undefined));
    if (matching.some(group => group.length === 0)) continue;
    const column = (name: 'permissions' | 'protected') => PERMISSIONS.filter(p =>
      (id === project || !PROJECT_ONLY_PERMISSIONS.includes(p)) && matching.every(group => group.some(g => scopeDefinition(g)[name].includes(p))));
    const lists = indexes.map(index => index.get(id)?.reads);
    let reads: ScopeGrant['reads'];
    if (lists.every(list => list !== undefined)) {
      const explicit = lists.find(list => list !== '*');
      reads = explicit === undefined ? '*' : explicit.filter(k => lists.every(list => list === '*' || list.includes(k)));
    }
    result.push({
      ...grant,
      permissions: { normal: column('permissions'), protected: column('protected') },
      sensitive: sensitiveProjects.every(projects => projects.has(grant.projectId)),
      ...(reads === undefined ? {} : { reads }),
    });
  }
  return result;
}

export function heldColumns(holder: Holdings, place: Place): Columns {
  const policy = holder.policy ?? DEFAULT_POLICY;
  const held = (protect: readonly string[], at: Place) => PERMISSIONS.filter((permission) => allows({ ...holder, policy: { ...policy, protected: protect } }, permission, at));
  const anyOf: Place = place.environmentId != null ? place : { projectId: place.projectId, environmentId: '', environmentSlug: null };
  return { normal: held([], place), protected: held([EVERY_ENVIRONMENT], anyOf) };
}

export function protectedWithin(policy: Policy, place: Place): Place[] {
  if (place.environmentId != null) return [];
  return (own(policy.protectedIn, place.projectId) ?? []).map(({ environmentId, slug }) => ({ projectId: place.projectId, environmentId, environmentSlug: slug }));
}

export function scopeDefinition(grant: ScopeGrant): RoleDefinition {
  if (grant.permissions !== undefined) return { name: grant.role, description: '', permissions: grant.permissions.normal, protected: grant.permissions.protected };
  return isBuiltinRole(grant.role) ? ROLES[grant.role] : { name: grant.role, description: '', permissions: [], protected: [] };
}

export const MAX_SCOPE_PLACES = 1000;

export function delegable(role: Role, policy: Policy = DEFAULT_POLICY): boolean {
  return isRole(role, policy) && !roleGrants(role, 'grant.manage', policy);
}

export function delegableRoles(policy: Policy = DEFAULT_POLICY): Role[] {
  return Object.keys(policy.roles).filter((role) => delegable(role, policy));
}

export const DELEGABLE_ROLES: readonly Role[] = delegableRoles();

export const MAX_PERSONAL_TOKEN_MINUTES = 7 * 24 * 60;

export const DEVICE_TTL_SECONDS = 10 * 60;

export const USER_CODE = /^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$/;

export function credentialScopeInWords(scope: Readonly<Record<string, string>>): string {
  const byRole = new Map<string, string[]>();
  for (const [path, role] of Object.entries(scope)) byRole.set(role, [...(byRole.get(role) ?? []), path]);
  return [...byRole].map(([role, paths]) => `${role} on ${paths.join(', ')}`).join('; ') || 'nothing';
}

export function isCredentialScope(value: unknown): value is CredentialScope {
  if (!Array.isArray(value)) return false;
  const places = new Set<string>();
  const column = (list: unknown) => Array.isArray(list) && list.every((permission) => PERMISSIONS.includes(permission as Permission)) && new Set(list).size === list.length;
  return value.every((grant: unknown) => {
    if (typeof grant !== 'object' || grant === null || Array.isArray(grant)) return false;
    const { projectId, environmentId, role, permissions, sensitive, reads, ...rest } = grant as JsonObject;
    if (Object.keys(rest).length > 0 || typeof projectId !== 'string' || typeof role !== 'string') return false;
    if (sensitive !== undefined && typeof sensitive !== 'boolean') return false;
    if (reads !== undefined && environmentId === null) return false;
    if (reads !== undefined && reads !== '*' && !(Array.isArray(reads) && reads.every((id) => typeof id === 'string') && new Set(reads).size === reads.length)) return false;
    if (!ROLE_ID.test(role)) return false;
    if (permissions === undefined) {
      if (!isBuiltinRole(role)) return false;
    } else {
      if (typeof permissions !== 'object' || permissions === null || Array.isArray(permissions)) return false;
      const { normal, protected: guarded, ...more } = permissions as JsonObject;
      if (Object.keys(more).length > 0 || !column(normal) || !column(guarded)) return false;
    }
    const definition = scopeDefinition(grant as ScopeGrant);
    if (environmentId !== null && (typeof environmentId !== 'string' || definition.permissions.some((permission) => PROJECT_ONLY_PERMISSIONS.includes(permission)))) return false;
    const place = `${projectId}/${environmentId ?? ''}`;
    if (places.has(place)) return false;
    places.add(place);
    return true;
  });
}

export type Holdings = {
  role: InstanceRole;
  scope: Scope;
  grants: readonly (GrantPlace & { role: Role })[];
  credentialScope?: CredentialScope | null;
  policy?: Policy;
  service?: boolean;
  kind?: CallerKind;
};

export type CallerKind = 'person' | 'bearer' | 'workload';

export const NOTHING: Holdings = { role: 'member', scope: EVERYWHERE, grants: [] };

export function covers(grant: GrantPlace, place: Place): boolean {
  switch (grantKind(grant)) {
    case 'environment':
      return grant.projectId === place.projectId && grant.environmentId === (place.environmentId ?? null);
    case 'project':
      return grant.projectId === place.projectId;
    case null:
      return false;
  }
}

export function allows(holder: Holdings, permission: Permission, place: Place): boolean {
  if (holder.credentialScope != null && !scopeHolds(holder, permission, place)) return false;
  const policy = holder.policy ?? DEFAULT_POLICY;
  if (inScope(holder.scope, place) && holds(own(policy.instanceRoles, holder.role), permission, place, holder)) return true;
  return holder.grants.some((grant) => covers(grant, place) && holds(grantDefinition(policy, grant), permission, place, holder));
}

export function withinCredential(holder: Holdings, permission: Permission, place: Place): boolean {
  return holder.credentialScope == null || scopeHolds(holder, permission, place);
}

function scopeHolds(holder: Holdings, permission: Permission, place: Place): boolean {
  return (holder.credentialScope ?? []).some((grant) => covers(grant, place) && holds(scopeDefinition(grant), permission, place, holder));
}

export function readsSensitive(holder: Holdings, projectId: string): boolean {
  return holder.service === true && (holder.credentialScope ?? []).some((grant) => grant.sensitive === true && grant.projectId === projectId);
}

export type HeldKey = { projectId: string; environmentId: string; secretId: string };

export function useOnly(holder: Holdings, key: HeldKey): boolean {
  if (holder.kind !== 'workload') return false;
  const place: Place = { projectId: key.projectId, environmentId: key.environmentId, environmentSlug: null };
  return !(holder.credentialScope ?? []).some((grant) => covers(grant, place) && (grant.reads === '*' || (grant.reads?.includes(key.secretId) ?? false)));
}

export function scopeWithReads(
  scope: CredentialScope,
  reads: Readonly<Record<string, { readonly keys?: readonly string[] | '*' }>> | undefined,
  projectOf: ReadonlyMap<string, string>,
): CredentialScope {
  const unlisted = scope.map(({ reads: _, ...grant }) => grant as ScopeGrant);
  const result = [...unlisted];
  for (const [environmentId, { keys }] of Object.entries(reads ?? {})) {
    const projectId = projectOf.get(environmentId);
    if (keys === undefined || projectId === undefined) continue;
    const at = result.findIndex((grant) => grant.projectId === projectId && grant.environmentId === environmentId);
    if (at >= 0) {
      result[at] = { ...result[at]!, reads: keys };
      continue;
    }
    const project = unlisted.find((grant) => grant.projectId === projectId && grant.environmentId === null);
    if (project === undefined) continue;
    const { permissions, protected: guarded } = scopeDefinition(project);
    const here = (column: readonly Permission[]) => column.filter((permission) => !PROJECT_ONLY_PERMISSIONS.includes(permission));
    result.push({
      projectId,
      environmentId,
      role: project.role,
      permissions: { normal: here(permissions), protected: here(guarded) },
      ...(project.sensitive === undefined ? {} : { sensitive: project.sensitive }),
      reads: keys,
    });
  }
  return result;
}

export function mayManageAccess(actor: Holdings, place: Place): boolean {
  return allows(actor, 'grant.manage', place);
}

export function runsInstance(holder: Holdings): boolean {
  return holder.credentialScope == null && administers(holder.role) && unscoped(holder.scope);
}

export type ServiceSetting = Scope;

export function givesService(holder: Holdings, setting: ServiceSetting | null, role: Role, place: Place, kept?: RoleDefinition): boolean {
  if (mayManageAccess(holder, place)) return true;
  const policy = holder.policy ?? DEFAULT_POLICY;
  const definition = kept ?? grantDefinition(policy, { projectId: place.projectId, environmentId: place.environmentId ?? null, role });
  if (definition === undefined || definition.permissions.length === 0) return false;
  if (setting === null || holder.credentialScope != null || !inScope(setting, place)) return false;
  if (!definition.permissions.every((permission) => allows(holder, permission, place))) return false;
  const inEnvironments = definition.permissions.filter((permission) => !PROJECT_ONLY_PERMISSIONS.includes(permission));
  return protectedWithin(policy, place).every((there) => inEnvironments.every((permission) => allows(holder, permission, there)));
}

export function setsUpServices(holder: Holdings, setting: ServiceSetting | null, places: readonly Place[]): boolean {
  if (runsInstance(holder)) return true;
  const roles = Object.keys((holder.policy ?? DEFAULT_POLICY).roles);
  return places.some((place) => mayManageAccess(holder, place) || roles.some((role) => givesService(holder, setting, role, place)));
}

export type ServiceAccount = {
  grants: readonly { role: Role; place: Place }[];
  admittedBy: string | null;
};

export function managesService(holder: Holdings, setting: ServiceSetting | null, actor: string, account: ServiceAccount): boolean {
  if (runsInstance(holder)) return true;
  if (account.grants.length === 0) return setting !== null && account.admittedBy === actor;
  return account.grants.every((grant) => givesService(holder, setting, grant.role, grant.place));
}

export function serviceHoldings(account: ServiceAccount, policy: Policy): Holdings {
  const grants = account.grants.map(({ role, place }) => ({ projectId: place.projectId, environmentId: place.environmentId ?? null, role }));
  return { ...NOTHING, policy, service: true, grants };
}

export function issuesCredential(
  holder: Holdings,
  setting: ServiceSetting | null,
  actor: string,
  account: ServiceAccount,
  scope: readonly { role: Role; place: Place; kept?: RoleDefinition }[],
): boolean {
  if (!managesService(holder, setting, actor, account)) return false;
  const policy = holder.policy ?? DEFAULT_POLICY;
  const held = serviceHoldings(account, policy);
  return scope.every(({ role, place, kept }) => givesService(holder, setting, role, place, kept)
    && ((kept ?? grantDefinition(policy, { projectId: place.projectId, environmentId: place.environmentId ?? null, role }))?.permissions.every((permission) => allows(held, permission, place)) ?? false));
}

export function readsWholeLog(holder: Holdings): boolean {
  const role = own((holder.policy ?? DEFAULT_POLICY).instanceRoles, holder.role);
  return holder.credentialScope == null && unscoped(holder.scope)
    && role !== undefined && role.permissions.includes('audit.read') && role.protected.includes('audit.read');
}

export function makesProjects(holder: Holdings): boolean {
  const { projects, environments } = holder.scope;
  return holder.credentialScope == null && administers(holder.role) && environments === 'all' && (projects === 'all' || 'except' in projects);
}

export {
  convertEveryProjectGrants,
  type Conversion,
  type ConversionInput,
  type ConvertedGrant,
  type EveryProjectGrant,
  type Narrowed,
} from './access-conversion.ts';
