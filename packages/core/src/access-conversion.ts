import {
  admits,
  allows,
  assignableToEnvironment,
  EVERYWHERE,
  INSTANCE_ROLES,
  instanceRoleGrants,
  normalScope,
  roleGrants,
  ROLES,
  type GrantPlace,
  type InstanceRole,
  type Place,
  type BuiltinRole as Role,
  type Scope,
} from './access.ts';

export type EveryProjectGrant = { environmentSlug: string | null; role: Role; expiresAt: number | null };

export type ConversionInput = {
  person: boolean;
  role: InstanceRole;
  everyProject: readonly EveryProjectGrant[];
  grants: readonly (GrantPlace & { role: Role; expiresAt: number | null })[];
  projects: readonly { id: string; environments: readonly { id: string; slug: string }[] }[];
};

export type ConvertedGrant = { projectId: string; environmentId: string | null; role: Role; expiresAt: number | null; replaces: Role | null };

export type Narrowed =
  | { kind: 'later-projects'; grant: EveryProjectGrant }
  | { kind: 'environments'; grant: EveryProjectGrant; projectId: string; role: Role }
  | { kind: 'lost'; grant: EveryProjectGrant; projectId: string; environmentId: string | null; lost: Role; kept: Role; keptUntil: number | null };

export type Conversion = { role: InstanceRole; scope: Scope; grants: ConvertedGrant[]; narrowed: Narrowed[] };

type Held = GrantPlace & { role: Role; expiresAt: number | null };
type Wanted = { role: Role; expiresAt: number | null };
type At = { project: ConversionInput['projects'][number]; environment: { id: string; slug: string } | null };

export function convertEveryProjectGrants(input: ConversionInput): Conversion {
  const { role, scope } = input.person ? instanceRoleFor(input.role, input.everyProject) : { role: input.role, scope: EVERYWHERE };
  const before = new Map(input.grants.map((grant) => [placeKey(grant), grant]));
  const held = new Map<string, Held>(before);
  const given = new Map<string, ConvertedGrant>();
  const narrowed: Narrowed[] = [];

  const give = (at: At, wanted: Wanted) => {
    const place = { projectId: at.project.id, environmentId: at.environment?.id ?? null, role: wanted.role, expiresAt: wanted.expiresAt };
    held.set(placeKey(place), place);
    given.set(placeKey(place), { ...place, replaces: before.get(placeKey(place))?.role ?? null });
  };
  const settle = (grant: EveryProjectGrant, at: At, wanted: Wanted) => {
    const place: Place = at.environment === null
      ? { projectId: at.project.id }
      : { projectId: at.project.id, environmentId: at.environment.id, environmentSlug: at.environment.slug };
    if (holdsAlready(role, scope, [...held.values()], wanted, place)) return;
    const existing = held.get(at.environment?.id ?? at.project.id);
    if (existing === undefined || (within(existing.role, wanted.role) && outlasts(wanted.expiresAt, existing.expiresAt))) {
      give(at, wanted);
      return;
    }
    if (at.environment === null) {
      const down = [wanted, existing]
        .filter((candidate) => assignableToEnvironment(candidate.role))
        .sort((a, b) => Number(roleGrants(a.role, 'audit.read')) - Number(roleGrants(b.role, 'audit.read')))[0];
      if (down !== undefined) {
        if (down === existing) give(at, wanted);
        narrowed.push({ kind: 'environments', grant, projectId: at.project.id, role: down.role });
        for (const environment of at.project.environments) settle(grant, { project: at.project, environment }, { role: down.role, expiresAt: down.expiresAt });
        return;
      }
    }
    const keep = !roleGrants(wanted.role, 'secret.read') || roleGrants(existing.role, 'secret.read') ? existing : wanted;
    const lose = keep === existing ? wanted : existing;
    if (keep === wanted) give(at, wanted);
    narrowed.push({ kind: 'lost', grant, projectId: at.project.id, environmentId: at.environment?.id ?? null, lost: lose.role, kept: keep.role, keptUntil: keep.expiresAt });
  };

  for (const grant of input.everyProject) {
    if (byRole(role, scope, grant)) continue;
    narrowed.push({ kind: 'later-projects', grant });
    for (const project of input.projects) {
      const reached = grant.environmentSlug === null
        ? [null]
        : project.environments.filter((environment) => environment.slug === grant.environmentSlug);
      for (const environment of reached) settle(grant, { project, environment }, grant);
    }
  }
  return { role, scope, grants: [...given.values()], narrowed };
}

function instanceRoleFor(previous: InstanceRole, everyProject: readonly EveryProjectGrant[]): { role: InstanceRole; scope: Scope } {
  const lasting = everyProject.filter((grant) => grant.expiresAt === null);
  const all = lasting.find((grant) => grant.environmentSlug === null)?.role;
  if (previous === 'admin') {
    const adds = all === undefined ? [] : ROLES[all].permissions;
    const owner = INSTANCE_ROLES.owner.permissions.every((permission) => instanceRoleGrants('admin', permission) || (adds as readonly string[]).includes(permission));
    return { role: owner ? 'owner' : 'admin', scope: EVERYWHERE };
  }
  if (previous !== 'member') return { role: previous, scope: EVERYWHERE };
  const fits = (role: InstanceRole, held: Role) => INSTANCE_ROLES[role].permissions.every((permission) => roleGrants(held, permission));
  const candidates = ['developer', 'auditor'] as const;
  for (const role of candidates) if (all !== undefined && fits(role, all)) return { role, scope: EVERYWHERE };
  for (const role of candidates) {
    const only = lasting.filter((grant) => grant.environmentSlug !== null && fits(role, grant.role)).map((grant) => grant.environmentSlug!);
    if (only.length > 0) return { role, scope: normalScope({ projects: 'all', environments: { only } }) };
  }
  return { role: 'member', scope: EVERYWHERE };
}

function byRole(role: InstanceRole, scope: Scope, grant: EveryProjectGrant): boolean {
  const covered = scope.projects === 'all' && (grant.environmentSlug === null ? scope.environments === 'all' : admits(scope.environments, grant.environmentSlug));
  return covered && ROLES[grant.role].permissions.every((permission) => instanceRoleGrants(role, permission));
}

function holdsAlready(
  role: InstanceRole,
  scope: Scope,
  held: readonly Held[],
  grant: Wanted,
  at: Place,
): boolean {
  const lasting = held.filter((other) => outlasts(other.expiresAt, grant.expiresAt));
  return ROLES[grant.role].permissions.every((permission) => allows({ role, scope, grants: lasting }, permission, at));
}

function within(role: Role, wider: Role): boolean {
  return ROLES[role].permissions.every((permission) => roleGrants(wider, permission));
}

function outlasts(a: number | null, b: number | null): boolean {
  return a === null || (b !== null && a >= b);
}

function placeKey(place: GrantPlace): string {
  return place.environmentId ?? place.projectId!;
}
