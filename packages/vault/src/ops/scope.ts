import {
  assignableToEnvironment, definitionOf, delegable, issuedGrant, MAX_SCOPE_PLACES, ownsProject, ROLE_ID,
  scopeDefinition, type Place, type Policy, type ScopeGrant, type ServiceAccount,
} from '@coffre/core/access';
import { parsePlacePath } from '@coffre/core/schemas';
import { environments, projects, roles } from '@coffre/db/schema';
import { sql } from 'drizzle-orm';

import type { Asking } from '../caller.ts';
import { part, type Refusal, type Seen, type Unsealed } from '../change.ts';
import type { Wire } from '../rows.ts';
import { placeChain } from './chain.ts';
import { isPlainObject } from './input.ts';
import type { CallerParts } from './op.ts';
import { issuancePolicy, manages, projectsOf, sensitiveIn, serviceOf, serviceParts, withheldOf } from './services.ts';

export type Wanted = Path & { role: string };

export function scopeAsked(value: unknown): Wanted[] | undefined {
  if (!isPlainObject(value)) return undefined;
  const entries = Object.entries(value);
  if (entries.length === 0 || entries.length > MAX_SCOPE_PLACES) return undefined;
  const wanted: Wanted[] = [];
  for (const [path, role] of entries) {
    const place = parsePlacePath(path);
    if (!place || typeof role !== 'string' || !ROLE_ID.test(role)) return undefined;
    wanted.push({ ...place, role });
  }
  return wanted;
}

export type Issued = { grant: ScopeGrant; path: string };

export function sealedScope(issued: readonly Issued[]): ScopeGrant[] {
  const key = (grant: ScopeGrant) => `${grant.projectId}/${grant.environmentId ?? ''}`;
  return issued
    .map(({ grant }) => grant)
    .sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0))
    .map((grant) => {
      const { permissions, protected: guarded } = scopeDefinition(grant);
      return { projectId: grant.projectId, environmentId: grant.environmentId, role: grant.role, permissions: { normal: [...permissions], protected: [...guarded] }, ...(grant.sensitive === undefined ? {} : { sensitive: grant.sensitive }) };
    });
}

type Path = { project: string; environment: string | null };

export function namedPlaces(paths: readonly Path[], member: string | null) {
  const slugs = [...new Set(paths.map((place) => place.project))];
  const pairs = paths.filter((place): place is { project: string; environment: string } => place.environment !== null);
  const named = sql`(SELECT p.id FROM projects p WHERE p.slug = ANY(${sql.param(slugs)}::text[]))`;
  const onEnvironments = sql`(SELECT e.id FROM unnest(${sql.param(pairs.map((place) => place.project))}::text[], ${sql.param(pairs.map((place) => place.environment))}::text[]) AS a(project, environment) JOIN projects p ON p.slug = a.project JOIN environments e ON e.project_id = p.id AND e.slug = a.environment)`;
  const targets = member === null ? named : sql`(${named} UNION ${projectsOf(member)})`;
  return { slugs, targets, onEnvironments };
}

export function scopeParts(member: string | null, wanted: readonly Wanted[], paths: readonly Path[], kind: 'personal' | 'handle' | 'service' | 'binding') {
  const { slugs, targets, onEnvironments } = namedPlaces(paths, member);
  const requested = sql`${roles.id} = ANY(${sql.param([...new Set(wanted.map((place) => place.role))])}::text[])`;
  const roleFilter = kind !== 'binding' ? requested : sql`(${requested}
      OR ${roles.id} IN (SELECT m.found[1] FROM bindings b, regexp_matches(b.scope, '"role":"([a-z][a-z0-9-]{1,31})"', 'g') AS m(found) WHERE b.principal = ${member} AND b.revoked_at IS NULL
        AND b.generation = (SELECT p.generation FROM principals p WHERE p.id = ${member})))`;
  return {
    projects: targets,
    read: {
      project: part(projects, sql`${projects.slug} = ANY(${sql.param(slugs)}::text[])`),
      environment: part(environments, sql`${environments.id} IN ${kind === 'handle' ? placeChain(sql`e.id IN ${onEnvironments}`) : onEnvironments}`),
      asked: part(roles, sql`NOT ${roles.instance} AND ${roleFilter}`),
      ...serviceParts(member),
      holding: part(projects, member === null ? sql`false` : sql`${projects.id} IN ${projectsOf(member)}`),
    },
    ...(member === null ? {} : { beside: { sensitive: sensitiveIn(targets) } }),
  };
}

type ScopeParts = ReturnType<typeof scopeParts>['read'];
type ScopeSeen = Seen<ScopeParts>;

export const placeOf = (seen: ScopeSeen, project: string, environment: string | null) => {
  const there = seen.project.find((row) => row.slug === project);
  if (there === undefined) return undefined;
  if (environment === null) {
    const place: Place = { projectId: there.id };
    return { place, path: there.slug, object: `project:${there.id}` };
  }
  const at = seen.environment.find((row) => row.projectId === there.id && row.slug === environment);
  if (at === undefined) return undefined;
  const place: Place = { projectId: there.id, environmentId: at.id, environmentSlug: at.slug };
  return { place, path: `${there.slug}/${at.slug}`, object: `environment:${at.id}`, row: at };
};

type Requested = { role: string; place: Place; path: string };

export function resolveIssuedScope(seen: ScopeSeen, wanted: readonly Wanted[], policy: Policy, personal = false): Requested[] | Refusal {
  for (const { role, environment } of wanted) {
    const allowed = personal ? delegable(role, policy) : definitionOf(policy, role) !== undefined;
    if (!allowed || (environment !== null && !assignableToEnvironment(role, policy))) return { refused: 'invalid' };
  }
  const scope: Requested[] = [];
  for (const { project, environment, role } of wanted) {
    const there = placeOf(seen, project, environment);
    if (!there) return { refused: 'no_access' };
    scope.push({ role, place: there.place, path: there.path });
  }
  return scope;
}

export function managedService(
  caller: Asking, seen: ScopeSeen, unsealed: Unsealed<CallerParts & ScopeParts>, member: string, at: number,
): { account: ServiceAccount; row: ScopeSeen['account'][number] } | Refusal {
  const manager = manages(caller, seen, unsealed, member, at);
  if (manager !== true) return { refused: manager === 'tampered' ? 'tampered' : 'no_access' };
  const account = serviceOf(seen, member, at);
  const row = seen.account.find((other) => other.id === member);
  if (account === null || row === undefined) return { refused: 'unknown_principal' };
  return { account, row };
}

export function scopeIssuance(caller: Asking, seen: ScopeSeen) {
  const policy = issuancePolicy(caller.holds, seen);
  const issuer = { ...caller.holds, policy };
  const anew = (role: string, place: Place): ScopeGrant => ({
    ...issuedGrant({ projectId: place.projectId, environmentId: place.environmentId ?? null, role }, policy),
    sensitive: ownsProject(issuer, place.projectId),
  });
  return { policy, issuer, anew };
}

export const scopeObjects = (scope: readonly ScopeGrant[]) =>
  scope.map((grant) => (grant.environmentId === null ? `project:${grant.projectId}` : `environment:${grant.environmentId}`));

export function shownScope(issued: readonly Issued[], sensitive: readonly Wire[] | undefined) {
  const scope = Object.fromEntries(
    issued
      .map(({ grant, path }): [string, string] => [path, grant.role])
      .sort(([a], [b]) => (a < b ? -1 : 1)),
  );
  return { scope, withheld: withheldOf(issued, sensitive) };
}
