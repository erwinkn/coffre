import { isPrincipalId, isUserPrincipal, newGrantId, type PrincipalId } from '@coffre/core/brands';
import {
  allows, definitionProblem, EVERYWHERE, FIXED_ROLES, givesService, INSTANCE_ROLES, isBuiltinRole, isInstanceRole,
  isScope, managesService, normalDefinition, normalScope, ownsInstance, PERMISSIONS, PROJECT_ONLY_PERMISSIONS, ROLE_ID,
  ROLES, setsUpServices, unscoped, type Filter, type InstanceRole, type Permission, type Place, type RoleDefinition,
  type Scope, type ServiceAccount,
} from '@coffre/core/access';
import type { JsonObject } from '@coffre/core/schemas';
import {
  ROLE_REVISION, roleRevision, type AccessChange, type AccessChanges, type AccessGrant, type Asked, type MemberPut,
  type ScopeInput, type Standing,
} from '@coffre/core/vault';
import { environments, grants, identities, policy, principals, projects, roles } from '@coffre/db/schema';
import { and, eq, sql } from 'drizzle-orm';

import { amended, drop, part, put, type Refusal, type Write } from '../change.ts';
import type { Fresh, Row } from '../rows.ts';
import type { Deciding } from '../vault.ts';
import { NOWHERE, ownsAllAsking, said } from './asking.ts';
import type { Operations } from './index.ts';
import { isJsonObject, isPlainObject, isSlug, parseJsonSafe, text, unsealedAny } from './input.ts';
import { defineOp } from './op.ts';
import { namedPlaces } from './scope.ts';
import { definitionIn, managesSealed, onSession, projectsOf, runs, serviceOf, serviceParts, settingOf, withRoles } from './services.ts';

const isMember = (value: unknown): value is PrincipalId => text(value) && isPrincipalId(value) && (!value.startsWith('user:') || value === value.toLowerCase());

const LIVE_PROJECTS = sql`(SELECT p.id FROM projects p WHERE strpos(p.slug, '~') = 0)`;
const MOST_SLUGS = 1000;

function filterOf(value: unknown): Filter | undefined {
  if (value === 'all') return 'all';
  if (!isJsonObject(value)) return undefined;
  const entries = Object.entries(value);
  if (entries.length !== 1) return undefined;
  const [entry] = entries;
  if (entry === undefined) return undefined;
  const [kind, list] = entry;
  if ((kind !== 'only' && kind !== 'except') || !Array.isArray(list) || list.length > MOST_SLUGS) return undefined;
  const items: string[] = [];
  for (const item of list) {
    if (!isSlug(item)) return undefined;
    items.push(item);
  }
  return kind === 'only' ? { only: items } : { except: items };
}

const listOf = (filter: Filter): string[] => (filter === 'all' ? [] : 'only' in filter ? filter.only : filter.except);

function scopeOf(row: Row<typeof principals>): Scope | null {
  if (row.scope === null) return EVERYWHERE;
  const parsed = parseJsonSafe(row.scope);
  return isScope(parsed) ? parsed : null;
}

function ownsAll(row: Row<typeof principals>): boolean {
  const scope = scopeOf(row);
  return row.id.startsWith('user:') && scope !== null && isInstanceRole(row.role) && ownsInstance({ role: row.role, scope });
}

const named = (vault: Deciding, principal: string) => vault.owners.some((email) => principal === `user:${email}`);

const memberObjects = (seen: { member: Row<typeof principals>[]; scoped?: Row<typeof projects>[] }) =>
  [...seen.member.map((row) => `principal:${row.id}`), ...(seen.scoped ?? []).map((project) => `project:${project.id}`)];

function membership(input: MemberPut): { principal: PrincipalId; role: InstanceRole | null; scope: ScopeInput | null } {
  const { principal, role, scope } = input;
  const asked = scope === null ? null : scopeAsked(scope);
  if (!isMember(principal) || !(role === null || (typeof role === 'string' && isInstanceRole(role))) || asked === undefined
    || !(asked === null || (role !== null && role !== 'member'))) {
    throw new TypeError('a member is user:<email> in lowercase or token:<name>, with an instance role or null, and a scope of 1,000 slugs a list at most only with a role but member');
  }
  return { principal, role, scope: asked };
}

function scopeById(asked: ScopeInput, found: readonly Row<typeof projects>[]): Scope | undefined {
  const ids: string[] = [];
  for (const slug of listOf(asked.projects)) {
    const id = found.find((row) => row.slug === slug)?.id;
    if (id === undefined) return undefined;
    ids.push(id);
  }
  return normalScope({ projects: asked.projects === 'all' ? 'all' : 'only' in asked.projects ? { only: ids } : { except: ids }, environments: asked.environments });
}

function scopeWritten(asked: ScopeInput | null, found: readonly Row<typeof projects>[]): string | null | undefined {
  if (asked === null) return null;
  const scope = scopeById(asked, found);
  return scope === undefined ? undefined : unscoped(scope) ? null : JSON.stringify(scope);
}

function scopeAsked(value: unknown): ScopeInput | undefined {
  if (!isJsonObject(value) || Object.keys(value).length !== 2) return undefined;
  const inProjects = filterOf(value.projects);
  const inEnvironments = filterOf(value.environments);
  return inProjects === undefined || inEnvironments === undefined ? undefined : { projects: inProjects, environments: inEnvironments };
}

const projectsIn = (scope: ScopeInput | null) => part(projects, sql`${projects.slug} = ANY(${sql.param(scope === null ? [] : listOf(scope.projects))}::text[])`);

function standing(role: InstanceRole, scope: string | null): Standing {
  if (scope === null) return { role, scope: null };
  const parsed = parseJsonSafe(scope);
  return { role, scope: isScope(parsed) ? parsed : null };
}

const owners = () => part(principals, sql`${principals.status} = 'active' AND ${principals.role} = 'owner'`);
const anotherOwner = (seen: readonly Row<typeof principals>[], principal: string) => seen.some((row) => row.id !== principal && ownsAll(row));
const OWNERS_ONLY: Refusal = { refused: 'not_allowed' };

function admitted(was: Row<typeof principals> | undefined, id: PrincipalId, by: string, now: Date, role: InstanceRole, scope: string | null): Fresh<typeof principals> {
  const next = { status: 'active' as const, role, scope, statusChangedAt: now, statusChangedBy: by };
  return was === undefined
    ? { id, ...next, generation: 0, passkeys: null, passkeysResetAt: null, createdAt: now, createdBy: by, frozenAt: null }
    : { ...withoutMac(was), ...next };
}

const memberPut = defineOp({
  action: 'member.add',
  guard: 'managing',
  parse(input: Asked<'member.put'>) {
    const { principal, role, scope } = membership(input);
    return { principal, role, scope, service: principal.startsWith('token:') };
  },
  projects: ({ service }) => (service ? LIVE_PROJECTS : NOWHERE),
  read: ({ principal, scope, service }) => ({
    member: part(principals, eq(principals.id, principal)),
    owners: owners(),
    scoped: projectsIn(scope),
    everyProject: part(projects, service ? sql`strpos(${projects.slug}, '~') = 0` : sql`false`),
    everyEnvironment: part(environments, service ? sql`strpos(${environments.slug}, '~') = 0` : sql`false`),
    setting: part(policy, service ? sql`${policy.onlyRow}` : sql`false`),
    defined: part(roles, service ? sql`NOT ${roles.instance}` : sql`false`),
  }),
  denied: () => ({ objects: (seen) => memberObjects(seen) }),
  decide({ parsed: { principal, role, scope, service }, caller, seen, at, unsealed, shown, vault }) {
    if (!runs(caller)) {
      if (!service || role !== null || scope !== null || !onSession(caller)) return { refused: 'no_access' };
      const places: Place[] = [
        ...seen.everyProject.map((row) => ({ projectId: row.id })),
        ...seen.everyEnvironment.map((row) => ({ projectId: row.projectId, environmentId: row.id, environmentSlug: row.slug })),
      ];
      if (!setsUpServices(withRoles(caller, seen.defined), settingOf(seen), places)) return { refused: 'no_access' };
      const [removed] = seen.member;
      if (removed?.status === 'removed' && removed.statusChangedBy !== caller.principal) return { refused: 'no_access' };
      if (unsealedAny(unsealed)) return { refused: 'tampered' };
    }
    if (unsealed.member > 0) return { refused: 'tampered' };
    if (!principal.startsWith('user:') && role !== null && role !== 'member') return { refused: 'invalid' };
    const written = scopeWritten(scope, seen.scoped);
    if (written === undefined) return { refused: 'no_access' };
    const objects = [`principal:${principal}`, ...seen.scoped.map((project) => `project:${project.id}`)];
    const [was] = seen.member;

    if (was === undefined || was.status === 'removed') {
      const given = role ?? 'member';
      if (given === 'owner' && !ownsAllAsking(caller)) return OWNERS_ONLY;
      if (named(vault, principal) && !(given === 'owner' && written === null)) return { refused: 'configured_owner' };
      const now = new Date(at);
      const row = admitted(was, principal, caller.principal, now, given, written);
      return {
        writes: [put(principals, row, was ?? null)],
        entry: said(was === undefined ? 'member.add' : 'member.restore', caller, shown, objects, { member: principal, role: given, scope: standing(given, written).scope, generation: row.generation }),
        answer: { ...standing(given, written), created: true },
      };
    }

    const wasRole: InstanceRole = isInstanceRole(was.role) ? was.role : 'member';
    const next = role === null ? { role: wasRole, scope: was.scope } : { role, scope: written };
    const answer = { ...standing(next.role, next.scope), created: false };
    if (was.role === next.role && was.scope === next.scope) return { writes: [], entry: said('member.role', caller, shown, objects, { member: principal, role: next.role, scope: answer.scope, unchanged: true }), answer };
    if ((was.role === 'owner' || next.role === 'owner') && !ownsAllAsking(caller)) return OWNERS_ONLY;
    if (principal === caller.principal && !ownsAllAsking(caller)) return { refused: 'no_access' };
    const ownsAfter = next.role === 'owner' && next.scope === null;
    if (named(vault, principal) && !ownsAfter) return { refused: 'configured_owner' };
    if (ownsAll(was) && !ownsAfter && !anotherOwner(seen.owners, principal)) return { refused: 'last_owner' };
    return {
      writes: [put(principals, { ...withoutMac(was), role: next.role, scope: next.scope }, was)],
      entry: said('member.role', caller, shown, objects, { member: principal, role: next.role, scope: answer.scope }),
      answer,
    };
  },
});

const memberRemove = defineOp({
  action: 'member.remove',
  guard: 'managing',
  parse(input: Asked<'member.remove'>) {
    const { principal } = input;
    if (!isMember(principal)) throw new TypeError('a member is user:<email> in lowercase or token:<name>');
    return { principal };
  },
  projects: ({ principal }) => projectsOf(principal),
  read: ({ principal }) => ({
    ...serviceParts(principal),
    member: part(principals, eq(principals.id, principal)),
    owners: owners(),
    held: part(grants, eq(grants.principal, principal)),
    accounts: part(identities, isUserPrincipal(principal) ? eq(identities.principal, principal) : sql`false`),
  }),
  beside: ({ principal }) => ({
    ending: sql`SELECT jsonb_build_object(
      'sessions', count(*) FILTER (WHERE c.kind IN ('browser', 'cli')),
      'tokens', count(*) FILTER (WHERE c.kind NOT IN ('browser', 'cli', 'mcp')),
      'apps', count(*) FILTER (WHERE c.kind = 'mcp' AND c.ancestors IS NULL AND c.challenge IS NULL)) AS row
      FROM credentials c JOIN principals m ON m.id = c.principal AND m.generation = c.generation
      WHERE c.principal = ${principal} AND c.revoked_at IS NULL AND c.expires_at > statement_timestamp()`,
  }),
  denied: () => ({ objects: (seen) => memberObjects(seen) }),
  decide({ parsed: { principal }, caller, seen, at, unsealed, beside: rode, audit, vault }) {
    if (!runs(caller)) {
      if (!principal.startsWith('token:') || !managesSealed(caller, seen, principal, at)) return { refused: 'no_access' };
      if (unsealedAny(unsealed)) return { refused: 'tampered' };
    }
    const [was] = seen.member;
    if (was === undefined || was.status !== 'active') return { refused: was === undefined ? 'not_a_member' : 'removed' };
    if (was.role === 'owner' && !ownsAllAsking(caller)) return OWNERS_ONLY;
    if (named(vault, principal)) return { refused: 'configured_owner' };
    if (ownsAll(was) && !anotherOwner(seen.owners, principal)) return { refused: 'last_owner' };
    if (unsealed.accounts > 0) return { refused: 'tampered' };

    const now = new Date(at);
    const generation = was.generation + 1;
    const live = seen.accounts.filter((account) => account.revokedAt === null);
    const revoked = seen.held.map((grant) => ({ project: grant.projectId, environment: grant.environmentId, role: grant.role, expiresAt: grant.expiresAt?.toISOString() ?? null }));
    return {
      writes: [
        put(principals, { ...withoutMac(was), status: 'removed', role: 'member', scope: null, generation, passkeys: null, statusChangedAt: now, statusChangedBy: caller.principal }, was),
        ...seen.held.map((grant) => drop(grants, grant)),
        ...live.map((account) => amended(identities, account, { revokedAt: now, revokedBy: caller.principal })),
      ],
      entry: audit([
        `principal:${principal}`,
        ...seen.held.map((grant) => (grant.projectId === null ? `environment:${grant.environmentId}` : `project:${grant.projectId}`)),
        ...live.map((account) => `identity:${account.id}`),
      ], { member: principal, generation, revoked }),
      answer: { revoked: revoked.length, ...ending(rode?.ending?.[0]), identities: live.length, runs: runs(caller) },
    };
  },
});

function ending(counted: unknown): { sessions: number; tokens: number; apps: number } {
  if (!isJsonObject(counted)) throw new Error('a removal reads what it ends beside its rows, as one row of counts');
  const { sessions, tokens, apps } = counted;
  if (
    typeof sessions !== 'number' || !Number.isSafeInteger(sessions)
    || typeof tokens !== 'number' || !Number.isSafeInteger(tokens)
    || typeof apps !== 'number' || !Number.isSafeInteger(apps)
  ) {
    throw new Error('a removal reads what it ends beside its rows, as one row of counts');
  }
  return { sessions, tokens, apps };
}

const MOST_PLACES = 1000;
const ENDS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,3})?)?(Z|[+-]\d{2}:\d{2})$/;

type GrantChange = AccessGrant['changes'][number];

function grantChangeAsked(value: unknown): value is GrantChange {
  if (!isJsonObject(value)) return false;
  const { project, environment, role, expiresAt, was } = value;
  const wasOk = was == null || (
    isJsonObject(was) && typeof was.role === 'string' && ROLE_ID.test(was.role)
    && (was.expiresAt === null || (typeof was.expiresAt === 'string' && Number.isFinite(Date.parse(was.expiresAt))))
  );
  return wasOk
    && isSlug(project) && (environment === null || isSlug(environment))
    && (role === null || (typeof role === 'string' && ROLE_ID.test(role)))
    && (expiresAt === null || (typeof expiresAt === 'string' && ENDS.test(expiresAt) && Number.isFinite(Date.parse(expiresAt)) && aDay(expiresAt)));
}

function aDay(time: string): boolean {
  const [year, month, day] = time.slice(0, 10).split('-').map(Number);
  return year !== undefined && month !== undefined && day !== undefined && new Date(Date.UTC(year, month - 1, day)).getUTCDate() === day;
}

const accessGrant = defineOp({
  parse(input: Asked<'access.grant'>) {
    const { principal } = input;
    const admit = input.admit ?? false;
    const rawChanges = Array.isArray(input.changes) ? input.changes : [];
    const changes: GrantChange[] = [];
    for (const item of rawChanges) {
      if (!grantChangeAsked(item)) throw new TypeError('a change of grants names a member, and 1 to 1,000 places by slug, each once, with a project role or null and an ISO 8601 end or null; admit, of a service account alone');
      changes.push(item);
    }
    const path = (change: GrantChange) => (change.environment === null ? change.project : `${change.project}/${change.environment}`);
    if (!isMember(principal) || changes.length === 0 || changes.length > MOST_PLACES || new Set(changes.map(path)).size !== changes.length
      || (typeof admit !== 'boolean' && admit !== 'create') || (admit && !principal.startsWith('token:'))) {
      throw new TypeError('a change of grants names a member, and 1 to 1,000 places by slug, each once, with a project role or null and an ISO 8601 end or null; admit, of a service account alone');
    }
    const service = principal.startsWith('token:');
    const ids = changes.map(() => newGrantId());
    const action = changes.every((change) => change.role === null) ? ('access.revoke' as const) : ('access.grant' as const);
    const { slugs, targets: weighed, onEnvironments } = namedPlaces(changes, service ? principal : null);
    return { principal, admit, changes, service, ids, action, slugs, weighed, onEnvironments };
  },
  action: ({ action }) => action,
  guard: 'managing',
  projects: ({ weighed }) => weighed,
  read({ principal, changes, service, slugs, weighed, onEnvironments }) {
    const onProjects = sql`(SELECT p.id FROM projects p WHERE p.slug = ANY(${sql.param(changes.filter((change) => change.environment === null).map((change) => change.project))}::text[]))`;
    return {
      ...serviceParts(principal),
      member: part(principals, eq(principals.id, principal)),
      project: part(projects, sql`${projects.slug} = ANY(${sql.param(slugs)}::text[])`),
      environment: part(environments, sql`${environments.id} IN ${onEnvironments}`),
      held: part(grants, service
        ? sql`${grants.principal} = ${principal}`
        : sql`${grants.principal} = ${principal} AND (${grants.projectId} IN ${onProjects} OR ${grants.environmentId} IN ${onEnvironments})`),
      beside: part(environments, service ? sql`${environments.projectId} IN ${weighed}` : sql`false`),
      given: part(roles, sql`NOT ${roles.instance} AND ${roles.id} = ANY(${sql.param([...new Set(changes.flatMap((change) => (change.role === null ? [] : [change.role])))])}::text[])`),
      defined: part(roles, service ? sql`NOT ${roles.instance}` : sql`false`),
    };
  },
  denied: ({ action, changes }) => ({
    action: (code) => (code === 'exists' ? null : action),
    objects: (seen) => [
      ...seen.member.map((row) => `principal:${row.id}`),
      ...changes.flatMap((change) => {
        const project = seen.project.find((row) => row.slug === change.project);
        const environment = change.environment === null ? null : seen.environment.find((row) => row.projectId === project?.id && row.slug === change.environment);
        return environment == null ? (project === undefined ? [] : [`project:${project.id}`]) : [`environment:${environment.id}`];
      }),
    ],
  }),
  decide({ parsed: { principal, admit, changes, service, ids }, caller, seen, at, unsealed, audit }) {
    const resolved: { project: Row<typeof projects>; environment: Row<typeof environments> | null }[] = [];
    let everywhere = true;
    for (const change of changes) {
      const project = seen.project.find((row) => row.slug === change.project);
      const environment = change.environment === null ? null : seen.environment.find((row) => row.projectId === project?.id && row.slug === change.environment);
      if (project === undefined || environment === undefined || environment?.owner != null) return { refused: 'no_access' };
      if (principal === caller.principal && change.role !== null) return { refused: 'no_access' };
      if (!(environment === null ? allows(caller.holds, 'grant.manage', { projectId: project.id }) : caller.may('grant.manage', environment))) everywhere = false;
      resolved.push({ project, environment });
    }
    if (!everywhere && !(service && onSession(caller))) return { refused: 'no_access' };
    const [member] = seen.member;
    const admitting = admit && (member === undefined || member.status === 'removed');
    const generation = member?.generation ?? 0;

    if (service && (admitting || !everywhere)) {
      const setting = settingOf(seen);
      const runner = runs(caller);
      const holder = withRoles(caller, seen.defined);
      const where = resolved.map(({ project, environment }): Place => (environment === null ? { projectId: project.id } : { projectId: project.id, environmentId: environment.id, environmentSlug: environment.slug }));
      if (admitting && !runner && (!onSession(caller) || (member !== undefined && member.statusChangedBy !== caller.principal) || !setsUpServices(holder, setting, where))) {
        return { refused: 'no_access' };
      }
      if (!everywhere) {
        const account: ServiceAccount | null = admitting ? { grants: [], admittedBy: caller.principal } : serviceOf(seen, principal, at);
        if (account === null || !managesService(holder, setting, caller.principal, account)) return { refused: 'no_access' };
        if (!changes.every(({ role }, i) => {
          const place = where[i];
          return role === null || (place !== undefined && givesService(holder, setting, role, place));
        })) return { refused: 'no_access' };
      }
    }
    if (service && unsealedAny(unsealed)) return { refused: 'tampered' };
    if (!admitting) {
      if (member === undefined) return { refused: 'not_a_member' };
      if (member.status !== 'active') return { refused: 'removed' };
      if (admit === 'create') return { refused: 'exists' };
    }
    for (const [i, { role, expiresAt }] of changes.entries()) {
      if (expiresAt !== null && Date.parse(expiresAt) <= at) return { refused: 'invalid' };
      if (role === null) continue;
      const definition = seen.given.find((row) => !row.instance && row.id === role);
      const place = resolved[i];
      if (definition === undefined || place === undefined || (place.environment !== null && definition.permissions.some((permission) => PROJECT_ONLY_PERMISSIONS.includes(permission)))) return { refused: 'invalid' };
    }

    const now = new Date(at);
    const writes: Write[] = [];
    if (admitting) {
      const row = admitted(member, principal, caller.principal, now, 'member', null);
      writes.push(put(principals, row, member ?? null));
    }
    const lines: JsonObject[] = [];
    const rows = resolved.map(({ project, environment }) => seen.held.find((row) => row.principal === principal && (environment === null ? row.projectId === project.id : row.environmentId === environment.id)));
    const holding = rows.map((row) => (row !== undefined && row.generation === generation && (row.expiresAt === null || row.expiresAt.getTime() > at) ? row : undefined));
    const asShown = ({ was }: GrantChange, i: number) =>
      was === undefined || (was === null ? holding[i] === undefined : holding[i]?.role === was.role && (holding[i].expiresAt?.getTime() ?? null) === (was.expiresAt === null ? null : Date.parse(was.expiresAt)));
    if (!changes.every(asShown)) return { refused: 'stale' };
    const outcomes = changes.map(({ role, expiresAt }, i): AccessChange => {
      const placeRow = resolved[i];
      const newId = ids[i];
      if (placeRow === undefined || newId === undefined) return 'unchanged';
      const { project, environment } = placeRow;
      const [was, current] = [rows[i], holding[i]];
      const ends = expiresAt === null ? null : new Date(Date.parse(expiresAt));
      const place = environment === null ? { project: project.id } : { environment: environment.id };
      if (role === null) {
        if (was !== undefined) writes.push(drop(grants, was));
        if (current === undefined) return 'unchanged';
        lines.push({ ...place, role: null, was: current.role });
        return 'revoked';
      }
      if (current !== undefined && current.role === role && current.expiresAt?.getTime() === ends?.getTime()) return 'unchanged';
      const grant: Fresh<typeof grants> = { id: was?.id ?? newId, principal, generation, projectId: environment === null ? project.id : null, environmentId: environment?.id ?? null, role, expiresAt: ends, grantedAt: now, grantedBy: caller.principal };
      writes.push(put(grants, grant, was ?? null));
      lines.push({ ...place, role, expiresAt: ends?.toISOString() ?? null, was: current?.role ?? null });
      return current === undefined ? 'created' : 'updated';
    });
    return {
      writes,
      entry: audit([`principal:${principal}`, ...resolved.map(({ project, environment }) => (environment === null ? `project:${project.id}` : `environment:${environment.id}`))], {
        member: principal,
        changes: lines,
        ...(admitting ? { admitted: member === undefined ? 'member.add' : 'member.restore', generation } : {}),
      }),
      answer: { changes: outcomes, ...(admit ? { created: admitting } : {}) },
    };
  },
});

function parsePermissions(list: unknown): Permission[] | undefined {
  if (!Array.isArray(list)) return undefined;
  const out: Permission[] = [];
  for (const item of list) {
    if (typeof item !== 'string') return undefined;
    const found = PERMISSIONS.find((p) => p === item);
    if (found === undefined) return undefined;
    out.push(found);
  }
  return out;
}

function definitionAsked(value: unknown): RoleDefinition | undefined {
  if (!isPlainObject(value) || !isJsonObject(value)) return undefined;
  const { name, description, permissions, protected: guarded } = value;
  const parsedPermissions = parsePermissions(permissions);
  const parsedProtected = parsePermissions(guarded);
  if (!text(name) || !text(description) || parsedPermissions === undefined || parsedProtected === undefined) return undefined;
  const definition: RoleDefinition = { name, description, permissions: parsedPermissions, protected: parsedProtected };
  return definitionProblem(definition) === null ? normalDefinition(definition) : undefined;
}

function says(row: Row<typeof roles> | undefined, definition: RoleDefinition | null): boolean {
  if (row === undefined || definition === null) return row === undefined && definition === null;
  const same = (a: readonly string[], b: readonly string[]) => a.length === b.length && a.every((item) => b.includes(item));
  return row.name === definition.name && row.description === definition.description && same(row.permissions, definition.permissions) && same(row.protected, definition.protected);
}

const roleEdit = defineOp({
  action: 'policy.change',
  guard: 'owner',
  parse(input: Asked<'policy.change'>) {
    const { instance, role, revision } = input;
    const definition = input.definition === null ? null : definitionAsked(input.definition);
    const fixed = instance ? FIXED_ROLES.instanceRoles.some((r) => r === role) : FIXED_ROLES.roles.some((r) => r === role);
    if (
      typeof instance !== 'boolean' || typeof role !== 'string' || !ROLE_ID.test(role) || (instance && !isInstanceRole(role)) || fixed || definition === undefined
      || (revision !== undefined && (typeof revision !== 'string' || !ROLE_REVISION.test(revision)))
    ) {
      throw new TypeError("a role's change names a project role or an Admin's or Auditor's, by id, never Owner's or the instance's Member's, with a definition as definitionProblem holds one or null, and the role's revision as its preview weighed it, or none");
    }
    const shipped = instance && isInstanceRole(role) ? INSTANCE_ROLES[role] : isBuiltinRole(role) ? ROLES[role] : null;
    const next = definition ?? (shipped === null ? null : normalDefinition(shipped));
    const wide = next !== null && next.permissions.some((permission) => PROJECT_ONLY_PERMISSIONS.includes(permission));
    const object = `${instance ? 'instance-role' : 'role'}:${role}`;
    return { instance, role, revision, shipped, next, wide, object };
  },
  read({ instance, role, shipped, next, wide }) {
    const first = (onEnvironment: boolean) => sql`${grants.id} = (SELECT g.id FROM grants g WHERE g.role = ${role}${onEnvironment ? sql` AND g.environment_id IS NOT NULL` : sql``} ORDER BY g.id LIMIT 1)`;
    return {
      edited: part(roles, and(eq(roles.instance, instance), eq(roles.id, role))),
      naming: part(grants, !instance && (next === null || shipped === null) ? first(false) : sql`false`),
      onEnvironment: part(grants, !instance && wide ? first(true) : sql`false`),
    };
  },
  denied: ({ object }) => ({ objects: () => [object] }),
  decide({ parsed: { instance, role, revision, shipped, next, wide, object }, seen, unsealed, audit }) {
    if (unsealed.edited > 0) return { refused: 'tampered' };
    const [row] = seen.edited;
    if (revision !== undefined && roleRevision(row === undefined ? null : definitionIn(row)) !== revision) return { refused: 'policy_changed' };
    if (row === undefined && next === null) return { refused: 'invalid' };
    if (next === null || (shipped === null && row === undefined)) {
      if (unsealed.naming > 0) return { refused: 'tampered' };
      if (seen.naming.length > 0) return { refused: 'role_granted' };
    }
    if (wide) {
      if (unsealed.onEnvironment > 0) return { refused: 'tampered' };
      if (seen.onEnvironment.length > 0) return { refused: 'invalid' };
    }
    const detail = { role, instance, definition: next, was: row === undefined ? null : definitionIn(row) };
    if (says(row, next)) return { writes: [], entry: audit([object], { ...detail, unchanged: true }), answer: { role: next } };
    if (next === null) {
      if (row === undefined) return { refused: 'invalid' };
      return { writes: [drop(roles, row)], entry: audit([object], detail), answer: { role: next } };
    }
    return {
      writes: [put(roles, { instance, id: role, ...next, permissions: [...next.permissions], protected: [...next.protected] }, row ?? null)],
      entry: audit([object], detail),
      answer: { role: next },
    };
  },
});

const settingsEdit = defineOp({
  action: 'settings.change',
  guard: 'managing',
  parse(input: Asked<'settings.change'>) {
    const asked = scopeAsked(input.serviceAccounts);
    if (asked === undefined) throw new TypeError('who sets up service accounts is a scope: projects and environments, each all, or only or except 1,000 slugs at most');
    return { asked };
  },
  read: ({ asked }) => ({
    instance: part(policy, eq(policy.onlyRow, true)),
    scoped: projectsIn(asked),
  }),
  denied: () => ({ objects: (seen) => seen.scoped.map((project) => `project:${project.id}`) }),
  decide({ parsed: { asked }, caller, seen, at, audit }) {
    if (!runs(caller)) return { refused: 'no_access' };
    const [row] = seen.instance;
    if (row === undefined) return { refused: 'tampered' };
    const setting = scopeById(asked, seen.scoped);
    if (setting === undefined) return { refused: 'no_access' };
    const stored = settingOf({ setting: seen.instance });
    const before = stored === null ? null : normalScope(stored);
    const objects = seen.scoped.map((project) => `project:${project.id}`);
    const detail = { serviceAccounts: setting, was: before };
    if (JSON.stringify(before) === JSON.stringify(setting)) return { writes: [], entry: audit(objects, { ...detail, unchanged: true }), answer: { serviceAccounts: setting } };
    return {
      writes: [amended(policy, row, { serviceAccounts: JSON.stringify(setting), changedAt: new Date(at), changedBy: caller.principal })],
      entry: audit(objects, detail),
      answer: { serviceAccounts: setting },
    };
  },
});

function withoutMac<T extends { mac: unknown }>(row: T): Omit<T, 'mac'> {
  const { mac: _, ...kept } = row;
  return kept;
}

export const accessOperations: Operations<AccessChanges> = {
  'member.put': memberPut,
  'member.remove': memberRemove,
  'access.grant': accessGrant,
  'policy.change': roleEdit,
  'settings.change': settingsEdit,
};
