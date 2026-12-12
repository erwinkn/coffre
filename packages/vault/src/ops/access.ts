import { randomUUID } from 'node:crypto';

import {
  allows, definitionProblem, EVERYWHERE, FIXED_ROLES, givesService, INSTANCE_ROLES, isBuiltinRole, isInstanceRole, isScope, managesService, normalDefinition, normalScope, ownsInstance, PROJECT_ONLY_PERMISSIONS,
  ROLE_ID, ROLES, setsUpServices, unscoped,
  type Filter, type Holdings, type InstanceRole, type Permission, type Place, type RoleDefinition, type Scope, type ServiceAccount,
} from '@coffre/core/access';
import { ROLE_REVISION, roleRevision, type AccessAnswers, type AccessChange, type AccessChanges, type AccessGrant, type LogAction, type MemberPut, type MemberRemove, type Presented, type RoleEdit, type ScopeInput, type SettingsEdit, type Standing } from '@coffre/core/vault';
import { environments, grants, identities, policy, principals, projects, roles } from '@coffre/db/schema';
import { and, eq, sql } from 'drizzle-orm';

import { callerParts, refusedTo, type Asking, type Shown } from '../caller.ts';
import { amended, drop, part, put, type Operation, type Parts, type Refusal, type Seen, type Unsealed, type Write } from '../change.ts';
import type { Said } from '../entry.ts';
import type { Fresh, Row } from '../rows.ts';
import type { Deciding } from '../vault.ts';
import { managing, NOWHERE, ownsAllAsking, said } from './asking.ts';
import type { Operations } from './index.ts';
import { presented, text } from './input.ts';
import { definitionsOf, managesSealed, onSession, projectsOf, runs, serviceOf, serviceParts, settingOf } from './services.ts';

const PRINCIPAL = /^(user|token):[^\s:]\S*$/;
const isMember = (value: unknown): value is string => text(value) && PRINCIPAL.test(value) && (!value.startsWith('user:') || value === value.toLowerCase());

const LIVE_PROJECTS = sql`(SELECT p.id FROM projects p WHERE strpos(p.slug, '~') = 0)`;

const MOST_SLUGS = 1000;

const SLUG = /^[a-z0-9][a-z0-9-]{0,62}$/;

function filterOf(value: unknown): Filter | undefined {
  if (value === 'all') return 'all';
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return undefined;
  const [kind, ...more] = Object.keys(value);
  const list: unknown = (value as Record<string, unknown>)[kind!];
  if (more.length > 0 || (kind !== 'only' && kind !== 'except') || !Array.isArray(list) || list.length > MOST_SLUGS) return undefined;
  const items = [...list];
  if (!items.every((item) => typeof item === 'string' && SLUG.test(item))) return undefined;
  return kind === 'only' ? { only: items as string[] } : { except: items as string[] };
}

const listOf = (filter: Filter): string[] => (filter === 'all' ? [] : 'only' in filter ? filter.only : filter.except);

function scopeOf(row: Row<typeof principals>): Scope | null {
  if (row.scope === null) return EVERYWHERE;
  try {
    const scope: unknown = JSON.parse(row.scope);
    return isScope(scope) ? scope : null;
  } catch {
    return null;
  }
}

function ownsAll(row: Row<typeof principals>): boolean {
  const scope = scopeOf(row);
  return row.id.startsWith('user:') && scope !== null && ownsInstance({ role: row.role as InstanceRole, scope });
}

const named = (vault: Deciding, principal: string) => vault.owners.some((email) => principal === `user:${email}`);

const deniedTo = <S extends Seen<ReturnType<typeof callerParts>> & { member: Row<typeof principals>[]; scoped?: Row<typeof projects>[] }>(action: LogAction, shown: Shown & { request: string | null }, vault: Deciding) =>
  refusedTo<S>(action, shown, vault, {
    objects: (seen) => [...seen.member.map((row) => `principal:${row.id}`), ...(seen.scoped ?? []).map((project) => `project:${project.id}`)],
  });

function membership(input: MemberPut): { principal: string; role: InstanceRole | null; scope: ScopeInput | null } {
  const { principal, role, scope } = input;
  const asked = scope === null ? null : scopeAsked(scope);
  const valid = isMember(principal) && (role === null || (typeof role === 'string' && isInstanceRole(role))) && asked !== undefined
    && (asked === null || (role !== null && role !== 'member'));
  if (!valid) {
    throw new TypeError('a member is user:<email> in lowercase or token:<name>, with an instance role or null, and a scope of 1,000 slugs a list at most only with a role but member');
  }
  return { principal, role, scope: asked };
}

function scopeById(asked: ScopeInput, found: readonly Row<typeof projects>[]): Scope | undefined {
  const ids = listOf(asked.projects).map((slug) => found.find((row) => row.slug === slug)?.id);
  if (ids.includes(undefined)) return undefined;
  return normalScope({ projects: asked.projects === 'all' ? 'all' : 'only' in asked.projects ? { only: ids as string[] } : { except: ids as string[] }, environments: asked.environments });
}

function scopeWritten(asked: ScopeInput | null, found: readonly Row<typeof projects>[]): string | null | undefined {
  if (asked === null) return null;
  const scope = scopeById(asked, found);
  return scope === undefined ? undefined : unscoped(scope) ? null : JSON.stringify(scope);
}

function scopeAsked(value: unknown): ScopeInput | undefined {
  if (typeof value !== 'object' || value === null || Array.isArray(value) || Object.keys(value).length !== 2) return undefined;
  const { projects: inProjects, environments: inEnvironments } = value as Record<string, unknown>;
  const asked = { projects: filterOf(inProjects), environments: filterOf(inEnvironments) };
  return asked.projects === undefined || asked.environments === undefined ? undefined : (asked as ScopeInput);
}

const projectsIn = (scope: ScopeInput | null) => part(projects, sql`${projects.slug} = ANY(${sql.param(scope === null ? [] : listOf(scope.projects))}::text[])`);

const standing = (role: InstanceRole, scope: string | null): Standing => ({ role, scope: scope === null ? null : (JSON.parse(scope) as Scope) });

const owners = () => part(principals, sql`${principals.status} = 'active' AND ${principals.role} = 'owner'`);

const anotherOwner = (seen: readonly Row<typeof principals>[], principal: string) => seen.some((row) => row.id !== principal && ownsAll(row));

const OWNERS_ONLY = { refused: 'not_allowed' };

function memberPut(input: Presented & MemberPut, vault: Deciding): Operation<Parts, AccessAnswers['member.put']> {
  const shown = presented(input);
  const { principal, role, scope } = membership(input);
  const service = principal.startsWith('token:');
  const read = {
    ...callerParts(shown.token, service ? LIVE_PROJECTS : NOWHERE),
    member: part(principals, eq(principals.id, principal)),
    owners: owners(),
    scoped: projectsIn(scope),
    everyProject: part(projects, service ? sql`strpos(${projects.slug}, '~') = 0` : sql`false`),
    everyEnvironment: part(environments, service ? sql`strpos(${environments.slug}, '~') = 0` : sql`false`),
    setting: part(policy, service ? sql`${policy.onlyRow}` : sql`false`),
    defined: part(roles, service ? sql`NOT ${roles.instance}` : sql`false`),
  };
  return {
    read,
    denied: deniedTo('member.add', shown, vault),
    decide(seen: Seen<typeof read>, at: number, unsealed: Unsealed<typeof read>) {
      const caller = managing(seen, shown, vault, at);
      if ('refused' in caller) return caller;
      if (!runs(caller)) {
        if (!service || role !== null || scope !== null || !onSession(caller)) return { refused: 'no_access' };
        const places: Place[] = [
          ...seen.everyProject.map((row) => ({ projectId: row.id })),
          ...seen.everyEnvironment.map((row) => ({ projectId: row.projectId, environmentId: row.id, environmentSlug: row.slug })),
        ];
        if (!setsUpServices(withRoles(caller, seen.defined), settingOf(seen), places)) return { refused: 'no_access' };
        const [removed] = seen.member;
        if (removed?.status === 'removed' && removed.statusChangedBy !== caller.principal) return { refused: 'no_access' };
        if (Object.values(unsealed).some((count) => count > 0)) return { refused: 'tampered' };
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
        const row: Fresh<typeof principals> = was === undefined
          ? { id: principal, status: 'active', role: given, scope: written, generation: 0, passkeys: null, passkeysResetAt: null, createdAt: now, createdBy: caller.principal, statusChangedAt: now, statusChangedBy: caller.principal, frozenAt: null }
          : { ...withoutMac(was), status: 'active', role: given, scope: written, statusChangedAt: now, statusChangedBy: caller.principal };
        return {
          writes: [put(principals, row, was ?? null)],
          entry: said(was === undefined ? 'member.add' : 'member.restore', caller, shown, objects, { member: principal, role: given, scope: standing(given, written).scope, generation: row.generation }),
          answer: { ...standing(given, written), created: true },
        };
      }

      const next = role === null ? { role: was.role as InstanceRole, scope: was.scope } : { role, scope: written };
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
  };
}

function memberRemove(input: Presented & MemberRemove, vault: Deciding): Operation<Parts, AccessAnswers['member.remove']> {
  const shown = presented(input);
  const { principal } = input;
  if (!isMember(principal)) throw new TypeError('a member is user:<email> in lowercase or token:<name>');
  const read = {
    ...callerParts(shown.token, projectsOf(principal)),
    ...serviceParts(principal),
    member: part(principals, eq(principals.id, principal)),
    owners: owners(),
    held: part(grants, eq(grants.principal, principal)),
    accounts: part(identities, eq(identities.principal, principal)),
  };
  const beside = {
    ending: sql`SELECT jsonb_build_object(
      'sessions', count(*) FILTER (WHERE c.kind IN ('browser', 'cli')),
      'tokens', count(*) FILTER (WHERE c.kind NOT IN ('browser', 'cli', 'mcp')),
      'apps', count(*) FILTER (WHERE c.kind = 'mcp' AND c.ancestors IS NULL AND c.challenge IS NULL)) AS row
      FROM credentials c JOIN principals m ON m.id = c.principal AND m.generation = c.generation
      WHERE c.principal = ${principal} AND c.revoked_at IS NULL AND c.expires_at > statement_timestamp()`,
  };
  return {
    read,
    beside,
    denied: deniedTo('member.remove', shown, vault),
    decide(seen: Seen<typeof read>, at: number, unsealed: Unsealed<typeof read>, _checked, rode) {
      const caller = managing(seen, shown, vault, at);
      if ('refused' in caller) return caller;
      if (!runs(caller)) {
        if (!principal.startsWith('token:') || !managesSealed(caller, seen, principal, at)) return { refused: 'no_access' };
        if (Object.values(unsealed).some((count) => count > 0)) return { refused: 'tampered' };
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
        entry: said('member.remove', caller, shown, [
          `principal:${principal}`,
          ...seen.held.map((grant) => (grant.projectId === null ? `environment:${grant.environmentId}` : `project:${grant.projectId}`)),
          ...live.map((account) => `identity:${account.id}`),
        ], { member: principal, generation, revoked }),
        answer: { revoked: revoked.length, ...ending(rode?.ending?.[0]), identities: live.length, runs: runs(caller) },
      };
    },
  };
}

function ending(counted: unknown): { sessions: number; tokens: number; apps: number } {
  const { sessions, tokens, apps } = (counted ?? {}) as Record<string, unknown>;
  if (![sessions, tokens, apps].every((count) => typeof count === 'number' && Number.isSafeInteger(count))) throw new Error('a removal reads what it ends beside its rows, as one row of counts');
  return { sessions: sessions as number, tokens: tokens as number, apps: apps as number };
}

const MOST_PLACES = 1000;

const ENDS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,3})?)?(Z|[+-]\d{2}:\d{2})$/;

type Asked = AccessGrant['changes'][number];

function asked(value: unknown): value is Asked {
  if (typeof value !== 'object' || value === null) return false;
  const { project, environment, role, expiresAt, was } = value as Record<string, unknown>;
  const held = was as Record<string, unknown> | null | undefined;
  return (held == null || (typeof held === 'object' && typeof held.role === 'string' && ROLE_ID.test(held.role) && (held.expiresAt === null || (typeof held.expiresAt === 'string' && Number.isFinite(Date.parse(held.expiresAt))))))
    && typeof project === 'string' && SLUG.test(project) && (environment === null || (typeof environment === 'string' && SLUG.test(environment)))
    && (role === null || (typeof role === 'string' && ROLE_ID.test(role)))
    && (expiresAt === null || (typeof expiresAt === 'string' && ENDS.test(expiresAt) && Number.isFinite(Date.parse(expiresAt)) && aDay(expiresAt)));
}

function aDay(time: string): boolean {
  const [year, month, day] = time.slice(0, 10).split('-').map(Number) as [number, number, number];
  return new Date(Date.UTC(year, month - 1, day)).getUTCDate() === day;
}

function accessGrant(input: Presented & AccessGrant, vault: Deciding): Operation<Parts, AccessAnswers['access.grant']> {
  const shown = presented(input);
  const { principal } = input;
  const admit = input.admit ?? false;
  const changes = Array.isArray(input.changes) ? [...input.changes] : [];
  const path = (change: Asked) => (change.environment === null ? change.project : `${change.project}/${change.environment}`);
  if (!isMember(principal) || changes.length === 0 || changes.length > MOST_PLACES || !changes.every(asked) || new Set(changes.map(path)).size !== changes.length
    || (typeof admit !== 'boolean' && admit !== 'create') || (admit && !principal.startsWith('token:'))) {
    throw new TypeError('a change of grants names a member, and 1 to 1,000 places by slug, each once, with a project role or null and an ISO 8601 end or null; admit, of a service account alone');
  }
  const service = principal.startsWith('token:');
  const ids = changes.map(() => randomUUID());
  const action = changes.every((change) => change.role === null) ? 'access.revoke' : 'access.grant';

  const named = sql`(SELECT p.id FROM projects p WHERE p.slug = ANY(${sql.param([...new Set(changes.map((change) => change.project))])}::text[]))`;
  const onProjects = sql`(SELECT p.id FROM projects p WHERE p.slug = ANY(${sql.param(changes.filter((change) => change.environment === null).map((change) => change.project))}::text[]))`;
  const pairs = changes.filter((change) => change.environment !== null);
  const onEnvironments = sql`(SELECT e.id FROM unnest(${sql.param(pairs.map((change) => change.project))}::text[], ${sql.param(pairs.map((change) => change.environment))}::text[]) AS a(project, environment) JOIN projects p ON p.slug = a.project JOIN environments e ON e.project_id = p.id AND e.slug = a.environment)`;
  const weighed = service ? sql`(${named} UNION ${projectsOf(principal)})` : named;
  const read = {
    ...callerParts(shown.token, weighed),
    ...serviceParts(principal),
    member: part(principals, eq(principals.id, principal)),
    project: part(projects, sql`${projects.slug} = ANY(${sql.param([...new Set(changes.map((change) => change.project))])}::text[])`),
    environment: part(environments, sql`${environments.id} IN ${onEnvironments}`),
    held: part(grants, service
      ? sql`${grants.principal} = ${principal}`
      : sql`${grants.principal} = ${principal} AND (${grants.projectId} IN ${onProjects} OR ${grants.environmentId} IN ${onEnvironments})`),
    beside: part(environments, service ? sql`${environments.projectId} IN ${weighed}` : sql`false`),
    given: part(roles, sql`NOT ${roles.instance} AND ${roles.id} = ANY(${sql.param([...new Set(changes.flatMap((change) => (change.role === null ? [] : [change.role])))])}::text[])`),
    defined: part(roles, service ? sql`NOT ${roles.instance}` : sql`false`),
  };
  const placed = (seen: Seen<typeof read>) =>
    changes.map((change) => {
      const project = seen.project.find((row) => row.slug === change.project);
      const environment = change.environment === null ? null : seen.environment.find((row) => row.projectId === project?.id && row.slug === change.environment);
      return { project, environment };
    });
  const denied = refusedTo(action, shown, vault, {
    objects: (seen: Seen<typeof read>) => [
      ...seen.member.map((row) => `principal:${row.id}`),
      ...placed(seen).flatMap(({ project, environment }) => (environment == null ? (project === undefined ? [] : [`project:${project.id}`]) : [`environment:${environment.id}`])),
    ],
  });
  return {
    read,
    denied: (seen: Seen<typeof read>, at, refusal) => refusal.refused === 'exists' ? null : denied(seen, at, refusal),
    decide(seen: Seen<typeof read>, at: number, unsealed: Unsealed<typeof read>) {
      const caller = managing(seen, shown, vault, at);
      if ('refused' in caller) return caller;
      const places = placed(seen);
      let everywhere = true;
      for (const [i, { project, environment }] of places.entries()) {
        if (project === undefined || environment === undefined || environment?.owner != null) return { refused: 'no_access' };
        if (principal === caller.principal && changes[i]!.role !== null) return { refused: 'no_access' };
        if (!(environment === null ? allows(caller.holds, 'grant.manage', { projectId: project.id }) : caller.may('grant.manage', environment))) everywhere = false;
      }
      if (!everywhere && !(service && onSession(caller))) return { refused: 'no_access' };
      const [member] = seen.member;
      const admitting = admit && (member === undefined || member.status === 'removed');
      const generation = member?.generation ?? 0;

      if (service && (admitting || !everywhere)) {
        const setting = settingOf(seen);
        const runner = runs(caller);
        const holder = withRoles(caller, seen.defined);
        const where = places.map(({ project, environment }): Place => (environment == null ? { projectId: project!.id } : { projectId: project!.id, environmentId: environment.id, environmentSlug: environment.slug }));
        if (admitting && !runner && (!onSession(caller) || (member !== undefined && member.statusChangedBy !== caller.principal) || !setsUpServices(holder, setting, where))) {
          return { refused: 'no_access' };
        }
        if (!everywhere) {
          const account: ServiceAccount | null = admitting ? { grants: [], admittedBy: caller.principal } : serviceOf(seen, principal, at);
          if (account === null || !managesService(holder, setting, caller.principal, account)) return { refused: 'no_access' };
          if (!changes.every(({ role }, i) => role === null || givesService(holder, setting, role, where[i]!))) return { refused: 'no_access' };
        }
      }
      if (service && Object.values(unsealed).some((count) => count > 0)) return { refused: 'tampered' };
      if (!admitting) {
        if (member === undefined) return { refused: 'not_a_member' };
        if (member.status !== 'active') return { refused: 'removed' };
        if (admit === 'create') return { refused: 'exists' };
      }
      for (const [i, { role, expiresAt }] of changes.entries()) {
        if (expiresAt !== null && Date.parse(expiresAt) <= at) return { refused: 'invalid' };
        if (role === null) continue;
        const definition = seen.given.find((row) => !row.instance && row.id === role);
        if (definition === undefined || (places[i]!.environment !== null && definition.permissions.some((permission) => PROJECT_ONLY_PERMISSIONS.includes(permission as Permission)))) return { refused: 'invalid' };
      }

      const now = new Date(at);
      const writes: Write[] = [];
      if (admitting) {
        const row: Fresh<typeof principals> = member === undefined
          ? { id: principal, status: 'active', role: 'member', scope: null, generation: 0, passkeys: null, passkeysResetAt: null, createdAt: now, createdBy: caller.principal, statusChangedAt: now, statusChangedBy: caller.principal, frozenAt: null }
          : { ...withoutMac(member), status: 'active', role: 'member', scope: null, statusChangedAt: now, statusChangedBy: caller.principal };
        writes.push(put(principals, row, member ?? null));
      }
      const lines: Record<string, unknown>[] = [];
      const rows = places.map(({ project, environment }) => seen.held.find((row) => row.principal === principal && (environment == null ? row.projectId === project!.id : row.environmentId === environment.id)));
      const holding = rows.map((row) => (row !== undefined && row.generation === generation && (row.expiresAt === null || row.expiresAt.getTime() > at) ? row : undefined));
      const asShown = ({ was }: Asked, i: number) =>
        was === undefined || (was === null ? holding[i] === undefined : holding[i]?.role === was.role && (holding[i].expiresAt?.getTime() ?? null) === (was.expiresAt === null ? null : Date.parse(was.expiresAt)));
      if (!changes.every(asShown)) return { refused: 'stale' };
      const outcomes = changes.map(({ role, expiresAt }, i): AccessChange => {
        const { project, environment } = places[i] as { project: Row<typeof projects>; environment: Row<typeof environments> | null };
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
        const grant: Fresh<typeof grants> = { id: was?.id ?? ids[i]!, principal, generation, projectId: environment === null ? project.id : null, environmentId: environment?.id ?? null, role, expiresAt: ends, grantedAt: now, grantedBy: caller.principal };
        writes.push(put(grants, grant, was ?? null));
        lines.push({ ...place, role, expiresAt: ends?.toISOString() ?? null, was: current?.role ?? null });
        return current === undefined ? 'created' : 'updated';
      });
      return {
        writes,
        entry: said(action, caller, shown, [`principal:${principal}`, ...places.map(({ project, environment }) => (environment === null ? `project:${project!.id}` : `environment:${environment!.id}`))], {
          member: principal,
          changes: lines,
          ...(admitting ? { admitted: member === undefined ? 'member.add' : 'member.restore', generation } : {}),
        }),
        answer: { changes: outcomes, ...(admit ? { created: admitting } : {}) },
      };
    },
  };
}

function definitionAsked(value: unknown): RoleDefinition | undefined {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return undefined;
  const { name, description, permissions, protected: guarded } = value as Record<string, unknown>;
  if (!text(name) || !text(description) || !Array.isArray(permissions) || !Array.isArray(guarded)) return undefined;
  const definition = { name, description, permissions: [...permissions], protected: [...guarded] } as RoleDefinition;
  return definitionProblem(definition) === null ? normalDefinition(definition) : undefined;
}

const definitionIn = (row: Row<typeof roles>): RoleDefinition => ({ name: row.name, description: row.description, permissions: row.permissions as Permission[], protected: row.protected as Permission[] });

function says(row: Row<typeof roles> | undefined, definition: RoleDefinition | null): boolean {
  if (row === undefined || definition === null) return row === undefined && definition === null;
  const same = (a: readonly string[], b: readonly string[]) => a.length === b.length && a.every((item) => b.includes(item));
  return row.name === definition.name && row.description === definition.description && same(row.permissions, definition.permissions) && same(row.protected, definition.protected);
}

function roleEdit(input: Presented & RoleEdit, vault: Deciding): Operation<Parts, AccessAnswers['policy.change']> {
  const shown = presented(input);
  const { instance, role, revision } = input;
  const definition = input.definition === null ? null : definitionAsked(input.definition);
  const fixed = (instance ? (FIXED_ROLES.instanceRoles as readonly string[]) : FIXED_ROLES.roles).includes(role);
  if (
    typeof instance !== 'boolean' || typeof role !== 'string' || !ROLE_ID.test(role) || (instance && !isInstanceRole(role)) || fixed || definition === undefined
    || (revision !== undefined && (typeof revision !== 'string' || !ROLE_REVISION.test(revision)))
  ) {
    throw new TypeError("a role's change names a project role or an Admin's or Auditor's, by id, never Owner's or the instance's Member's, with a definition as definitionProblem holds one or null, and the role's revision as its preview weighed it, or none");
  }
  const shipped = instance ? INSTANCE_ROLES[role as InstanceRole] : isBuiltinRole(role) ? ROLES[role] : null;
  const next = definition ?? (shipped === null ? null : normalDefinition(shipped));
  const wide = next !== null && next.permissions.some((permission) => PROJECT_ONLY_PERMISSIONS.includes(permission));
  const first = (onEnvironment: boolean) => sql`${grants.id} = (SELECT g.id FROM grants g WHERE g.role = ${role}${onEnvironment ? sql` AND g.environment_id IS NOT NULL` : sql``} ORDER BY g.id LIMIT 1)`;
  const read = {
    ...callerParts(shown.token, NOWHERE),
    edited: part(roles, and(eq(roles.instance, instance), eq(roles.id, role))),
    naming: part(grants, !instance && (next === null || shipped === null) ? first(false) : sql`false`),
    onEnvironment: part(grants, !instance && wide ? first(true) : sql`false`),
  };
  const object = `${instance ? 'instance-role' : 'role'}:${role}`;
  return {
    read,
    denied: refusedTo('policy.change', shown, vault, { objects: () => [object] }),
    decide(seen: Seen<typeof read>, at: number, unsealed: Unsealed<typeof read>) {
      const caller = managing(seen, shown, vault, at);
      if ('refused' in caller) return caller;
      if (!runs(caller) || !ownsAllAsking(caller)) return { refused: 'no_access' };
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
      if (says(row, next)) return { writes: [], entry: said('policy.change', caller, shown, [object], { ...detail, unchanged: true }), answer: { role: next } };
      return {
        writes: [next === null ? drop(roles, row!) : put(roles, { instance, id: role, ...next, permissions: [...next.permissions], protected: [...next.protected] }, row ?? null)],
        entry: said('policy.change', caller, shown, [object], detail),
        answer: { role: next },
      };
    },
  };
}

function settingIn(row: Row<typeof policy>): Scope | null {
  try {
    const setting: unknown = JSON.parse(row.serviceAccounts);
    return isScope(setting) ? normalScope(setting) : null;
  } catch {
    return null;
  }
}

function settingsEdit(input: Presented & SettingsEdit, vault: Deciding): Operation<Parts, AccessAnswers['settings.change']> {
  const shown = presented(input);
  const asked = scopeAsked(input.serviceAccounts);
  if (asked === undefined) throw new TypeError('who sets up service accounts is a scope: projects and environments, each all, or only or except 1,000 slugs at most');
  const read = {
    ...callerParts(shown.token, NOWHERE),
    instance: part(policy, eq(policy.onlyRow, true)),
    scoped: projectsIn(asked),
  };
  return {
    read,
    denied: refusedTo('settings.change', shown, vault, { objects: (seen: Seen<typeof read>) => seen.scoped.map((project) => `project:${project.id}`) }),
    decide(seen: Seen<typeof read>, at: number) {
      const caller = managing(seen, shown, vault, at);
      if ('refused' in caller) return caller;
      if (!runs(caller)) return { refused: 'no_access' };
      const [row] = seen.instance;
      if (row === undefined) return { refused: 'tampered' };
      const setting = scopeById(asked, seen.scoped);
      if (setting === undefined) return { refused: 'no_access' };
      const before = settingIn(row);
      const objects = seen.scoped.map((project) => `project:${project.id}`);
      const detail = { serviceAccounts: setting, was: before };
      if (JSON.stringify(before) === JSON.stringify(setting)) return { writes: [], entry: said('settings.change', caller, shown, objects, { ...detail, unchanged: true }), answer: { serviceAccounts: setting } };
      return {
        writes: [amended(policy, row, { serviceAccounts: JSON.stringify(setting), changedAt: new Date(at), changedBy: caller.principal })],
        entry: said('settings.change', caller, shown, objects, detail),
        answer: { serviceAccounts: setting },
      };
    },
  };
}

function withRoles(caller: Asking, defined: readonly Row<typeof roles>[]): Holdings {
  const own = caller.holds;
  return { ...own, policy: { ...own.policy, roles: { ...definitionsOf(defined), ...own.policy.roles } } };
}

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
