import {
  allows,
  definitionProblem,
  FIXED_ROLES,
  INSTANCE_ROLES,
  isBuiltinRole,
  isInstanceRole,
  normalDefinition,
  ownsInstance,
  PERMISSIONS,
  PROJECT_ONLY_PERMISSIONS,
  ROLE_ID,
  ROLES,
  runsInstance,
  type Holdings,
  type InstanceRole,
  type Permission,
  type Place,
  type Policy,
  type RoleDefinition,
} from '@coffre/core/access';
import { ROLE_REVISION, roleRevision, type Called } from '@coffre/core/vault';
import { z } from 'zod';

import { members } from '../../db/queries/members.ts';
import { places } from '../../db/queries/places.ts';
import { roleRows, rolesWeighed, type RoleRow } from '../../db/queries/policy.ts';
import { changed } from '../change.ts';
import type { ApiContext } from '../context.ts';
import { ApiError, badRequest, notFound, refusal } from '../errors.ts';
import { route } from '../route.ts';
import { roleOf, standingOf, typeOf } from './members.ts';

export type RoleView = RoleDefinition & {
  id: string;
  builtin: boolean;
  edited: boolean;
  fixed: boolean;
  default: RoleDefinition | null;
  assignableToEnvironment: boolean;
  grants: number;
};

export type ChangedRole = Omit<RoleView, 'grants'> & { grants: number | null };

export type RolesView = { roles: RoleView[]; instanceRoles: RoleView[]; editable: boolean };

export type ImpactLine = {
  change: 'widens' | 'narrows';
  permission: Permission;
  protected: boolean;
  people: number;
  services: number;
  environments: number;
  projects: number;
  examples: string[];
};

export type RoleImpact = { impact: ImpactLine[]; sentence: string; revision: string };

type Kind = 'role' | 'instance-role';

const roleDefinition = z.object({
  name: z.string().max(40),
  description: z.string().max(200),
  permissions: z.array(z.enum(PERMISSIONS)).max(PERMISSIONS.length),
  protected: z.array(z.enum(PERMISSIONS)).max(PERMISSIONS.length),
}).strict();

const roleChange = z.object({ dryRun: z.enum(['1', 'true']).optional(), revision: z.string().regex(ROLE_REVISION, 'a revision is what a preview of the change answered').optional() }).strict();

const editsRoles = ({ principal, holds }: Called) => typeOf(principal) === 'user' && runsInstance(holds) && ownsInstance(holds);

function shippedAs(kind: Kind, id: string): RoleDefinition | null {
  if (kind === 'instance-role') return isInstanceRole(id) ? INSTANCE_ROLES[id] : null;
  return isBuiltinRole(id) ? ROLES[id] : null;
}

const fixedRole = (kind: Kind, id: string) => (kind === 'role' ? FIXED_ROLES.roles : (FIXED_ROLES.instanceRoles as readonly string[])).includes(id);
const definitionIn = (row: RoleRow): RoleDefinition => ({ name: row.name, description: row.description, permissions: row.permissions as Permission[], protected: row.protected as Permission[] });

function view<Grants extends number | null>(kind: Kind, id: string, definition: RoleDefinition, grants: Grants): Omit<RoleView, 'grants'> & { grants: Grants } {
  const shipped = shippedAs(kind, id);
  const current = normalDefinition(definition);
  return {
    id,
    ...current,
    builtin: shipped !== null,
    edited: shipped !== null && JSON.stringify(normalDefinition(shipped)) !== JSON.stringify(current),
    fixed: fixedRole(kind, id),
    default: shipped === null ? null : normalDefinition(shipped),
    assignableToEnvironment: kind === 'role' && !current.permissions.some((permission) => PROJECT_ONLY_PERMISSIONS.includes(permission)),
    grants,
  };
}

function listed(kind: Kind, rows: readonly RoleRow[], counts: Record<string, number>): RoleView[] {
  const shipped = Object.keys(kind === 'role' ? ROLES : INSTANCE_ROLES);
  const rank = (id: string) => (shipped.includes(id) ? shipped.indexOf(id) : shipped.length);
  return rows
    .filter((row) => row.instance === (kind === 'instance-role'))
    .sort((a, b) => rank(a.id) - rank(b.id) || (a.id < b.id ? -1 : 1))
    .map((row) => view(kind, row.id, definitionIn(row), counts[row.id] ?? 0));
}

function asked(kind: Kind, id: string, definition: RoleDefinition | null): RoleDefinition | null {
  if (kind === 'instance-role' && !isInstanceRole(id)) throw notFound(`no instance role ${id}: an Owner makes project roles`);
  if (kind === 'role' && !ROLE_ID.test(id)) throw badRequest('a role is named by lowercase letters, digits and dashes, 2 to 32, starting with a letter');
  if (fixedRole(kind, id)) throw badRequest(`${id} is not edited: it holds ${id === 'member' ? 'nothing' : 'everything'}, always`);
  if (definition === null) return null;
  const problem = definitionProblem(definition);
  if (problem !== null) throw badRequest(problem);
  return normalDefinition(definition);
}

async function changeRole(ctx: ApiContext, kind: Kind, id: string, definition: RoleDefinition | null, query: z.infer<typeof roleChange>): Promise<RoleImpact | { role: ChangedRole | null }> {
  const next = asked(kind, id, definition);
  if (query.dryRun !== undefined) return weigh(ctx, kind, id, next);
  const instance = kind === 'instance-role';
  let answer;
  try {
    answer = await changed(ctx, { op: 'policy.change', instance, role: id, definition: next, ...(query.revision === undefined ? {} : { revision: query.revision }) }, id);
  } catch (error) {
    if (next === null && shippedAs(kind, id) === null && error instanceof ApiError && error.reason === 'invalid') throw notFound(`no role ${id}`);
    throw error;
  }
  return { role: answer.role === null ? null : view(kind, id, answer.role, null) };
}

const EXAMPLES = 3;

export const WEIGHED_MOST = 1000;

const tooMany = (what: string) =>
  new ApiError('conflict', `too much to weigh: more than ${WEIGHED_MOST.toLocaleString('en-US')} ${what}. Make the change without weighing it first`, 'too_many_to_weigh');

async function weigh(ctx: ApiContext, kind: Kind, id: string, next: RoleDefinition | null): Promise<RoleImpact> {
  const who = await ctx.caller();
  if (!editsRoles(who)) throw refusal('no_access', id);
  const instance = kind === 'instance-role';
  const { roles, granted } = await rolesWeighed(ctx.db, { instance, id }, WEIGHED_MOST);
  if (roles.length > WEIGHED_MOST) throw tooMany('roles');
  const row = roles.find((candidate) => candidate.instance === instance && candidate.id === id);
  const shipped = shippedAs(kind, id);
  if (next === null && shipped === null && row === undefined) throw notFound(`no role ${id}`);
  if (granted > 0 && shipped === null && (next === null || row === undefined)) {
    const count = granted > WEIGHED_MOST ? `more than ${WEIGHED_MOST.toLocaleString('en-US')} grants name` : granted === 1 ? '1 grant names' : `${granted.toLocaleString('en-US')} grants name`;
    throw new ApiError('conflict', `${count} ${id}: revoke ${granted === 1 ? 'it' : 'them'} first`, 'role_granted');
  }
  const [held, known] = await Promise.all([
    members(ctx.db, { within: null, listed: 'all', removed: false, scopes: false, reaching: { instance, role: id }, most: WEIGHED_MOST, now: new Date() }),
    places(ctx.db, null, { ...(instance ? {} : { granting: id }), most: WEIGHED_MOST }),
  ]);
  if (held.length > WEIGHED_MOST) throw tooMany('members it reaches');
  if (held.some((member) => member.grants.length > WEIGHED_MOST)) throw tooMany('grants of one member it reaches');
  if (known.reduce((sum, project) => sum + Math.max(project.environments.length, 1), 0) > WEIGHED_MOST) throw tooMany('environments where it reaches');
  const before = policyOf(roles, known);
  const after = changedPolicy(before, kind, id, next ?? (shipped === null ? null : normalDefinition(shipped)));
  return { ...impactOf(kind, id, before, after, held, known), revision: roleRevision(row === undefined ? null : definitionIn(row)) };
}

function policyOf(roles: readonly RoleRow[], known: Awaited<ReturnType<typeof places>>): Policy {
  const table = (instance: boolean) => Object.fromEntries(roles.filter((row) => row.instance === instance).map((row) => [row.id, definitionIn(row)]));
  const guarded = known.map((project) => ({ projectId: project.id, environments: project.environments.filter((environment) => environment.protected && environment.owner === null) }));
  return {
    roles: table(false),
    instanceRoles: table(true) as Policy['instanceRoles'],
    protected: guarded.flatMap(({ environments }) => environments.map((environment) => environment.id)),
    protectedIn: Object.fromEntries(guarded.filter(({ environments }) => environments.length > 0).map(({ projectId, environments }) => [projectId, environments.map((environment) => ({ environmentId: environment.id, slug: environment.slug }))])),
  };
}

function changedPolicy(policy: Policy, kind: Kind, id: string, definition: RoleDefinition | null): Policy {
  const key = kind === 'role' ? 'roles' : 'instanceRoles';
  const table: Record<string, RoleDefinition> = { ...policy[key] };
  if (definition === null) delete table[id];
  else table[id] = definition;
  return { ...policy, [key]: table };
}

function impactOf(kind: Kind, id: string, before: Policy, after: Policy, held: Awaited<ReturnType<typeof members>>, known: Awaited<ReturnType<typeof places>>): Omit<RoleImpact, 'revision'> {
  type Lines = { line: Pick<ImpactLine, 'change' | 'permission' | 'protected'>; people: Set<string>; services: Set<string>; places: Set<string>; projects: Set<string>; examples: string[] };
  const lines = new Map<string, Lines>();
  const note = (change: ImpactLine['change'], permission: Permission, guarded: boolean, member: { principal: string; service: boolean }, path: string, project: string) => {
    const key = `${change} ${permission} ${guarded}`;
    const entry = lines.get(key) ?? { line: { change, permission, protected: guarded }, people: new Set(), services: new Set(), places: new Set(), projects: new Set(), examples: [] };
    lines.set(key, entry);
    (member.service ? entry.services : entry.people).add(member.principal);
    entry.places.add(path);
    entry.projects.add(project);
    if (entry.examples.length < EXAMPLES) entry.examples.push(`${member.principal.replace(/^(user|token):/, '')} on ${path}`);
  };
  for (const row of held) {
    const member = { principal: row.id, service: typeOf(row.id) === 'service' };
    const role = roleOf(row);
    const grants = row.grants.map((grant) => ({ projectId: grant.project.id, environmentId: grant.environment?.id ?? null, role: grant.role }));
    const reached = kind === 'instance-role'
      ? (role === id ? known : [])
      : known.filter((project) => grants.some((grant) => grant.role === id && grant.projectId === project.id));
    if (reached.length === 0) continue;
    const holds: Holdings = { role, scope: standingOf(row), grants, credentialScope: null, service: member.service };
    const was = { ...holds, policy: before };
    const will = { ...holds, policy: after };
    const compare = (permissions: readonly Permission[], place: Place, path: string, project: string, guarded: boolean) => {
      for (const permission of permissions) {
        const [then, now] = [allows(was, permission, place), allows(will, permission, place)];
        if (then !== now) note(now ? 'widens' : 'narrows', permission, guarded, member, path, project);
      }
    };
    for (const project of reached) {
      compare(PROJECT_ONLY_PERMISSIONS, { projectId: project.id }, project.slug, project.slug, false);
      for (const environment of project.environments) {
        if (environment.owner !== null) continue;
        const place = { projectId: project.id, environmentId: environment.id, environmentSlug: environment.slug };
        compare(PERMISSIONS.filter((permission) => !PROJECT_ONLY_PERMISSIONS.includes(permission)), place, `${project.slug}/${environment.slug}`, project.slug, environment.protected);
      }
    }
  }
  const order = (line: ImpactLine) => [line.change === 'widens' ? 0 : 1, PERMISSIONS.indexOf(line.permission), Number(line.protected)] as const;
  const weighed = [...lines.values()]
    .map(({ line, people, services, places: where, projects, examples }) => {
      const wide = PROJECT_ONLY_PERMISSIONS.includes(line.permission);
      const impact: ImpactLine = { ...line, people: people.size, services: services.size, environments: wide ? 0 : where.size, projects: projects.size, examples };
      return { impact, only: where.size === 1 ? [...where][0]! : null };
    })
    .sort((a, b) => {
      const [x, y] = [order(a.impact), order(b.impact)];
      return x[0] - y[0] || x[1] - y[1] || x[2] - y[2];
    });
  return { impact: weighed.map(({ impact }) => impact), sentence: sentenceOf(weighed) };
}

function whoInWords({ people, services }: Pick<ImpactLine, 'people' | 'services'>): string {
  const named = [people > 0 ? `${people} ${people === 1 ? 'person' : 'people'}` : null, services > 0 ? `${services} service account${services === 1 ? '' : 's'}` : null];
  return named.filter((part) => part !== null).join(' and ');
}

function sentenceOf(weighed: readonly { impact: ImpactLine; only: string | null }[]): string {
  if (weighed.length === 0) return 'Changes what nobody holds';
  const sentence = weighed.map(({ impact: line, only }) => {
    const wide = PROJECT_ONLY_PERMISSIONS.includes(line.permission);
    const count = wide ? line.projects : line.environments;
    const where = only !== null ? `${only}${line.protected ? ', protected' : ''}` : `${count} ${line.protected ? 'protected ' : ''}${wide ? 'projects' : 'environments'}`;
    return `${line.change} ${line.permission} for ${whoInWords(line)} on ${where}`;
  }).join('; ');
  return sentence.charAt(0).toUpperCase() + sentence.slice(1);
}

export const roleRoutes = {
  ...route('GET /roles', {
    run: async (ctx): Promise<RolesView> => {
      const who = await ctx.caller();
      const { roles, granted, people } = await roleRows(ctx.db);
      return { roles: listed('role', roles, granted), instanceRoles: listed('instance-role', roles, people), editable: editsRoles(who) };
    },
  }),
  ...route('PUT /roles/:role', {
    input: roleDefinition,
    query: roleChange,
    run: (ctx, { params, input, query }) => changeRole(ctx, 'role', params.role, input, query),
  }),
  ...route('DELETE /roles/:role', {
    query: roleChange,
    run: (ctx, { params, query }) => changeRole(ctx, 'role', params.role, null, query),
  }),
  ...route('PUT /instance-roles/:role', {
    input: roleDefinition,
    query: roleChange,
    run: (ctx, { params, input, query }) => changeRole(ctx, 'instance-role', params.role, input, query),
  }),
  ...route('DELETE /instance-roles/:role', {
    query: roleChange,
    run: (ctx, { params, query }) => changeRole(ctx, 'instance-role', params.role, null, query),
  }),
};
