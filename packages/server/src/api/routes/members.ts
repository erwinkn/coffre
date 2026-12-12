import type { Queryable } from '@coffre/db';
import { administers, EVERYWHERE, inScope, isScope, normalScope, runsInstance, type Filter, type InstanceRole, type Permission, type Policy, type Role, type RoleDefinition, type Scope } from '@coffre/core/access';
import type { McpScope } from '@coffre/core/mcp';
import { decodeJson, instanceRole, roleId, scopeInput, slug } from '@coffre/core/schemas';
import type { AccessChange, Called } from '@coffre/core/vault';
import { z } from 'zod';

import { members, projectNamed, projectSlugs, reportOf, type Definition, type GrantRow, type MemberRow, type ReportRow } from '../../db/queries/members.ts';
import type { PlaceRow } from '../../db/queries/places.ts';
import { can, canAnywhere, permissionsAt, placeOf, projectsReached, type Place } from '../caller.ts';
import { changed } from '../change.ts';
import type { ApiContext } from '../context.ts';
import { ApiError, badRequest, refusal } from '../errors.ts';
import { formatPath, parsePath, type Path } from '../paths.ts';
import { route } from '../route.ts';
import { referenceView, type ReferenceView } from './keys.ts';
import { manages, managesAny } from './bindings.ts';
import { tokenScope, tokenView, type TokenView } from './tokens.ts';

const PRINCIPAL = /^(user|token):[^\s:]\S*$/;

export function memberOf(raw: string): string {
  const member = raw.startsWith('user:') ? raw.toLowerCase() : raw;
  if (member.length > 256 || !PRINCIPAL.test(member) || member.includes('\0') || !wellFormed(member)) throw badRequest('name a member as user:<email> or token:<name>');
  return member;
}

export function wellFormed(text: string): boolean {
  try {
    encodeURIComponent(text);
    return true;
  } catch {
    return false;
  }
}

export const typeOf = (member: string): 'user' | 'service' => (member.startsWith('user:') ? 'user' : 'service');
const idOf = (member: string) => member.slice(member.indexOf(':') + 1);

const compare = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

export type MemberGrant = {
  id: string;
  project: string;
  environment: string | null;
  role: Role;
  roleName: string;
  permissions: Permission[];
  expiresAt: string | null;
};

export type Member = {
  passkeyCount?: number;
  member: string;
  principalType: 'user' | 'service';
  principalId: string;
  instanceRole: InstanceRole;
  scope: Scope | null;
  reachesByRole: boolean;
  managed: boolean;
  tampered: boolean;
  declared: boolean;
  grants: MemberGrant[];
};

export type RemovedMember = {
  principalType: 'user' | 'service';
  principalId: string;
  toRotate: number;
};

export type MemberStatus = 'active' | 'removed' | 'tampered';

export type MemberAccess = {
  member: string;
  principalType: 'user' | 'service';
  principalId: string;
  status: MemberStatus;
  instanceRole: InstanceRole;
  scope: Scope | null;
  pathVisible?: boolean;
  managed: boolean;
  grants: MemberGrant[];
};

export type ExposedSecret = {
  project: string;
  environment: string;
  key: string;
  version: number;
  how: 'read' | 'wrote';
  at: string;
};

export type IssuedServiceToken = {
  id: string;
  service: string;
  label: string | null;
  hint: string;
  expiresAt: string;
  lastUsedAt: string | null;
  scope: Record<string, string> | null;
};

export type MadeReference = Omit<ReferenceView, 'createdBy' | 'createdAt'> & { createdBy: string; createdAt: string };

export type ConnectedApp = {
  id: string;
  name: string;
  host: string | null;
  registration: 'cimd' | 'dcr';
  scopes: McpScope[];
  createdAt: string;
  lastUsedAt: string | null;
  lastUsedIp: string | null;
  expiresAt: string;
};

export type WaysIn = { grants: number; sessions: number; tokens: number; identities: number; apps: number };

export type OffboardingReport = {
  passkeyCount?: number;
  principalType: 'user' | 'service';
  principalId: string;
  status: MemberStatus;
  instanceRole: InstanceRole;
  scope: Scope;
  declared: boolean;
  removedAt: string | null;
  removedBy: string | null;
  live: WaysIn;
  exposed: ExposedSecret[];
  rotated: number;
  issuedTokens: IssuedServiceToken[] | null;
  apps: ConnectedApp[] | null;
  personalTokens: TokenView[] | null;
  references: MadeReference[] | null;
  totals: { issuedTokens: number | null; personalTokens: number | null; references: number | null };
  personal: { project: string; of: string; slug: string }[];
};

export type MemberStanding = {
  member: string;
  instanceRole: InstanceRole;
  scope: Scope;
  created: boolean;
  changes?: Record<string, AccessChange>;
};

export type MemberRemoval = {
  revoked: WaysIn;
  report: OffboardingReport | null;
};

type Standing = Pick<MemberRow, 'id' | 'status' | 'role' | 'scope'>;

function scopeOf(row: Standing): Scope {
  if (row.scope === null) return EVERYWHERE;
  const decoded = decodeJson(row.scope);
  if (decoded.ok && isScope(decoded.value)) return decoded.value;
  return { projects: { only: [] }, environments: { only: [] } };
}

export const roleOf = (row: Standing): InstanceRole => (row.status === 'active' && typeOf(row.id) === 'user' ? (row.role as InstanceRole) : 'member');

export const standingOf = (row: Standing): Scope => (roleOf(row) === 'member' ? EVERYWHERE : scopeOf(row));

export function scopeView(scope: Scope, slugs: Record<string, string>): Scope {
  const named = (ids: string[]) => ids.flatMap((id) => (Object.hasOwn(slugs, id) ? [slugs[id]!] : [])).sort();
  const projects: Filter = scope.projects === 'all' ? 'all' : 'only' in scope.projects ? { only: named(scope.projects.only) } : { except: named(scope.projects.except) };
  return { projects, environments: scope.environments };
}

const placeOfGrant = (grant: GrantRow): Place => placeOf(grant.project, grant.environment);

const definitionOf = (row: Definition): RoleDefinition => ({ name: row.name, description: '', permissions: row.permissions as Permission[], protected: row.protected as Permission[] });

export async function readersAt(db: Queryable, who: Called, places: readonly Place[], now: Date): Promise<string[][]> {
  if (places.length === 0) return [];
  const rows = await members(db, { within: [...new Set(places.map((place) => place.projectId))], listed: 'held', roles: true, removed: false, scopes: false, now });
  const holders = rows.map((row) => ({
    principal: row.id,
    holds: {
      role: roleOf(row),
      scope: standingOf(row),
      grants: row.grants.map((grant) => ({ projectId: grant.project.id, environmentId: grant.environment?.id ?? null, role: grant.role as Role })),
      policy: {
        ...who.holds.policy,
        roles: Object.fromEntries(row.grants.flatMap((grant) => (grant.definition === null ? [] : [[grant.role, definitionOf(grant.definition)]]))),
        instanceRoles: Object.fromEntries(row.roleDefinition === null ? [] : [[row.role, definitionOf(row.roleDefinition)]]) as Policy['instanceRoles'],
      },
      service: typeOf(row.id) === 'service',
    },
  }));
  return places.map((place) => holders.filter((holder) => can(holder, 'secret.read', place)).map((holder) => holder.principal));
}

function byPlace(a: GrantRow, b: GrantRow): number {
  if (a.project.slug !== b.project.slug) return a.project.slug < b.project.slug ? -1 : 1;
  const [x, y] = [a.environment?.slug ?? null, b.environment?.slug ?? null];
  if (x === y) return 0;
  if (x === null) return 1;
  if (y === null) return -1;
  return x < y ? -1 : 1;
}

function grantView(member: string, grant: GrantRow): MemberGrant {
  const environment = grant.environment?.slug ?? null;
  return {
    id: `${member}/${grant.project.slug}${environment === null ? '' : `/${environment}`}`,
    project: grant.project.slug,
    environment,
    role: grant.role,
    roleName: grant.definition?.name ?? grant.role,
    permissions: (grant.definition?.permissions ?? []) as Permission[],
    expiresAt: grant.expiresAt,
  };
}

const administrator = ({ holds }: Called) => holds.credentialScope == null && administers(holds.role);

const managing = (who: Called, row: MemberRow): boolean =>
  typeOf(row.id) === 'service' && row.status === 'active'
  && (runsInstance(who.holds) || (row.account !== null && manages(who, { status: row.status, admittedBy: row.statusChangedBy, setting: row.setting, grants: row.account })));

function reachesAny(who: Called, project: PlaceRow): boolean {
  return [placeOf(project, null), ...project.environments.map((environment) => placeOf(project, environment))].some((place) => permissionsAt(who, place).length > 0);
}

function placesIn(project: PlaceRow, environment: string | undefined): Place[] {
  return [
    ...(environment === undefined ? [placeOf(project, null)] : []),
    ...project.environments.filter((candidate) => environment === undefined || candidate.slug === environment).map((candidate) => placeOf(project, candidate)),
  ];
}

function parseUntil(until: string, now: number): string {
  const time = /^\d{4}-\d{2}-\d{2}$/.test(until) ? Date.parse(`${until}T23:59:59.999Z`) : Date.parse(until);
  if (!Number.isFinite(time) || time >= Date.UTC(10000, 0, 1)) throw badRequest(`"${until}" is not a date`);
  if (time <= now) throw badRequest(`"${until}" is in the past`);
  return new Date(time).toISOString();
}

const held = z.object({ role: roleId, until: z.string().max(40).nullable() }).strict().nullable();

const accessPatch = z.record(z.string().max(200), z.union([roleId, z.object({ role: roleId, until: z.string().max(40).nullable(), was: held.optional() }).strict(), z.null()]));

const MOST_PLACES = 1000;

type Wanted = { path: string; project: string; environment: string | null; role: string | null; expiresAt: string | null; was?: { role: string; expiresAt: string | null } | null };

const INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?(Z|[+-]\d{2}:\d{2})$/;

function heldUntil(until: string): string {
  const time = INSTANT.test(until) ? Date.parse(until) : Number.NaN;
  if (!Number.isFinite(time) || time >= Date.UTC(10000, 0, 1)) throw badRequest(`"${until}" is not an instant as a member's access lists an end, such as 2030-12-31T23:59:59.999Z`);
  return new Date(time).toISOString();
}

async function granted(ctx: ApiContext, principal: string, wanted: Wanted[], admit: boolean | 'create') {
  try {
    return await changed(ctx, { op: 'access.grant', principal, changes: wanted.map(({ path: _, ...change }) => change), ...(admit ? { admit } : {}) }, principal);
  } catch (error) {
    if (error instanceof ApiError && error.reason === 'exists') throw new ApiError('conflict', `${principal}: this service account is already active`, 'exists');
    if (error instanceof ApiError && error.reason === 'stale') throw new ApiError('conflict', `${principal}: a grant asked over what it replaces (\`was\`) is not the one held there now. Nothing was changed`, 'stale');
    throw error;
  }
}

export function grantsAsked(input: z.output<typeof accessPatch>): Wanted[] {
  const now = Date.now();
  const wanted = Object.entries(input).map(([raw, value]) => {
    const path = parsePath(raw, [1, 2]);
    if (!slug.safeParse(path.project).success || (path.environment !== undefined && !slug.safeParse(path.environment).success)) {
      throw badRequest(`${raw}: a grant names a project, or one of its environments, by slug`);
    }
    const role = value === null ? null : typeof value === 'string' ? value : value.role;
    const until = value !== null && typeof value === 'object' ? value.until : null;
    const asked: Wanted = { path: formatPath(path), project: path.project, environment: path.environment ?? null, role, expiresAt: until === null ? null : parseUntil(until, now) };
    if (value !== null && typeof value === 'object' && value.was !== undefined) {
      asked.was = value.was === null ? null : { role: value.was.role, expiresAt: value.was.until === null ? null : heldUntil(value.was.until) };
    }
    return asked;
  });
  if (new Set(wanted.map((want) => want.path)).size !== wanted.length) throw badRequest('name each place once');
  if (wanted.length > MOST_PLACES) throw badRequest(`a change of grants names at most ${MOST_PLACES} places`);
  return wanted;
}

const byPath = (wanted: readonly Wanted[], changes: readonly AccessChange[]) => Object.fromEntries(wanted.map((want, i) => [want.path, changes[i]!])) as Record<string, AccessChange>;

export const memberRoutes = {
  ...route('GET /members', {
    input: z.object({ path: z.string().max(200).refine((path) => !path.includes('\0') && wellFormed(path), 'a path is well-formed text, with no NUL').optional() }),
    run: async (ctx, { input }): Promise<{ members: Member[]; removed: RemovedMember[] }> => {
      const who = await ctx.caller();
      const path: Path | undefined = input.path === undefined ? undefined : parsePath(input.path, [1, 2]);
      if (!administrator(who) && !canAnywhere(who, 'grant.manage') && !managesAny(who)) throw refusal('no_access');
      const runs = runsInstance(who.holds);
      const reached = projectsReached(who);
      const target = path === undefined ? undefined : await projectNamed(ctx.db, path.project);
      if (target === null || (target !== undefined && !runs && !reachesAny(who, target))) throw refusal('no_access', input.path);
      const everyone = path === undefined && administrator(who);
      const asked = target === undefined ? [] : placesIn(target, path?.environment);
      const managesPath = target !== undefined && (runs || asked.some((place) => can(who, 'grant.manage', place)));
      const rows = await members(ctx.db, {
        within: runs ? null : reached,
        ...(target === undefined ? {} : { project: target.id }),
        listed: everyone ? 'all' : 'held',
        roles: managesPath,
        removed: everyone && runs,
        scopes: runs,
        ...(runs ? {} : { accounts: { actor: who.principal } }),
        now: new Date(),
      });
      const inPath = (grant: GrantRow) => path?.environment === undefined || grant.environment?.slug === path.environment;
      const listed: Member[] = [];
      for (const row of rows) {
        if (row.status === 'removed') continue;
        const managed = managing(who, row);
        const visible = row.grants.filter((grant) => (runs || managed || can(who, 'grant.manage', placeOfGrant(grant))) && inPath(grant)).sort(byPlace);
        const scope = standingOf(row);
        const reachesByRole = managesPath && row.roleHolds && roleOf(row) !== 'member' && asked.some((place) => inScope(scope, place));
        if (!everyone && visible.length === 0 && !reachesByRole && !(managed && path === undefined)) continue;
        listed.push({
          ...(typeOf(row.id) === 'user' ? { passkeyCount: row.passkeyCount } : {}),
          member: row.id,
          principalType: typeOf(row.id),
          principalId: idOf(row.id),
          instanceRole: roleOf(row),
          scope: runs ? scopeView(scope, row.scopeSlugs) : null,
          reachesByRole,
          managed,
          tampered: false,
          declared: false,
          grants: visible.map((grant) => grantView(row.id, grant)),
        });
      }
      listed.sort((a, b) => a.principalType.localeCompare(b.principalType) || a.principalId.localeCompare(b.principalId));
      const removed = rows.filter((row) => row.status === 'removed').map((row): RemovedMember => ({ principalType: typeOf(row.id), principalId: idOf(row.id), toRotate: row.toRotate ?? 0 }));
      return { members: listed, removed };
    },
  }),

  ...route('GET /members/:member', {
    run: async (ctx, { params }): Promise<OffboardingReport> => {
      const principal = memberOf(params.member);
      const who = await ctx.caller();
      if (!runsInstance(who.holds)) throw refusal('no_access');
      const row = await reportOf(ctx.db, principal, new Date());
      if (row === null) throw new ApiError('not_found', 'no such member');
      return reportView(principal, row);
    },
  }),

  ...route('GET /members/:member/access', {
    input: z.object({ path: z.string().max(200).optional() }).optional(),
    run: async (ctx, { params, input }): Promise<MemberAccess> => {
      const path = input?.path === undefined ? undefined : parsePath(input.path, [1, 2]);
      if (path && (!slug.safeParse(path.project).success || (path.environment !== undefined && !slug.safeParse(path.environment).success))) throw badRequest('a grant path names a project or environment by slug');
      const principal = memberOf(params.member);
      const who = await ctx.caller();
      const service = typeOf(principal) === 'service';
      const lists = administrator(who) || canAnywhere(who, 'grant.manage');
      if (!lists && !(service && managesAny(who))) throw refusal('no_access');
      const runs = runsInstance(who.holds);
      const [row] = await members(ctx.db, { path, member: principal, within: runs ? null : projectsReached(who), listed: 'all', removed: true, scopes: runs, ...(service && !runs ? { accounts: { actor: who.principal } } : {}), now: new Date() });
      const managed = row !== undefined && managing(who, row);
      if (!lists && !managed) throw refusal('no_access');
      if (row === undefined) throw new ApiError('not_found', 'no such member');
      const visible = (place: Place) => runs || managed || can(who, 'grant.manage', place);
      return {
        member: principal,
        principalType: typeOf(principal),
        principalId: idOf(principal),
        status: row.status,
        instanceRole: roleOf(row),
        scope: runs ? scopeView(standingOf(row), row.scopeSlugs) : null,
        managed,
        ...(path === undefined ? {} : { pathVisible: row.queriedPlace === null ? runs || managed : visible(row.queriedPlace) }),
        grants: row.grants.filter((grant) => visible(placeOfGrant(grant))).sort(byPlace).map((grant) => grantView(principal, grant)),
      };
    },
  }),

  ...route('PUT /members/:member', {
    input: z.object({ role: instanceRole.optional(), scope: scopeInput.optional(), createOnly: z.literal(true).optional(), access: accessPatch.refine((access) => Object.keys(access).length > 0, 'name a place to grant').optional() }).strict(),
    run: async (ctx, { params, input }): Promise<MemberStanding> => {
      const principal = memberOf(params.member);
      const service = typeOf(principal) === 'service';
      if (input.access !== undefined) {
        if (!service || input.role !== undefined || input.scope !== undefined) throw badRequest('access comes with a service account, and no role: a person is given grants once a member');
        const wanted = grantsAsked(input.access);
        const { changes, created } = await granted(ctx, principal, wanted, input.createOnly ? 'create' : true);
        return { member: principal, instanceRole: 'member', scope: EVERYWHERE, created: created ?? false, changes: byPath(wanted, changes) };
      }
      if (input.createOnly) throw badRequest('createOnly requires service account access');
      if (input.scope !== undefined && input.role === undefined) throw badRequest('a scope goes with a role: name the role too');
      if (input.scope !== undefined && input.role === 'member') throw badRequest('a member holds nothing by their role: it takes no scope');
      const asked = input.scope === undefined ? null : normalScope({ projects: input.scope.projects ?? 'all', environments: input.scope.environments ?? 'all' });
      let answer;
      try {
        answer = await changed(ctx, { op: 'member.put', principal, role: input.role ?? null, scope: asked }, principal);
      } catch (error) {
        if (service && error instanceof ApiError && error.reason === 'invalid') throw new ApiError('conflict', `${principal}: a service account holds project grants only, never an instance role`, 'invalid');
        throw error;
      }
      const { role, scope, created } = answer;
      const listed = scope === null || scope.projects === 'all' ? [] : 'only' in scope.projects ? scope.projects.only : scope.projects.except;
      const shown = role === 'member' || scope === null ? EVERYWHERE : input.role !== undefined ? (asked ?? EVERYWHERE) : scopeView(scope, listed.length === 0 ? {} : await projectSlugs(ctx.db, listed));
      return { member: principal, instanceRole: role, scope: shown, created };
    },
  }),

  ...route('DELETE /members/:member', {
    run: async (ctx, { params }): Promise<MemberRemoval> => {
      const principal = memberOf(params.member);
      const { revoked, runs, ...ended } = await changed(ctx, { op: 'member.remove', principal }, principal);
      const row = runs ? await reportOf(ctx.db, principal, new Date()) : null;
      return { revoked: { grants: revoked, ...ended }, report: row === null ? null : reportView(principal, row) };
    },
  }),

  ...route('PATCH /access/:member', {
    input: accessPatch,
    run: async (ctx, { params, input }): Promise<{ changes: Record<string, AccessChange> }> => {
      const principal = memberOf(params.member);
      const wanted = grantsAsked(input);
      if (wanted.length === 0) return { changes: {} };
      const { changes } = await granted(ctx, principal, wanted, false);
      return { changes: byPath(wanted, changes) };
    },
  }),
};

function reportView(principal: string, row: ReportRow): OffboardingReport {
  const exposed: ExposedSecret[] = row.keys.filter((key) => key.rotate)
    .sort((a, b) => compare(a.project, b.project) || compare(a.environment, b.environment) || compare(a.key, b.key))
    .map((key) => ({ project: key.project, environment: key.environment, key: key.key, version: key.version, how: key.wrote ? 'wrote' as const : 'read' as const, at: key.at! }));
  const removed = row.status === 'removed';
  return {
    principalType: typeOf(principal),
    principalId: idOf(principal),
    status: row.status,
    instanceRole: roleOf(row),
    scope: scopeView(standingOf(row), row.scopeSlugs),
    declared: false,
    removedAt: removed ? row.statusChangedAt : null,
    removedBy: removed ? idOf(row.statusChangedBy) : null,
    ...(typeOf(principal) === 'user' ? { passkeyCount: row.passkeyCount } : {}),
    live: row.live,
    exposed,
    rotated: row.keys.length - exposed.length,
    issuedTokens: row.issued.map((token) => ({
      id: token.id,
      service: idOf(token.service),
      label: token.label,
      hint: token.hint ?? '',
      expiresAt: token.expiresAt,
      lastUsedAt: token.lastUsedAt,
      scope: tokenScope(token.scope, row.slugs),
    })),
    apps: row.apps,
    personalTokens: typeOf(principal) === 'user' ? row.tokens.map((token) => tokenView(token, row.slugs)) : [],
    references: row.made.map((made): MadeReference => {
      const places = { projects: new Map(made.projects.map((place) => [place.id, place])), environments: new Map(made.environments.map((place) => [place.id, place])) };
      return { ...referenceView(places, made.holder, made.source), createdBy: principal, createdAt: made.holder.sourceSetAt! };
    }).sort((a, b) => Number(b.state === 'live') - Number(a.state === 'live')),
    totals: { issuedTokens: row.totals.issued, personalTokens: typeOf(principal) === 'user' ? row.totals.tokens : 0, references: row.totals.made },
    personal: row.personal,
  };
}
