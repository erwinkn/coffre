import { CoffreError, type AuthInfo, type CoffreClient, type Member } from '@coffre/client';
import { EVERYWHERE, INSTANCE_ROLES } from '@coffre/core/access';
import { QueryClient, queryOptions, type QueryExecuteOptions, type QueryKey } from '@tanstack/react-query';

import { deriveUiCapabilities } from './capabilities.ts';
import { failureMessage, memberRef, statusOf, uiResult } from './coffre.ts';
import { isActiveAccessibleEnvironment } from './project-environments.ts';
import type { DirectoryPrincipal, GrantRow, Me, ProjectSummary } from '../shared/models';

export const FRESH_MS = 10_000;
export const AUDIT_PAGE_SIZE = 200;

export const createQueryClient = (): QueryClient =>
  new QueryClient({ defaultOptions: { queries: { staleTime: FRESH_MS, refetchOnWindowFocus: true, retry: false } } });

type Place = { project: string; environment: string };

export const keys = {
  me: ['me'],
  auth: ['auth'],
  projects: ['projects'],
  grants: (project: string) => ['grants', project],
  secrets: ({ project, environment }: Place) => ['secrets', project, environment],
  secretVersions: ({ project, environment }: Place, key: string, version: number | null) => ['secret-versions', project, environment, key, version],
  references: (path: string) => ['references', path],
  missing: ({ project, environment }: Place) => ['missing', project, environment],
  personal: (project: string) => ['personal', project],
  directory: ['directory'],
  report: (member: string) => ['report', member],
  memberAccess: (member: string) => ['member-access', member],
  credentials: (member: string) => ['credentials', member],
  bindings: (member: string) => ['bindings', member],
  githubRepositories: ['github-repositories'],
  tokenPlan: (member: string, scope: Record<string, string>) => ['token-plan', member, scope],
  identities: ['identities'],
  sessions: ['sessions'],
  passkeys: ['passkeys'],
  apps: ['apps'],
  audit: ['audit'],
  auditKeys: ['audit', 'keys'],
  settings: ['settings'],
  roles: ['roles'],
} satisfies Record<string, QueryKey | ((...args: never[]) => QueryKey)>;

function grantRows(members: Member[]): GrantRow[] {
  return members.flatMap((member): GrantRow[] => [
    ...(member.reachesByRole
      ? [{
          id: `${member.member}/instance-role`,
          principalType: member.principalType,
          principalId: member.principalId,
          role: member.instanceRole,
          roleName: INSTANCE_ROLES[member.instanceRole].name,
          permissions: [...INSTANCE_ROLES[member.instanceRole].permissions],
          scope: 'instance-role' as const,
          environmentSlug: null,
          expiresAt: null,
        }]
      : []),
    ...member.grants.map((grant) => ({
      id: grant.id,
      principalType: member.principalType,
      principalId: member.principalId,
      role: grant.role,
      roleName: grant.roleName,
      permissions: grant.permissions,
      scope: grant.environment === null ? ('project' as const) : ('environment' as const),
      environmentSlug: grant.environment,
      expiresAt: grant.expiresAt,
    })),
  ]);
}

const readProjects = (client: CoffreClient) => uiResult(() => client.projects.list());
export type ProjectsResult = Awaited<ReturnType<typeof readProjects>>;
export type AuditSearch = { decision?: 'deny'; actorId?: string; detail?: '1' };

const resource = <T extends object, K extends QueryKey>(queryKey: K, read: () => Promise<T>) =>
  queryOptions({ queryKey, queryFn: () => uiResult(read) });

const restricted = <T extends object>(key: QueryKey, allowed: boolean, read: () => Promise<T>) =>
  queryOptions({ queryKey: [...key, { allowed }], queryFn: () => (allowed ? uiResult(read) : Promise.resolve(null)) });

export const queries = {
  me: (client: CoffreClient) => queryOptions({
    queryKey: keys.me,
    queryFn: async (): Promise<Me | null> => {
      try { return await client.me(); } catch (error) { if (statusOf(error) === 401) return null; throw error; }
    },
  }),
  auth: (client: CoffreClient) => queryOptions({ queryKey: keys.auth, queryFn: (): Promise<AuthInfo> => client.auth() }),
  projects: (client: CoffreClient) => queryOptions({ queryKey: keys.projects, queryFn: () => readProjects(client) }),
  githubRepositories: (client: CoffreClient) => queryOptions({
    queryKey: keys.githubRepositories, queryFn: () => client.bindings.repositories(), staleTime: 60_000, refetchOnWindowFocus: false,
  }),
  tokenPlan: (client: CoffreClient, member: string, scope: Record<string, string>) => queryOptions({
    queryKey: keys.tokenPlan(member, scope),
    queryFn: () => client.tokens.preview(member, { label: null, expiresInDays: 1, scope }).catch((failure: unknown) => {
      const status = statusOf(failure);
      if (status !== undefined && status >= 400 && status < 500) return null;
      throw failure;
    }),
    staleTime: 60_000, refetchOnWindowFocus: false, retry: false,
  }),
  grants: (client: CoffreClient, project: string) => resource(keys.grants(project), async () => ({ grants: grantRows((await client.members.list(project)).members) })),
  secrets: (client: CoffreClient, place: Place) => resource(keys.secrets(place), () => client.secrets.list(`${place.project}/${place.environment}`)),
  secretVersions: (client: CoffreClient, place: Place, key: string, version: number | null) => queryOptions({
    queryKey: keys.secretVersions(place, key, version),
    queryFn: () => client.secrets.history(`${place.project}/${place.environment}/${key}`).then(
      (result) => ({ ok: true as const, ...result }),
      (failure: unknown) => ({ ok: false as const, error: failure instanceof CoffreError ? failureMessage(failure) : 'The version history could not be loaded.' }),
    ),
  }),
  missing: (client: CoffreClient, place: Place) => resource(keys.missing(place), () => client.environments.missing(`${place.project}/${place.environment}`)),
  personal: (client: CoffreClient, project: string) => resource(keys.personal(project), () => client.environments.personal(project)),
  references: (client: CoffreClient, path: string) => resource(keys.references(path), () => client.references.list(path)),
  directory: (client: CoffreClient, owner: boolean) => queryOptions({
    queryKey: [...keys.directory, { owner }],
    queryFn: () => owner
      ? uiResult(async () => {
          const { members, removed } = await client.members.list();
          const principals: DirectoryPrincipal[] = members.map(
            ({ principalType, principalId, instanceRole, scope, tampered, managed, declared, grants }) => ({
              principalType, principalId, instanceRole, scope, tampered, managed, declared,
              grants: grants.map(({ project, environment }) => ({ project, environment })),
            }),
          );
          return { principals, removed };
        })
      : Promise.resolve({
          ok: false as const,
          error: 'Only admins and owners manage users, and service accounts are set up by those who hold access where the instance lets them.',
          signedOut: false,
        }),
  }),
  memberAccess: (client: CoffreClient, member: string, allowed: boolean) => restricted(keys.memberAccess(member), allowed, () => client.members.access(member)),
  report: (client: CoffreClient, member: string, owner: boolean) => queryOptions({
    queryKey: [...keys.report(member), { owner }],
    queryFn: () => owner
      ? uiResult(async () => {
          try { return { report: await client.members.get(member) }; } catch (error) { if (statusOf(error) === 404) return { report: null }; throw error; }
        })
      : Promise.resolve(null),
  }),
  credentials: (client: CoffreClient, member: string, allowed: boolean) => restricted(keys.credentials(member), allowed, () => client.tokens.list(member)),
  bindings: (client: CoffreClient, member: string, allowed: boolean) => restricted(keys.bindings(member), allowed, () => client.bindings.list(member)),
  identities: (client: CoffreClient) => resource(keys.identities, () => client.identities.list()),
  sessions: (client: CoffreClient) => resource(keys.sessions, () => client.sessions.list()),
  passkeys: (client: CoffreClient, allowed: boolean) => restricted(keys.passkeys, allowed, () => client.passkeys.list()),
  apps: (client: CoffreClient) => resource(keys.apps, () => client.apps.list()),
  auditKeys: (client: CoffreClient, allowed: boolean) => restricted(keys.auditKeys, allowed, () => client.audit.keys()),
  settings: (client: CoffreClient, allowed: boolean) => restricted(keys.settings, allowed, () => client.settings.get()),
  roles: (client: CoffreClient) => resource(keys.roles, () => client.roles.list()),
  auditEntries: (client: CoffreClient, search: AuditSearch) => queryOptions({
    queryKey: [...keys.audit, 'entries', search],
    staleTime: 0,
    queryFn: () => uiResult(() => client.audit.list({
      limit: AUDIT_PAGE_SIZE,
      ...(search.decision === undefined ? {} : { decision: search.decision }),
      ...(search.actorId === undefined ? {} : { actor: search.actorId }),
      ...(search.detail === undefined ? {} : { detail: search.detail }),
    })),
  }),
  deletion: (client: CoffreClient, path: string) => queryOptions({
    queryKey: ['deletion', path],
    staleTime: 0,
    gcTime: 0,
    queryFn: () => uiResult(async () => ({
      deletion: (path.includes('/') ? await client.environments.previewDelete(path) : await client.projects.previewDelete(path)).deletion,
    })),
  }),
};

export function shellOf(auth: AuthInfo, me: Me | null, projects: ProjectsResult) {
  const listed = projects.ok ? projects.projects : [];
  const member: Me | null = me?.registered === true ? me : null;
  return {
    auth,
    principal: me === null ? null : me.principal,
    instanceRole: member?.instanceRole ?? null,
    scope: member?.scope ?? EVERYWHERE,
    projects: listed,
    capabilities: deriveUiCapabilities(member, listed),
    registrationRequired: me !== null && !me.registered,
    accessTampered: me?.tampered === true,
    features: member?.features ?? { mcp: null, workloads: false },
    environments: member?.environments ?? [],
    serviceSetup: member?.serviceSetup ?? null,
    passkeys: auth.signin !== null && me?.principal.type === 'user' ? (member?.passkeys ?? null) : null,
  };
}

export type Shell = ReturnType<typeof shellOf>;
export type Freshness = 'fresh' | 'cached';

const read = <T, TKey extends QueryKey>(
  queryClient: QueryClient,
  options: QueryExecuteOptions<T, Error, T, T, TKey>,
  freshness: Freshness,
): Promise<T> => {
  if (freshness === 'fresh') return queryClient.query(options);
  const cached = queryClient.getQueryData<T>(options.queryKey);
  if (cached === undefined) return queryClient.query(options);
  const state = queryClient.getQueryState(options.queryKey);
  const staleTime = typeof options.staleTime === 'number' ? options.staleTime : FRESH_MS;
  if (state === undefined || state.isInvalidated || Date.now() - state.dataUpdatedAt >= staleTime) {
    void Promise.allSettled([queryClient.query(options)]);
  }
  return Promise.resolve(cached);
};

export const freshMe = (queryClient: QueryClient, client: CoffreClient): Promise<Me | null> =>
  queryClient.query({ ...queries.me(client), staleTime: 0 }).catch(() => null);

export const tabOpens = async (opens: (freshness: Freshness) => Promise<boolean>): Promise<boolean> => (await opens('cached')) || opens('fresh');

export async function loadShell(queryClient: QueryClient, client: CoffreClient, freshness: Freshness = 'fresh'): Promise<Shell> {
  const [auth, me, projects] = await Promise.all([
    read(queryClient, queries.auth(client), freshness),
    read(queryClient, queries.me(client), freshness),
    read(queryClient, queries.projects(client), freshness),
  ]);
  return shellOf(auth, me, projects);
}

export function projectOf(projects: ProjectsResult, slug: string) {
  if (!projects.ok) return projects;
  const project = projects.projects.find((entry) => entry.slug === slug);
  return project === undefined ? { ok: false as const, error: null } : { ok: true as const, project, managesAccess: project.permissions.includes('grant.manage') };
}

export async function loadProject(queryClient: QueryClient, client: CoffreClient, slug: string) {
  const found = projectOf(await queryClient.query(queries.projects(client)), slug);
  if (found.ok && found.managesAccess) await queryClient.query(queries.grants(client, slug));
}

export async function loadEnvironment(queryClient: QueryClient, client: CoffreClient, place: Place) {
  const others = () => Promise.all([
    queryClient.query(queries.references(client, `${place.project}/${place.environment}`)),
    queryClient.query(queries.missing(client, place)),
  ]);
  const found = projectOf(await queryClient.query({ ...queries.projects(client), staleTime: 'static' }), place.project);
  const here = found.ok && found.project.archivedAt === null
    ? found.project.environments.find((environment) => environment.slug === place.environment)
    : undefined;
  if (here !== undefined && isActiveAccessibleEnvironment(here)) {
    const [secrets] = await Promise.all([queryClient.query(queries.secrets(client, place)), others()]);
    return secrets;
  }
  const secrets = await queryClient.query(queries.secrets(client, place));
  if (secrets.ok) await others();
  return secrets;
}

export const loadAudit = (queryClient: QueryClient, client: CoffreClient, search: AuditSearch) =>
  queryClient.query(queries.auditEntries(client, search));

export async function loadDirectory(queryClient: QueryClient, client: CoffreClient) {
  const shell = await loadShell(queryClient, client);
  return queryClient.query(queries.directory(client, shell.capabilities.canManageGrants));
}

export async function loadSettings(queryClient: QueryClient, client: CoffreClient) {
  const shell = await loadShell(queryClient, client);
  await Promise.all([
    queryClient.query(queries.directory(client, shell.capabilities.canManageGrants)),
    queryClient.query(queries.settings(client, shell.capabilities.runsInstance)),
    queryClient.query(queries.auditKeys(client, shell.capabilities.runsInstance)),
    queryClient.query(queries.roles(client)),
  ]);
}

export const listsServices = (shell: Shell): boolean => shell.capabilities.canManageGrants || shell.capabilities.setsUpServices;
export const waysFor = (shell: Shell, managed: boolean) => ({ tokens: managed && shell.auth.signin !== null, workloads: managed && shell.features.workloads });

export async function loadServiceDirectory(queryClient: QueryClient, client: CoffreClient) {
  const shell = await loadShell(queryClient, client);
  const directory = await queryClient.query(queries.directory(client, listsServices(shell)));
  if (!directory.ok) return directory;
  await Promise.all(
    directory.principals.filter((principal) => principal.principalType === 'service').flatMap((principal) => {
      const member = memberRef('service', principal.principalId);
      const ways = waysFor(shell, principal.managed === true);
      return [queryClient.query(queries.credentials(client, member, ways.tokens)), queryClient.query(queries.bindings(client, member, ways.workloads))];
    }),
  );
  return directory;
}

export async function loadMember(queryClient: QueryClient, client: CoffreClient, member: string, freshness: Freshness = 'fresh') {
  const shell = await loadShell(queryClient, client, freshness);
  return read(queryClient, queries.report(client, member, shell.capabilities.runsInstance), freshness);
}
export type MemberReport = Awaited<ReturnType<typeof loadMember>>;

export async function loadAccess(queryClient: QueryClient, client: CoffreClient, member: string, freshness: Freshness = 'fresh') {
  const shell = await loadShell(queryClient, client, freshness);
  return read(queryClient, queries.memberAccess(client, member, listsAccess(shell)), freshness);
}
export type MemberAccessResult = Awaited<ReturnType<typeof loadAccess>>;

export async function loadPrincipal(queryClient: QueryClient, client: CoffreClient, principalType: 'user' | 'service', principalId: string) {
  const member = memberRef(principalType, principalId);
  await Promise.all([loadMember(queryClient, client, member), principalType === 'service' ? loadSignIn(queryClient, client, member) : loadAccess(queryClient, client, member)]);
}

export async function loadSignIn(queryClient: QueryClient, client: CoffreClient, member: string, freshness: Freshness = 'fresh') {
  const [shell, access] = await Promise.all([loadShell(queryClient, client, freshness), loadAccess(queryClient, client, member, freshness)]);
  const ways = signInWays(shell, access);
  if (ways !== null) {
    await Promise.all([
      read(queryClient, queries.credentials(client, member, ways.tokens), freshness),
      read(queryClient, queries.bindings(client, member, ways.workloads), freshness),
    ]);
  }
  return ways;
}

export const listsAccess = (shell: Shell): boolean =>
  shell.capabilities.canManageGrants || shell.capabilities.setsUpServices || managedProjects(shell.projects).length > 0;

export function signInWays(shell: Shell, access: MemberAccessResult): { tokens: boolean; workloads: boolean } | null {
  const ways = waysFor(shell, access?.ok === true && access.managed && access.status === 'active');
  return ways.tokens || ways.workloads ? ways : null;
}

export function hasAppsTab(shell: Shell, report: MemberReport): boolean {
  const found = report?.ok === true ? report.report : null;
  return Boolean(shell.features.mcp) && shell.capabilities.runsInstance && found !== null && found.status !== 'removed' && found.apps !== null;
}

export const managedProjects = (projects: ProjectSummary[]): ProjectSummary[] =>
  projects.filter((project) => project.permissions.includes('grant.manage'));

export const affects = {
  places: (): QueryKey[] => [keys.projects, keys.me, ['personal']],
  secrets: (place: Place): QueryKey[] => [keys.secrets(place), ['secret-versions', place.project, place.environment], keys.projects, ['references'], ['missing'], ['personal']],
  access: (project: string, member: string): QueryKey[] => [keys.grants(project), keys.memberAccess(member), keys.report(member), keys.projects, keys.me],
  admission: (member: string): QueryKey[] => [keys.directory, keys.report(member), keys.memberAccess(member), keys.credentials(member), keys.bindings(member)],
  role: (member: string): QueryKey[] => [keys.directory, keys.report(member), keys.memberAccess(member), keys.me, keys.projects],
  removal: (member: string): QueryKey[] => [keys.directory, keys.report(member), keys.memberAccess(member), ['grants'], keys.projects],
  settings: (): QueryKey[] => [keys.settings, keys.me, keys.directory],
  roles: (): QueryKey[] => [keys.roles, keys.me, keys.projects, ['grants'], ['member-access'], ['secrets']],
  credentials: (member: string): QueryKey[] => [keys.credentials(member)],
  bindings: (member: string): QueryKey[] => [keys.bindings(member)],
  identities: (): QueryKey[] => [keys.identities, keys.sessions],
  sessions: (): QueryKey[] => [keys.sessions],
  passkeys: (): QueryKey[] => [keys.passkeys, keys.me, keys.sessions],
  apps: (): QueryKey[] => [keys.apps],
};

export async function refresh(queryClient: QueryClient, touched: QueryKey[]): Promise<void> {
  await Promise.all([...touched, keys.audit].map((queryKey) => queryClient.invalidateQueries({ queryKey })));
}
