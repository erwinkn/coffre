import type { AuthInfo, CoffreClient, Member } from '@coffre/client';
import { EVERYWHERE, INSTANCE_ROLES } from '@coffre/core/access';
import { QueryClient, queryOptions, type FetchQueryOptions, type QueryKey } from '@tanstack/react-query';

import { deriveUiCapabilities } from './capabilities.ts';
import { memberRef, statusOf, uiResult } from './coffre.ts';
import { isActiveAccessibleEnvironment } from './project-environments.ts';
import type { DirectoryPrincipal, GrantRow, Me, ProjectSummary } from '../shared/models';

export const FRESH_MS = 10_000;

export function createQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        staleTime: FRESH_MS,
        refetchOnWindowFocus: true,
        retry: false,
      },
    },
  });
}

type Place = { project: string; environment: string };

export const keys = {
  me: ['me'],
  auth: ['auth'],
  projects: ['projects'],
  grants: (project: string) => ['grants', project],
  secrets: ({ project, environment }: Place) => ['secrets', project, environment],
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

function listDirectory(client: CoffreClient) {
  return uiResult(async () => {
    const { members, removed } = await client.members.list();
    const principals: DirectoryPrincipal[] = members.map(
      ({ principalType, principalId, instanceRole, scope, tampered, managed, declared, grants }) => ({
        principalType,
        principalId,
        instanceRole,
        scope,
        tampered,
        managed,
        declared,
        grants: grants.map(({ project, environment }) => ({ project, environment })),
      }),
    );
    return { principals, removed };
  });
}

const readProjects = (client: CoffreClient) => uiResult(() => client.projects.list());

export type ProjectsResult = Awaited<ReturnType<typeof readProjects>>;

export type AuditSearch = { decision?: 'deny'; actorId?: string; detail?: '1' };

export const AUDIT_PAGE_SIZE = 200;

export const queries = {
  me: (client: CoffreClient) =>
    queryOptions({
      queryKey: keys.me,
      queryFn: async (): Promise<Me | null> => {
        try {
          return await client.me();
        } catch (error) {
          if (statusOf(error) === 401) return null;
          throw error;
        }
      },
    }),

  auth: (client: CoffreClient) => queryOptions({ queryKey: keys.auth, queryFn: (): Promise<AuthInfo> => client.auth() }),

  projects: (client: CoffreClient) =>
    queryOptions({ queryKey: keys.projects, queryFn: () => readProjects(client) }),

  githubRepositories: (client: CoffreClient) =>
    queryOptions({
      queryKey: keys.githubRepositories,
      queryFn: () => client.bindings.repositories(),
      staleTime: 60_000,
      refetchOnWindowFocus: false,
    }),

  tokenPlan: (client: CoffreClient, member: string, scope: Record<string, string>) =>
    queryOptions({
      queryKey: keys.tokenPlan(member, scope),
      queryFn: () => client.tokens.preview(member, { label: null, expiresInDays: 1, scope }).catch((failure: unknown) => {
        const status = statusOf(failure);
        if (status !== undefined && status >= 400 && status < 500) return null;
        throw failure;
      }),
      staleTime: 60_000,
      refetchOnWindowFocus: false,
      retry: false,
    }),

  grants: (client: CoffreClient, project: string) =>
    queryOptions({
      queryKey: keys.grants(project),
      queryFn: () => uiResult(async () => ({ grants: grantRows((await client.members.list(project)).members) })),
    }),

  secrets: (client: CoffreClient, place: Place) =>
    queryOptions({
      queryKey: keys.secrets(place),
      queryFn: () => uiResult(() => client.secrets.list(`${place.project}/${place.environment}`)),
    }),

  missing: (client: CoffreClient, place: Place) =>
    queryOptions({
      queryKey: keys.missing(place),
      queryFn: () => uiResult(() => client.environments.missing(`${place.project}/${place.environment}`)),
    }),

  personal: (client: CoffreClient, project: string) =>
    queryOptions({
      queryKey: keys.personal(project),
      queryFn: () => uiResult(() => client.environments.personal(project)),
    }),

  references: (client: CoffreClient, path: string) =>
    queryOptions({
      queryKey: keys.references(path),
      queryFn: () => uiResult(() => client.references.list(path)),
    }),

  directory: (client: CoffreClient, owner: boolean) =>
    queryOptions({
      queryKey: [...keys.directory, { owner }],
      queryFn: () =>
        owner
          ? listDirectory(client)
          : Promise.resolve({
              ok: false as const,
              error: 'Only admins and owners manage users, and service accounts are set up by those who hold access where the instance lets them.',
              signedOut: false,
            }),
    }),

  memberAccess: (client: CoffreClient, member: string, allowed: boolean) =>
    queryOptions({
      queryKey: [...keys.memberAccess(member), { allowed }],
      queryFn: () => (allowed ? uiResult(() => client.members.access(member)) : Promise.resolve(null)),
    }),

  report: (client: CoffreClient, member: string, owner: boolean) =>
    queryOptions({
      queryKey: [...keys.report(member), { owner }],
      queryFn: () =>
        owner
          ? uiResult(async () => {
              try {
                return { report: await client.members.get(member) };
              } catch (error) {
                if (statusOf(error) === 404) return { report: null };
                throw error;
              }
            })
          : Promise.resolve(null),
    }),

  credentials: (client: CoffreClient, member: string, allowed: boolean) =>
    queryOptions({
      queryKey: [...keys.credentials(member), { allowed }],
      queryFn: () => (allowed ? uiResult(() => client.tokens.list(member)) : Promise.resolve(null)),
    }),

  bindings: (client: CoffreClient, member: string, allowed: boolean) =>
    queryOptions({
      queryKey: [...keys.bindings(member), { allowed }],
      queryFn: () => (allowed ? uiResult(() => client.bindings.list(member)) : Promise.resolve(null)),
    }),

  identities: (client: CoffreClient) =>
    queryOptions({ queryKey: keys.identities, queryFn: () => uiResult(() => client.identities.list()) }),

  sessions: (client: CoffreClient) =>
    queryOptions({ queryKey: keys.sessions, queryFn: () => uiResult(() => client.sessions.list()) }),

  passkeys: (client: CoffreClient, allowed: boolean) =>
    queryOptions({
      queryKey: [...keys.passkeys, { allowed }],
      queryFn: () => (allowed ? uiResult(() => client.passkeys.list()) : Promise.resolve(null)),
    }),

  apps: (client: CoffreClient) =>
    queryOptions({ queryKey: keys.apps, queryFn: () => uiResult(() => client.apps.list()) }),

  auditKeys: (client: CoffreClient, allowed: boolean) =>
    queryOptions({
      queryKey: [...keys.auditKeys, { allowed }],
      queryFn: () => (allowed ? uiResult(() => client.audit.keys()) : Promise.resolve(null)),
    }),

  settings: (client: CoffreClient, allowed: boolean) =>
    queryOptions({
      queryKey: [...keys.settings, { allowed }],
      queryFn: () => (allowed ? uiResult(() => client.settings.get()) : Promise.resolve(null)),
    }),

  roles: (client: CoffreClient) =>
    queryOptions({ queryKey: keys.roles, queryFn: () => uiResult(() => client.roles.list()) }),

  auditEntries: (client: CoffreClient, search: AuditSearch) =>
    queryOptions({
      queryKey: [...keys.audit, 'entries', search],
      staleTime: 0,
      queryFn: () =>
        uiResult(() =>
          client.audit.list({
            limit: AUDIT_PAGE_SIZE,
            decision: search.decision,
            actor: search.actorId,
            detail: search.detail,
          }),
        ),
    }),

  deletion: (client: CoffreClient, path: string) =>
    queryOptions({
      queryKey: ['deletion', path],
      staleTime: 0,
      gcTime: 0,
      queryFn: () =>
        uiResult(async () => {
          const { deletion } = path.includes('/')
            ? await client.environments.previewDelete(path)
            : await client.projects.previewDelete(path);
          return { deletion };
        }),
    }),
};

export function shellOf(
  auth: AuthInfo,
  me: Me | null,
  projects: ProjectsResult,
) {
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

function read<T, TKey extends QueryKey>(queryClient: QueryClient, options: FetchQueryOptions<T, Error, T, TKey>, freshness: Freshness): Promise<T> {
  return freshness === 'fresh' ? queryClient.fetchQuery(options) : queryClient.ensureQueryData({ ...options, revalidateIfStale: true });
}

export async function tabOpens(opens: (freshness: Freshness) => Promise<boolean>): Promise<boolean> {
  return (await opens('cached')) || opens('fresh');
}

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
  if (project === undefined) return { ok: false as const, error: null };
  return { ok: true as const, project, managesAccess: project.permissions.includes('grant.manage') };
}

export async function loadProject(queryClient: QueryClient, client: CoffreClient, slug: string) {
  const found = projectOf(await queryClient.fetchQuery(queries.projects(client)), slug);
  if (found.ok && found.managesAccess) await queryClient.fetchQuery(queries.grants(client, slug));
}

export async function loadEnvironment(queryClient: QueryClient, client: CoffreClient, place: Place) {
  const others = () =>
    Promise.all([
      queryClient.fetchQuery(queries.references(client, `${place.project}/${place.environment}`)),
      queryClient.fetchQuery(queries.missing(client, place)),
    ]);
  const found = projectOf(await queryClient.ensureQueryData(queries.projects(client)), place.project);
  const here = found.ok && found.project.archivedAt === null
    ? found.project.environments.find((environment) => environment.slug === place.environment)
    : undefined;
  if (here !== undefined && isActiveAccessibleEnvironment(here)) {
    const [secrets] = await Promise.all([queryClient.fetchQuery(queries.secrets(client, place)), others()]);
    return secrets;
  }
  const secrets = await queryClient.fetchQuery(queries.secrets(client, place));
  if (secrets.ok) await others();
  return secrets;
}

export async function loadAudit(queryClient: QueryClient, client: CoffreClient, search: AuditSearch) {
  return queryClient.fetchQuery(queries.auditEntries(client, search));
}

export async function loadDirectory(queryClient: QueryClient, client: CoffreClient) {
  const shell = await loadShell(queryClient, client);
  return queryClient.fetchQuery(queries.directory(client, shell.capabilities.canManageGrants));
}

export async function loadSettings(queryClient: QueryClient, client: CoffreClient) {
  const shell = await loadShell(queryClient, client);
  await Promise.all([
    loadDirectory(queryClient, client),
    queryClient.fetchQuery(queries.settings(client, shell.capabilities.runsInstance)),
    queryClient.fetchQuery(queries.auditKeys(client, shell.capabilities.runsInstance)),
    queryClient.fetchQuery(queries.roles(client)),
  ]);
}

export function listsServices(shell: Shell): boolean {
  return shell.capabilities.canManageGrants || shell.capabilities.setsUpServices;
}

export function waysFor(shell: Shell, managed: boolean): { tokens: boolean; workloads: boolean } {
  return { tokens: managed && shell.auth.signin !== null, workloads: managed && shell.features.workloads };
}

export async function loadServiceDirectory(queryClient: QueryClient, client: CoffreClient) {
  const shell = await loadShell(queryClient, client);
  const directory = await queryClient.fetchQuery(queries.directory(client, listsServices(shell)));
  if (!directory.ok) return directory;
  await Promise.all(
    directory.principals
      .filter((principal) => principal.principalType === 'service')
      .flatMap((principal) => {
        const member = memberRef('service', principal.principalId);
        const ways = waysFor(shell, principal.managed === true);
        return [
          queryClient.fetchQuery(queries.credentials(client, member, ways.tokens)),
          queryClient.fetchQuery(queries.bindings(client, member, ways.workloads)),
        ];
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

export async function loadPrincipal(queryClient: QueryClient, client: CoffreClient, principalType: 'user' | 'service', principalId: string) {
  const member = memberRef(principalType, principalId);
  await Promise.all([
    loadMember(queryClient, client, member),
    principalType === 'service' ? loadSignIn(queryClient, client, member) : loadAccess(queryClient, client, member),
  ]);
}

export async function loadSignIn(queryClient: QueryClient, client: CoffreClient, member: string, freshness: Freshness = 'fresh') {
  const [shell, access] = await Promise.all([
    loadShell(queryClient, client, freshness),
    loadAccess(queryClient, client, member, freshness),
  ]);
  const ways = signInWays(shell, access);
  if (ways !== null) {
    await Promise.all([
      read(queryClient, queries.credentials(client, member, ways.tokens), freshness),
      read(queryClient, queries.bindings(client, member, ways.workloads), freshness),
    ]);
  }
  return ways;
}

export function listsAccess(shell: Shell): boolean {
  return shell.capabilities.canManageGrants || shell.capabilities.setsUpServices || managedProjects(shell.projects).length > 0;
}

export type MemberAccessResult = Awaited<ReturnType<typeof loadAccess>>;

export function signInWays(shell: Shell, access: MemberAccessResult): { tokens: boolean; workloads: boolean } | null {
  const managed = access?.ok === true && access.managed && access.status === 'active';
  const ways = waysFor(shell, managed);
  return ways.tokens || ways.workloads ? ways : null;
}

export function hasAppsTab(shell: Shell, report: MemberReport): boolean {
  const found = report?.ok === true ? report.report : null;
  return Boolean(shell.features.mcp) && shell.capabilities.runsInstance && found !== null && found.status !== 'removed' && found.apps !== null;
}

export function managedProjects(projects: ProjectSummary[]): ProjectSummary[] {
  return projects.filter((project) => project.permissions.includes('grant.manage'));
}

export const affects = {
  places: (): QueryKey[] => [keys.projects, keys.me, ['personal']],
  secrets: (place: Place): QueryKey[] => [keys.secrets(place), keys.projects, ['references'], ['missing'], ['personal']],
  access: (project: string, member: string): QueryKey[] => [
    keys.grants(project),
    keys.memberAccess(member),
    keys.report(member),
    keys.projects,
    keys.me,
  ],
  admission: (member: string): QueryKey[] => [
    keys.directory,
    keys.report(member),
    keys.memberAccess(member),
    keys.credentials(member),
    keys.bindings(member),
  ],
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
