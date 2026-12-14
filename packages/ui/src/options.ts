import { redirect, type ParsedLocation } from '@tanstack/react-router';
import type { QueryClient } from '@tanstack/react-query';
import type { CoffreClient, JsonObject, RouteInput } from '@coffre/client';

import { ShellLayout, SoloLayout } from './layout';
import { memberRef, uiResult } from './lib/coffre';
import {
  hasAppsTab, loadAudit, loadDirectory, loadEnvironment, loadMember, loadPrincipal, loadProject,
  loadServiceDirectory, loadSettings, loadShell, loadSignIn, projectOf, queries, tabOpens,
  type AuditSearch, type Freshness, type Shell,
} from './lib/queries';
import { stringsOf } from './lib/search';
import { loginSearch } from './lib/signin-errors';

export type CoffreContext = { coffre: CoffreClient; queryClient: QueryClient };
export type LoaderCtx<TParams = object, TDeps = undefined> = { coffre: CoffreClient; queryClient: QueryClient; params: TParams; deps: TDeps; location: ParsedLocation };
type BaseArgs<TParams = object> = { context: CoffreContext; params: TParams; location: ParsedLocation };
type DepArgs<TParams, TDeps> = BaseArgs<TParams> & { deps: TDeps };

const load = <TParams extends object = object, TResult = unknown>(run: (ctx: LoaderCtx<TParams>) => Promise<TResult> | TResult) =>
  ({ context: { coffre, queryClient }, params, location }: BaseArgs<TParams>) => run({ coffre, queryClient, params, deps: undefined, location });

const loadWithDeps = <TParams extends object, TDeps, TResult>(run: (ctx: LoaderCtx<TParams, TDeps>) => Promise<TResult> | TResult) =>
  ({ context: { coffre, queryClient }, params, deps, location }: DepArgs<TParams, TDeps>) => run({ coffre, queryClient, params, deps, location });

const gate = <TParams extends object = object, TGuard = boolean>(
  check: (ctx: LoaderCtx<TParams>) => Promise<TGuard> | TGuard,
  redirectTo: (ctx: LoaderCtx<TParams>) => ReturnType<typeof redirect>,
  then?: (ctx: LoaderCtx<TParams>, allowed: NonNullable<Awaited<TGuard>>) => Promise<void> | void,
) =>
  load<TParams, void>(async (ctx) => {
    const allowed = await check(ctx);
    if (allowed === false || allowed === null || allowed === undefined) throw redirectTo(ctx);
    if (then !== undefined) await then(ctx, allowed);
  });

async function requireSignedIn({ coffre, queryClient, location }: LoaderCtx) {
  const state = await loadShell(queryClient, coffre);
  if (state.registrationRequired) throw redirect({ to: '/unregistered' });
  if (state.principal === null) throw redirect({ to: '/login', search: { next: location.href } });
  return { coffre, principal: state.principal, signin: state.auth.signin };
}

type SignedIn = Awaited<ReturnType<typeof requireSignedIn>>;
const signedIn = <TParams extends object = object, TResult = void>(run: (ctx: LoaderCtx<TParams>, session: SignedIn) => Promise<TResult> | TResult) =>
  load<TParams, TResult>(async (ctx) => run(ctx, await requireSignedIn(ctx)));

const signedInWithDeps = <TParams extends object, TDeps, TResult>(run: (ctx: LoaderCtx<TParams, TDeps>, session: SignedIn) => Promise<TResult> | TResult) =>
  loadWithDeps<TParams, TDeps, TResult>(async (ctx) => run(ctx, await requireSignedIn({ ...ctx, params: {}, deps: undefined })));

const ownSignIn = (state: Shell) => (state.auth.signin !== null && state.principal?.type === 'user' ? state.principal : null);

export const shell = { loader: load(async (ctx) => { await requireSignedIn(ctx); }), component: ShellLayout };
export const solo = { component: SoloLayout };
export const home = { beforeLoad: () => { throw redirect({ to: '/projects' }); } };

export const projects = { loader: load(({ queryClient, coffre }) => queryClient.query(queries.projects(coffre))) };
export const project = { loader: load<{ project: string }>(({ queryClient, coffre }) => queryClient.query(queries.projects(coffre))) };
export const projectEnvironments = { loader: load<{ project: string }>(({ queryClient, coffre, params }) => loadProject(queryClient, coffre, params.project)) };

const projectTab = (tab: 'users' | 'services' | 'settings') =>
  load<{ project: string }>(async ({ coffre, queryClient, params: { project } }) => {
    const found = projectOf(await queryClient.query(queries.projects(coffre)), project);
    if (!found.ok) return;
    if (!found.project.permissions.includes(tab === 'settings' ? 'project.manage' : 'grant.manage')) throw redirect({ to: '/projects/$project', params: { project } });
    if (tab !== 'settings') {
      await Promise.all([queryClient.query(queries.grants(coffre, project)), tab === 'users' && queryClient.query(queries.references(coffre, project))]);
    }
  });

export const projectUsers = { loader: projectTab('users') };
export const projectServiceAccounts = { loader: projectTab('services') };
export const projectSettings = { loader: projectTab('settings') };

export const environment = {
  validateSearch: (search: JsonObject): { filter?: string } => (typeof search.filter === 'string' && search.filter !== '' ? { filter: search.filter } : {}),
  loader: load<{ project: string; environment: string }>(({ queryClient, coffre, params }) => loadEnvironment(queryClient, coffre, params)),
};

export const audit = {
  validateSearch: (search: JsonObject): AuditSearch => ({
    ...(search.decision === 'deny' ? { decision: 'deny' as const } : {}),
    ...(typeof search.actorId === 'string' && search.actorId !== '' ? { actorId: search.actorId } : {}),
    ...(search.detail === '1' || search.decision === 'deny' ? { detail: '1' as const } : {}),
  }),
  loaderDeps: ({ search }: { search: AuditSearch }) => search,
  loader: loadWithDeps<object, AuditSearch, ReturnType<typeof loadAudit>>(({ queryClient, coffre, deps }) => loadAudit(queryClient, coffre, deps)),
};

export const users = { loader: load(({ queryClient, coffre }) => loadDirectory(queryClient, coffre)) };
export const user = { loader: load<{ user: string }>(({ queryClient, coffre, params }) => loadPrincipal(queryClient, coffre, 'user', params.user)) };
export const userAccess = {};

const activityLoader = <T extends { user: string } | { account: string }>() =>
  gate<T>(
    ({ queryClient, coffre }) => tabOpens(async (freshness) => (await loadShell(queryClient, coffre, freshness)).capabilities.canReadAudit),
    ({ params }) => ('user' in params ? redirect({ to: '/users/$user', params }) : redirect({ to: '/service-accounts/$account', params })),
  );

export const userActivity = { loader: activityLoader<{ user: string }>() };

export const userApps = {
  loader: gate<{ user: string }>(
    ({ queryClient, coffre, params }) => tabOpens(async (freshness: Freshness) => {
      const [state, report] = await Promise.all([loadShell(queryClient, coffre, freshness), loadMember(queryClient, coffre, memberRef('user', params.user), freshness)]);
      return hasAppsTab(state, report);
    }),
    ({ params }) => redirect({ to: '/users/$user', params }),
  ),
};

export const serviceAccounts = { loader: load(({ queryClient, coffre }) => loadServiceDirectory(queryClient, coffre)) };
export const serviceAccount = { loader: load<{ account: string }>(({ queryClient, coffre, params }) => loadPrincipal(queryClient, coffre, 'service', params.account)) };

export const serviceAccountSignIn = {
  loader: gate<{ account: string }>(
    ({ queryClient, coffre, params }) => tabOpens(async (freshness: Freshness) => (await loadSignIn(queryClient, coffre, memberRef('service', params.account), freshness)) !== null),
    ({ params }) => redirect({ to: '/service-accounts/$account/access', params }),
  ),
};

export const serviceAccountAccess = {};
export const serviceAccountActivity = { loader: activityLoader<{ account: string }>() };
export const settings = { loader: load(({ queryClient, coffre }) => loadSettings(queryClient, coffre)) };
export const account = {};

type AccountSearch = { linked?: string; error?: string };

export const accountProfile = {
  validateSearch: (search: JsonObject): AccountSearch => {
    const out: AccountSearch = {};
    for (const name of ['linked', 'error'] as const) {
      const value = search[name];
      if (typeof value === 'string' && /^[a-z0-9_-]{1,40}$/.test(value)) out[name] = value;
    }
    return out;
  },
  loader: load(async ({ coffre, queryClient }) => {
    if (ownSignIn(await loadShell(queryClient, coffre)) !== null) await queryClient.query(queries.identities(coffre));
  }),
};

const accountTab = <TGuard>(allow: (state: Shell) => TGuard, fetch: (ctx: LoaderCtx, allowed: NonNullable<TGuard>) => Promise<void>) =>
  gate<object, TGuard>(async ({ queryClient, coffre }) => allow(await loadShell(queryClient, coffre)), () => redirect({ to: '/account' }), fetch);

export const accountSessions = {
  loader: accountTab(ownSignIn, async ({ queryClient, coffre }, principal) => {
    await Promise.all([queryClient.query(queries.sessions(coffre)), queryClient.query(queries.credentials(coffre, memberRef('user', principal.id), true))]);
  }),
};
export const accountPasskeys = { loader: accountTab((state) => state.passkeys !== null, async ({ queryClient, coffre }) => { await queryClient.query(queries.passkeys(coffre, true)); }) };
export const accountApps = {
  loader: accountTab(
    (state) => Boolean(state.features.mcp) && state.principal?.type === 'user',
    async ({ queryClient, coffre }) => { await queryClient.query(queries.apps(coffre)); },
  ),
};
export const accountAppearance = {};

export const login = {
  validateSearch: loginSearch,
  loader: load(async ({ coffre, queryClient }) => {
    const state = await loadShell(queryClient, coffre);
    if (state.registrationRequired) throw redirect({ to: '/unregistered' });
    if (state.principal !== null) throw redirect({ to: '/projects' });
  }),
};

export const unregistered = {
  loader: load(async ({ coffre, queryClient, location }) => {
    const state = await loadShell(queryClient, coffre);
    if (state.registrationRequired) return;
    if (state.principal === null) throw redirect({ to: '/login', search: { next: location.href } });
    throw redirect({ to: '/projects' });
  }),
};

const loadDeviceLogin = (coffre: CoffreClient, code: string | undefined, hasSignin: boolean) =>
  code === undefined ? Promise.resolve(null)
    : !hasSignin ? Promise.resolve({ ok: false as const, error: 'This instance has no CLI sign-in.' })
      : uiResult(() => coffre.deviceLogins.get(code));

export const deviceLogin = {
  validateSearch: (search: JsonObject): { code?: string } => (typeof search.code === 'string' && search.code.length <= 16 ? { code: search.code } : {}),
  loaderDeps: ({ search }: { search: { code?: string } }): { code?: string } => (search.code === undefined ? {} : { code: search.code }),
  loader: signedInWithDeps<object, { code?: string }, ReturnType<typeof loadDeviceLogin>>(({ coffre, deps: { code } }, { signin }) => loadDeviceLogin(coffre, code, signin !== null)),
};

export const passkeySignin = {
  loader: load(async ({ coffre, queryClient }) => {
    const [loaded] = await Promise.all([uiResult(() => coffre.passkeys.pending()), queryClient.query(queries.auth(coffre)).catch(() => null)]);
    return loaded;
  }),
};

const loadApproval = (coffre: CoffreClient, id: string) => uiResult(() => coffre.approvals.get(id));
export const approval = { loader: signedIn<{ approval: string }, ReturnType<typeof loadApproval>>(({ coffre, params }) => loadApproval(coffre, params.approval)) };

type AuthorizationSearch = RouteInput<'GET /oauth/authorizations'>;

export const oauthAuthorize = {
  validateSearch: (search: JsonObject): AuthorizationSearch => stringsOf(search),
  loaderDeps: ({ search }: { search: AuthorizationSearch }) => ({ request: search }),
  loader: signedInWithDeps(async ({ coffre, deps: { request } }: LoaderCtx<object, { request: AuthorizationSearch }>, { principal }) => ({
    request, email: principal.id, result: await uiResult(() => coffre.oauth.describe(request)),
  })),
};
