import { redirect, type ParsedLocation } from '@tanstack/react-router';
import type { QueryClient } from '@tanstack/react-query';
import type { CoffreClient, JsonObject, RouteInput } from '@coffre/client';

import { ShellLayout, SoloLayout } from './layout';
import { memberRef, uiResult } from './lib/coffre';
import { stringsOf } from './lib/search';
import {
  hasAppsTab,
  loadAudit,
  loadDirectory,
  loadEnvironment,
  loadMember,
  loadPrincipal,
  loadProject,
  loadServiceDirectory,
  loadSettings,
  loadSignIn,
  loadShell,
  projectOf,
  queries,
  tabOpens,
  type AuditSearch,
  type Freshness,
} from './lib/queries';
import { loginSearch } from './lib/signin-errors';

export type CoffreContext = { coffre: CoffreClient; queryClient: QueryClient };

const coffreOf = (context: unknown) => context as CoffreContext;

type Loader<TParams = object> = { context: unknown; params: TParams; location: ParsedLocation };

function loader<T>(load: (queryClient: QueryClient, client: CoffreClient) => T) {
  return ({ context }: Loader) => {
    const { queryClient, coffre } = coffreOf(context);
    return load(queryClient, coffre);
  };
}

async function signedIn({ context, location }: Loader) {
  const { coffre, queryClient } = coffreOf(context);
  const shell = await loadShell(queryClient, coffre);
  if (shell.registrationRequired) throw redirect({ to: '/unregistered' });
  if (shell.principal === null) throw redirect({ to: '/login', search: { next: location.href } });
  return { coffre, principal: shell.principal, signin: shell.auth.signin };
}

export const shell = {
  loader: async (args: Loader) => { await signedIn(args); },
  component: ShellLayout,
};

export const solo = { component: SoloLayout };

export const home = {
  beforeLoad: () => {
    throw redirect({ to: '/projects' });
  },
};

export const projects = { loader: loader((cache, client) => cache.fetchQuery(queries.projects(client))) };
export const project = { loader: (args: Loader<{ project: string }>) => projects.loader(args) };

export const projectEnvironments = {
  loader: ({ context, params }: Loader<{ project: string }>) => {
    const { coffre, queryClient } = coffreOf(context);
    return loadProject(queryClient, coffre, params.project);
  },
};

function projectTab(tab: 'users' | 'services' | 'settings') {
  const permission = tab === 'settings' ? 'project.manage' : 'grant.manage';
  return async ({ context, params: { project } }: Loader<{ project: string }>) => {
    const { coffre, queryClient } = coffreOf(context);
    const found = projectOf(await queryClient.fetchQuery(queries.projects(coffre)), project);
    if (!found.ok) return;
    if (!found.project.permissions.includes(permission)) throw redirect({ to: '/projects/$project', params: { project } });
    if (tab !== 'settings') {
      await Promise.all([
        queryClient.fetchQuery(queries.grants(coffre, project)),
        tab === 'users' && queryClient.fetchQuery(queries.references(coffre, project)),
      ]);
    }
  };
}

export const projectUsers = { loader: projectTab('users') };
export const projectServiceAccounts = { loader: projectTab('services') };
export const projectSettings = { loader: projectTab('settings') };

export const environment = {
  validateSearch: (search: JsonObject): { filter?: string } => ({
    filter: typeof search.filter === 'string' && search.filter !== '' ? search.filter : undefined,
  }),
  loader: ({ context, params }: Loader<{ project: string; environment: string }>) => {
    const { coffre, queryClient } = coffreOf(context);
    return loadEnvironment(queryClient, coffre, params);
  },
};

export const audit = {
  validateSearch: (search: JsonObject): AuditSearch => ({
    decision: search.decision === 'deny' ? 'deny' : undefined,
    actorId: typeof search.actorId === 'string' && search.actorId !== '' ? search.actorId : undefined,
    detail: search.detail === '1' || search.decision === 'deny' ? '1' : undefined,
  }),
  loaderDeps: ({ search }: { search: AuditSearch }) => search,
  loader: ({ context, deps }: Loader & { deps: AuditSearch }) => {
    const { coffre, queryClient } = coffreOf(context);
    return loadAudit(queryClient, coffre, deps);
  },
};

export const users = { loader: loader(loadDirectory) };

export const user = {
  loader: ({ context, params }: Loader<{ user: string }>) => {
    const { coffre, queryClient } = coffreOf(context);
    return loadPrincipal(queryClient, coffre, 'user', params.user);
  },
};

export const userAccess = {};

async function activity<T extends { user: string } | { account: string }>({ context, params }: Loader<T>) {
  const { coffre, queryClient } = coffreOf(context);
  const allowed = await tabOpens(async (freshness) => (await loadShell(queryClient, coffre, freshness)).capabilities.canReadAudit);
  if (allowed) return;
  if ('user' in params) throw redirect({ to: '/users/$user', params });
  throw redirect({ to: '/service-accounts/$account', params });
}

export const userActivity = { loader: activity<{ user: string }> };

export const userApps = {
  loader: async ({ context, params }: Loader<{ user: string }>) => {
    const { coffre, queryClient } = coffreOf(context);
    const has = async (freshness: Freshness) => {
      const [shell, report] = await Promise.all([
        loadShell(queryClient, coffre, freshness),
        loadMember(queryClient, coffre, memberRef('user', params.user), freshness),
      ]);
      return hasAppsTab(shell, report);
    };
    if (!(await tabOpens(has))) throw redirect({ to: '/users/$user', params });
  },
};

export const serviceAccounts = { loader: loader(loadServiceDirectory) };

export const serviceAccount = {
  loader: ({ context, params }: Loader<{ account: string }>) => {
    const { coffre, queryClient } = coffreOf(context);
    return loadPrincipal(queryClient, coffre, 'service', params.account);
  },
};

export const serviceAccountSignIn = {
  loader: async ({ context, params }: Loader<{ account: string }>) => {
    const { coffre, queryClient } = coffreOf(context);
    const shows = async (freshness: Freshness) => (await loadSignIn(queryClient, coffre, memberRef('service', params.account), freshness)) !== null;
    if (!(await tabOpens(shows))) throw redirect({ to: '/service-accounts/$account/access', params });
  },
};

export const serviceAccountAccess = {};

export const serviceAccountActivity = { loader: activity<{ account: string }> };

export const settings = { loader: loader(loadSettings) };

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
  loader: async ({ context }: Loader) => {
    const { coffre, queryClient } = coffreOf(context);
    if (await ownSignIn(context)) await queryClient.fetchQuery(queries.identities(coffre));
  },
};

export const accountSessions = {
  loader: async ({ context }: Loader) => {
    const { coffre, queryClient } = coffreOf(context);
    const principal = await ownSignIn(context);
    if (!principal) throw redirect({ to: '/account' });
    await Promise.all([
      queryClient.fetchQuery(queries.sessions(coffre)),
      queryClient.fetchQuery(queries.credentials(coffre, memberRef('user', principal.id), true)),
    ]);
  },
};

export const accountPasskeys = {
  loader: async ({ context }: Loader) => {
    const { coffre, queryClient } = coffreOf(context);
    const shell = await loadShell(queryClient, coffre);
    if (shell.passkeys === null) throw redirect({ to: '/account' });
    await queryClient.fetchQuery(queries.passkeys(coffre, true));
  },
};

export const accountApps = {
  loader: async ({ context }: Loader) => {
    const { coffre, queryClient } = coffreOf(context);
    const shell = await loadShell(queryClient, coffre);
    if (!shell.features.mcp || shell.principal?.type !== 'user') throw redirect({ to: '/account' });
    await queryClient.fetchQuery(queries.apps(coffre));
  },
};

export const accountAppearance = {};

async function ownSignIn(context: unknown) {
  const { coffre, queryClient } = coffreOf(context);
  const shell = await loadShell(queryClient, coffre);
  return shell.auth.signin !== null && shell.principal?.type === 'user' ? shell.principal : null;
}

export const login = {
  validateSearch: loginSearch,
  loader: async ({ context }: Loader) => {
    const { coffre, queryClient } = coffreOf(context);
    const shell = await loadShell(queryClient, coffre);
    if (shell.registrationRequired) throw redirect({ to: '/unregistered' });
    if (shell.principal !== null) throw redirect({ to: '/projects' });
  },
};

export const unregistered = {
  loader: async ({ context, location }: Loader) => {
    const { coffre, queryClient } = coffreOf(context);
    const shell = await loadShell(queryClient, coffre);
    if (shell.registrationRequired) return;
    if (shell.principal === null) throw redirect({ to: '/login', search: { next: location.href } });
    throw redirect({ to: '/projects' });
  },
};

export const deviceLogin = {
  validateSearch: (search: JsonObject): { code?: string } => {
    const code = search.code;
    return typeof code === 'string' && code.length <= 16 ? { code } : {};
  },
  loaderDeps: ({ search }: { search: { code?: string } }) => ({ code: search.code }),
  loader: async (args: Loader & { deps: { code?: string } }) => {
    const { coffre, signin } = await signedIn(args);
    const { code } = args.deps;
    if (code === undefined) return null;
    if (!signin) return { ok: false as const, error: 'This instance has no CLI sign-in.' };
    return uiResult(() => coffre.deviceLogins.get(code));
  },
};

export const passkeySignin = {
  loader: async ({ context }: Loader) => {
    const { coffre, queryClient } = coffreOf(context);
    const [loaded] = await Promise.all([uiResult(() => coffre.passkeys.pending()), queryClient.prefetchQuery(queries.auth(coffre))]);
    return loaded;
  },
};

export const approval = {
  loader: async (args: Loader<{ approval: string }>) => {
    const { coffre } = await signedIn(args);
    return uiResult(() => coffre.approvals.get(args.params.approval));
  },
};

type AuthorizationSearch = RouteInput<'GET /oauth/authorizations'>;

export const oauthAuthorize = {
  validateSearch: (search: JsonObject): AuthorizationSearch => stringsOf(search),
  loaderDeps: ({ search }: { search: AuthorizationSearch }) => ({ request: search }),
  loader: async (args: Loader & { deps: { request: AuthorizationSearch } }) => {
    const { coffre, principal } = await signedIn(args);
    const { request } = args.deps;
    return { request, email: principal.id, result: await uiResult(() => coffre.oauth.describe(request)) };
  },
};
