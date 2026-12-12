import { redirect, type ParsedLocation } from '@tanstack/react-router';
import type { QueryClient } from '@tanstack/react-query';
import type { CoffreClient, RouteInput } from '@coffre/client';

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
import type { Permission } from './shared/models';
import { loginSearch } from './lib/signin-errors';

export type CoffreContext = { coffre: CoffreClient; queryClient: QueryClient };

const coffreOf = (context: unknown) => context as CoffreContext;

type Loader<TParams = object> = { context: unknown; params: TParams; location: ParsedLocation };

export const shell = {
  loader: async ({ context, location }: Loader) => {
    const { coffre, queryClient } = coffreOf(context);
    const shell = await loadShell(queryClient, coffre);
    if (shell.registrationRequired) throw redirect({ to: '/unregistered' });
    if (shell.principal === null) throw redirect({ to: '/login', search: { next: location.href } });
  },
  component: ShellLayout,
};

export const solo = { component: SoloLayout };

export const home = {
  beforeLoad: () => {
    throw redirect({ to: '/projects' });
  },
};

export const projects = {
  loader: ({ context }: Loader) => {
    const { coffre, queryClient } = coffreOf(context);
    return queryClient.fetchQuery(queries.projects(coffre));
  },
};

export const project = {
  loader: ({ context }: Loader<{ project: string }>) => {
    const { coffre, queryClient } = coffreOf(context);
    return queryClient.fetchQuery(queries.projects(coffre));
  },
};

export const projectEnvironments = {
  loader: ({ context, params }: Loader<{ project: string }>) => {
    const { coffre, queryClient } = coffreOf(context);
    return loadProject(queryClient, coffre, params.project);
  },
};

export const projectUsers = {
  loader: async ({ context, params }: Loader<{ project: string }>) => {
    const { coffre, queryClient } = coffreOf(context);
    if (!(await projectTab(context, params.project, 'grant.manage'))) return;
    await Promise.all([
      queryClient.fetchQuery(queries.grants(coffre, params.project)),
      queryClient.fetchQuery(queries.references(coffre, params.project)),
    ]);
  },
};

export const projectServiceAccounts = {
  loader: async ({ context, params }: Loader<{ project: string }>) => {
    const { coffre, queryClient } = coffreOf(context);
    if (await projectTab(context, params.project, 'grant.manage')) await queryClient.fetchQuery(queries.grants(coffre, params.project));
  },
};

export const projectSettings = {
  loader: async ({ context, params }: Loader<{ project: string }>) => {
    await projectTab(context, params.project, 'project.manage');
  },
};

async function projectTab(context: unknown, slug: string, permission: Permission): Promise<boolean> {
  const { coffre, queryClient } = coffreOf(context);
  const found = projectOf(await queryClient.fetchQuery(queries.projects(coffre)), slug);
  if (!found.ok) return false;
  if (!found.project.permissions.includes(permission)) throw redirect({ to: '/projects/$project', params: { project: slug } });
  return true;
}

export const environment = {
  validateSearch: (search: Record<string, unknown>): { filter?: string } => ({
    filter: typeof search.filter === 'string' && search.filter !== '' ? search.filter : undefined,
  }),
  loader: ({ context, params }: Loader<{ project: string; environment: string }>) => {
    const { coffre, queryClient } = coffreOf(context);
    return loadEnvironment(queryClient, coffre, params);
  },
};

export const audit = {
  validateSearch: (search: Record<string, unknown>): AuditSearch => ({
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

export const users = {
  loader: ({ context }: Loader) => {
    const { coffre, queryClient } = coffreOf(context);
    return loadDirectory(queryClient, coffre);
  },
};

export const user = {
  loader: ({ context, params }: Loader<{ user: string }>) => {
    const { coffre, queryClient } = coffreOf(context);
    return loadPrincipal(queryClient, coffre, 'user', params.user);
  },
};

export const userAccess = {};

export const userActivity = {
  loader: async ({ context, params }: Loader<{ user: string }>) => {
    const { coffre, queryClient } = coffreOf(context);
    const reads = async (freshness: Freshness) => (await loadShell(queryClient, coffre, freshness)).capabilities.canReadAudit;
    if (!(await tabOpens(reads))) throw redirect({ to: '/users/$user', params });
  },
};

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

export const serviceAccounts = {
  loader: ({ context }: Loader) => {
    const { coffre, queryClient } = coffreOf(context);
    return loadServiceDirectory(queryClient, coffre);
  },
};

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

export const serviceAccountActivity = {
  loader: async ({ context, params }: Loader<{ account: string }>) => {
    const { coffre, queryClient } = coffreOf(context);
    const reads = async (freshness: Freshness) => (await loadShell(queryClient, coffre, freshness)).capabilities.canReadAudit;
    if (!(await tabOpens(reads))) throw redirect({ to: '/service-accounts/$account', params });
  },
};

export const settings = {
  loader: ({ context }: Loader) => {
    const { coffre, queryClient } = coffreOf(context);
    return loadSettings(queryClient, coffre);
  },
};

export const account = {};

type AccountSearch = { linked?: string; error?: string };

export const accountProfile = {
  validateSearch: (search: Record<string, unknown>): AccountSearch => {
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
    if (!(await ownSignIn(context))) throw redirect({ to: '/account' });
    const { principal } = await loadShell(queryClient, coffre);
    await Promise.all([
      queryClient.fetchQuery(queries.sessions(coffre)),
      ...(principal?.type === 'user' ? [queryClient.fetchQuery(queries.credentials(coffre, memberRef('user', principal.id), true))] : []),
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

async function ownSignIn(context: unknown): Promise<boolean> {
  const { coffre, queryClient } = coffreOf(context);
  const shell = await loadShell(queryClient, coffre);
  return shell.auth.signin !== null && shell.principal?.type === 'user';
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
  validateSearch: (search: Record<string, unknown>): { code?: string } => {
    const code = search.code;
    return typeof code === 'string' && code.length <= 16 ? { code } : {};
  },
  loaderDeps: ({ search }: { search: { code?: string } }) => ({ code: search.code }),
  loader: async ({ context, deps, location }: Loader & { deps: { code?: string } }) => {
    const { coffre, queryClient } = coffreOf(context);
    const shell = await loadShell(queryClient, coffre);
    if (shell.registrationRequired) throw redirect({ to: '/unregistered' });
    if (shell.principal === null) throw redirect({ to: '/login', search: { next: location.href } });
    if (deps.code === undefined) return null;
    if (!shell.auth.signin) return { ok: false as const, error: 'This instance has no CLI sign-in.' };
    const code = deps.code;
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
  loader: async ({ context, params, location }: Loader<{ approval: string }>) => {
    const { coffre, queryClient } = coffreOf(context);
    const shell = await loadShell(queryClient, coffre);
    if (shell.registrationRequired) throw redirect({ to: '/unregistered' });
    if (shell.principal === null) throw redirect({ to: '/login', search: { next: location.href } });
    return uiResult(() => coffre.approvals.get(params.approval));
  },
};

type AuthorizationSearch = RouteInput<'GET /oauth/authorizations'>;

export const oauthAuthorize = {
  validateSearch: (search: Record<string, unknown>): AuthorizationSearch => stringsOf(search),
  loaderDeps: ({ search }: { search: AuthorizationSearch }) => ({ request: search }),
  loader: async ({ context, deps, location }: Loader & { deps: { request: AuthorizationSearch } }) => {
    const { coffre, queryClient } = coffreOf(context);
    const shell = await loadShell(queryClient, coffre);
    if (shell.registrationRequired) throw redirect({ to: '/unregistered' });
    if (shell.principal === null) throw redirect({ to: '/login', search: { next: location.href } });
    const { request } = deps;
    return { request, email: shell.principal.id, result: await uiResult(() => coffre.oauth.describe(request)) };
  },
};
