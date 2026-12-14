import { createClient, type CoffreClient } from '@coffre/client';
import { createRouter as createTanStackRouter, type AnyRoute } from '@tanstack/react-router';
import { setupRouterSsrQueryIntegration } from '@tanstack/react-router-ssr-query';
import { NotFound, RouteError } from './components/route-states';
import { createQueryClient } from './lib/queries';
import { DEFAULT_PREFERENCES, requestPage } from './lib/page-context';
import { stepUpTransport } from './lib/step-up';
import { browserPreferences, type Preferences } from './lib/preferences';
import { parseSearch, stringifySearch } from './lib/search';
import type { CoffreContext } from './options';

export function createRouter<TRouteTree extends AnyRoute>(routeTree: TRouteTree) {
  const queryClient = createQueryClient();
  const page = typeof window === 'undefined' ? requestPage() : undefined;
  const context: RouterContext = {
    coffre: page?.client ?? browserClient(),
    queryClient,
    preferences: page?.preferences ?? (typeof window === 'undefined' ? DEFAULT_PREFERENCES : browserPreferences()),
  };
  const router = createTanStackRouter({
    routeTree,
    defaultPreload: 'intent',
    defaultStaleTime: 0,
    defaultPreloadStaleTime: 0,
    scrollRestoration: true,
    defaultNotFoundComponent: NotFound,
    defaultErrorComponent: RouteError,
    parseSearch,
    stringifySearch,
    ...(page?.cspNonce === undefined ? {} : { ssr: { nonce: page.cspNonce } }),
    context,
  });
  setupRouterSsrQueryIntegration({ router, queryClient });
  return router;
}

export type RouterContext = CoffreContext & { preferences: Preferences };

function browserClient(): CoffreClient {
  const url = typeof window === 'undefined' ? 'http://coffre.invalid' : window.location.origin;
  return createClient({ url, transport: stepUpTransport(url) });
}
