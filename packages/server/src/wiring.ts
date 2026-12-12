import { NO_MIDDLEWARE } from '@coffre/core/pages';

import type { CoffreRequest } from './scope.ts';

export { NO_MIDDLEWARE };

export const NO_COFFRE =
  "coffre is not in this request's context: the app's server entry hands it to Start with each request, " +
  '`handler.fetch(request, { context: coffre.request(env, ctx) })` in app/src/server.ts on Workers, `coffre.request(request)` on Node';

export function coffreOf(context: unknown): CoffreRequest {
  const coffre = (context as { coffre?: CoffreRequest } | undefined)?.coffre;
  if (coffre === undefined || typeof coffre.route !== 'function') throw new Error(NO_COFFRE);
  return coffre;
}

export function requireMiddleware(context: unknown): void {
  if ((context as { coffreMiddleware?: unknown } | undefined)?.coffreMiddleware !== true) throw new Error(NO_MIDDLEWARE);
}
