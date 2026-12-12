import type { Preferences } from '@coffre/core/pages';

import { coffreRoute, respond, type PageContext as Rendered } from './app.ts';
import type { Admission } from './behind-access.ts';
import { ApiError } from './api/errors.ts';
import { errorResponse } from './http.ts';
import type { CoffreRuntime } from './runtime.ts';

export type { Preferences };

export type PageContext = Rendered & CoffreContext;

export type CoffreRequest = {
  route(request: Request): Promise<Response>;
  respond(request: Request, render: (context: PageContext) => Promise<Response>): Promise<Response>;
};

export type CoffreContext = { coffre: CoffreRequest };

export function requestScope(
  runtime: CoffreRuntime,
  sourceIp: (request: Request) => string | null,
  track: (work: Promise<unknown>) => void = () => {},
): CoffreRequest {
  const tracked = <T>(work: Promise<T>): Promise<T> => {
    track(work);
    return work;
  };
  const route = (request: Request, access?: Admission) =>
    tracked(
      (async () => {
        try {
          return (await coffreRoute(request, runtime, sourceIp(request), track, access)) ?? errorResponse(new ApiError('not_found', 'no such path'));
        } catch (error) {
          return errorResponse(error);
        }
      })(),
    );
  const scope: CoffreRequest = {
    route: (request) => route(request),
    respond: (request, render) =>
      tracked(respond(request, runtime, sourceIp(request), (page, access) => render({ ...page, coffre: { ...scope, route: (inner) => route(inner, access) } }))),
  };
  return scope;
}
