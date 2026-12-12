import type {} from '@tanstack/react-start';

import { coffreOf, requireMiddleware } from './wiring.ts';

const handlers = {
  ANY: ({ request, context }: { request: Request; context: unknown }) => {
    requireMiddleware(context);
    return coffreOf(context).route(request);
  },
};

const route = { server: { handlers } };

export const api = route;
export const auth = route;
export const livez = route;
export const readyz = route;
export const mcp = route;
export const wellKnown = route;
export const plugin = route;
