import type { z } from 'zod';

import { errorResponse, jsonResponse, readJson } from '../http.ts';
import type { ApiContext } from './context.ts';
import { ApiError, badRequest, notFound, noteTampered } from './errors.ts';
import { PARAMS, type Params, type Route } from './route.ts';
import { routes, type RouteInput, type RouteKey, type RouteOutput } from './routes.ts';

export const API_BODY_BYTES = 1024 * 1024;

const MAX_BODY_KEYS = 2000;

type AnyRoute = Route<string, z.ZodType | undefined, unknown, z.ZodType | undefined>;

type Compiled = {
  key: string;
  method: string;
  segments: ({ literal: string } | { param: string })[];
  def: AnyRoute;
};

const compiled: Compiled[] = Object.entries(routes).map(([key, def]) => {
  const [method, shape] = key.split(' ') as [string, string];
  return {
    key,
    method,
    segments: shape
      .split('/')
      .slice(1)
      .map((part) => (part.startsWith(':') ? { param: part.slice(1) } : { literal: part })),
    def: def as AnyRoute,
  };
});

function match(parts: string[], method: string): { route: Compiled; params: Record<string, string> } | { allowed: string[] } | null {
  let best: { route: Compiled; params: Record<string, string> } | null = null;
  const allowed = new Set<string>();
  for (const route of compiled) {
    if (route.segments.length !== parts.length) continue;
    const params: Record<string, string> = {};
    const fits = route.segments.every((segment, index) => {
      if ('literal' in segment) return segment.literal === parts[index];
      params[segment.param] = parts[index]!;
      return true;
    });
    if (!fits) continue;
    allowed.add(route.method);
    if (route.method !== method) continue;
    if (best === null || moreSpecific(route, best.route)) best = { route, params };
  }
  if (best !== null) return best;
  return allowed.size === 0 ? null : { allowed: [...allowed] };
}

function moreSpecific(a: Compiled, b: Compiled): boolean {
  for (let index = 0; index < a.segments.length; index += 1) {
    const aLiteral = 'literal' in a.segments[index]!;
    const bLiteral = 'literal' in b.segments[index]!;
    if (aLiteral !== bLiteral) return aLiteral;
  }
  return false;
}

export function routeParts(pathname: string): string[] {
  return pathname.replace(/^\/api/, '').split('/').filter(Boolean).map(decodeURIComponent);
}

export async function serveApi(request: Request, ctx: ApiContext): Promise<Response> {
  const url = new URL(request.url);
  let parts: string[];
  try {
    parts = routeParts(url.pathname);
  } catch {
    throw badRequest('the path is not valid percent-encoding');
  }
  const found = match(parts, request.method);
  if (found === null) throw notFound(`no route for ${url.pathname}`);
  if ('allowed' in found) {
    return errorResponse(new ApiError('method_not_allowed', `use ${found.allowed.join(' or ')}`), { allow: found.allowed.join(', ') });
  }
  const { def, key } = found.route;
  try {
    return await serveRoute(request, url, def, found.params, ctx);
  } catch (error) {
    noteTampered(error, key, ctx.shown.request);
    throw error;
  }
}

async function serveRoute(request: Request, url: URL, def: AnyRoute, params: Record<string, string>, ctx: ApiContext): Promise<Response> {
  checkParams(params);
  const raw = request.method === 'GET' ? Object.fromEntries(url.searchParams) : await readJson(request, API_BODY_BYTES, {});
  const query = request.method === 'GET' || def.query === undefined ? undefined : def.query.parse(Object.fromEntries(url.searchParams));
  return jsonResponse(await runChecked(def, params, raw, query, ctx));
}

function checkParams(params: Record<string, string>): void {
  for (const [name, value] of Object.entries(params)) {
    if (PARAMS[name] === undefined) continue;
    const parsed = PARAMS[name].safeParse(value);
    if (!parsed.success) throw badRequest(`"${value}" is not a valid ${name}`);
    params[name] = parsed.data;
  }
}

async function runChecked(def: AnyRoute, params: Record<string, string>, raw: unknown, query: unknown, ctx: ApiContext): Promise<unknown> {
  if (raw !== null && typeof raw === 'object' && !Array.isArray(raw) && Object.keys(raw).length > MAX_BODY_KEYS) {
    throw badRequest(`the body names more than ${MAX_BODY_KEYS} entries`);
  }
  const input = def.input === undefined ? undefined : def.input.parse(raw);
  return def.run(ctx, { params, input, query } as never);
}

export async function runRoute<K extends RouteKey>(key: K, params: Params<K>, input: RouteInput<K>, ctx: ApiContext, query: Record<string, string> = {}): Promise<RouteOutput<K>> {
  try {
    const checked: Record<string, string> = { ...params };
    checkParams(checked);
    const def = routes[key] as AnyRoute;
    return (await runChecked(def, checked, input ?? {}, def.query?.parse(query), ctx)) as RouteOutput<K>;
  } catch (error) {
    noteTampered(error, key, ctx.shown.request);
    throw error;
  }
}
