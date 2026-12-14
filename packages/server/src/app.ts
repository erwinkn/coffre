import type { CoffreClient } from '@coffre/client';
import { preferencesIn, type Preferences } from '@coffre/core/pages';
import { isUnreachable } from '@coffre/db/dialect';
import { migrated } from '@coffre/db/schema-version';

import { ApiError } from './api/errors.ts';
import { admit, type Admission } from './behind-access.ts';
import { exchangeToken, renewWorkload, signInWorkload } from './exchange.ts';
import { fetchApi, isSameOrigin, pageClient } from './fetch-api.ts';
import { errorResponse, jsonResponse, methodNotAllowed } from './http.ts';
import { mcpEndpoint } from './mcp/endpoint.ts';
import { authorizationServer, oauthRegister, oauthRevoke, oauthToken, protectedResource } from './mcp/http.ts';
import { pluginRoute } from './plugins.ts';
import type { CoffreRuntime } from './runtime.ts';
import { cspNonce, setSecurityHeaders } from './security-headers.ts';
import { finishSignin, logout, pollDevice, PROVIDER_PATH, signOut, startDevice, startSignin } from './signin.ts';

type Handler = (request: Request, runtime: CoffreRuntime, sourceIp: string | null, track: (work: Promise<unknown>) => void, access: Admission | undefined) => Promise<Response>;

const PATHS: Record<string, { method: 'GET' | 'POST'; handler: Handler; browserForm?: true }> = {
  '/livez': { method: 'GET', handler: async () => jsonResponse({ ok: true }) },
  '/readyz': {
    method: 'GET',
    handler: async (_request, runtime) => {
      const readiness = await ready(runtime);
      return jsonResponse(readiness, readiness.ok ? 200 : 503);
    },
  },
  '/api/auth/device': { method: 'POST', handler: startDevice },
  '/api/auth/device/token': { method: 'POST', handler: pollDevice },
  '/api/auth/logout': { method: 'POST', handler: logout },
  '/auth/signout': { method: 'POST', handler: signOut, browserForm: true },
  '/api/auth/oidc': { method: 'POST', handler: (request, runtime, sourceIp, track) => exchangeToken(request, runtime, sourceIp, track) },
  '/api/auth/workload': { method: 'POST', handler: signInWorkload },
  '/api/auth/workload/renew': { method: 'POST', handler: renewWorkload },
  '/api/auth/workload/narrow': { method: 'POST', handler: async () => errorResponse(new ApiError('not_implemented', 'narrowing a session is not served yet')) },
  '/.well-known/oauth-protected-resource': { method: 'GET', handler: protectedResource },
  '/.well-known/oauth-protected-resource/mcp': { method: 'GET', handler: protectedResource },
  '/.well-known/oauth-authorization-server': { method: 'GET', handler: authorizationServer },
  '/api/oauth/token': { method: 'POST', handler: oauthToken },
  '/api/oauth/register': { method: 'POST', handler: oauthRegister },
  '/api/oauth/revoke': { method: 'POST', handler: oauthRevoke },
  '/mcp': { method: 'POST', handler: mcpEndpoint },
};

const UNCHECKED = new Set(['/livez', '/readyz', '/api/auth', '/api/auth/passkey']);

export function checked(runtime: CoffreRuntime, pathname: string): boolean {
  return runtime.auth.mode === 'cloudflare' && !UNCHECKED.has(pathname);
}

export async function coffreRoute(request: Request, runtime: CoffreRuntime, sourceIp: string | null, track: (work: Promise<unknown>) => void = () => {}, access?: Admission): Promise<Response | null> {
  const { pathname } = new URL(request.url);
  if (access === undefined && checked(runtime, pathname)) {
    const admitted = await admit(request, runtime, sourceIp);
    const response = await coffreRoute(request, runtime, sourceIp, track, admitted);
    return response === null ? null : withCookies(response, admitted.cookies);
  }
  const exact = PATHS[pathname];
  if (exact !== undefined) {
    const method = request.method === 'HEAD' && exact.method === 'GET' ? 'GET' : request.method;
    if (method !== exact.method) return methodNotAllowed([exact.method]);
    if (exact.browserForm && !isSameOrigin(request, runtime.publicUrl)) return errorResponse(new ApiError('cross_origin', 'this must be sent from coffre itself'));
    return exact.handler(request, runtime, sourceIp, track, access);
  }
  if (pathname === '/api' || pathname.startsWith('/api/')) return fetchApi(request, runtime, { sourceIp, ...(access === undefined ? {} : { access }) });
  const provider = PROVIDER_PATH.exec(pathname);
  if (provider !== null) {
    if (request.method !== 'GET') return methodNotAllowed(['GET']);
    const [, step, id] = provider;
    if (id !== undefined) return step === 'signin' ? startSignin(request, runtime, id) : finishSignin(request, runtime, sourceIp, id);
  }
  return pluginRoute(request, runtime, sourceIp, track);
}

export type PageContext = { cspNonce: string; client: CoffreClient; preferences: Preferences };

function withCookies(response: Response, cookies: readonly string[]): Response {
  if (cookies.length === 0) return response;
  let answer = response;
  try {
    for (const cookie of cookies) answer.headers.append('set-cookie', cookie);
  } catch {
    answer = new Response(response.body, response);
    for (const cookie of cookies) answer.headers.append('set-cookie', cookie);
  }
  return answer;
}

export async function respond(
  request: Request,
  runtime: CoffreRuntime,
  sourceIp: string | null,
  render: (context: PageContext, access: Admission | undefined) => Promise<Response>,
): Promise<Response> {
  const nonce = cspNonce();
  let response: Response;
  let access: Admission | undefined;
  try {
    const { pathname } = new URL(request.url);
    const open = SERVED_WHILE_MIGRATING.has(pathname) || (await schemaReady(runtime));
    if (open && checked(runtime, pathname)) access = await admit(request, runtime, sourceIp);
    response = open
      ? await render({ cspNonce: nonce, client: pageClient(request, runtime, sourceIp, access), preferences: preferencesIn(request.headers.get('cookie')) }, access)
      : migrating(request);
  } catch (error) {
    response = errorResponse(error);
  }
  if (access !== undefined) response = withCookies(response, access.cookies);
  const auth = runtime.auth;
  const options = {
    nonce,
    publicUrl: runtime.publicUrl,
    formOrigins: auth.mode === 'cloudflare' ? [auth.access.issuer] : [],
  };
  try {
    return setSecurityHeaders(response, options);
  } catch (error) {
    return setSecurityHeaders(errorResponse(error), options);
  }
}

const SERVED_WHILE_MIGRATING = new Set(['/livez', '/readyz']);

export async function schemaReady(runtime: CoffreRuntime): Promise<boolean> {
  if (!runtime.schema.migrated) {
    try {
      runtime.schema.migrated = await migrated(runtime.db);
    } catch (error) {
      if (isUnreachable(error)) return true;
      throw error;
    }
  }
  return runtime.schema.migrated;
}

const MIGRATING = "coffre's database lacks this version's migrations: an owner runs `coffre migrate`, as every deploy does first";

export function migrating(request: Request): Response {
  if (!(request.headers.get('accept') ?? '').includes('text/html')) return errorResponse(new ApiError('migrating', MIGRATING), { 'retry-after': '30' });
  const page =
    '<!doctype html><html lang="en"><meta charset="utf-8"><title>coffre is migrating</title>' +
    "<p>coffre's database lacks this version's migrations. An owner runs <code>coffre migrate</code>, as every deploy does first; this page works once it has.</p></html>";
  return new Response(page, { status: 503, headers: { 'content-type': 'text/html; charset=utf-8', 'retry-after': '30' } });
}

async function ready(runtime: CoffreRuntime): Promise<{ ok: boolean }> {
  try {
    return { ok: await migrated(runtime.db) };
  } catch {
    return { ok: false };
  }
}
