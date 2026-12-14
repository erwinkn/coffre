import { createClient, type CoffreClient } from '@coffre/client';
import { tokenKind, type AuthConfig } from '@coffre/core/identity';
import type { Called, Presented } from '@coffre/core/vault';

import { callerOf } from './api/context.ts';
import { ApiError } from './api/errors.ts';
import { serveApi } from './api/router.ts';
import { bearerToken, presented, sessionCookie, sessionCookieName } from './auth.ts';
import { BROWSERS_ONLY, machineCredential, unadmitted, unregisteredMe, type Admission } from './behind-access.ts';
import { errorResponse, jsonResponse, methodNotAllowed } from './http.ts';
import type { CoffreRuntime } from './runtime.ts';
import { dpopToken, provenSession, SessionRefused, sessionStopped, withNonce } from './sessions.ts';
import { describeSignin, pendingPasskey } from './signin.ts';

export type ApiCredential = { token: string; ambient: boolean };

export function apiCredential(request: Request, auth: AuthConfig, access?: Admission): ApiCredential | null {
  if (auth.mode === 'cloudflare') {
    if (machineCredential(request) !== null) throw new ApiError('unauthenticated', BROWSERS_ONLY, 'browsers_only');
    return access?.session == null ? null : { token: access.session, ambient: true };
  }
  const header = bearerToken(request);
  if (header !== null) return { token: header, ambient: false };
  const cookie = sessionCookie(request, auth);
  return cookie === null ? null : { token: cookie, ambient: true };
}

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

export function isSameOrigin(request: Request, publicUrl: string): boolean {
  const site = request.headers.get('sec-fetch-site');
  if (site !== null) return site === 'same-origin';
  return request.headers.get('origin') === publicUrl;
}

type AskCaller = (shown: Presented, activity: boolean) => Promise<Called>;

export async function fetchApi(request: Request, runtime: CoffreRuntime, options: { sourceIp: string | null; caller?: AskCaller; page?: Request; access?: Admission }): Promise<Response> {
  const { access } = options;
  const { pathname } = new URL(request.url);
  if (pathname === '/api/auth') {
    return request.method === 'GET' || request.method === 'HEAD' ? describeSignin(options.page ?? request, runtime, options.sourceIp) : methodNotAllowed(['GET']);
  }
  if (pathname === '/api/auth/passkey') {
    if (request.method !== 'GET' && request.method !== 'POST') return methodNotAllowed(['GET', 'POST']);
    return pendingPasskey(request, runtime, options.sourceIp, options.page);
  }
  let nonce: string | null = null;
  let response: Response;
  try {
    const session = runtime.auth.mode === 'cloudflare' ? null : dpopToken(request);
    let shown: Presented;
    let crossSite = false;
    if (session !== null) {
      const proven = await provenSession(request, runtime, session);
      nonce = proven.nonce;
      shown = presented(session, options.sourceIp, proven.proof);
    } else {
      const credential = apiCredential(request, runtime.auth, access);
      if (credential === null) {
        if (access?.unregistered == null) throw unadmitted(access);
        if (request.method === 'GET' && pathname === '/api/me') return jsonResponse(unregisteredMe(access.unregistered));
        throw new ApiError('registration_required', access.why);
      }
      if (credential.ambient && !SAFE_METHODS.has(request.method) && !isSameOrigin(request, runtime.publicUrl)) {
        throw new ApiError('cross_origin', 'a change sent with a browser session must come from coffre itself');
      }
      const kind = tokenKind(credential.token);
      if (kind === 'handle') {
        throw new ApiError('forbidden', "a handle stands in for secrets, and only coffre's credential proxy takes one: sign in to use the API", 'handle');
      }
      if (kind === 'mcp' || kind === 'mcp-refresh') throw new ApiError('unauthenticated', "an MCP client's token is good at /mcp alone");
      if (kind === 'workload') {
        throw new ApiError('unauthenticated', "a workload's session is sent with its key's proof, Authorization: DPoP, never as a bearer token", 'workload');
      }
      shown = presented(credential.token, options.sourceIp);
      crossSite = credential.ambient && !(options.page === undefined ? isSameOrigin(request, runtime.publicUrl) : topLevel(options.page));
    }
    const initiator = options.page ?? request;
    const site = initiator.headers.get('sec-fetch-site');
    const origin = initiator.headers.get('origin');
    const activity = (SAFE_METHODS.has(request.method) || pathname === '/api/auth/challenge') &&
      (site === null || site === 'none' || site === 'same-origin') &&
      (origin === null || origin === runtime.publicUrl) && (options.page === undefined || topLevel(initiator));
    const ask: AskCaller = options.caller ?? ((from, active) => callerOf(runtime.vault, from, active));
    let asked: Promise<Called> | undefined;
    const headers = new Headers();
    response = await serveApi(request, {
      ...(isSameOrigin(request, runtime.publicUrl) ? { browser: { challengeKey: runtime.challengeKey, headers } } : {}),
      db: runtime.db,
      vault: runtime.vault,
      shown,
      caller: (wanted) => (wanted?.head === true ? callerOf(runtime.vault, { ...shown, head: true }, activity) : (asked ??= ask(shown, activity))),
      crossSite,
      auth: runtime.auth,
      plugins: runtime.plugins,
      rotateAfterDays: runtime.rotateAfterDays,
      transport: runtime.transport,
    });
    for (const cookie of headers.getSetCookie()) response.headers.append('set-cookie', cookie);
  } catch (error) {
    response = error instanceof SessionRefused ? error.response : errorResponse(nonce === null ? error : sessionStopped(error, options.sourceIp));
  }
  if (nonce !== null) return withNonce(response, nonce);
  if (response.status === 401 && access?.session != null) access.ended();
  return response;
}

function topLevel(page: Request): boolean {
  const dest = page.headers.get('sec-fetch-dest');
  return dest === null || dest === 'document';
}

export function pageCredential(page: Request, auth: AuthConfig): Record<string, string> {
  const token = sessionCookie(page, auth);
  return token === null ? {} : { cookie: `${sessionCookieName(auth)}=${encodeURIComponent(token)}` };
}

export function pageClient(page: Request, runtime: CoffreRuntime, sourceIp: string | null, access?: Admission): CoffreClient {
  return inProcess(new URL(page.url).origin, pageCredential(page, runtime.auth), runtime, { sourceIp, page, ...(access === undefined ? {} : { access }) });
}

export function tokenClient(token: string, runtime: CoffreRuntime, sourceIp: string | null): CoffreClient {
  return inProcess(runtime.publicUrl, { authorization: `Bearer ${token}` }, runtime, { sourceIp });
}

function inProcess(url: string, headers: Record<string, string>, runtime: CoffreRuntime, options: { sourceIp: string | null; page?: Request; access?: Admission }): CoffreClient {
  let asked: Promise<Called> | undefined;
  const caller: AskCaller = (shown, activity) => (asked ??= callerOf(runtime.vault, shown, activity));
  return createClient({ url, headers: () => headers, transport: (request) => fetchApi(request, runtime, { ...options, caller }) });
}
