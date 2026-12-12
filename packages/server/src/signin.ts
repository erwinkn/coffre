import { DEVICE_TTL_SECONDS } from '@coffre/core/access';
import {
  ACCESS_JWT_HEADER,
  generateToken,
  hashToken,
  seal,
  SigninError,
  tokenKind,
  unseal,
  type AuthConfig,
  type PendingSignin,
  type SigninConfig,
  type SigninProfile,
  type SigninProvider,
} from '@coffre/core/identity';
import { PASSKEY_CHALLENGE_TTL_MS, drawChallenge, verifyChallengeTag } from '@coffre/core/passkeys';
import { emailAddress } from '@coffre/core/schemas';
import type { Account, Answers, Asked, Change, Refused } from '@coffre/core/vault';
import { z } from 'zod';

import { ApiError, noteTampered, notFound, refusal } from './api/errors.ts';
import { readCookie, sessionCookie, sessionCookieName, presented } from './auth.ts';
import { unadmitted, type Admission } from './behind-access.ts';
import { waitingDeviceLogins } from './db/queries/signin.ts';
import { apiCredential, isSameOrigin } from './fetch-api.ts';
import { errorResponse, jsonResponse, readJson } from './http.ts';
import { challengeOptions, registrationBody, touchBody } from './passkeys.ts';
import { logged } from '@coffre/db/dialect';
import type { CoffreRuntime } from './runtime.ts';
import { dpopToken, provenSession, SessionRefused, withNonce } from './sessions.ts';

export function callbackUrl(config: SigninConfig, providerId: string): string {
  return `${config.publicUrl}/auth/callback/${providerId}`;
}

function secure(auth: AuthConfig): boolean {
  return auth.mode === 'cloudflare' || auth.signin.publicUrl.startsWith('https:');
}

export function pendingCookieName(auth: AuthConfig): string {
  return secure(auth) ? '__Host-coffre_signin' : 'coffre_signin';
}

export function cookieHeader(
  auth: AuthConfig,
  name: string,
  value: string,
  maxAgeSeconds: number,
): string {
  return [
    `${name}=${value}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${Math.max(0, Math.floor(maxAgeSeconds))}`,
    ...(secure(auth) ? ['Secure'] : []),
  ].join('; ');
}

export function clearCookieHeader(auth: AuthConfig, name: string): string {
  return cookieHeader(auth, name, '', 0);
}

export function safeNext(raw: string | null, publicUrl: string): string {
  if (raw === null || !raw.startsWith('/') || raw.startsWith('//') || raw.startsWith('/\\')) {
    return '/projects';
  }
  try {
    const url = new URL(raw, publicUrl);
    if (url.origin !== new URL(publicUrl).origin || url.pathname.startsWith('//')) return '/projects';
    if (url.pathname === '/login' || url.pathname.startsWith('/auth/signin/')) return '/projects';
    return `${url.pathname}${url.search}${url.hash}`;
  } catch {
    return '/projects';
  }
}

export function redirectResponse(location: string, cookies: string[] = [], status = 302): Response {
  const headers = new Headers({ location, 'cache-control': 'no-store' });
  for (const cookie of cookies) headers.append('set-cookie', cookie);
  return new Response(null, { status, headers });
}

export function describeUserAgent(userAgent: string | null): string | null {
  if (userAgent === null || userAgent === '') return null;
  const browser =
    /Edg\//.test(userAgent) ? 'Edge'
    : /Firefox\//.test(userAgent) ? 'Firefox'
    : /Chrome\//.test(userAgent) ? 'Chrome'
    : /Safari\//.test(userAgent) ? 'Safari'
    : null;
  const system =
    /Windows/.test(userAgent) ? 'Windows'
    : /iPhone|iPad/.test(userAgent) ? 'iOS'
    : /Mac OS X/.test(userAgent) ? 'macOS'
    : /Android/.test(userAgent) ? 'Android'
    : /Linux/.test(userAgent) ? 'Linux'
    : null;
  if (browser === null && system === null) return userAgent.slice(0, 60);
  return [browser ?? 'Browser', system].filter(Boolean).join(' on ');
}

export function publicProviders(config: SigninConfig) {
  return config.providers.map(({ id, label, brand }) => ({ id, label, brand }));
}

type Path = (request: Request, runtime: CoffreRuntime, sourceIp: string | null, track?: unknown, access?: Admission) => Promise<Response>;

const minutesOf = (minutes: number) => Math.max(1, Math.round(minutes));

const hashed = (token: string) => hashToken(token).toString('hex');

export function browserCredential(token: string, hours: number, label: string | null) {
  return { token: hashed(token), minutes: minutesOf(hours * 60), label };
}

async function ask<O extends Change['op']>(runtime: CoffreRuntime, change: Asked<O>): Promise<{ answer: Answers[O] } | Refused> {
  return runtime.vault.change<O>(change);
}

function refused(route: string, request: string | null, code: string, cookies: string[] = []): Response {
  const error = refusal(code);
  noteTampered(error, route, request);
  const response = errorResponse(error);
  for (const cookie of cookies) response.headers.append('set-cookie', cookie);
  return response;
}

export type AuthInfo = {
  signin: { title: string; note: string | null; providers: ReturnType<typeof publicProviders> } | null;
  access: { assertion: boolean } | null;
};

export const describeSignin: Path = async (request, runtime) => {
  const { auth } = runtime;
  const info: AuthInfo = {
    signin: auth.mode === 'signin' ? { title: auth.signin.page.title, note: auth.signin.page.note, providers: publicProviders(auth.signin) } : null,
    access: auth.mode === 'cloudflare' ? { assertion: (request.headers.get(ACCESS_JWT_HEADER) ?? '').trim() !== '' } : null,
  };
  return jsonResponse(info);
};

type Pending = PendingSignin & {
  provider: string;
  next: string;
  link: string | null;
};

const PENDING_TTL_SECONDS = 10 * 60;

export const PROVIDER_PATH = /^\/auth\/(signin|callback)\/([a-z0-9-]{1,32})$/;

export async function startSignin(request: Request, runtime: CoffreRuntime, providerId: string): Promise<Response> {
  const { auth } = runtime;
  if (auth.mode !== 'signin') return redirectResponse('/login');
  const url = new URL(request.url);
  const linking = url.searchParams.get('link') === '1';
  const back = linking ? '/account' : '/login';
  const provider = auth.signin.providers.find((candidate) => candidate.id === providerId);
  if (provider === undefined) return redirectResponse(`${back}?error=unknown_provider`);
  let link: string | null = null;
  if (linking) {
    const session = sessionCookie(request, auth);
    if (session === null) return redirectResponse('/login?next=/account');
    link = hashed(session);
  }
  let started;
  try {
    started = await provider.start(callbackUrl(auth.signin, provider.id));
  } catch (error) {
    if (!(error instanceof SigninError)) console.error('sign-in start failed', logged(error));
    return redirectResponse(`${back}?error=provider_unavailable`);
  }
  const pending: Pending = {
    state: started.pending.state,
    codeVerifier: started.pending.codeVerifier,
    nonce: started.pending.nonce,
    provider: provider.id,
    next: linking ? '/account' : safeNext(url.searchParams.get('next'), auth.signin.publicUrl),
    link,
  };
  return redirectResponse(started.url.href, [cookieHeader(auth, pendingCookieName(auth), seal(runtime.signinKey, pending, PENDING_TTL_SECONDS), PENDING_TTL_SECONDS)]);
}

export async function finishSignin(request: Request, runtime: CoffreRuntime, sourceIp: string | null, providerId: string): Promise<Response> {
  const { auth } = runtime;
  if (auth.mode !== 'signin') return redirectResponse('/login');
  const clearPending = clearCookieHeader(auth, pendingCookieName(auth));
  const pending = unseal<Pending>(runtime.signinKey, readCookie(request, pendingCookieName(auth)));
  const back = pending?.link != null ? '/account' : '/login';
  const fail = (code: string) => redirectResponse(`${back}?${new URLSearchParams({ error: code })}`, [clearPending]);

  if (pending === null || pending.provider !== providerId) return fail('state_mismatch');
  const provider = auth.signin.providers.find((candidate) => candidate.id === providerId);
  if (provider === undefined) return fail('unknown_provider');
  let account: Account;
  try {
    account = accountOf(provider, await provider.finish(new URL(request.url), callbackUrl(auth.signin, provider.id), pending));
  } catch (error) {
    if (error instanceof SigninError) {
      if (error.code === 'provider_unavailable' || error.code === 'invalid_response') console.warn(`sign-in with ${provider.id} failed: ${error.message}`, logged(error.cause) ?? '');
      return fail(error.code);
    }
    console.error('sign-in callback failed', logged(error));
    return fail('provider_unavailable');
  }

  try {
    const route = `GET /auth/callback/${provider.id}`;
    const session = sessionCookie(request, auth);
    if (pending.link !== null) {
      if (session === null || hashed(session) !== pending.link) return fail('link_session');
      const shown = presented(session, sourceIp);
      const linked = await ask<'account.link'>(runtime, { ...shown, op: 'account.link', account });
      if (!('refused' in linked)) return redirectResponse(`/account?${new URLSearchParams({ linked: provider.id })}`, [clearPending]);
      if (linked.refused === 'unauthenticated' || linked.refused === 'no_access') return fail('link_session');
      if (['already_linked', 'fresh_check_required', 'add_passkey'].includes(linked.refused)) return fail(linked.refused);
      return refused(route, shown.request, linked.refused, [clearPending]);
    }

    const token = generateToken('browser');
    const trace = { request: crypto.randomUUID(), ip: sourceIp };
    const signedIn = await ask<'signin'>(runtime, {
      ...trace,
      op: 'signin',
      account,
      session: browserCredential(token, auth.signin.browserSessionHours, describeUserAgent(request.headers.get('user-agent'))),
      replaces: session === null ? null : hashed(session),
    });
    if ('refused' in signedIn) {
      const code = signedIn.refused;
      if (code === 'touch_required' || code === 'passkey_needed') {
        const step = code === 'touch_required' ? 'assert' : 'enroll';
        const challenge = drawChallenge(runtime.challengeKey, signinPurpose(step, account));
        const value: PendingPasskey = { step, account, challenge, next: pending.next, replaces: session === null ? null : hashed(session) };
        const ttl = PASSKEY_CHALLENGE_TTL_MS / 1000;
        return redirectResponse('/auth/passkey', [clearPending, cookieHeader(auth, passkeyCookie(auth), seal(runtime.signinKey, value, ttl), ttl)]);
      }
      if (code === 'not_registered') return fail(account.emails.length === 0 ? 'no_verified_email' : code);
      if (code === 'deactivated' || code === 'account_mismatch') return fail(code);
      return refused(route, trace.request, code, [clearPending]);
    }
    const maxAge = (Date.parse(signedIn.answer.expiresAt) - Date.now()) / 1000;
    return redirectResponse(pending.next, [clearPending, cookieHeader(auth, sessionCookieName(auth), token, maxAge)]);
  } catch (error) {
    const response = errorResponse(error);
    response.headers.append('set-cookie', clearPending);
    return response;
  }
}

type PendingPasskey = { step: 'assert' | 'enroll'; account: Account; challenge: string; next: string; replaces: string | null };
export type PendingPasskeyInfo = { pending: (Pick<PendingPasskey, 'step' | 'challenge' | 'next'> & ReturnType<typeof challengeOptions> & { provider: string }) | null };
const passkeyCookie = (auth: AuthConfig) => secure(auth) ? '__Host-coffre_passkey' : 'coffre_passkey';
const signinPurpose = (step: PendingPasskey['step'], account: Account) => `signin:${step}:${account.provider}:${account.issuer}:${account.subject}`;

export async function pendingPasskey(request: Request, runtime: CoffreRuntime, sourceIp: string | null, page?: Request): Promise<Response> {
  const { auth } = runtime;
  const name = passkeyCookie(auth);
  const pending = unseal<PendingPasskey>(runtime.signinKey, readCookie(request.method === 'GET' ? page ?? request : request, name));
  const valid = auth.mode === 'signin' && (pending?.step === 'assert' || pending?.step === 'enroll');
  if (request.method === 'GET') {
    if (!valid) return jsonResponse({ pending: null });
    const { account, next, step, challenge } = pending;
    return jsonResponse({ pending: { step, challenge, next, provider: account.provider, ...challengeOptions(runtime.publicUrl, account.emails[0] ?? account.subject) } } satisfies PendingPasskeyInfo);
  }
  if (!isSameOrigin(request, runtime.publicUrl)) return errorResponse(new ApiError('cross_origin', 'complete sign-in from coffre itself'));
  if (!valid) return errorResponse(new ApiError('bad_request', 'start sign-in again'));
  const clear = clearCookieHeader(auth, name);
  try {
    const { account, step, challenge, replaces } = pending;
    const raw = await readJson(request, 32 * 1024);
    const parsed = (step === 'assert' ? touchBody : registrationBody).safeParse(raw);
    if (!parsed.success) return errorResponse(refusal('touch_failed'));
    const proof = parsed.data;
    const submitted = 'touch' in proof ? proof.touch : proof.passkey;
    if (submitted.challenge !== challenge || !verifyChallengeTag(runtime.challengeKey, challenge, signinPurpose(step, account)).ok) return errorResponse(refusal('touch_failed'));
    const token = generateToken('browser');
    const trace = { request: crypto.randomUUID(), ip: sourceIp };
    const origin = runtime.publicUrl;
    const signed = await ask<'signin'>(runtime, { ...trace, op: 'signin', account, replaces,
      session: browserCredential(token, auth.signin.browserSessionHours, describeUserAgent(request.headers.get('user-agent'))),
      passkey: 'touch' in proof ? { origin, touch: proof.touch } : { origin, add: proof.passkey },
    });
    if ('refused' in signed) {
      const response = refused('POST /api/auth/passkey', trace.request, signed.refused);
      if (response.status !== 503 && signed.refused !== 'touch_failed') response.headers.append('set-cookie', clear);
      return response;
    }
    const response = jsonResponse({ next: pending.next });
    response.headers.append('set-cookie', clear);
    response.headers.append('set-cookie', cookieHeader(auth, sessionCookieName(auth), token, (Date.parse(signed.answer.expiresAt) - Date.now()) / 1000));
    return response;
  } catch (error) {
    const response = errorResponse(error);
    if (response.status !== 503) response.headers.append('set-cookie', clear);
    return response;
  }
}

const MAX_EMAILS = 20;

function accountOf(provider: SigninProvider, profile: SigninProfile): Account {
  const { subject, emails } = profile ?? {};
  if (typeof subject !== 'string' || subject.length === 0 || subject.length > 255 || !Array.isArray(emails)) {
    throw new SigninError('invalid_response', `sign-in provider ${provider.id} returned a malformed profile`);
  }
  const addresses = emails
    .filter((email): email is string => typeof email === 'string')
    .map((email) => email.trim().toLowerCase())
    .filter((email) => emailAddress.safeParse(email).success);
  return { provider: provider.id, issuer: hashed(provider.issuer), subject, emails: [...new Set(addresses)].slice(0, MAX_EMAILS) };
}

export const signOut: Path = async (request, runtime, sourceIp, _track, access) => {
  const { auth } = runtime;
  const behindAccess = auth.mode === 'cloudflare';
  access?.ended();
  const clear = behindAccess ? [] : [clearCookieHeader(auth, sessionCookieName(auth))];
  const session = behindAccess ? (access?.session ?? null) : sessionCookie(request, auth);
  if (session !== null) {
    const shown = presented(session, sourceIp);
    const ended = await ask<'credential.end'>(runtime, { ...shown, op: 'credential.end', credential: null, of: null });
    if ('refused' in ended && ended.refused !== 'unauthenticated') return refused('POST /auth/signout', shown.request, ended.refused, clear);
  }
  return redirectResponse(behindAccess ? '/cdn-cgi/access/logout' : '/login', clear, 303);
};

export const logout: Path = async (request, runtime, sourceIp, _track, access) => {
  const session = runtime.auth.mode === 'cloudflare' ? null : dpopToken(request);
  if (session !== null) return sessionLogout(request, runtime, session, sourceIp);
  try {
    const credential = apiCredential(request, runtime.auth, access);
    if (credential === null) throw unadmitted(access);
    if (credential.ambient && !isSameOrigin(request, runtime.publicUrl)) throw new ApiError('cross_origin', 'a change sent with a browser session must come from coffre itself');
    if (tokenKind(credential.token) === 'workload') throw new ApiError('unauthenticated', "a workload's session signs out with its key's proof, Authorization: DPoP, never as a bearer token", 'workload');
    access?.ended();
    const shown = presented(credential.token, sourceIp);
    const ended = await ask<'credential.end'>(runtime, { ...shown, op: 'credential.end', credential: null, of: null });
    if ('refused' in ended && ended.refused !== 'unauthenticated') return refused('POST /api/auth/logout', shown.request, ended.refused);
    return jsonResponse({ signedOut: true });
  } catch (error) {
    return errorResponse(error);
  }
};

async function sessionLogout(request: Request, runtime: CoffreRuntime, session: string, sourceIp: string | null): Promise<Response> {
  let nonce: string | null = null;
  try {
    const proven = await provenSession(request, runtime, session);
    nonce = proven.nonce;
    const shown = presented(session, sourceIp, proven.proof);
    const ended = await ask<'credential.end'>(runtime, { ...shown, op: 'credential.end', credential: null, of: null });
    const response = 'refused' in ended && ended.refused !== 'unauthenticated' ? refused('POST /api/auth/logout', shown.request, ended.refused) : jsonResponse({ signedOut: true });
    return withNonce(response, nonce);
  } catch (error) {
    if (error instanceof SessionRefused) return error.response;
    const response = errorResponse(error);
    return nonce === null ? response : withNonce(response, nonce);
  }
}

const DEVICE_BODY_BYTES = 4 * 1024;
const deviceStart = z.object({ client_label: z.string().trim().max(120).refine((label) => Buffer.from(label).toString() === label && !label.includes('\0'), 'the label is not text').optional() });
const devicePoll = z.object({ device_code: z.string().min(1).max(128) });

const DEVICE_POLL_SECONDS = 5;
const DEVICE_WAITING_PER_IP = 5;
const DEVICE_WAITING = 200;
const DEVICE_DRAWS = 4;

const USER_CODE_ALPHABET = 'BCDFGHJKLMNPQRSTVWXZ';

function userCode(): string {
  const chars: string[] = [];
  while (chars.length < 8) {
    for (const byte of crypto.getRandomValues(new Uint8Array(16))) {
      if (byte < 240 && chars.length < 8) chars.push(USER_CODE_ALPHABET[byte % 20]!);
    }
  }
  return `${chars.slice(0, 4).join('')}-${chars.slice(4).join('')}`;
}

export function normalizeUserCode(input: string): string | null {
  const letters = input.toUpperCase().replace(/[^A-Z]/g, '');
  if (letters.length !== 8 || [...letters].some((c) => !USER_CODE_ALPHABET.includes(c))) return null;
  return `${letters.slice(0, 4)}-${letters.slice(4)}`;
}

export const startDevice: Path = async (request, runtime, sourceIp) => {
  const { auth } = runtime;
  if (auth.mode !== 'signin') return errorResponse(notFound('device login needs signin mode'));
  try {
    const input = deviceStart.parse(await readJson(request, DEVICE_BODY_BYTES, {}));
    const waiting = await waitingDeviceLogins(runtime.db, sourceIp, new Date());
    if (waiting.here >= DEVICE_WAITING_PER_IP || waiting.all >= DEVICE_WAITING) {
      return jsonResponse({ error: 'slow_down', message: 'too many sign-in requests are waiting; try again in a few minutes' }, 429);
    }
    const trace = { request: crypto.randomUUID(), ip: sourceIp };
    for (let draw = 0; draw < DEVICE_DRAWS; draw += 1) {
      const deviceCode = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url');
      const code = userCode();
      const started = await ask<'device.start'>(runtime, { ...trace, op: 'device.start', code: hashed(deviceCode), userCode: code, label: input.client_label || null });
      if ('refused' in started) {
        if (started.refused === 'taken') continue;
        return refused('POST /api/auth/device', trace.request, started.refused);
      }
      const verificationUri = `${auth.signin.publicUrl}/auth/device`;
      return jsonResponse({
        device_code: deviceCode,
        user_code: code,
        verification_uri: verificationUri,
        verification_uri_complete: `${verificationUri}?code=${code}`,
        expires_in: DEVICE_TTL_SECONDS,
        interval: DEVICE_POLL_SECONDS,
      });
    }
    throw new ApiError('unavailable', 'coffre could not draw a free code; try again');
  } catch (error) {
    return errorResponse(error);
  }
};

const POLLED: Record<string, string> = { pending: 'authorization_pending', denied: 'access_denied', expired: 'expired_token' };

export const pollDevice: Path = async (request, runtime, sourceIp) => {
  const { auth } = runtime;
  if (auth.mode !== 'signin') return errorResponse(notFound('device login needs signin mode'));
  try {
    const { device_code } = devicePoll.parse(await readJson(request, DEVICE_BODY_BYTES));
    const token = generateToken('cli');
    const trace = { request: crypto.randomUUID(), ip: sourceIp };
    const redeemed = await ask<'device.redeem'>(runtime, { ...trace, op: 'device.redeem', code: hashed(device_code), session: { token: hashed(token), minutes: minutesOf(auth.signin.cliSessionDays * 24 * 60) } });
    if ('refused' in redeemed) {
      const polled = POLLED[redeemed.refused];
      return polled === undefined ? refused('POST /api/auth/device/token', trace.request, redeemed.refused) : jsonResponse({ error: polled }, 400);
    }
    const { principal, expiresAt } = redeemed.answer;
    return jsonResponse({ access_token: token, token_type: 'Bearer', expires_at: expiresAt, principal: { type: 'user', id: principal.slice(principal.indexOf(':') + 1) } });
  } catch (error) {
    return errorResponse(error);
  }
};
