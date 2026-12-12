import { ACCESS_JWT_HEADER, AccessKeysUnavailable, generateToken, hashToken, seal, unseal, type Principal } from '@coffre/core/identity';
import type { Me } from '@coffre/client';
import { emailAddress } from '@coffre/core/schemas';

import { ApiError, noteTampered, refusal } from './api/errors.ts';
import { bearerToken, readCookie } from './auth.ts';
import { logged } from '@coffre/db/dialect';
import type { CoffreRuntime } from './runtime.ts';
import { dpopToken } from './sessions.ts';
import { describeUserAgent } from './signin.ts';

const reportedPasskeys = new WeakSet<object>();

const ACCESS_COOKIE = 'CF_Authorization';
export const ACCESS_SESSION_COOKIE = '__Host-coffre_session';
export const ACCESS_SUBJECT_COOKIE = '__Host-coffre_access';
export const ACCESS_PROVIDER = 'cloudflare-access';
export const BROWSERS_ONLY = "behind Cloudflare Access coffre signs in browsers only: open it in a browser through Access; the CLI and service tokens are not served behind Access yet";

export type Admission = {
  session: string | null;
  cookies: string[];
  unregistered: string | null;
  why: string;
  ended(): void;
};

type Companion = { subject: string; session: string };

const hashed = (token: string) => hashToken(token).toString('hex');

function cookie(name: string, value: string, maxAgeSeconds: number): string {
  return `${name}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${Math.max(0, Math.floor(maxAgeSeconds))}; Secure`;
}

const CLEARED = [cookie(ACCESS_SESSION_COOKIE, '', 0), cookie(ACCESS_SUBJECT_COOKIE, '', 0)];

function admission(session: string | null, why: string, cookies: string[] = [], unregistered: string | null = null): Admission {
  const result: Admission = {
    session,
    cookies,
    unregistered,
    why,
    ended() {
      result.cookies = [...CLEARED];
    },
  };
  return result;
}

export const unadmitted = (access: Admission | undefined): ApiError =>
  new ApiError('unauthenticated', access?.why ?? 'sign in first', access?.why === BROWSERS_ONLY ? 'browsers_only' : undefined);

export const machineCredential = (request: Request): string | null => bearerToken(request) ?? dpopToken(request);

export const NO_SESSION = (): Admission => admission(null, BROWSERS_ONLY);

export async function admit(request: Request, runtime: CoffreRuntime, sourceIp: string | null): Promise<Admission> {
  const { auth, access } = runtime;
  if (auth.mode !== 'cloudflare' || access === null) throw new Error('only a deployment behind Cloudflare Access admits requests through it');
  const assertion = (request.headers.get(ACCESS_JWT_HEADER) ?? '').trim();
  if (assertion === '') return admission(null, 'open coffre through Cloudflare Access: this request carries no Access assertion');
  let principal: Principal;
  try {
    principal = await access.verifier.verify(assertion);
  } catch (error) {
    if (error instanceof AccessKeysUnavailable) {
      console.error('Cloudflare Access keys could not be fetched', logged(error));
      throw new ApiError('unavailable', "coffre could not fetch Cloudflare Access's keys to check this request; try again");
    }
    return admission(null, "Cloudflare Access's assertion did not verify: your Access session may have expired, open coffre through Access again");
  }
  if (principal.type !== 'user' || readCookie(request, ACCESS_COOKIE) === null || machineCredential(request) !== null) return admission(null, BROWSERS_ONLY);

  const session = readCookie(request, ACCESS_SESSION_COOKIE);
  const companion = unseal<Companion>(access.key, readCookie(request, ACCESS_SUBJECT_COOKIE));
  if (session !== null && companion !== null && companion.subject === principal.subject && companion.session === hashed(session)) {
    return admission(session, BROWSERS_ONLY);
  }

  const token = generateToken('browser');
  const trace = { request: crypto.randomUUID(), ip: sourceIp };
  const email = emailAddress.safeParse(principal.email).success ? [principal.email] : [];
  const signedIn = await runtime.vault.change<'signin'>({
    ...trace,
    op: 'signin',
    account: { provider: ACCESS_PROVIDER, issuer: hashed(auth.access.issuer), subject: principal.subject, emails: email },
    session: { token: hashed(token), minutes: Math.max(1, Math.round(auth.browserSessionHours * 60)), label: describeUserAgent(request.headers.get('user-agent')) },
    replaces: session === null ? null : hashed(session),
  });
  if ('refused' in signedIn) {
    const code = signedIn.refused;
    if (code === 'not_registered' || code === 'deactivated') return admission(null, 'you are signed in to Cloudflare Access, but not a member of this coffre', session === null ? [] : [...CLEARED], principal.email);
    if (code === 'touch_required' || code === 'passkey_needed') {
      if (!reportedPasskeys.has(auth)) {
        reportedPasskeys.add(auth);
        console.error('Cloudflare Access sign-in requires the vault passkey policy to be off');
      }
      throw new ApiError('internal_error', 'Cloudflare Access is incompatible with the vault passkey policy');
    }
    if (code === 'account_mismatch') {
      return admission(null, 'your Cloudflare Access account is not the one your membership is bound to: ask an admin to remove you and add you again', session === null ? [] : [...CLEARED]);
    }
    const error = refusal(code);
    noteTampered(error, 'signing in through Cloudflare Access', trace.request);
    throw error;
  }
  const seconds = (Date.parse(signedIn.answer.expiresAt) - Date.now()) / 1000;
  const sealed = seal(access.key, { subject: principal.subject, session: hashed(token) } satisfies Companion, seconds);
  return admission(token, BROWSERS_ONLY, [cookie(ACCESS_SESSION_COOKIE, token, seconds), cookie(ACCESS_SUBJECT_COOKIE, sealed, seconds)]);
}

export function unregisteredMe(email: string): Me {
  const none = { only: [] };
  return {
    principal: { type: 'user', id: email },
    passkeys: null,
    registered: false,
    tampered: false,
    instanceRole: 'member',
    scope: { projects: none, environments: none },
    runsInstance: false,
    canReadAudit: false,
    setsUpServices: false,
    serviceSetup: null,
    features: { mcp: null, workloads: false },
    personalToken: null,
    credentialExpiresAt: null,
    environments: [],
  };
}
