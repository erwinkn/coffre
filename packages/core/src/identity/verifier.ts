import { createLocalJWKSet, decodeProtectedHeader, errors, jwtVerify, type JSONWebKeySet, type JWTPayload } from 'jose';
import type { AccessVerifierConfig, IdentityVerifier, Principal } from './types.ts';

export type { AccessVerifierConfig };

const ALLOWED_ALGORITHMS = ['RS256', 'ES256'] as const;

const KEYS_MAX_AGE_MS = 10 * 60_000;
const REFETCH_COOLDOWN_MS = 30_000;

type AccessClaims = JWTPayload & {
  email?: unknown;
  common_name?: unknown;
};

function asNonEmptyString(value: unknown): string | null {
  return typeof value === 'string' && value.length > 0 ? value : null;
}

export class AccessKeysUnavailable extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'AccessKeysUnavailable';
  }
}

export type AccessVerifierIo<Payload = unknown> = {
  json?: (url: URL) => Promise<Payload>;
  now?: () => number;
};

async function fetchJson(url: URL): Promise<import('@coffre/client').JsonValue> {
  const response = await fetch(url, { redirect: 'manual', signal: AbortSignal.timeout(5_000), headers: { accept: 'application/json' } });
  if (response.status !== 200) {
    await response.body?.cancel();
    throw new Error(`${url.href} answered ${response.status}`);
  }
  return response.json();
}

export class AccessIdentityVerifier implements IdentityVerifier {
  readonly #config: AccessVerifierConfig;
  readonly #url: URL;
  readonly #json: NonNullable<AccessVerifierIo['json']>;
  readonly #now: () => number;
  #keys: { set: ReturnType<typeof createLocalJWKSet>; at: number } | null = null;
  #refreshed = Number.NEGATIVE_INFINITY;

  constructor(config: AccessVerifierConfig, io: AccessVerifierIo = {}) {
    this.#config = config;
    this.#url = new URL(config.jwksUrl);
    this.#json = io.json ?? fetchJson;
    this.#now = io.now ?? Date.now;
  }

  async verify(token: string): Promise<Principal> {
    if (typeof token !== 'string' || token.length === 0) {
      throw new Error('missing or empty Access token');
    }
    const { alg } = decodeProtectedHeader(token);
    if (!(ALLOWED_ALGORITHMS as readonly unknown[]).includes(alg)) throw new errors.JOSEAlgNotAllowed(`"alg" (Algorithm) Header Parameter value not allowed`);
    const options = {
      issuer: this.#config.issuer,
      audience: this.#config.audience,
      algorithms: [...ALLOWED_ALGORITHMS],
      clockTolerance: this.#config.clockToleranceSeconds ?? 0,
    };
    let keys = this.#keys;
    if (keys === null || this.#now() - keys.at >= KEYS_MAX_AGE_MS) keys = await this.#fetch();
    try {
      return toPrincipal((await jwtVerify<AccessClaims>(token, keys.set, options)).payload);
    } catch (error) {
      const now = this.#now();
      if (!(error instanceof errors.JWKSNoMatchingKey) || now - Math.max(keys.at, this.#refreshed) < REFETCH_COOLDOWN_MS) throw error;
      this.#refreshed = now;
    }
    return toPrincipal((await jwtVerify<AccessClaims>(token, (await this.#fetch()).set, options)).payload);
  }

  async #fetch(): Promise<{ set: ReturnType<typeof createLocalJWKSet>; at: number }> {
    let set: ReturnType<typeof createLocalJWKSet>;
    try {
      set = createLocalJWKSet((await this.#json(this.#url)) as JSONWebKeySet);
    } catch (error) {
      throw new AccessKeysUnavailable(`Cloudflare Access's keys could not be fetched from ${this.#url.href}`, { cause: error });
    }
    return (this.#keys = { set, at: this.#now() });
  }
}

export function toPrincipal(claims: AccessClaims): Principal {
  const commonName = asNonEmptyString(claims.common_name);
  if (commonName !== null) {
    return { type: 'service', id: commonName, commonName };
  }

  const email = asNonEmptyString(claims.email);
  const subject = asNonEmptyString(claims.sub);
  if (email !== null && subject !== null) {
    const id = email.toLowerCase();
    return { type: 'user', id, email: id, subject };
  }

  throw new Error(
    'token verified but carries no usable identity: expected common_name (service) or sub+email (user)',
  );
}
