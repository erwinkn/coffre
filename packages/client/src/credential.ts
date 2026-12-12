import type { JsonObject } from './json.ts';
import { computeFailure, computeMethods, decodeSignature, signRequest } from './compute.ts';
import { JSON_MESSAGE_BYTES } from './dpop.ts';

export type Sealed = { iv: Uint8Array; ciphertext: Uint8Array; tag: Uint8Array; version?: number; alg?: 'a256gcm' };

export type Rewrapped = { iv: Uint8Array; ciphertext: Uint8Array; tag: Uint8Array; version: number; alg: 'a256gcm' };

export type EncryptOptions = { aad?: Uint8Array | string; purpose?: string };

export type DecryptOptions = { aad?: Uint8Array | string; purpose?: string; version?: number };

export type RewrapOptions = { aad?: Uint8Array | string; purpose?: string; version?: number };

export type BatchOptions = { purpose?: string };

export type SignBatchItem = { message: Uint8Array | string; purpose?: string };
export type VerifyBatchItem = SignBatchItem & { signature: string; version?: number };

export type EncryptBatchItem = { plaintext: Uint8Array | string; aad?: Uint8Array | string; purpose?: string };

export type DecryptBatchItem = Sealed & { aad?: Uint8Array | string; purpose?: string };

export type RewrapBatchItem = Sealed & { aad?: Uint8Array | string; purpose?: string };

export type Decrypted = { plaintext: Uint8Array; version: number; stale: boolean };

export type SignatureFormat = 'der' | 'p1363';

export type SignOptions = { purpose?: string; format?: SignatureFormat };

export type Signed = { signature: string; version: number; alg: 'EdDSA' | 'ES256' | 'RS256' | 'hs256' | 'hs512'; kid?: string };

export type VerifyOptions = { purpose?: string; version?: number };

export type Verified = { valid: true; version: number; stale: boolean } | { valid: false };

export type JwksKey = {
  kty: string;
  alg: string;
  kid: string;
  use: 'sig';
  version: number;
  active: boolean;
  crv?: string;
  x?: string;
  y?: string;
  n?: string;
  e?: string;
  [key: string]: unknown;
};

export type Jwks = { keys: JwksKey[] };

export type ProxiedCredential = {
  url: string;
  fetch(path: string, init?: RequestInit): Promise<Response>;
  presign(path: string, options?: { method?: 'GET' | 'HEAD'; expiresIn?: number; query?: Record<string, string> }): Promise<{ url: string; expiresAt: string }>;
  sign(message: Uint8Array | string, options?: SignOptions & { details?: false }): Promise<string>;
  sign(message: Uint8Array | string, options: SignOptions & { details: true }): Promise<Signed>;
  verify(message: Uint8Array | string, signature: string, options?: VerifyOptions & { details?: false }): Promise<boolean>;
  verify(message: Uint8Array | string, signature: string, options: VerifyOptions & { details: true }): Promise<Verified>;
  signBatch(items: readonly SignBatchItem[], options?: BatchOptions): Promise<Signed[]>;
  verifyBatch(items: readonly VerifyBatchItem[], options?: BatchOptions): Promise<Verified[]>;
  encrypt(plaintext: Uint8Array | string, aadOrOptions?: Uint8Array | string | EncryptOptions): Promise<Sealed>;
  decrypt(sealed: Sealed, aadOrOptions?: Uint8Array | string | (DecryptOptions & { details?: false })): Promise<Uint8Array | null>;
  decrypt(sealed: Sealed, options: DecryptOptions & { details: true }): Promise<Decrypted | null>;
  rewrap(sealed: Sealed, aadOrOptions?: Uint8Array | string | RewrapOptions): Promise<Rewrapped | null>;
  encryptBatch(items: readonly EncryptBatchItem[], options?: BatchOptions): Promise<Rewrapped[]>;
  decryptBatch(items: readonly DecryptBatchItem[], options?: BatchOptions & { details?: false }): Promise<(Uint8Array | null)[]>;
  decryptBatch(items: readonly DecryptBatchItem[], options: BatchOptions & { details: true }): Promise<(Decrypted | null)[]>;
  rewrapBatch(items: readonly RewrapBatchItem[], options?: BatchOptions): Promise<(Rewrapped | null)[]>;
  jwks(): Promise<Jwks>;
};

type Env = Record<string, string | undefined>;

async function credentialAnswer(answer: Response) {
  const json = answer.json();
  return (await (answer.ok ? json : json.catch(() => null))) ?? {};
}

export function credential(
  name: string,
  env: Env = (globalThis as { process?: { env: Env } }).process?.env ?? {},
  fetcher: (input: string, init?: RequestInit) => Promise<Response> = (input, init) => fetch(input, init),
): ProxiedCredential {
  let urls: JsonObject;
  try {
    urls = JSON.parse(env.COFFRE_CREDENTIALS ?? '{}') as JsonObject;
  } catch {
    throw new Error('COFFRE_CREDENTIALS is not what `coffre run` sets: run the app with `coffre run <project>/<environment> -- …`');
  }
  const url = urls[name];
  const handle = env.COFFRE_HANDLE;
  if (typeof url !== 'string' || handle === undefined) {
    throw new Error(`no credential ${name} here: \`coffre run\` gives the app the credentials its environment holds, which the deployment's proxy names`);
  }
  const place = new URL(url);
  place.pathname = place.pathname.slice(0, place.pathname.lastIndexOf('/')).replace(/^\/use(?=\/|$)/, '/compute');
  const compute = async (asked: unknown) => {
    const answer = await fetcher(place.href, {
      method: 'POST',
      headers: { authorization: `Bearer ${handle}`, 'content-type': 'application/json' },
      body: JSON.stringify(asked),
    });
    return {
      answer,
      body: (await credentialAnswer(answer)) as {
        url?: string;
        expiresAt?: string;
        signature?: string;
        version?: number;
        alg?: string;
        kid?: string;
        message?: string;
      },
    };
  };
  const raw = async (bytes: Uint8Array, purpose?: string, format?: SignatureFormat) => {
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes as Uint8Array<ArrayBuffer>));
    const query = `?sign=${encodeURIComponent(name)}${purpose === undefined ? '' : `&purpose=${encodeURIComponent(purpose)}`}${format === undefined ? '' : `&format=${encodeURIComponent(format)}`}`;
    const answer = await fetcher(`${place}${query}`, {
      method: 'POST',
      headers: { authorization: `Bearer ${handle}`, 'content-type': 'application/octet-stream', 'content-length': String(bytes.length), 'content-digest': `sha-256=:${btoa(String.fromCharCode(...digest))}:` },
      body: bytes as Uint8Array<ArrayBuffer>,
    });
    return { answer, body: (await credentialAnswer(answer)) as { signature?: string; version?: number; alg?: string; kid?: string; message?: string } };
  };
  const signImpl = async (message: Uint8Array | string, options: SignOptions & { details?: boolean } = {}) => {
    const bytes = typeof message === 'string' ? new TextEncoder().encode(message) : message;
    const { answer, body } = bytes.length > JSON_MESSAGE_BYTES
      ? await raw(bytes, options.purpose, options.format)
      : await compute(signRequest(name, bytes, options));
    if (!answer.ok || body.signature === undefined) throw new Error(`coffre signed nothing: ${body.message ?? answer.status}`);
    return decodeSignature(body.signature, body, options.details);
  };
  return {
    url,
    fetch: async (path, init = {}) => {
      const headers = new Headers(init.headers);
      headers.set('x-coffre-handle', handle);
      return fetcher(credentialPath(url, path, name), { ...init, headers });
    },
    presign: async (path, options = {}) => {
      const { answer, body } = await compute({ presign: { credential: name, path, ...options } });
      if (!answer.ok || body.url === undefined) throw new Error(`coffre presigned nothing: ${body.message ?? answer.status}`);
      return { url: body.url, expiresAt: body.expiresAt! };
    },
    sign: signImpl as ProxiedCredential['sign'],
    ...computeMethods(name, async (asked, what) => {
      const { answer, body } = await compute(asked);
      const invalid = (detail?: string) => new Error(`${computeFailure(what)}: ${detail ?? body.message ?? answer.status}`);
      if (!answer.ok) throw invalid();
      return { body, invalid };
    }),
  };
}

export function credentialPath(base: string, path: string, name: string): string {
  const target = new URL(`${base}${path.startsWith('/') ? '' : '/'}${path}`);
  const under = new URL(base).pathname;
  if (target.pathname !== under && !target.pathname.startsWith(`${under}/`)) throw new TypeError(`${JSON.stringify(path)} leaves ${name}'s URL: a credential's fetch reaches its own upstream only`);
  return target.href;
}
