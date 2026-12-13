import type { JsonObject } from './json.ts';
import { computeFailure, computeMethods, signMethod } from './compute.ts';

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

export type PresignOptions = { expiresIn?: number; method?: 'GET' | 'HEAD'; query?: Record<string, string> };

export type ProxiedCredential = {
  url: string;
  fetch(path: string, init?: RequestInit): Promise<Response>;
  presign(path: string, options?: PresignOptions): Promise<{ url: string; expiresAt: string }>;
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
    return { answer, body: (await credentialAnswer(answer)) as JsonObject };
  };
  const messageOf = (body: JsonObject, status: number, detail?: string) =>
    detail ?? (typeof body.message === 'string' ? body.message : String(status));
  const signed = ({ answer, body }: { answer: Response; body: JsonObject }) => {
    if (!answer.ok || body.signature === undefined) throw new Error(`coffre signed nothing: ${messageOf(body, answer.status)}`);
    return body;
  };
  const raw = async (query: string, bytes: Uint8Array<ArrayBuffer>) => {
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
    const answer = await fetcher(`${place}${query}`, {
      method: 'POST',
      headers: { authorization: `Bearer ${handle}`, 'content-type': 'application/octet-stream', 'content-length': String(bytes.length), 'content-digest': `sha-256=:${btoa(String.fromCharCode(...digest))}:` },
      body: bytes,
    });
    return signed({ answer, body: (await credentialAnswer(answer)) as JsonObject });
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
      if (!answer.ok || body.url === undefined) throw new Error(`coffre presigned nothing: ${messageOf(body, answer.status)}`);
      return { url: body.url as string, expiresAt: body.expiresAt as string };
    },
    sign: signMethod(name, async (asked) => signed(await compute(asked)), raw, body => body.signature as string),
    ...computeMethods(name, async (asked, what) => {
      const { answer, body } = await compute(asked);
      const invalid = (detail?: string) => new Error(`${computeFailure(what)}: ${messageOf(body, answer.status, detail)}`);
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
