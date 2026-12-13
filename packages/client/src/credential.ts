import { decodeJson, isJsonObject, type JsonObject } from './json.ts';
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
  fetcher?: Fetcher,
): ProxiedCredential {
  const found = credentials(env, fetcher)(name);
  if (!found) throw new Error(`no credential ${name} here: \`coffre run\` gives the app the credentials its environment holds, which the deployment's proxy names`);
  return found;
}

type Fetcher = (input: string, init?: RequestInit) => Promise<Response>;

export function credentials(env: Env, fetcher: Fetcher = (input, init) => fetch(input, init)) {
  const raw = Object.hasOwn(env, 'COFFRE_CREDENTIALS') ? env.COFFRE_CREDENTIALS : undefined;
  const decoded = decodeJson(raw ?? '{}');
  const handle = Object.hasOwn(env, 'COFFRE_HANDLE') ? env.COFFRE_HANDLE : undefined;
  return (name: string): ProxiedCredential | undefined => {
    if (!decoded.ok || !isJsonObject(decoded.value)) throw new Error('invalid COFFRE_CREDENTIALS from `coffre run`');
    if (!Object.hasOwn(decoded.value, name)) return undefined;
    const url = decoded.value[name];
    if (typeof url !== 'string' || !URL.canParse(url)) throw new Error(`invalid proxy URL for ${name}`);
    const target = new URL(url);
    if (!['https:', 'http:'].includes(target.protocol) || target.username || target.password || target.search || target.hash) {
      throw new Error(`invalid proxy URL for ${name}`);
    }
    if (typeof handle !== 'string' || /[\r\n\0]/.test(handle)) throw new Error(`missing or invalid COFFRE_HANDLE for ${name}`);
    return proxied(name, target, handle, fetcher);
  };
}

function proxied(name: string, place: URL, handle: string, fetcher: Fetcher): ProxiedCredential {
  const url = place.href;
  place.pathname = place.pathname.slice(0, place.pathname.lastIndexOf('/')).replace(/^\/use(?=\/|$)/, '/compute');
  const compute = async (asked: unknown) => {
    const answer = await fetcher(place.href, {
      method: 'POST',
      headers: { authorization: `Bearer ${handle}`, 'content-type': 'application/json' },
      body: JSON.stringify(asked),
    });
    return { answer, body: (await credentialAnswer(answer)) as JsonObject };
  };
  const signed = ({ answer, body }: { answer: Response; body: JsonObject }) => {
    if (!answer.ok || body.signature === undefined) throw new Error(`coffre signed nothing: ${body.message ?? answer.status}`);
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
      if (!answer.ok || body.url === undefined) throw new Error(`coffre presigned nothing: ${body.message ?? answer.status}`);
      return { url: body.url as string, expiresAt: body.expiresAt as string };
    },
    sign: signMethod(name, async (asked) => signed(await compute(asked)), raw, body => body.signature as string),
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
