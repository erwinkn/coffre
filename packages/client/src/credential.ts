/**
 * A credential through coffre's credential proxy, for an app `coffre run`
 * started with placeholders: where its
 * client takes no base URL to point at the proxy, or the code is new.
 *
 *   import { credential } from '@coffre/client/credential';
 *   const schumann = credential('schumann');
 *   const companies = await (await schumann.fetch('/companies?q=acme')).json();
 *
 * `coffre run` sets `COFFRE_CREDENTIALS`, each credential's URL on the
 * proxy by name, its environment's (`…/use/market/dev/schumann`), and
 * `COFFRE_HANDLE`, the handle that stands in for the environment's values;
 * the proxy injects the key, and the app never holds it.
 */
import { computeFailure, computeMethods, decodeSignature, signRequest } from './compute.ts';
import { JSON_MESSAGE_BYTES } from './dpop.ts';

/** What a cipher's encrypt gives: the IV coffre drew, 12 bytes, the ciphertext, and the 16-byte tag, plus key version and algorithm metadata when returned by the server. */
export type Sealed = { iv: Uint8Array; ciphertext: Uint8Array; tag: Uint8Array; version?: number; alg?: 'a256gcm' };

/** Re-encrypted or batch-encrypted ciphertext with guaranteed key version and algorithm metadata. */
export type Rewrapped = { iv: Uint8Array; ciphertext: Uint8Array; tag: Uint8Array; version: number; alg: 'a256gcm' };

/** Options for `encrypt`: optional AAD and, for `hkdf: true` ciphers, the required HKDF purpose. */
export type EncryptOptions = { aad?: Uint8Array | string; purpose?: string };

/** Options for `decrypt`: optional AAD, explicit key `version`, and `purpose` for `hkdf: true` ciphers. */
export type DecryptOptions = { aad?: Uint8Array | string; purpose?: string; version?: number };

/** Options for `rewrap`: optional AAD, explicit source key `version` (defaults to `sealed.version`), and `purpose` for `hkdf: true` ciphers. */
export type RewrapOptions = { aad?: Uint8Array | string; purpose?: string; version?: number };

/** Default HKDF purpose for batch operations. An item can supply its own purpose. */
export type BatchOptions = { purpose?: string };

export type SignBatchItem = { message: Uint8Array | string; purpose?: string };
export type VerifyBatchItem = SignBatchItem & { signature: string; version?: number };

/** One item passed to `encryptBatch`. */
export type EncryptBatchItem = { plaintext: Uint8Array | string; aad?: Uint8Array | string; purpose?: string };

/** One item passed to `decryptBatch`. */
export type DecryptBatchItem = Sealed & { aad?: Uint8Array | string; purpose?: string };

/** One item passed to `rewrapBatch`. */
export type RewrapBatchItem = Sealed & { aad?: Uint8Array | string; purpose?: string };

/** Decrypted plaintext with its key version and whether that version is older than the secret's current version. */
export type Decrypted = { plaintext: Uint8Array; version: number; stale: boolean };

/** Signature encoding format for ECDSA P-256 private-key signers (`'der'` by default, `'p1363'` for raw 64-byte IEEE P1363 `r || s`). */
export type SignatureFormat = 'der' | 'p1363';

/** Options for `sign`: `purpose` for `hkdf: true` HMAC signers, and `format` for ECDSA P-256 private-key signers. */
export type SignOptions = { purpose?: string; format?: SignatureFormat };

/** Signature with its key version, algorithm identifier, and deterministic `kid` (for private-key signers). */
export type Signed = { signature: string; version: number; alg: 'EdDSA' | 'ES256' | 'RS256' | 'hs256' | 'hs512'; kid?: string };

/** Options for `verify`: optional `version` and `purpose` for `hkdf: true` HMAC verifiers/signers. */
export type VerifyOptions = { purpose?: string; version?: number };

/** Verification verdict with version metadata when valid. */
export type Verified = { valid: true; version: number; stale: boolean } | { valid: false };

/** One public verification key returned by `jwks()`. */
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

/** Public verification key set for all live versions of a `privateKey` signer. */
export type Jwks = { keys: JwksKey[] };

export type ProxiedCredential = {
  /** The credential's URL on the proxy: `<url>/<path>` is `<upstream>/<path>`. */
  url: string;
  /** `fetch`, at a path under the credential's upstream, with the handle the proxy takes. */
  fetch(path: string, init?: RequestInit): Promise<Response>;
  /**
   * A presigned GET (or HEAD) of `path` under an AWS-signed credential's
   * upstream, `/bucket/key` with each segment encoded as in a URL: coffre
   * signs it with the real key pair, for `expiresIn` seconds (15 minutes
   * unless set, an hour at most), and the URL is the upstream's own, for a
   * browser or anyone to use until then.
   */
  presign(path: string, options?: { method?: 'GET' | 'HEAD'; expiresIn?: number; query?: Record<string, string> }): Promise<{ url: string; expiresAt: string }>;
  /**
   * A signature of `message` (a string signs as its UTF-8) by a signer's
   * key, which stays in coffre: a private key's, what Node's
   * `crypto.sign(undefined, message, key)` gives, base64url (or raw 64-byte
   * IEEE P1363 for ES256 with `format: 'p1363'`), each one use
   * in coffre's log; an HMAC secret's, as its `hmac()` writes it. A message
   * past 1 MiB goes raw, its bytes as the request's body, which coffre
   * signs as they come, never held: an `hmac()` signer's whose `maxBytes`
   * takes it, SumSub's document upload say.
   */
  sign(message: Uint8Array | string, options?: SignOptions & { details?: false }): Promise<string>;
  sign(message: Uint8Array | string, options: SignOptions & { details: true }): Promise<Signed>;
  /**
   * Whether `signature`, as its header carried it (`sha256=…`), is a
   * verifier's HMAC of `message`: an inbound webhook's body, the bytes as
   * they came, never the JSON parsed and written again. The secret stays
   * in coffre, which compares in constant time and says only yes or no.
   */
  verify(message: Uint8Array | string, signature: string, options?: VerifyOptions & { details?: false }): Promise<boolean>;
  verify(message: Uint8Array | string, signature: string, options: VerifyOptions & { details: true }): Promise<Verified>;
  /** Sign 1 to 256 messages with the current HMAC key in one vault use. */
  signBatch(items: readonly SignBatchItem[], options?: BatchOptions): Promise<Signed[]>;
  /** Verify 1 to 256 HMAC signatures, returning each message's verdict in input order. */
  verifyBatch(items: readonly VerifyBatchItem[], options?: BatchOptions): Promise<Verified[]>;
  /**
   * `plaintext` (a string as its UTF-8) encrypted with a cipher's AES-256-GCM key, which stays in coffre, under `aad`
   * if given: under an IV coffre draws for each, never the app's.
   */
  encrypt(plaintext: Uint8Array | string, aadOrOptions?: Uint8Array | string | EncryptOptions): Promise<Sealed>;
  /** The plaintext `sealed` holds under the cipher's key and `aad`, or null when it does not decrypt: whatever part is wrong, coffre says no more. */
  decrypt(sealed: Sealed, aadOrOptions?: Uint8Array | string | (DecryptOptions & { details?: false })): Promise<Uint8Array | null>;
  decrypt(sealed: Sealed, options: DecryptOptions & { details: true }): Promise<Decrypted | null>;
  /** Re-encrypt `sealed` in memory under the cipher's current version with a fresh IV, never returning plaintext; null when it fails to open. */
  rewrap(sealed: Sealed, aadOrOptions?: Uint8Array | string | RewrapOptions): Promise<Rewrapped | null>;
  /** Encrypt 1..256 plaintexts in a single vault `use` call, returning sealed items in input order. */
  encryptBatch(items: readonly EncryptBatchItem[], options?: BatchOptions): Promise<Rewrapped[]>;
  /** Decrypt 1..256 ciphertexts in a single vault `use` call, returning plaintexts (or null per failed item) in input order. */
  decryptBatch(items: readonly DecryptBatchItem[], options?: BatchOptions & { details?: false }): Promise<(Uint8Array | null)[]>;
  decryptBatch(items: readonly DecryptBatchItem[], options: BatchOptions & { details: true }): Promise<(Decrypted | null)[]>;
  /** Re-encrypt 1..256 ciphertexts in memory under the cipher's current version in a single vault `use` call, returning rewrapped items (or null per failed item) in input order. */
  rewrapBatch(items: readonly RewrapBatchItem[], options?: BatchOptions): Promise<(Rewrapped | null)[]>;
  /** Public JWKS for all live versions of a `privateKey` signer, newest first. */
  jwks(): Promise<Jwks>;
};

type Env = Record<string, string | undefined>;

async function credentialAnswer(answer: Response) {
  const json = answer.json();
  return (await (answer.ok ? json : json.catch(() => null))) ?? {};
}

/** The credential `name`, as `coffre run` gave the app it; `env` and `fetcher` for tests and odd runtimes. */
export function credential(
  name: string,
  env: Env = (globalThis as { process?: { env: Env } }).process?.env ?? {},
  fetcher: (input: string, init?: RequestInit) => Promise<Response> = (input, init) => fetch(input, init),
): ProxiedCredential {
  let urls: Record<string, unknown>;
  try {
    urls = JSON.parse(env.COFFRE_CREDENTIALS ?? '{}') as Record<string, unknown>;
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
  /** What the handle asks coffre to make with the environment's values, at the environment's own URL on the proxy, which the credential's is under. */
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
  /** A message past what JSON takes, signed raw: its bytes as the body, with the SHA-256 that `coffre serve` streams it by, and coffre checks. */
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

/** Resolve a path within the named credential before attaching its authorization. */
export function credentialPath(base: string, path: string, name: string): string {
  const target = new URL(`${base}${path.startsWith('/') ? '' : '/'}${path}`);
  const under = new URL(base).pathname;
  if (target.pathname !== under && !target.pathname.startsWith(`${under}/`)) throw new TypeError(`${JSON.stringify(path)} leaves ${name}'s URL: a credential's fetch reaches its own upstream only`);
  return target.href;
}
