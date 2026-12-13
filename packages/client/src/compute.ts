import type { JsonObject } from './json.ts';
import type {
  BatchOptions, DecryptBatchItem, DecryptOptions, EncryptBatchItem, EncryptOptions, JwksKey,
  ProxiedCredential, Rewrapped, Sealed, Signed, SignOptions, VerifyOptions,
} from './credential.ts';
import { base64url, fromBase64url, JSON_MESSAGE_BYTES } from './dpop.ts';

type Body = JsonObject;
type Invalid = (detail?: string) => Error;
type Action = 'signed' | 'verified' | 'encrypted' | 'decrypted' | 'rewrapped' | 'answered jwks for';
type Compute = (asked: Body, what: Action) => Promise<{ body: Body; invalid: Invalid }>;
type ComputeMethods = Omit<ProxiedCredential, 'url' | 'fetch' | 'presign' | 'sign'>;

export function computeFailure(what: Action) {
  return what === 'answered jwks for' ? 'coffre answered no jwks' : `coffre ${what} nothing`;
}

export function signMethod(
  credential: string,
  compute: (asked: Body) => Promise<Body>,
  raw: (query: string, bytes: Uint8Array<ArrayBuffer>) => Promise<Body>,
  signature: (body: Body) => string,
): ProxiedCredential['sign'] {
  const sign = async (message: string | Uint8Array, { purpose, format, details }: SignOptions & { details?: boolean } = {}) => {
    const bytes = typeof message === 'string' ? new TextEncoder().encode(message) : message;
    let body: Body;
    if (bytes.length > JSON_MESSAGE_BYTES) {
      const query = `?sign=${encodeURIComponent(credential)}${purpose === undefined ? '' : `&purpose=${encodeURIComponent(purpose)}`}${format === undefined ? '' : `&format=${encodeURIComponent(format)}`}`;
      body = await raw(query, bytes as Uint8Array<ArrayBuffer>);
    } else {
      body = await compute({ sign: { credential, message: base64url(bytes), purpose, format } });
    }
    return decodeSignature(signature(body), body, details);
  };
  return sign as ProxiedCredential['sign'];
}

function decodeSignature(signature: string, body: Body, details?: boolean): string | Signed {
  if (details !== true) return signature;
  if (typeof body.version !== 'number' || typeof body.alg !== 'string') throw new Error('coffre signed nothing: missing version metadata');
  return { signature, version: body.version, alg: body.alg as Signed['alg'], ...(typeof body.kid === 'string' ? { kid: body.kid } : {}) };
}

function aesOptions(input: string | Uint8Array | (DecryptOptions & { details?: boolean }) = {}) {
  return typeof input === 'string' || input instanceof Uint8Array ? { aad: input } : input;
}

function encodeContext({ aad, purpose }: EncryptOptions) {
  return { aad: aad === undefined ? undefined : base64url(aad), purpose };
}

function plaintextItem(item: EncryptBatchItem) {
  return { plaintext: base64url(item.plaintext), ...encodeContext(item) };
}

function ciphertext({ iv, ciphertext, tag }: Sealed) {
  return { iv: base64url(iv), ciphertext: base64url(ciphertext), tag: base64url(tag) };
}

function sealedItem(item: DecryptBatchItem) {
  return { ...ciphertext(item), version: item.version, ...encodeContext(item) };
}

function decodeBytes(value: unknown) {
  return typeof value === 'string' ? fromBase64url(value) : null;
}

function decodeParts(body: Body) {
  const iv = decodeBytes(body.iv);
  const ciphertext = decodeBytes(body.ciphertext);
  const tag = decodeBytes(body.tag);
  return iv && ciphertext && tag ? { iv, ciphertext, tag } : null;
}

function decodeRewrapped(body: Body, invalid: Invalid): Rewrapped {
  const parts = decodeParts(body);
  if (!parts || typeof body.version !== 'number' || body.alg !== 'a256gcm') throw invalid('malformed ciphertext response');
  return { ...parts, version: body.version, alg: body.alg };
}

function decodePlaintext(body: Body, details: boolean | undefined, invalid: Invalid, batch = false) {
  if (body.plaintext === null) return null;
  if (typeof body.plaintext !== 'string') throw invalid(batch ? 'malformed batch item' : undefined);
  const plaintext = fromBase64url(body.plaintext);
  if (plaintext === null) throw new Error('coffre decrypted nothing: its answer is no base64url');
  if (details !== true) return plaintext;
  if (typeof body.version !== 'number' || typeof body.stale !== 'boolean') throw new Error('coffre decrypted nothing: missing version metadata');
  return { plaintext, version: body.version, stale: body.stale };
}

function batchEntry(item: unknown): Body {
  return typeof item === 'object' && item !== null ? item as Body : {};
}

export function computeMethods(credential: string, compute: Compute): ComputeMethods {
  async function verify(message: string | Uint8Array, signature: string, options: VerifyOptions & { details?: boolean } = {}) {
    const { body, invalid } = await compute({
      verify: { credential, message: base64url(message), signature, purpose: options.purpose, version: options.version },
    }, 'verified');
    if (typeof body.valid !== 'boolean') throw invalid();
    if (options.details !== true) return body.valid;
    if (!body.valid) return { valid: false as const };
    if (typeof body.version !== 'number' || typeof body.stale !== 'boolean') throw new Error('coffre verified nothing: missing version metadata');
    return { valid: true as const, version: body.version, stale: body.stale };
  }

  async function decrypt(sealed: Sealed, input?: string | Uint8Array | (DecryptOptions & { details?: boolean })) {
    const opts = aesOptions(input);
    const version = opts.version ?? sealed.version;
    const { body, invalid } = await compute({ decrypt: { credential, ...ciphertext(sealed), ...encodeContext(opts), version } }, 'decrypted');
    return decodePlaintext(body, opts.details, invalid);
  }

  async function aesBatch(operation: 'encrypt' | 'decrypt' | 'rewrap', items: JsonObject[], { purpose }: BatchOptions) {
    const what = operation === 'rewrap' ? 'rewrapped' : operation === 'encrypt' ? 'encrypted' : 'decrypted';
    const { body, invalid } = await compute({ [operation]: { credential, purpose, items } }, what);
    if (!Array.isArray(body.items) || body.items.length !== items.length) throw invalid();
    return { results: body.items as unknown[], invalid };
  }

  async function decryptBatch(items: readonly DecryptBatchItem[], options: BatchOptions & { details?: boolean } = {}) {
    const { results, invalid } = await aesBatch('decrypt', items.map(sealedItem), options);
    return results.map(item => decodePlaintext(batchEntry(item), options.details, invalid, true));
  }

  return {
    verify: verify as ComputeMethods['verify'],
    ...hmacBatches(credential, compute),
    async encrypt(plaintext, input) {
      const { body, invalid } = await compute({ encrypt: { credential, plaintext: base64url(plaintext), ...encodeContext(aesOptions(input)) } }, 'encrypted');
      const parts = decodeParts(body);
      if (!parts) throw invalid();
      return {
        ...parts,
        ...(typeof body.version === 'number' ? { version: body.version } : {}),
        ...(body.alg === 'a256gcm' ? { alg: 'a256gcm' as const } : {}),
      };
    },
    decrypt: decrypt as ComputeMethods['decrypt'],
    async rewrap(sealed, input) {
      const opts = aesOptions(input);
      const version = opts.version ?? sealed.version;
      const { body, invalid } = await compute({ rewrap: { credential, ...ciphertext(sealed), version, ...encodeContext(opts) } }, 'rewrapped');
      return body.ciphertext === null ? null : decodeRewrapped(body, invalid);
    },
    async encryptBatch(items, options = {}) {
      const { results, invalid } = await aesBatch('encrypt', items.map(plaintextItem), options);
      return results.map(item => decodeRewrapped(batchEntry(item), invalid));
    },
    decryptBatch: decryptBatch as ComputeMethods['decryptBatch'],
    async rewrapBatch(items, options = {}) {
      const { results, invalid } = await aesBatch('rewrap', items.map(sealedItem), options);
      return results.map(item => {
        const body = batchEntry(item);
        return body.ciphertext === null ? null : decodeRewrapped(body, invalid);
      });
    },
    async jwks() {
      const { body, invalid } = await compute({ jwks: { credential } }, 'answered jwks for');
      if (!Array.isArray(body.keys)) throw invalid();
      return { keys: body.keys as JwksKey[] };
    },
  };
}

function hmacBatches(credential: string, compute: Compute): Pick<ProxiedCredential, 'signBatch' | 'verifyBatch'> {
  async function batch(operation: 'sign' | 'verify', items: JsonObject[], options: BatchOptions) {
    if ('version' in options || Object.keys(options).some(field => field !== 'purpose')) throw new TypeError(`${operation}Batch options accept only purpose`);
    const { purpose } = options;
    const what = operation === 'sign' ? 'signed' : 'verified';
    const { body } = await compute({ [operation]: { credential, items, purpose } }, what);
    if (!Array.isArray(body.items) || body.items.length !== items.length) throw new Error(`coffre ${what} nothing`);
    return body.items as unknown[];
  }
  return {
    async signBatch(items, options = {}) {
      const results = await batch('sign', items.map(({ message, purpose, ...rest }) => ({ ...rest, message: base64url(message), purpose })), options);
      return results.map(raw => {
        const entry = batchEntry(raw);
        if (typeof entry.signature !== 'string' || typeof entry.version !== 'number' || (entry.alg !== 'hs256' && entry.alg !== 'hs512')) throw new Error('coffre signed nothing');
        return { signature: entry.signature, version: entry.version, alg: entry.alg };
      });
    },
    async verifyBatch(items, options = {}) {
      const results = await batch('verify', items.map(({ message, purpose, version, signature, ...rest }) => ({ ...rest, message: base64url(message), signature, version, purpose })), options);
      return results.map(raw => {
        const entry = batchEntry(raw);
        if (entry.valid === false) return { valid: false };
        if (entry.valid !== true || typeof entry.version !== 'number' || typeof entry.stale !== 'boolean') throw new Error('coffre verified nothing');
        return { valid: true, version: entry.version, stale: entry.stale };
      });
    },
  };
}
