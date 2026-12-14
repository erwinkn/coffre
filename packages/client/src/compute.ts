import { isJsonObject, type JsonObject, type JsonValue } from './json.ts';
import type {
  BatchOptions, DecryptBatchItem, Decrypted, DecryptOptions, EncryptBatchItem, EncryptOptions, JwksKey,
  ProxiedCredential, Rewrapped, Sealed, SignatureFormat, Signed, SignOptions, Verified, VerifyOptions,
} from './credential.ts';
import { base64url, fromBase64url, JSON_MESSAGE_BYTES } from './dpop.ts';
import { CoffreError } from './index.ts';

type Body = JsonObject;
type WireAnswer =
  | JsonObject
  | Signed
  | Verified
  | Rewrapped
  | Decrypted
  | { plaintext: null }
  | { ciphertext: null }
  | { items: readonly unknown[] }
  | { keys: JwksKey[] }
  | { url: string; expiresAt: string };
type Invalid = (detail?: string) => Error;
type Action = 'signed' | 'verified' | 'encrypted' | 'decrypted' | 'rewrapped' | 'answered jwks for';
type Compute = (asked: Body, what: Action) => Promise<{ body: Body; invalid: Invalid }>;
type ComputeMethods = Omit<ProxiedCredential, 'url' | 'fetch' | 'presign' | 'sign'>;

export const COMPUTE_OPERATIONS = ['presign', 'sign', 'verify', 'encrypt', 'decrypt', 'rewrap', 'jwks'] as const;
export type ComputeOp = (typeof COMPUTE_OPERATIONS)[number];
export type AesOp = 'encrypt' | 'decrypt' | 'rewrap';
export type BatchOp = 'sign' | 'verify' | AesOp;

export const COMPUTE_BATCH_FIELDS: Record<BatchOp, readonly string[]> = {
  sign: ['message', 'purpose'],
  verify: ['message', 'purpose', 'signature', 'version'],
  encrypt: ['plaintext', 'aad', 'purpose'],
  decrypt: ['iv', 'ciphertext', 'tag', 'version', 'aad', 'purpose'],
  rewrap: ['iv', 'ciphertext', 'tag', 'version', 'aad', 'purpose'],
};

export type ByteItem = {
  purpose?: string;
  version?: number;
  message?: Uint8Array<ArrayBuffer>;
  signature?: string;
  plaintext?: Uint8Array<ArrayBuffer>;
  ciphertext?: Uint8Array<ArrayBuffer>;
  iv?: Uint8Array<ArrayBuffer>;
  tag?: Uint8Array<ArrayBuffer>;
  aad?: Uint8Array<ArrayBuffer>;
};

export type ByteCall = {
  path: string | null;
  operation: ComputeOp;
  given: ByteItem & {
    credential: string;
    items?: ByteItem[];
    format?: SignatureFormat;
    path?: string;
    method?: string;
    expiresIn?: number;
    query?: Record<string, string>;
  };
};

const ENCODER = new TextEncoder();
export const MOST_VERSION = 2 ** 31 - 1;
export const isVersion = (value: unknown): value is number =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= 1 && value <= MOST_VERSION;

export const computeFailure = (what: Action) =>
  what === 'answered jwks for' ? 'coffre answered no jwks' : `coffre ${what} nothing`;

export const rawSignQuery = (credential: string, purpose?: string, format?: SignatureFormat) =>
  `?sign=${encodeURIComponent(credential)}${purpose === undefined ? '' : `&purpose=${encodeURIComponent(purpose)}`}${format === undefined ? '' : `&format=${encodeURIComponent(format)}`}`;

function stringWireBytes(text: string): number {
  let bytes = 2;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code < 0x20) bytes += code === 8 || code === 9 || code === 10 || code === 12 || code === 13 ? 2 : 6;
    else if (code === 0x22 || code === 0x5c) bytes += 2;
    else if (code < 0x80) bytes += 1;
    else if (code < 0x800) bytes += 2;
    else if (code >= 0xd800 && code <= 0xdbff && i + 1 < text.length) {
      const next = text.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        bytes += 4;
        i++;
      } else bytes += 6;
    } else if (code >= 0xd800 && code <= 0xdfff) bytes += 6;
    else bytes += 3;
  }
  return bytes;
}

function valueWireBytes(value: unknown): number {
  if (value === null) return 4;
  if (value instanceof Uint8Array) return 2 + Math.ceil((value.byteLength * 4) / 3);
  switch (typeof value) {
    case 'string':
      return stringWireBytes(value);
    case 'number':
      return Number.isFinite(value) ? String(value).length : 4;
    case 'boolean':
      return value ? 4 : 5;
    case 'object': {
      if (Array.isArray(value)) {
        let total = 2;
        for (let i = 0; i < value.length; i++) {
          if (i > 0) total += 1;
          total += value[i] === undefined ? 4 : valueWireBytes(value[i]);
        }
        return total;
      }
      let total = 2;
      let first = true;
      for (const [key, entry] of Object.entries(value)) {
        if (entry === undefined) continue;
        if (!first) total += 1;
        first = false;
        total += stringWireBytes(key) + 1 + valueWireBytes(entry);
      }
      return total;
    }
    default:
      return 0;
  }
}

export function measureWireBytes(operation: string, given: object): number {
  return 2 + stringWireBytes(operation) + 1 + valueWireBytes(given);
}

export function decodeBytes(value: unknown): Uint8Array | null {
  return value instanceof Uint8Array ? value : typeof value === 'string' ? fromBase64url(value) : null;
}

function decodeParts(body: WireAnswer) {
  if (!('iv' in body) || !('ciphertext' in body) || !('tag' in body)) return null;
  const iv = decodeBytes(body.iv);
  const ciphertext = decodeBytes(body.ciphertext);
  const tag = decodeBytes(body.tag);
  return iv && ciphertext && tag ? { iv, ciphertext, tag } : null;
}

export function decodeRewrapped(body: WireAnswer, invalid: Invalid): Rewrapped {
  const parts = decodeParts(body);
  if (!parts || !('version' in body) || typeof body.version !== 'number' || !('alg' in body) || body.alg !== 'a256gcm') throw invalid('malformed ciphertext response');
  return { ...parts, version: body.version, alg: 'a256gcm' };
}

export function decodePlaintext(body: WireAnswer, details: boolean | undefined, invalid: Invalid, batch = false): Uint8Array | Decrypted | null {
  if (!('plaintext' in body)) throw invalid(batch ? 'malformed batch item' : undefined);
  if (body.plaintext === null) return null;
  const plaintext = decodeBytes(body.plaintext);
  if (plaintext === null) {
    if (typeof body.plaintext === 'string') throw new Error('coffre decrypted nothing: its answer is no base64url');
    throw invalid(batch ? 'malformed batch item' : undefined);
  }
  if (details !== true) return plaintext;
  if (!('version' in body) || typeof body.version !== 'number' || !('stale' in body) || typeof body.stale !== 'boolean') throw new Error('coffre decrypted nothing: missing version metadata');
  return { plaintext, version: body.version, stale: body.stale };
}

function isSignedAlg(value: unknown): value is Signed['alg'] {
  return value === 'EdDSA' || value === 'ES256' || value === 'RS256' || value === 'hs256' || value === 'hs512';
}

function isJsonArray(value: JsonValue | undefined): value is readonly JsonValue[] {
  return Array.isArray(value);
}

function isJwksKey(value: unknown): value is JwksKey {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function decodeSignature(signature: string, body: Body, details?: false): string;
function decodeSignature(signature: string, body: Body, details: true): Signed;
function decodeSignature(signature: string, body: Body, details?: boolean): string | Signed;
function decodeSignature(signature: string, body: Body, details?: boolean): string | Signed {
  if (details !== true) return signature;
  if (typeof body.version !== 'number' || !isSignedAlg(body.alg)) throw new Error('coffre signed nothing: missing version metadata');
  return { signature, version: body.version, alg: body.alg, ...(typeof body.kid === 'string' ? { kid: body.kid } : {}) };
}

const aesOptions = (input: string | Uint8Array | (DecryptOptions & { details?: boolean }) = {}) =>
  typeof input === 'string' || input instanceof Uint8Array ? { aad: input } : input;

const encodeContext = ({ aad, purpose }: EncryptOptions) => ({ aad: aad === undefined ? undefined : base64url(aad), purpose });
const ciphertext = ({ iv, ciphertext, tag }: Sealed) => ({ iv: base64url(iv), ciphertext: base64url(ciphertext), tag: base64url(tag) });
const plaintextItem = (item: EncryptBatchItem) => ({ plaintext: base64url(item.plaintext), ...encodeContext(item) });
const sealedItem = (item: DecryptBatchItem) => ({ ...ciphertext(item), version: item.version, ...encodeContext(item) });
const batchEntry = (item: JsonValue): Body => (isJsonObject(item) ? item : {});

function toArrayBufferBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  return new Uint8Array(bytes);
}

export function signMethod(
  credential: string,
  compute: (asked: Body) => Promise<Body>,
  raw: (query: string, bytes: Uint8Array<ArrayBuffer>) => Promise<Body>,
  signature: (body: Body) => string,
): ProxiedCredential['sign'] {
  function sign(message: Uint8Array | string, options?: SignOptions & { details?: false }): Promise<string>;
  function sign(message: Uint8Array | string, options: SignOptions & { details: true }): Promise<Signed>;
  async function sign(message: Uint8Array | string, { purpose, format, details }: SignOptions & { details?: boolean } = {}): Promise<string | Signed> {
    const bytes = typeof message === 'string' ? ENCODER.encode(message) : message;
    const body = bytes.length > JSON_MESSAGE_BYTES
      ? await raw(rawSignQuery(credential, purpose, format), toArrayBufferBytes(bytes))
      : await compute({ sign: { credential, message: base64url(bytes), purpose, format } });
    return decodeSignature(signature(body), body, details);
  }
  return sign;
}

export function computeMethods(credential: string, compute: Compute): ComputeMethods {
  function verify(message: Uint8Array | string, signature: string, options?: VerifyOptions & { details?: false }): Promise<boolean>;
  function verify(message: Uint8Array | string, signature: string, options: VerifyOptions & { details: true }): Promise<Verified>;
  async function verify(message: Uint8Array | string, signature: string, options: VerifyOptions & { details?: boolean } = {}): Promise<boolean | Verified> {
    const { body, invalid } = await compute({
      verify: { credential, message: base64url(message), signature, purpose: options.purpose, version: options.version },
    }, 'verified');
    if (typeof body.valid !== 'boolean') throw invalid();
    if (options.details !== true) return body.valid;
    if (!body.valid) return { valid: false };
    if (typeof body.version !== 'number' || typeof body.stale !== 'boolean') throw new Error('coffre verified nothing: missing version metadata');
    return { valid: true, version: body.version, stale: body.stale };
  }

  async function aesBatch(operation: AesOp, items: JsonObject[], { purpose }: BatchOptions) {
    const what = operation === 'rewrap' ? 'rewrapped' : operation === 'encrypt' ? 'encrypted' : 'decrypted';
    const { body, invalid } = await compute({ [operation]: { credential, purpose, items } }, what);
    if (!isJsonArray(body.items) || body.items.length !== items.length) throw invalid();
    return { results: body.items, invalid };
  }

  async function macBatch(operation: 'sign' | 'verify', items: JsonObject[], options: BatchOptions) {
    if ('version' in options || Object.keys(options).some((field) => field !== 'purpose')) throw new TypeError(`${operation}Batch options accept only purpose`);
    const what = operation === 'sign' ? 'signed' : 'verified';
    const { body } = await compute({ [operation]: { credential, items, purpose: options.purpose } }, what);
    if (!isJsonArray(body.items) || body.items.length !== items.length) throw new Error(`coffre ${what} nothing`);
    return body.items;
  }

  function decrypt(sealed: Sealed, aadOrOptions?: Uint8Array | string | (DecryptOptions & { details?: false })): Promise<Uint8Array | null>;
  function decrypt(sealed: Sealed, options: DecryptOptions & { details: true }): Promise<Decrypted | null>;
  async function decrypt(sealed: Sealed, input?: string | Uint8Array | (DecryptOptions & { details?: boolean })): Promise<Uint8Array | Decrypted | null> {
    const opts = aesOptions(input);
    const { body, invalid } = await compute({ decrypt: { credential, ...ciphertext(sealed), ...encodeContext(opts), version: opts.version ?? sealed.version } }, 'decrypted');
    return decodePlaintext(body, opts.details, invalid);
  }

  function decryptBatch(items: readonly DecryptBatchItem[], options?: BatchOptions & { details?: false }): Promise<(Uint8Array | null)[]>;
  function decryptBatch(items: readonly DecryptBatchItem[], options: BatchOptions & { details: true }): Promise<(Decrypted | null)[]>;
  async function decryptBatch(items: readonly DecryptBatchItem[], options: BatchOptions & { details?: boolean } = {}): Promise<(Uint8Array | Decrypted | null)[]> {
    const { results, invalid } = await aesBatch('decrypt', items.map(sealedItem), options);
    return results.map((item) => decodePlaintext(batchEntry(item), options.details, invalid, true));
  }

  return {
    verify,
    async signBatch(items, options = {}) {
      const results = await macBatch('sign', items.map(({ message, purpose, ...rest }) => ({ ...rest, message: base64url(message), purpose })), options);
      return results.map((raw) => {
        const entry = batchEntry(raw);
        if (typeof entry.signature !== 'string' || typeof entry.version !== 'number' || (entry.alg !== 'hs256' && entry.alg !== 'hs512')) throw new Error('coffre signed nothing');
        return { signature: entry.signature, version: entry.version, alg: entry.alg };
      });
    },
    async verifyBatch(items, options = {}) {
      const results = await macBatch('verify', items.map(({ message, purpose, version, signature, ...rest }) => ({ ...rest, message: base64url(message), signature, version, purpose })), options);
      return results.map((raw) => {
        const entry = batchEntry(raw);
        if (entry.valid === false) return { valid: false };
        if (entry.valid !== true || typeof entry.version !== 'number' || typeof entry.stale !== 'boolean') throw new Error('coffre verified nothing');
        return { valid: true, version: entry.version, stale: entry.stale };
      });
    },
    async encrypt(plaintext, input) {
      const { body, invalid } = await compute({ encrypt: { credential, plaintext: base64url(plaintext), ...encodeContext(aesOptions(input)) } }, 'encrypted');
      const parts = decodeParts(body);
      if (!parts) throw invalid();
      return { ...parts, ...(typeof body.version === 'number' ? { version: body.version } : {}), ...(body.alg === 'a256gcm' ? { alg: 'a256gcm' as const } : {}) };
    },
    decrypt,
    async rewrap(sealed, input) {
      const opts = aesOptions(input);
      const { body, invalid } = await compute({ rewrap: { credential, ...ciphertext(sealed), version: opts.version ?? sealed.version, ...encodeContext(opts) } }, 'rewrapped');
      return body.ciphertext === null ? null : decodeRewrapped(body, invalid);
    },
    async encryptBatch(items, options = {}) {
      const { results, invalid } = await aesBatch('encrypt', items.map(plaintextItem), options);
      return results.map((item) => decodeRewrapped(batchEntry(item), invalid));
    },
    decryptBatch,
    async rewrapBatch(items, options = {}) {
      const { results, invalid } = await aesBatch('rewrap', items.map(sealedItem), options);
      return results.map((item) => {
        const body = batchEntry(item);
        return body.ciphertext === null ? null : decodeRewrapped(body, invalid);
      });
    },
    async jwks() {
      const { body, invalid } = await compute({ jwks: { credential } }, 'answered jwks for');
      if (!isJsonArray(body.keys)) throw invalid();
      const keys: JwksKey[] = [];
      for (const item of body.keys) {
        if (!isJwksKey(item)) throw invalid();
        keys.push(item);
      }
      return { keys };
    },
  };
}

const argument = (message: string) => new CoffreError(400, 'bad_request', message);

function isPlainRecord(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && Object.getPrototypeOf(value) === Object.prototype;
}

export function plainObject(value: unknown, what: string): JsonObject {
  if (!isPlainRecord(value)) throw argument(`${what} takes its options as a plain object`);
  return value;
}

export function namedCredential(name: unknown, what: string): string {
  if (typeof name !== 'string') {
    const kind = what === 'presign' ? 'credential' : what === 'sign' || what === 'jwks' ? 'signer' : what === 'verify' ? 'verifier' : 'cipher';
    throw argument(`${what} names its ${kind} as a string`);
  }
  return name;
}

export function bytesInput(message: unknown, what: string): Uint8Array<ArrayBuffer> {
  if (typeof message === 'string') return ENCODER.encode(message);
  if (message instanceof Uint8Array) return new Uint8Array(message);
  throw argument(`${what} takes the message as a string or a Uint8Array`);
}

function uint8Input(value: unknown, what: string, field: string): Uint8Array<ArrayBuffer> {
  if (value instanceof Uint8Array) return new Uint8Array(value);
  throw argument(`${what} takes ${field} as a Uint8Array`);
}

export function parseAesByteItem(operation: AesOp, item: { purpose?: unknown; aad?: unknown; plaintext?: unknown; version?: unknown; iv?: unknown; tag?: unknown; ciphertext?: unknown }, batch = false): ByteItem {
  const method = batch ? `${operation}Batch` : operation;
  const what = batch ? 'item ' : '';
  const { purpose, version } = item;
  if (purpose !== undefined && typeof purpose !== 'string') throw argument(`${method} takes ${what}purpose as a string`);
  if (operation === 'rewrap' && !isVersion(version)) throw argument(`${method} requires ${what}version as a positive integer`);
  const aad = item.aad === undefined ? undefined : bytesInput(item.aad, method);
  if (operation === 'encrypt') {
    return {
      plaintext: bytesInput(item.plaintext, method),
      ...(aad === undefined ? {} : { aad }),
      ...(purpose === undefined ? {} : { purpose }),
    };
  }
  if (version !== undefined && !isVersion(version)) throw argument(`${method} takes ${what}version as a positive integer`);
  return {
    iv: uint8Input(item.iv, method, 'iv'),
    ciphertext: uint8Input(item.ciphertext, method, 'ciphertext'),
    tag: uint8Input(item.tag, method, 'tag'),
    ...(version === undefined ? {} : { version }),
    ...(aad === undefined ? {} : { aad }),
    ...(purpose === undefined ? {} : { purpose }),
  };
}

export function parseSealedByteCall(operation: 'decrypt' | 'rewrap', name: string, sealed: Sealed, options: unknown): { given: ByteCall['given']; details: boolean } {
  const box = plainObject(sealed, operation);
  const { aad, purpose, version, details } = plainObject(options, operation);
  if (purpose !== undefined && typeof purpose !== 'string') throw argument(`${operation} takes purpose as a string`);
  if (operation === 'decrypt' && details !== undefined && typeof details !== 'boolean') throw argument('decrypt takes details as a boolean');
  const input = parseAesByteItem(operation, { iv: box.iv, ciphertext: box.ciphertext, tag: box.tag, aad, purpose, version: version ?? box.version });
  return { given: { credential: namedCredential(name, operation), ...input }, details: details === true };
}

export function parsePresignByteCall(credential: string, path: string, options: unknown): ByteCall['given'] {
  if (typeof path !== 'string') throw argument('presign takes the path under the credential as a string, /bucket/key');
  const opts = plainObject(options, 'presign');
  const { expiresIn, method, query } = opts;
  if (expiresIn !== undefined && (typeof expiresIn !== 'number' || !Number.isFinite(expiresIn))) throw argument('presign takes expiresIn as a number of seconds');
  if (method !== undefined && typeof method !== 'string') throw argument('presign takes method as a string, GET or HEAD');
  let checkedQuery: Record<string, string> | undefined;
  if (query !== undefined) {
    const rawQuery = plainObject(query, "presign's query");
    const entries: [string, string][] = [];
    for (const [key, value] of Object.entries(rawQuery)) {
      if (typeof value !== 'string') throw argument('presign takes query as an object of strings');
      entries.push([key, value]);
    }
    checkedQuery = Object.fromEntries(entries);
  }
  return {
    credential: namedCredential(credential, 'presign'),
    path,
    ...(method === undefined ? {} : { method }),
    ...(expiresIn === undefined ? {} : { expiresIn }),
    ...(checkedQuery === undefined ? {} : { query: checkedQuery }),
  };
}

export function parseBatchByteCall(operation: BatchOp, name: string, items: readonly unknown[], options: unknown): { given: ByteCall['given']; details: boolean } {
  const method = `${operation}Batch`;
  if (!Array.isArray(items) || items.length < 1 || items.length > 256) throw argument(`${method} takes an array of 1 to 256 items`);
  const opts = plainObject(options, method);
  const mac = operation === 'sign' || operation === 'verify';
  if (mac && Object.keys(opts).some((field) => field !== 'purpose' && field !== 'place')) throw argument(`${method} options accept only purpose and place`);
  const { purpose, details } = opts;
  if (purpose !== undefined && typeof purpose !== 'string') throw argument(`${method} takes purpose as a string`);
  if (operation === 'decrypt' && details !== undefined && typeof details !== 'boolean') throw argument('decryptBatch takes details as a boolean');
  let totalBytes = 0;
  const fields = COMPUTE_BATCH_FIELDS[operation];
  const inputs: ByteItem[] = items.map((raw) => {
    const item = plainObject(raw, `${method} item`);
    if (!mac) return parseAesByteItem(operation, item, true);
    if (Object.keys(item).some((field) => !fields.includes(field))) throw argument(`${method} item has an unrecognized field`);
    if (item.purpose !== undefined && typeof item.purpose !== 'string') throw argument(`${method} takes item purpose as a string`);
    const message = bytesInput(item.message, method);
    totalBytes += message.byteLength;
    if (totalBytes > JSON_MESSAGE_BYTES) throw new CoffreError(413, 'credential_proxy', `${method} accepts at most 1 MiB of messages per batch`);
    if (operation === 'sign') return { message, ...(item.purpose === undefined ? {} : { purpose: item.purpose }) };
    if (typeof item.signature !== 'string') throw argument(`${method} takes item signature as a string`);
    if (item.version !== undefined && !isVersion(item.version)) throw argument(`${method} takes item version as a positive integer`);
    return {
      message,
      signature: item.signature,
      ...(item.purpose === undefined ? {} : { purpose: item.purpose }),
      ...(item.version === undefined ? {} : { version: item.version }),
    };
  });
  return {
    given: {
      credential: namedCredential(name, mac ? operation : method),
      ...(purpose === undefined ? {} : { purpose }),
      items: inputs,
    },
    details: details === true,
  };
}
