import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';

import { CoffreError, decodeJson, isJsonObject, type JsonValue } from '@coffre/client';
import { bodyDigest, bodyLine, declaredDigest } from '@coffre/client/dpop';
import {
  COMPUTE_BATCH_FIELDS, COMPUTE_OPERATIONS, isVersion,
  type AesOp, type BatchOp, type ByteItem, type ComputeOp, type Decrypted, type Jwks,
  type Rewrapped, type Signed, type Verified,
} from '@coffre/client/workload';
import { constraintsAllow } from '@coffre/core/identity';
import { MAX_LIVE_VERSIONS, type VersionSelector } from '@coffre/core/vault';

import type { PluginContext, Used, UsedVersion, WorkloadAt, WorkloadUse } from '../plugins.ts';
import { hkdfDeriver, parsePurpose } from '../plugins/hkdf.ts';
import { hmacParts, hmacSign, keyBytes, signatureBytes } from '../plugins/hmac.ts';
import { publicKeyFrom, SignatureFormatError, SigningKeyError, signWithInfo, type SignatureFormat } from '../plugins/sign.ts';
import { presignV4 } from '../plugins/sigv4.ts';
import {
  countsOf, forEnvironment, heldAs, longest, readOf, ruledOut,
  type Cipher, type Hmac, type Proxy, type Resolved, type Signer,
} from './catalog.ts';
import {
  answer, answering, base64url, bearer, boundedBody, bytesOf, climbs, declaredBody, EMPTY, failure,
  HANDLE, isRaw, IV_BYTES, MAX_BATCH_ITEMS, MAX_MESSAGE_BYTES, MAX_RAW_MESSAGE_BYTES, MESSAGE_BYTES,
  overrideRefused, placeOf, proxyRefusal, RAW_LATE_MS, RAW_PART_BYTES, render, sessionToken, sized, TAG_BYTES,
  takes, WHOLE_HANDLE, workloadOf, type Bytes, type User,
} from './http.ts';

const SINGLE_CIPHER_FIELDS = ['plaintext', 'ciphertext', 'iv', 'tag', 'aad', 'version'] as const;

type FieldValue = JsonValue | Uint8Array | readonly ByteItem[] | Record<string, string> | undefined;
type Fields = { readonly [key: string]: FieldValue };
type AesResult = Rewrapped | Decrypted | { plaintext: null } | { ciphertext: null };
type ItemResult = Signed | Verified | AesResult;
export type Computed = ItemResult | { items: ItemResult[] } | Jwks | { url: string; expiresAt: string };
type Via = { request: Request; raw: Uint8Array<ArrayBuffer> } | { caller(at: WorkloadAt): Promise<WorkloadUse> };

export const wireLimit = (proxy: Proxy): number => Math.ceil(proxy.messageBytes / 3) * 4 + MAX_BATCH_ITEMS * 576;
export const tooLarge = (proxy: Proxy): Response => failure(413, `a message to sign or verify is at most ${sized(proxy.messageBytes)} here as JSON; a longer one to an hmac() signer whose maxBytes takes it goes raw, its bytes as the body: POST ?sign=<signer>, Content-Type: application/octet-stream, as @coffre/client sends it; a cipher's encrypt and decrypt have no raw form`);
const noPlace = () => failure(409, 'name the environment, POST /compute/<project>/<environment>: this session reaches none, or several, or one gone');

function wireItem(item: ItemResult) {
  if ('plaintext' in item && item.plaintext !== null) return { ...item, plaintext: base64url(item.plaintext) };
  if ('ciphertext' in item && item.ciphertext !== null) return { ...item, iv: base64url(item.iv), ciphertext: base64url(item.ciphertext), tag: base64url(item.tag) };
  return item;
}

function response(result: Computed | Response): Response {
  if (result instanceof Response) return result;
  if ('items' in result) return answer({ items: result.items.map(wireItem) });
  return answer('keys' in result || 'url' in result ? result : wireItem(result));
}

function isFieldsRecord(value: unknown): value is Fields {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function fieldOf(source: Fields, key: string): FieldValue {
  return Object.hasOwn(source, key) ? source[key] : undefined;
}

export async function compute(request: Request, coffre: PluginContext, proxy: Proxy, path: string | null): Promise<Response> {
  if (isRaw(request)) return signRaw(request, coffre, proxy, path);
  const raw = await boundedBody(request, wireLimit(proxy));
  if (raw === null) return tooLarge(proxy);
  const decoded = decodeJson(new TextDecoder().decode(raw ?? new Uint8Array(0)));
  const asked = decoded.ok && isJsonObject(decoded.value) ? decoded.value : null;
  const operation = asked === null ? undefined : COMPUTE_OPERATIONS.find((one) => asked[one] !== undefined);
  if (asked === null || operation === undefined) {
    return failure(400, 'send { presign: { credential, path, method, expiresIn } }, { sign: { credential, message, purpose?, format? } }, { verify: { credential, message, signature, version?, purpose? } }, { encrypt: { credential, plaintext, aad?, purpose? } }, { decrypt: { credential, iv, ciphertext, tag, aad?, version?, purpose? } }, { rewrap: { credential, iv, ciphertext, tag, version, aad?, purpose? } } or { jwks: { credential } } as JSON');
  }
  const signVal = asked.sign;
  const verifyVal = asked.verify;
  const hasMacItems = (isJsonObject(signVal) && signVal.items !== undefined) || (isJsonObject(verifyVal) && verifyVal.items !== undefined);
  if (hasMacItems && Object.keys(asked).length !== 1) {
    return failure(400, 'send a single sign or verify operation in a batch request');
  }
  const givenRaw = asked[operation];
  const given: Fields = isJsonObject(givenRaw) ? givenRaw : {};
  return response(await dispatch(coffre, proxy, path, operation, given, { request, raw: raw ?? new Uint8Array() }));
}

export async function dispatch(coffre: PluginContext, proxy: Proxy, path: string | null, operation: ComputeOp, given: Fields, via: Via): Promise<Computed | Response> {
  const credentialField = fieldOf(given, 'credential');
  const name = typeof credentialField === 'string' ? credentialField : '';
  const route = computeRoute(proxy, operation, name);
  if (route instanceof Response) return route;
  const run = (who: User, at: string) =>
    route.operation === 'presign' ? presign(coffre, proxy, at, who, route.key, given)
      : route.operation === 'jwks' ? jwks(coffre, proxy, at, who, name, route.key, given)
      : execute(coffre, proxy, at, who, name, route, given);
  const counts = countsOf(name, route.key.limit);
  if ('caller' in via) {
    const caller = await via.caller({ place: path, ...counts });
    return caller.path === null ? noPlace() : run(caller, caller.path);
  }
  const { request, raw } = via;
  const proof = coffre.bound || WHOLE_HANDLE.test(bearer(request) ?? '') ? {} : { body: await bodyDigest(raw) };
  return asCaller(request, coffre, path, { place: path, ...proof, ...counts }, async (who, at) => response(await run(who, at)));
}

type ComputeRoute =
  | { operation: 'presign'; key: Resolved }
  | { operation: 'jwks'; key: Extract<Signer, { kind: 'private-key' }> }
  | { operation: 'sign'; key: Signer }
  | { operation: 'verify'; key: Hmac }
  | { operation: AesOp; key: Cipher };

function computeRoute(proxy: Proxy, operation: ComputeOp, name: string): ComputeRoute | Response {
  const entry = proxy.entries.get(name);
  switch (operation) {
    case 'presign':
      return entry?.kind === 'credential' && entry.value.inject.kind === 'sigv4'
        ? { operation, key: entry.value }
        : failure(404, "presign names a credential of this instance's that signs with sigv4()");
    case 'sign':
      return entry?.kind === 'signer'
        ? { operation, key: entry.value }
        : failure(404, `sign names a signer of this instance's: its deployment's credentialProxy names them, signers: { … }${heldAs(entry, name)}`);
    case 'verify': {
      const key = entry?.kind === 'verifier' ? entry.value : entry?.kind === 'signer' && entry.value.kind === 'hmac' ? entry.value : undefined;
      return key
        ? { operation, key }
        : failure(404, `verify names a verifier of this instance's, or a signer of its that is hmac(…): its deployment's credentialProxy names them, verifiers: { … }${entry?.kind === 'cipher' ? heldAs(entry, name) : ''}`);
    }
    case 'jwks':
      return entry?.kind === 'signer' && entry.value.kind === 'private-key'
        ? { operation, key: entry.value }
        : failure(404, `jwks names a privateKey() signer of this instance's: its deployment's credentialProxy names them, signers: { … }${entry?.kind === 'signer' && entry.value.kind === 'hmac' ? `; ${name} is an hmac() signer, which has no public key` : heldAs(entry, name)}`);
    case 'encrypt':
    case 'decrypt':
    case 'rewrap':
      return entry?.kind === 'cipher'
        ? { operation, key: entry.value }
        : failure(404, `${operation} names a cipher of this instance's: its deployment's credentialProxy names them, ciphers: { … }${heldAs(entry, name)}`);
  }
}

async function asCaller(request: Request, coffre: PluginContext, path: string | null, at: WorkloadAt, run: (who: User, at: string) => Promise<Response>): Promise<Response> {
  const caller = await workloadOf(request, coffre, at);
  if (caller instanceof Response) return caller;
  if (caller !== null) return answering(caller, async () => (caller.path === null ? noPlace() : run(caller, caller.path)));
  const handle = bearer(request);
  if (handle === null || !WHOLE_HANDLE.test(handle)) return failure(401, 'send the handle `coffre run` made as a bearer token');
  if (path !== null) return run(handle, path);
  const { paths } = await coffre.handle(handle);
  const [only] = paths;
  if (paths.length !== 1 || !only) return failure(409, 'name the environment, POST /compute/<project>/<environment>');
  return run(handle, only);
}

async function used(coffre: PluginContext, proxy: Proxy, path: string, who: User, name: string, keys: string[], request?: { method: string; url: URL }, selection: { version?: VersionSelector; includeVersions?: number[] } = {}): Promise<Used> {
  const upstream = { credential: name, ...(request === undefined ? {} : { host: request.url.hostname }) };
  const opened = await coffre.use(who, { path: typeof who === 'string' ? readOf(proxy, path) : path, keys, purpose: 'use', upstream, ...selection });
  if (!constraintsAllow(opened.workload?.constraints ?? null, { place: path, credential: name, ...(request === undefined ? {} : { request }) })) {
    throw new CoffreError(403, 'forbidden', `this narrowed session may not ${request === undefined ? 'use' : `${request.method} ${request.url.pathname} through`} ${name}`, 'narrowed');
  }
  return opened;
}

const parseVersion = (given: unknown) => (given === undefined ? undefined : isVersion(given) ? given : null);

function selection(items: readonly { version?: number }[], current: boolean, search: boolean) {
  const versions = [...new Set(items.flatMap((item) => (item.version === undefined ? [] : [item.version])))].sort((a, b) => a - b);
  const unpinned = items.some((item) => item.version === undefined);
  if (search && unpinned) return { version: 'live' as const, ...(versions.length ? { includeVersions: versions } : {}) };
  if (!versions.length) return {};
  return { version: { kind: 'exact' as const, current: current || unpinned, versions } };
}

function checkedPurpose(hkdf: boolean | undefined, given: unknown, name: string): { ok: true; purpose: string | undefined } | { ok: false; response: Response } {
  if (hkdf === true) {
    const purpose = parsePurpose(given);
    return purpose === null
      ? { ok: false, response: failure(400, `${name} derives keys with HKDF: send a non-empty printable ASCII purpose (1 to 128 characters)`) }
      : { ok: true, purpose };
  }
  if (given !== undefined) return { ok: false, response: failure(400, `${name} does not derive keys with HKDF: omit purpose, or enable hkdf: true on ${name}`) };
  return { ok: true, purpose: undefined };
}

function liveEntries(opened: Used, key: string): UsedVersion[] {
  if (opened.live?.[key]) return opened.live[key];
  const value = opened.values[key];
  if (value === undefined) return [];
  return [{ value, version: opened.versions?.[key]?.version ?? 1, currentVersion: opened.versions?.[key]?.currentVersion ?? 1, plain: opened.plain.includes(key) }];
}

const COMPUTE_KEYS_MAX = 512;
const COMPUTE_KEYS = new Map<string, CryptoKey>();

function computeKeyGet(cacheKey: string): CryptoKey | undefined {
  const key = COMPUTE_KEYS.get(cacheKey);
  if (key === undefined) return undefined;
  COMPUTE_KEYS.delete(cacheKey);
  COMPUTE_KEYS.set(cacheKey, key);
  return key;
}

function computeKeySet(cacheKey: string, key: CryptoKey): void {
  COMPUTE_KEYS.delete(cacheKey);
  if (COMPUTE_KEYS.size >= COMPUTE_KEYS_MAX) {
    const oldest = COMPUTE_KEYS.keys().next().value;
    if (oldest !== undefined) COMPUTE_KEYS.delete(oldest);
  }
  COMPUTE_KEYS.set(cacheKey, key);
}

async function privateSign(opened: Used, name: string, signer: Signer, message: Bytes, format?: SignatureFormat): Promise<Signed | Response> {
  const meta = opened.versions?.[signer.key];
  const version = meta?.version ?? 1;
  const raw = opened.values[signer.key];
  if (raw === undefined) return failure(409, `${opened.environment.path}'s ${signer.key} signs nothing`);
  try {
    const { signature, alg, kid } = await signWithInfo(raw, version, message, format, meta?.secret);
    return { signature: base64url(signature), version, alg, kid };
  } catch (error) {
    if (error instanceof SignatureFormatError) return failure(400, `${name}: ${error.message}`);
    return failure(409, `${opened.environment.path}'s ${signer.key} ${error instanceof SigningKeyError ? error.message : 'signs nothing'}`);
  }
}

async function jwks(coffre: PluginContext, proxy: Proxy, path: string, who: User, name: string, signer: Signer, asked: Fields): Promise<Jwks | Response> {
  if (fieldOf(asked, 'version') !== undefined || fieldOf(asked, 'purpose') !== undefined) return failure(400, 'jwks takes only { credential }');
  const opened = await used(coffre, proxy, path, who, name, [signer.key], undefined, { version: 'live' });
  const entries = liveEntries(opened, signer.key);
  type Loaded = { ok: true; entry: UsedVersion; info: Awaited<ReturnType<typeof publicKeyFrom>> } | { ok: false; entry: UsedVersion; error: unknown };
  const loaded = await Promise.all(
    entries.map(async (entry): Promise<Loaded> => {
      try {
        return { ok: true, entry, info: await publicKeyFrom(entry.value, entry.version, entry.secret) };
      } catch (error) {
        return { ok: false, entry, error };
      }
    }),
  );
  const keys = [];
  for (const item of loaded) {
    if (item.ok) {
      keys.push({ ...item.info.jwk, alg: item.info.alg, kid: item.info.kid, use: 'sig' as const, version: item.entry.version, active: item.entry.version === item.entry.currentVersion });
      continue;
    }
    if (item.entry.version !== item.entry.currentVersion && item.error instanceof SigningKeyError) continue;
    return failure(409, `${opened.environment.path}'s ${signer.key} ${item.error instanceof SigningKeyError ? item.error.message : 'signs nothing'}`);
  }
  return { keys };
}

type MacItem = { message: Bytes; purpose?: string; version?: number; signature?: string; format?: SignatureFormat };
type AesItem = { text: Bytes; aad: Bytes; iv: Bytes; tag: Bytes; version?: number; purpose?: string };

function keysFor(opened: Used, name: string, key: Hmac | Cipher, decode: (entry: UsedVersion) => Bytes | Response, usages: KeyUsage[]) {
  const place = placeOf(opened.environment.path);
  const derive = key.hkdf ? hkdfDeriver(place, name) : undefined;
  const raw = new Map<number, Bytes | Response>();
  const digests = new Map<number, string>();
  const keys = new Map<string, CryptoKey>();
  const algKey = key.kind === 'aes-gcm' ? 'aes-gcm' : key.hash === 'sha512' ? 'hmac-sha512' : 'hmac-sha256';
  const encodingKey = key.keyEncoding ?? '';
  const hkdfScope = key.hkdf ? `${place.project}\0${place.environment}\0${name}` : '';
  const algorithm = key.kind === 'aes-gcm' ? 'AES-GCM' : { name: 'HMAC', hash: key.hash === 'sha512' ? 'SHA-512' : 'SHA-256' };
  const defaultUsageKey = usages.join(',');
  return async (entry: UsedVersion, purpose: string | undefined, usage = usages) => {
    const usageKey = usage === usages ? defaultUsageKey : usage.join(',');
    const id = `${entry.version}\0${purpose ?? ''}\0${usageKey}`;
    const cached = keys.get(id);
    if (cached !== undefined) return cached;
    let digest = digests.get(entry.version);
    if (digest === undefined) {
      digest = createHash('sha256').update(entry.value).digest('base64url');
      digests.set(entry.version, digest);
    }
    const cacheKey = `${algKey}\0${usageKey}\0${encodingKey}\0${entry.secret ?? ''}\0${entry.version}\0${entry.value.length}\0${digest}\0${hkdfScope}\0${purpose ?? ''}`;
    const settled = computeKeyGet(cacheKey);
    if (settled !== undefined) {
      keys.set(id, settled);
      return settled;
    }
    let bytes = raw.get(entry.version);
    if (bytes === undefined) {
      bytes = decode(entry);
      raw.set(entry.version, bytes);
    }
    if (bytes instanceof Response) return bytes;
    const material = derive !== undefined && purpose !== undefined ? await derive(entry.version, bytes, purpose, entry.secret) : bytes;
    const imported = await crypto.subtle.importKey('raw', material, algorithm, false, usage);
    computeKeySet(cacheKey, imported);
    keys.set(id, imported);
    return imported;
  };
}

function macFor(opened: Used, path: string, name: string, verifier: Hmac, operation: 'sign' | 'verify') {
  const entries = liveEntries(opened, verifier.key);
  const byVersion = new Map(entries.map((entry) => [entry.version, entry]));
  const newest = entries.slice(0, MAX_LIVE_VERSIONS);
  const current = entries.find((entry) => entry.version === entry.currentVersion);
  const keyFor = keysFor(opened, name, verifier, (entry) => decodeHmacSecret(entry.value, path, name, verifier), [operation]);
  const scheme = { ...verifier, prefix: verifier.prefix ?? '' };
  return async ({ message, signature, version, purpose }: MacItem): Promise<Signed | Verified | Response> => {
    if (operation === 'sign') {
      if (current === undefined) return failure(409, `${path}'s ${verifier.key} signs nothing`);
      const key = await keyFor(current, purpose);
      if (key instanceof Response) return key;
      return { signature: await hmacSign(key, message, scheme), version: current.version, alg: verifier.hash === 'sha512' ? 'hs512' : 'hs256' };
    }
    const supplied = signature === undefined ? null : signatureBytes(signature, scheme);
    const all = version === undefined && verifier.multiVersion === true;
    const selected = version === undefined ? current : byVersion.get(version);
    const candidates = all ? newest : selected ? [selected] : [];
    let matched: UsedVersion | undefined;
    const checkAt = async (index: number): Promise<Verified | Response> => {
      const entry = candidates[index];
      if (entry === undefined) {
        return matched ? { valid: true, version: matched.version, stale: matched.version !== matched.currentVersion } : { valid: false };
      }
      const key = await keyFor(entry, purpose);
      if (key instanceof Response) {
        if (all && entry.version !== entry.currentVersion) return checkAt(index + 1);
        return key;
      }
      const valid = supplied !== null && (await crypto.subtle.verify('HMAC', key, supplied, message));
      if (valid && (!matched || entry.version > matched.version)) matched = entry;
      return checkAt(index + 1);
    };
    return checkAt(0);
  };
}

function inputs<T extends MacItem | AesItem>(key: Signer | Cipher, name: string, operation: BatchOp, asked: Fields, parse: (item: Fields, index?: number) => T | Response): T[] | Response {
  const rawItems = fieldOf(asked, 'items');
  const batch = rawItems !== undefined;
  const aes = key.kind === 'aes-gcm';
  const items: T[] = [];
  if (!batch) {
    const item = parse(asked);
    if (item instanceof Response) return item;
    items.push(item);
  } else {
    if (key.kind === 'private-key') return failure(400, 'batch sign is only available for HMAC signers');
    if (!Array.isArray(rawItems) || rawItems.length < 1 || rawItems.length > MAX_BATCH_ITEMS) return failure(400, `${operation} items must be an array of 1 to ${MAX_BATCH_ITEMS} items`);
    if (aes) {
      if (SINGLE_CIPHER_FIELDS.some((field) => fieldOf(asked, field) !== undefined)) return failure(400, `${operation} with items must not include top-level plaintext, ciphertext, iv, tag, aad, or version`);
    } else {
      for (const field of Object.keys(asked)) {
        if (!['credential', 'items', 'purpose'].includes(field)) return failure(400, `${operation} with items must not include top-level ${JSON.stringify(field)}`);
      }
    }
    const askedPurpose = fieldOf(asked, 'purpose');
    if (askedPurpose !== undefined) {
      const top = checkedPurpose(key.hkdf, askedPurpose, name);
      if (!top.ok) return top.response;
    }
    for (const [i, raw] of rawItems.entries()) {
      if (!isFieldsRecord(raw)) return failure(400, `${operation} items[${i}] must be an object`);
      for (const field of Object.keys(raw)) {
        if (!COMPUTE_BATCH_FIELDS[operation].includes(field)) return failure(400, `${operation} items[${i}] has unrecognized field ${JSON.stringify(field)}`);
      }
      const item = parse(raw, i);
      if (item instanceof Response) return item;
      items.push(item);
    }
  }
  const total = items.reduce((sum, item) => sum + ('message' in item ? item.message.byteLength : item.text.byteLength + item.aad.byteLength), 0);
  const most = Math.min(longest(key), MAX_MESSAGE_BYTES);
  if (aes && total > longest(key)) return failure(413, `${name} ${operation}s ${sized(longest(key))} at most, with its AAD: its aesGcm()'s maxBytes takes more`);
  if (!aes && batch && total > most) return failure(413, `${name} accepts at most ${sized(most)} of messages per batch`);
  return items;
}

function macItem(signer: Signer, name: string, operation: 'sign' | 'verify', asked: Fields, item: Fields, i?: number): MacItem | Response {
  const sign = operation === 'sign';
  const batch = i !== undefined;
  const rawVersion = fieldOf(item, 'version');
  if (sign && rawVersion !== undefined) return failure(400, 'sign always uses the current version: omit version');
  const format = sign ? fieldOf(item, 'format') : undefined;
  if (format !== undefined && format !== 'der' && format !== 'p1363') return failure(400, "sign format must be 'der' or 'p1363'");
  const rawItemPurpose = fieldOf(item, 'purpose');
  const rawAskedPurpose = fieldOf(asked, 'purpose');
  const purpose = checkedPurpose(signer.kind === 'hmac' && signer.hkdf, rawItemPurpose === undefined ? rawAskedPurpose : rawItemPurpose, name);
  if (batch && !purpose.ok) return purpose.response;
  const message = messageOf(fieldOf(item, 'message'));
  if (message === null) return failure(400, batch ? `${operation} items[${i}].message must be base64url` : sign ? 'sign a message given as base64url' : 'verify a message given as base64url: the body as it came, byte for byte');
  const rawSignature = fieldOf(item, 'signature');
  if (!batch) {
    const most = Math.min(longest(signer), MAX_MESSAGE_BYTES);
    if (sign && message.byteLength > MAX_MESSAGE_BYTES) return failure(413, `a message to sign as JSON is ${sized(MAX_MESSAGE_BYTES)} at most; a longer one to an hmac() signer whose maxBytes takes it goes raw, its bytes as the body: POST ?sign=${name}, Content-Type: application/octet-stream`);
    if (sign && message.byteLength > most) return failure(413, `${name} signs a message of ${sized(most)} at most${signer.kind === 'hmac' ? ": its hmac()'s maxBytes takes a longer one" : ''}`);
    if (message.byteLength > most) return failure(413, `${name} checks a message of ${sized(most)} at most${most < MAX_MESSAGE_BYTES ? ": its hmac()'s maxBytes takes a longer one" : ''}`);
    if (signer.kind === 'hmac' && format !== undefined) return failure(400, `${name} signs with HMAC and does not take format`);
    if (signer.kind === 'private-key' && rawAskedPurpose !== undefined) return failure(400, `${name} signs with a private key and does not take purpose`);
    if (!sign && typeof rawSignature !== 'string') return failure(400, 'verify a signature given as a string, as its header carried it');
  }
  const version = parseVersion(rawVersion);
  if (version === null) return failure(400, batch ? `verify items[${i}].version must be a positive integer` : 'version must be a positive integer');
  if (!purpose.ok) return purpose.response;
  if (sign) {
    return {
      message,
      ...(purpose.purpose === undefined ? {} : { purpose: purpose.purpose }),
      ...(format === undefined ? {} : { format }),
    };
  }
  if (typeof rawSignature !== 'string') return failure(400, `verify items[${i}].signature must be a string`);
  return {
    message,
    signature: rawSignature,
    ...(purpose.purpose === undefined ? {} : { purpose: purpose.purpose }),
    ...(version === undefined ? {} : { version }),
  };
}

function aesItem(cipher: Cipher, name: string, operation: AesOp, asked: Fields, item: Fields, i?: number): AesItem | Response {
  const sealing = operation === 'encrypt';
  const where = i === undefined ? operation : `${operation} items[${i}]`;
  const rawIv = fieldOf(item, 'iv');
  const rawVersion = fieldOf(item, 'version');
  if (sealing && rawIv !== undefined) return failure(400, 'encrypt draws its own IV for each plaintext: send none');
  if (sealing && rawVersion !== undefined) return failure(400, 'encrypt always uses the current version: omit version');
  const version = parseVersion(rawVersion);
  if (operation === 'rewrap' && typeof version !== 'number') return failure(400, `${where} requires a positive integer version`);
  if (version === null) return failure(400, i === undefined ? 'version must be a positive integer' : `${where}.version must be a positive integer`);
  const rawItemPurpose = fieldOf(item, 'purpose');
  const purpose = checkedPurpose(cipher.hkdf, rawItemPurpose === undefined ? fieldOf(asked, 'purpose') : rawItemPurpose, name);
  if (!purpose.ok) return purpose.response;
  const text = messageOf(sealing ? fieldOf(item, 'plaintext') : fieldOf(item, 'ciphertext'));
  const rawAad = fieldOf(item, 'aad');
  const aad = rawAad === undefined ? EMPTY : messageOf(rawAad);
  const iv = sealing ? EMPTY : messageOf(rawIv);
  const tag = sealing ? EMPTY : messageOf(fieldOf(item, 'tag'));
  if (text === null || aad === null || iv === null || tag === null || (!sealing && (iv.byteLength !== IV_BYTES || tag.byteLength !== TAG_BYTES))) {
    if (i !== undefined) return failure(400, sealing ? `${where} requires plaintext, and aad if any, as base64url` : `${where} requires iv of 12 bytes, ciphertext, tag of 16 bytes, and aad if any, as base64url`);
    return failure(400, sealing ? 'encrypt a plaintext, and an aad if any, given as base64url' : `${operation} an iv of 12 bytes, a ciphertext and a tag of 16, and an aad if any, each base64url`);
  }
  return {
    text,
    aad,
    iv,
    tag,
    ...(version === undefined ? {} : { version }),
    ...(purpose.purpose === undefined ? {} : { purpose: purpose.purpose }),
  };
}

async function execute(coffre: PluginContext, proxy: Proxy, path: string, who: User, name: string, route: Extract<ComputeRoute, { operation: BatchOp }>, asked: Fields): Promise<Computed | Response> {
  const { operation, key } = route;
  const batch = fieldOf(asked, 'items') !== undefined;
  const search = operation === 'verify' && key.kind === 'hmac' && key.multiVersion === true;
  const open = (items: (MacItem | AesItem)[]) => used(coffre, proxy, path, who, name, [key.key], undefined, selection(items, operation === 'rewrap', search));
  if (operation === 'sign' || operation === 'verify') {
    const messages = inputs(key, name, operation, asked, (item, i) => macItem(key, name, operation, asked, item, i));
    if (messages instanceof Response) return messages;
    const opened = await open(messages);
    if (key.kind === 'private-key') {
      const [first] = messages;
      if (first === undefined) return failure(400, 'sign a message given as base64url');
      return privateSign(opened, name, key, first.message, first.format);
    }
    return applyItems(messages, batch, macFor(opened, path, name, key, operation));
  }
  const items = inputs(key, name, operation, asked, (item, i) => aesItem(key, name, operation, asked, item, i));
  if (items instanceof Response) return items;
  const aes = aesFor(await open(items), path, name, key, operation, batch);
  return aes instanceof Response ? aes : applyItems(items, batch, aes);
}

async function applyItems<T>(inputs: T[], batch: boolean, apply: (item: T) => Promise<ItemResult | Response>): Promise<Computed | Response> {
  if (!batch) {
    const [first] = inputs;
    if (first === undefined) return failure(400, 'missing compute item');
    return apply(first);
  }
  const items: ItemResult[] = [];
  const next = async (index: number): Promise<Computed | Response> => {
    const input = inputs[index];
    if (input === undefined) return { items };
    const result = await apply(input);
    if (result instanceof Response) return result;
    items.push(result);
    return next(index + 1);
  };
  return next(0);
}

async function sealAesGcm(key: CryptoKey, plaintext: BufferSource, aad: Bytes, version: number, iv = crypto.getRandomValues(new Uint8Array(IV_BYTES))): Promise<Rewrapped> {
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: TAG_BYTES * 8 }, key, plaintext));
  return { iv, ciphertext: sealed.subarray(0, -TAG_BYTES), tag: sealed.subarray(-TAG_BYTES), version, alg: 'a256gcm' };
}

function aesFor(opened: Used, path: string, name: string, cipher: Cipher, operation: AesOp, batch: boolean) {
  const entries = liveEntries(opened, cipher.key);
  const byVersion = new Map(entries.map((entry) => [entry.version, entry]));
  const current = entries.find((entry) => entry.version === entry.currentVersion);
  const invalid = () => failure(409, `${path}'s ${cipher.key} is no AES-256 key, which ${name} reads as exactly 32 bytes written in ${cipher.keyEncoding}`);
  const decode = (entry: UsedVersion) => keyBytes(entry.value, cipher.keyEncoding);
  const destination = operation !== 'decrypt' && current ? decode(current) : null;
  if (operation !== 'decrypt' && destination?.byteLength !== 32) return invalid();
  const usages: KeyUsage[] = operation === 'rewrap' ? ['encrypt', 'decrypt'] : [operation];
  const keyFor = keysFor(opened, name, cipher, (entry) => {
    const bytes = entry === current && destination ? destination : decode(entry);
    return bytes?.byteLength === 32 ? bytes : invalid();
  }, usages);
  const failed = operation === 'rewrap' ? { ciphertext: null } : { plaintext: null };
  return async (item: AesItem): Promise<AesResult | Response> => {
    const entry = item.version === undefined ? current : byVersion.get(item.version);
    if (entry === undefined) return failed;
    const key = await keyFor(entry, item.purpose);
    if (key instanceof Response) return key;
    if (operation === 'encrypt') return sealAesGcm(key, item.text, item.aad, entry.version);
    let plain: ArrayBuffer;
    try {
      plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: item.iv, additionalData: item.aad, tagLength: TAG_BYTES * 8 }, key, Buffer.concat([item.text, item.tag]));
    } catch {
      return failed;
    }
    if (operation === 'decrypt') return { plaintext: new Uint8Array(plain), version: entry.version, stale: entry.version !== entry.currentVersion };
    if (current === undefined) return invalid();
    const next = await keyFor(current, item.purpose, batch ? usages : ['encrypt']);
    if (next instanceof Response) return next;
    return sealAesGcm(next, plain, item.aad, current.version);
  };
}

async function signRaw(request: Request, coffre: PluginContext, proxy: Proxy, path: string | null): Promise<Response> {
  const url = new URL(request.url);
  const name = url.searchParams.get('sign') ?? '';
  const entry = proxy.entries.get(name);
  const signer = entry?.kind === 'signer' ? entry.value : undefined;
  if (signer?.kind === 'private-key') return failure(415, `${name} signs with a private key, whose message goes as JSON, ${sized(MESSAGE_BYTES)} at most: { sign: { credential, message } }`);
  if (signer === undefined) return failure(404, `?sign= names the hmac() signer of a raw message: its deployment's credentialProxy names them, signers: { … }${heldAs(entry, name)}`);
  if (url.searchParams.has('version')) return failure(400, 'sign always uses the current version: omit version');
  if (url.searchParams.has('format')) return failure(400, `${name} signs with HMAC and does not take format`);
  const purposes = url.searchParams.getAll('purpose');
  if (purposes.length > 1) return failure(400, 'send at most one purpose query parameter');
  const purpose = checkedPurpose(signer.hkdf, purposes.length === 1 ? purposes[0] : undefined, name);
  if (!purpose.ok) return purpose.response;
  const said = request.headers.get('content-length');
  if (said === null || !/^\d+$/.test(said)) return failure(411, 'a raw message says its length before a byte of it is read: send its Content-Length');
  const length = Number(said);
  if (length > longest(signer)) return failure(413, `${name} signs a message of ${sized(longest(signer))} at most: its hmac()'s maxBytes takes a longer one, up to ${sized(MAX_RAW_MESSAGE_BYTES)}`);
  let digest: string | null;
  try {
    digest = declaredDigest(request.headers.get('content-digest') ?? '');
  } catch (error) {
    return failure(400, error instanceof Error ? error.message : String(error));
  }
  const session = sessionToken(request) !== null;
  if (session && digest === null && length > 0) {
    return failure(400, "a workload's raw message declares its SHA-256, which its proof signs: Content-Digest: sha-256=:<base64>:, as @coffre/client/workload and coffre serve send it");
  }
  const body = session ? { body: await bodyLine({ declared: digest, length }) } : {};
  return asCaller(request, coffre, path, { place: path, ...body, ...countsOf(name, signer.limit) }, async (who, at) => {
    if (typeof who !== 'string' && digest !== null && length > 0 && who.hdr !== null && !who.hdr.includes('content-digest')) return failure(400, 'content-digest says what binds the body, so the proof signs it: name it in hdr');
    const opened = await used(coffre, proxy, at, who, name, [signer.key]);
    const value = opened.values[signer.key];
    if (value === undefined) return proxyRefusal(409, `${at}'s ${signer.key} is empty, and ${name} signs and checks nothing with an empty secret`, 'conflict');
    const raw = decodeHmacSecret(value, at, name, signer);
    if (raw instanceof Response) return raw;
    const meta = opened.versions?.[signer.key];
    const version = meta?.version ?? 1;
    const secret = signer.hkdf && purpose.purpose !== undefined
      ? await hkdfDeriver(placeOf(opened.environment.path), name, meta?.secret)(version, raw, purpose.purpose)
      : raw;
    const by = Math.min(Date.now() + RAW_LATE_MS, Date.parse(opened.expiresAt));
    const mac = hmacParts(secret, { encoding: signer.encoding, prefix: signer.prefix ?? '', hash: signer.hash });
    const refused = await fed(request.body, length, digest, (part) => mac.update(part));
    if (refused !== null) return failure(400, refused);
    if (Date.now() >= by) return failure(503, `${name}: the message came after its values may be used; send it again`, 'late');
    return answer({ signature: mac.signature(), version, alg: signer.hash === 'sha512' ? 'hs512' : 'hs256' });
  });
}

async function fed(body: ReadableStream<Uint8Array> | null, length: number, digest: string | null, feed: (part: Uint8Array) => void): Promise<string | null> {
  const declared = declaredBody(length, digest);
  if (body === null) return declared.end();
  const parts = partsOf(body);
  const pump = async (): Promise<string | null> => {
    let read: ReadableStreamReadResult<Uint8Array>;
    try {
      read = await parts.read();
    } catch {
      parts.cancel();
      return 'the body broke off before its end';
    }
    const { done, value } = read;
    const refused = value === undefined || value.length === 0 ? null : declared.take(value);
    if (refused !== null) {
      parts.cancel();
      return refused;
    }
    if (value !== undefined && value.length > 0) feed(value);
    if (done) return declared.end();
    return pump();
  };
  return pump();
}

type AtLeastReader = ReadableStreamBYOBReader & {
  readAtLeast(min: number, view: Uint8Array<ArrayBuffer>): Promise<ReadableStreamReadResult<Uint8Array<ArrayBuffer>>>;
};

function hasReadAtLeast(reader: ReadableStreamBYOBReader): reader is AtLeastReader {
  return 'readAtLeast' in reader && typeof reader.readAtLeast === 'function';
}

function partsOf(body: ReadableStream<Uint8Array>): { read(): Promise<ReadableStreamReadResult<Uint8Array>>; cancel(): void } {
  let byob: ReadableStreamBYOBReader | null;
  try {
    byob = body.getReader({ mode: 'byob' });
  } catch {
    byob = null;
  }
  if (byob === null || !hasReadAtLeast(byob)) {
    byob?.releaseLock();
    const reader = body.getReader();
    return { read: () => reader.read(), cancel: () => void Promise.allSettled([reader.cancel()]) };
  }
  const own = byob;
  const fill = own.readAtLeast.bind(own);
  let buffer = new ArrayBuffer(RAW_PART_BYTES);
  return {
    read: async () => {
      const read = await fill(RAW_PART_BYTES, new Uint8Array(buffer));
      if (read.value !== undefined) buffer = read.value.buffer;
      return read;
    },
    cancel: () => void Promise.allSettled([own.cancel()]),
  };
}

function messageOf(given: unknown): Bytes | null {
  if (given instanceof Uint8Array && given.buffer instanceof ArrayBuffer) return new Uint8Array(given.buffer, given.byteOffset, given.byteLength);
  if (typeof given !== 'string' || !/^[A-Za-z0-9_-]*$/.test(given) || given.length % 4 === 1) return null;
  return Buffer.from(given, 'base64url');
}

function decodeHmacSecret(value: string, path: string, name: string, hmac: Hmac): Bytes | Response {
  if (value === '') return proxyRefusal(409, `${path}'s ${hmac.key} is empty, and ${name} signs and checks nothing with an empty secret`, 'conflict');
  const secret = keyBytes(value, hmac.keyEncoding);
  if (secret === null) return proxyRefusal(409, `${path}'s ${hmac.key} is no ${hmac.keyEncoding} key, which ${name} reads it as: ${hmac.keyEncoding === 'hex' ? 'an even number of hex digits' : `${hmac.keyEncoding}'s alphabet alone, its padding right, no prefix or space`}`, 'conflict');
  return secret;
}

async function presign(coffre: PluginContext, proxy: Proxy, path: string, who: User, named: Resolved, asked: Fields): Promise<Computed | Response> {
  const credential = forEnvironment(named, path);
  if (credential instanceof Response) return credential;
  if (credential.inject.kind !== 'sigv4') return failure(404, "presign names a credential of this instance's that signs with sigv4()");
  const inject = credential.inject;
  const method = fieldOf(asked, 'method') ?? 'GET';
  if (method !== 'GET' && method !== 'HEAD') return failure(400, 'a presigned URL is for GET or HEAD: an upload goes through the proxy');
  if (credential.methods !== undefined && !credential.methods.includes(method)) return failure(405, `${credential.name} takes ${credential.methods.join(', ')}`);
  const expiresIn = fieldOf(asked, 'expiresIn') ?? 900;
  if (typeof expiresIn !== 'number' || !Number.isInteger(expiresIn) || expiresIn < 1 || expiresIn > 3600) return failure(400, 'a presigned URL lasts between a second and an hour: expiresIn, in seconds');
  const askedPath = fieldOf(asked, 'path');
  if (typeof askedPath !== 'string' || !askedPath.startsWith('/') || /[?#\u0000-\u001F\u007F]/.test(askedPath)) return failure(400, 'presign a path under the credential as a URL has it, /bucket/key, each segment encoded: the query goes in query');
  const rawQuery = fieldOf(asked, 'query') ?? {};
  if (!isFieldsRecord(rawQuery)) return failure(400, 'query is a map of strings, response-content-disposition and the like');
  const queryEntries: [string, string][] = [];
  for (const [k, v] of Object.entries(rawQuery)) {
    if (typeof v !== 'string') return failure(400, 'query is a map of strings, response-content-disposition and the like');
    queryEntries.push([k, v]);
  }
  if (askedPath.split('/').some(climbs)) return failure(400, "the path may not climb out of the credential's upstream");
  const target = new URL(`${credential.base.href.replace(/\/$/, '')}${askedPath}`);
  for (const [name, value] of queryEntries) {
    if (name.toLowerCase().startsWith('x-amz-')) return failure(400, "the X-Amz- parameters are the signature's own");
    target.searchParams.set(name, value);
  }
  const under = credential.base.pathname.replace(/\/$/, '');
  if (target.origin !== credential.base.origin || (target.pathname !== under && !target.pathname.startsWith(`${under}/`))) return failure(400, `${credential.name} reaches ${credential.base.href} only`);
  if (target.pathname.split('/').some(climbs)) return failure(400, "the path may not climb out of the credential's upstream");
  const relative = target.pathname.slice(under.length) || '/';
  if (credential.paths !== undefined && !credential.paths.some((prefix) => relative === prefix || relative.startsWith(prefix.endsWith('/') ? prefix : `${prefix}/`))) {
    return failure(403, `${credential.name} is not for ${relative}`);
  }
  const ruled = ruledOut(credential, method, relative);
  if (ruled instanceof Response) return ruled;
  if (HANDLE.test(bytesOf(target.href)) || HANDLE.test(target.href)) return failure(400, 'the handle goes in no presigned URL');
  const override = overrideRefused(credential.methods === undefined ? (credential.ruled === undefined ? undefined : 'holds each method to its rules') : takes(credential.methods), credential.name, new Headers(), target.search);
  if (override !== null) return override;
  const { values, expiresAt, workload } = await used(coffre, proxy, path, who, credential.name, credential.keys, { method, url: target });
  const narrowed = overrideRefused(takes(workload?.constraints?.methods), 'this narrowed session', new Headers(), target.search, true);
  if (narrowed !== null) return narrowed;
  const now = Date.now();
  const signedAt = new Date(Math.floor(now / 1000) * 1000);
  const lasts = Math.min(expiresIn, Math.floor((Date.parse(expiresAt) - now) / 1000));
  if (lasts < 1) return failure(401, typeof who === 'string' ? 'the handle ends now: run the app with `coffre run` again' : 'the session ends now: renew it');
  let url: URL;
  try {
    url = await presignV4(method, target, {
      accessKeyId: render(inject.accessKeyId, values),
      secretAccessKey: render(inject.secretAccessKey, values),
      ...(inject.sessionToken === undefined ? {} : { sessionToken: render(inject.sessionToken, values) }),
    }, inject, lasts, signedAt);
  } catch {
    return failure(409, `${credential.name}'s values sign no URL`);
  }
  return { url: url.href, expiresAt: new Date(signedAt.getTime() + lasts * 1000).toISOString() };
}
