import { createHash } from 'node:crypto';
import { fromBase64 } from '@coffre/client';
const ED25519 = '2b6570';
const EC = '2a8648ce3d0201';
const P256 = '2a8648ce3d030107';
const RSA = '2a864886f70d010101';
const SIGNING_KEYS_MAX = 128;

export class SigningKeyError extends Error {}

export class SignatureFormatError extends Error {}

export type SigningAlgorithm = 'EdDSA' | 'ES256' | 'RS256';

export type SignatureFormat = 'der' | 'p1363';

export type PublicSigningJwk =
  | { kty: 'OKP'; crv: 'Ed25519'; x: string }
  | { kty: 'EC'; crv: 'P-256'; x: string; y: string }
  | { kty: 'RSA'; n: string; e: string };

export type SigningKeyInfo = { alg: SigningAlgorithm; kid: string; jwk: PublicSigningJwk };

type SigningAlgorithmParams = Algorithm | EcKeyImportParams | RsaHashedImportParams;

type CachedSigningKey = {
  key: CryptoKey;
  algorithm: SigningAlgorithmParams;
  alg: SigningAlgorithm;
  jwk: PublicSigningJwk;
  thumbprint: string;
};

const SIGNING_KEYS = new Map<string, CachedSigningKey>();

function signingCacheKey(encoded: string, version: number | undefined, secretId: string | undefined): string {
  const digest = createHash('sha256').update(encoded).digest('base64url');
  return `${secretId ?? ''}\0${version ?? ''}\0${encoded.length}\0${digest}`;
}

function getSigningKey(cacheKey: string): CachedSigningKey | undefined {
  const entry = SIGNING_KEYS.get(cacheKey);
  if (entry === undefined) return undefined;
  SIGNING_KEYS.delete(cacheKey);
  SIGNING_KEYS.set(cacheKey, entry);
  return entry;
}

function putSigningKey(cacheKey: string, entry: CachedSigningKey): void {
  SIGNING_KEYS.delete(cacheKey);
  if (SIGNING_KEYS.size >= SIGNING_KEYS_MAX) {
    const oldest = SIGNING_KEYS.keys().next().value;
    if (oldest !== undefined) SIGNING_KEYS.delete(oldest);
  }
  SIGNING_KEYS.set(cacheKey, entry);
}

async function loadSigningKey(
  encoded: string,
  version: number,
  secretId?: string,
): Promise<CachedSigningKey> {
  const cacheKey = signingCacheKey(encoded, version, secretId);
  const cached = getSigningKey(cacheKey);
  if (cached !== undefined) return cached;
  const { key, algorithm } = await importSigningKey(encoded, true);
  const { alg, jwk, thumbprint } = await publicParamsFromImported(key, algorithm);
  const settled: CachedSigningKey = { key, algorithm, alg, jwk, thumbprint };
  putSigningKey(cacheKey, settled);
  return settled;
}

export async function signWith(encoded: string, message: Uint8Array<ArrayBuffer>, format: SignatureFormat = 'der'): Promise<Uint8Array> {
  const { key, algorithm } = await importSigningKey(encoded, false);
  return signWithImported(key, algorithm, message, format);
}

export async function signWithInfo(
  encoded: string,
  version: number,
  message: Uint8Array<ArrayBuffer>,
  format: SignatureFormat = 'der',
  secretId?: string,
): Promise<{ signature: Uint8Array; alg: SigningAlgorithm; kid: string }> {
  const loaded = await loadSigningKey(encoded, version, secretId);
  if (format === 'p1363' && loaded.algorithm.name !== 'ECDSA') {
    throw new SignatureFormatError("format 'p1363' is only supported for ECDSA P-256 keys");
  }
  const signature = await signWithImported(loaded.key, loaded.algorithm, message, format);
  return { signature, alg: loaded.alg, kid: `v${version}-${loaded.thumbprint.slice(0, 16)}` };
}

export async function publicKeyFrom(encoded: string, version: number, secretId?: string): Promise<SigningKeyInfo> {
  const loaded = await loadSigningKey(encoded, version, secretId);
  return { alg: loaded.alg, kid: `v${version}-${loaded.thumbprint.slice(0, 16)}`, jwk: { ...loaded.jwk } };
}

async function importSigningKey(
  encoded: string,
  extractable: boolean,
): Promise<{ key: CryptoKey; algorithm: SigningAlgorithmParams }> {
  const der = pkcs8(encoded);
  const algorithm = algorithmOf(der);
  const key = await crypto.subtle.importKey('pkcs8', der, algorithm, extractable, ['sign']).catch(() => {
    throw new SigningKeyError('is a PKCS#8 key WebCrypto does not import');
  });
  return { key, algorithm };
}

async function signWithImported(
  key: CryptoKey,
  algorithm: SigningAlgorithmParams,
  message: Uint8Array<ArrayBuffer>,
  format: SignatureFormat = 'der',
): Promise<Uint8Array> {
  if (format === 'p1363' && algorithm.name !== 'ECDSA') {
    throw new SignatureFormatError("format 'p1363' is only supported for ECDSA P-256 keys");
  }
  const signature = new Uint8Array(await crypto.subtle.sign(algorithm.name === 'ECDSA' ? { name: 'ECDSA', hash: 'SHA-256' } : algorithm, key, message));
  return algorithm.name === 'ECDSA' && format === 'der' ? derSignature(signature) : signature;
}

async function publicParamsFromImported(
  key: CryptoKey,
  algorithm: SigningAlgorithmParams,
): Promise<{ alg: SigningAlgorithm; jwk: PublicSigningJwk; thumbprint: string }> {
  const exported = await crypto.subtle.exportKey('jwk', key).catch(() => {
    throw new SigningKeyError('is a PKCS#8 key whose public parameters WebCrypto does not export');
  });
  const nonEmpty = (value: unknown): value is string => typeof value === 'string' && value.length > 0;
  let alg: SigningAlgorithm;
  let jwk: PublicSigningJwk;
  let canonical: string;
  if (algorithm.name === 'Ed25519') {
    if (exported.kty !== 'OKP' || exported.crv !== 'Ed25519' || !nonEmpty(exported.x)) {
      throw new SigningKeyError('is an Ed25519 key whose public JWK is incomplete');
    }
    alg = 'EdDSA';
    jwk = { kty: 'OKP', crv: 'Ed25519', x: exported.x };
    canonical = JSON.stringify({ crv: 'Ed25519', kty: 'OKP', x: exported.x });
  } else if (algorithm.name === 'ECDSA') {
    if (exported.kty !== 'EC' || exported.crv !== 'P-256' || !nonEmpty(exported.x) || !nonEmpty(exported.y)) {
      throw new SigningKeyError('is a P-256 key whose public JWK is incomplete');
    }
    alg = 'ES256';
    jwk = { kty: 'EC', crv: 'P-256', x: exported.x, y: exported.y };
    canonical = JSON.stringify({ crv: 'P-256', kty: 'EC', x: exported.x, y: exported.y });
  } else {
    if (exported.kty !== 'RSA' || !nonEmpty(exported.n) || !nonEmpty(exported.e)) {
      throw new SigningKeyError('is an RSA key whose public JWK is incomplete');
    }
    alg = 'RS256';
    jwk = { kty: 'RSA', n: exported.n, e: exported.e };
    canonical = JSON.stringify({ e: exported.e, kty: 'RSA', n: exported.n });
  }
  const thumbprint = createHash('sha256').update(canonical).digest('base64url');
  return { alg, jwk, thumbprint };
}

const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}[AEIMQUYcgkosw048]=|[A-Za-z0-9+/][AQgw]==)?$/;

function pkcs8(encoded: string): Uint8Array<ArrayBuffer> {
  const pem = /-----BEGIN PRIVATE KEY-----([A-Za-z0-9+/=\s]*?)-----END PRIVATE KEY-----/.exec(encoded.replace(/\\n/g, '\n'))?.[1];
  const compact = (pem ?? encoded).replace(/\s/g, '');
  if (compact.length > 0 && BASE64.test(compact)) {
    return Uint8Array.from(fromBase64(compact), (char) => char.charCodeAt(0));
  }
  throw new SigningKeyError('is no PKCS#8 private key (PEM -----BEGIN PRIVATE KEY----- or raw base64 DER): an EC or RSA key in another form converts with `openssl pkcs8 -topk8 -nocrypt`');
}

function algorithmOf(der: Uint8Array): Algorithm | EcKeyImportParams | RsaHashedImportParams {
  const hex = (at: { start: number; end: number }) => [...der.subarray(at.start, at.end)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
  let oid: string;
  let curve: string | null = null;
  try {
    const info = element(der, 0, 0x30);
    const version = element(der, info.start, 0x02);
    const identifier = element(der, version.end, 0x30);
    const algorithm = element(der, identifier.start, 0x06);
    oid = hex(algorithm);
    if (oid === EC) curve = hex(element(der, algorithm.end, 0x06));
  } catch {
    throw new SigningKeyError('is no PKCS#8 private key: its structure does not read as one');
  }
  if (oid === ED25519) return { name: 'Ed25519' };
  if (oid === EC && curve === P256) return { name: 'ECDSA', namedCurve: 'P-256' };
  if (oid === RSA) return { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };
  throw new SigningKeyError(`is ${oid === EC ? 'an EC key on a curve other than P-256' : 'a kind of key'} coffre does not sign with: Ed25519, P-256 and RSA only`);
}

function element(der: Uint8Array, at: number, tag: number): { start: number; end: number } {
  if (der[at] !== tag) throw new Error('unexpected tag');
  const firstLength = der[at + 1];
  if (firstLength === undefined) throw new Error('past the end');
  let length = firstLength;
  let start = at + 2;
  if (length & 0x80) {
    const bytes = length & 0x7f;
    if (bytes === 0 || bytes > 3) throw new Error('unexpected length');
    length = 0;
    for (let byte = 0; byte < bytes; byte += 1) {
      const next = der[start++];
      if (next === undefined) throw new Error('past the end');
      length = length * 256 + next;
    }
  }
  if (start + length > der.length) throw new Error('past the end');
  return { start, end: start + length };
}

function derSignature(signature: Uint8Array): Uint8Array {
  const integer = (bytes: Uint8Array) => {
    let at = 0;
    while (at < bytes.length - 1 && bytes[at] === 0) at += 1;
    const value = [...bytes.subarray(at)];
    const first = value[0] ?? 0;
    return first & 0x80 ? [0x02, value.length + 1, 0, ...value] : [0x02, value.length, ...value];
  };
  const half = signature.length / 2;
  const body = [...integer(signature.subarray(0, half)), ...integer(signature.subarray(half))];
  return Uint8Array.from([0x30, body.length, ...body]);
}
