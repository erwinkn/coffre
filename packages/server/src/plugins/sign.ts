/**
 * A signature with a private key, as Node's `crypto.sign(undefined, message,
 * key)` makes one, in WebCrypto alone, so the same on Workers: what a
 * signer of the credential proxy answers. The key is a PKCS#8 PEM or raw
 * base64 PKCS#8 DER, and says what it is itself:
 *
 *   Ed25519          the 64 bytes of the signature
 *   ECDSA, P-256     SHA-256, DER-encoded, as OpenSSL writes it
 *   RSA              PKCS#1 v1.5 with SHA-256
 *
 * Each error names what is wrong with the key, never a byte of it.
 */

/** The OIDs a PKCS#8 key names its algorithm, and an EC key its curve, with: the contents of each, as hex. */
const ED25519 = '2b6570';
const EC = '2a8648ce3d0201';
const P256 = '2a8648ce3d030107';
const RSA = '2a864886f70d010101';

/** A key coffre cannot sign with: what is wrong with it, quoting none of it. */
export class SigningKeyError extends Error {}

/** A requested signature format that does not apply to the signing key's algorithm. */
export class SignatureFormatError extends Error {}

export type SigningAlgorithm = 'EdDSA' | 'ES256' | 'RS256';

export type SignatureFormat = 'der' | 'p1363';

/** Public-only JWK fields for the asymmetric key types coffre signs with: never includes private parameters. */
export type PublicSigningJwk =
  | { kty: 'OKP'; crv: 'Ed25519'; x: string }
  | { kty: 'EC'; crv: 'P-256'; x: string; y: string }
  | { kty: 'RSA'; n: string; e: string };

/** Public signing metadata derived from a private key and its version. */
export type SigningKeyInfo = { alg: SigningAlgorithm; kid: string; jwk: PublicSigningJwk };

export async function signWith(encoded: string, message: Uint8Array<ArrayBuffer>, format: SignatureFormat = 'der'): Promise<Uint8Array> {
  const { key, algorithm } = await importSigningKey(encoded, false);
  return signWithImported(key, algorithm, message, format);
}

/** Sign `message` with `encoded` and return the signature with its algorithm and deterministic versioned key id. */
export async function signWithInfo(
  encoded: string,
  version: number,
  message: Uint8Array<ArrayBuffer>,
  format: SignatureFormat = 'der',
): Promise<{ signature: Uint8Array; alg: SigningAlgorithm; kid: string }> {
  const { key, algorithm } = await importSigningKey(encoded, true);
  if (format === 'p1363' && algorithm.name !== 'ECDSA') {
    throw new SignatureFormatError("format 'p1363' is only supported for ECDSA P-256 keys");
  }
  const [signature, info] = await Promise.all([
    signWithImported(key, algorithm, message, format),
    infoFromImported(key, algorithm, version),
  ]);
  return { signature, alg: info.alg, kid: info.kid };
}

/** Extract the strictly public JWK, JWA `alg`, and deterministic RFC 7638 versioned `kid` from a PKCS#8 private key. */
export async function publicKeyFrom(encoded: string, version: number): Promise<SigningKeyInfo> {
  const { key, algorithm } = await importSigningKey(encoded, true);
  return infoFromImported(key, algorithm, version);
}

async function importSigningKey(
  encoded: string,
  extractable: boolean,
): Promise<{ key: CryptoKey; algorithm: Algorithm | EcKeyImportParams | RsaHashedImportParams }> {
  const der = pkcs8(encoded);
  const algorithm = algorithmOf(der);
  const key = await crypto.subtle.importKey('pkcs8', der, algorithm, extractable, ['sign']).catch(() => {
    throw new SigningKeyError('is a PKCS#8 key WebCrypto does not import');
  });
  return { key, algorithm };
}

async function signWithImported(
  key: CryptoKey,
  algorithm: Algorithm | EcKeyImportParams | RsaHashedImportParams,
  message: Uint8Array<ArrayBuffer>,
  format: SignatureFormat = 'der',
): Promise<Uint8Array> {
  if (format === 'p1363' && algorithm.name !== 'ECDSA') {
    throw new SignatureFormatError("format 'p1363' is only supported for ECDSA P-256 keys");
  }
  const signature = new Uint8Array(await crypto.subtle.sign(algorithm.name === 'ECDSA' ? { name: 'ECDSA', hash: 'SHA-256' } : algorithm, key, message));
  return algorithm.name === 'ECDSA' && format === 'der' ? derSignature(signature) : signature;
}

const ENCODER = new TextEncoder();

async function infoFromImported(
  key: CryptoKey,
  algorithm: Algorithm | EcKeyImportParams | RsaHashedImportParams,
  version: number,
): Promise<SigningKeyInfo> {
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
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', ENCODER.encode(canonical)));
  const thumbprint = btoa(String.fromCharCode(...digest)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  return { alg, kid: `v${version}-${thumbprint.slice(0, 16)}`, jwk };
}

/** Canonical base64 (RFC 4648 §3.5): multiple of 4, valid padding, zeroed trailing bits. */
const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}[AEIMQUYcgkosw048]=|[A-Za-z0-9+/][AQgw]==)?$/;

/**
 * A PKCS#8 key's DER bytes, either from a PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`,
 * line breaks real or written `\n`, as an env file has them) or from raw base64
 * PKCS#8 DER (as `--generate ed25519` and `--generate ecdsa:p-256` produce, with
 * surrounding or internal whitespace ignored). Any other PEM label or malformed
 * base64 is refused.
 */
function pkcs8(encoded: string): Uint8Array<ArrayBuffer> {
  const pem = /-----BEGIN PRIVATE KEY-----([A-Za-z0-9+/=\s]*?)-----END PRIVATE KEY-----/.exec(encoded.replace(/\\n/g, '\n'))?.[1];
  const compact = (pem ?? encoded).replace(/\s/g, '');
  if (compact.length > 0 && BASE64.test(compact)) {
    return Uint8Array.from(atob(compact), (char) => char.charCodeAt(0));
  }
  throw new SigningKeyError('is no PKCS#8 private key (PEM -----BEGIN PRIVATE KEY----- or raw base64 DER): an EC or RSA key in another form converts with `openssl pkcs8 -topk8 -nocrypt`');
}

/** What the key is, from its PrivateKeyInfo's AlgorithmIdentifier: SEQUENCE { version, SEQUENCE { OID, parameters }, … }. */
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

/** The DER element at `at`, of tag `tag`: where its contents start and end. */
function element(der: Uint8Array, at: number, tag: number): { start: number; end: number } {
  if (der[at] !== tag) throw new Error('unexpected tag');
  let length = der[at + 1]!;
  let start = at + 2;
  if (length & 0x80) {
    const bytes = length & 0x7f;
    if (bytes === 0 || bytes > 3) throw new Error('unexpected length');
    length = 0;
    for (let byte = 0; byte < bytes; byte += 1) length = length * 256 + der[start++]!;
  }
  if (start + length > der.length) throw new Error('past the end');
  return { start, end: start + length };
}

/** WebCrypto's ECDSA signature, r and s side by side (IEEE P1363), as DER's SEQUENCE { INTEGER r, INTEGER s }, which OpenSSL makes. */
function derSignature(signature: Uint8Array): Uint8Array {
  const integer = (bytes: Uint8Array) => {
    let at = 0;
    while (at < bytes.length - 1 && bytes[at] === 0) at += 1;
    const value = [...bytes.subarray(at)];
    // A high first bit would read as negative: a zero before it keeps it positive.
    return value[0]! & 0x80 ? [0x02, value.length + 1, 0, ...value] : [0x02, value.length, ...value];
  };
  const half = signature.length / 2;
  const body = [...integer(signature.subarray(0, half)), ...integer(signature.subarray(half))];
  return Uint8Array.from([0x30, body.length, ...body]);
}
