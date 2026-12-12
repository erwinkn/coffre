import { parseJsonObject, type JsonObject } from '@coffre/client';
import { createHash } from 'node:crypto';

import { createLocalJWKSet, errors, importJWK, jwtVerify, type JSONWebKeySet, type JWK, type JWTPayload } from 'jose';

export type { JSONWebKeySet };

export const MAX_TOKEN_BYTES = 8 * 1024;
export const CLOCK_TOLERANCE_SECONDS = 30;
export const MAX_TOKEN_AGE_SECONDS = 3600;
export const WORKLOAD_ALGORITHMS = ['RS256', 'ES256'] as const;

export type WorkloadRefusal =
  | 'full' | 'superseded'
  | 'malformed'
  | 'signature'
  | 'unknown_key'
  | 'expired'
  | 'too_old'
  | 'too_long'
  | 'not_yet_valid'
  | 'audience';

export class WorkloadTokenRefused extends Error {
  readonly reason: WorkloadRefusal;
  constructor(reason: WorkloadRefusal, message: string) {
    super(message);
    this.name = 'WorkloadTokenRefused';
    this.reason = reason;
  }
}

export type DecodedToken = {
  header: JsonObject;
  claims: JsonObject & { iss: string; sub: string; exp: number; iat: number };
  signingInputHash: Buffer;
};

const PART = /^[A-Za-z0-9_-]+$/;

export function decodeWorkloadToken(token: string): DecodedToken {
  const malformed = (why: string) => new WorkloadTokenRefused('malformed', `the token ${why}`);
  if (typeof token !== 'string' || token.length === 0) throw malformed('is empty');
  if (token.length > MAX_TOKEN_BYTES) throw malformed(`is longer than ${MAX_TOKEN_BYTES} bytes`);
  const parts = token.split('.');
  if (parts.length !== 3 || !parts.every((part) => PART.test(part))) throw malformed('is not a compact JWS');
  const json = (part: string): JsonObject => {
    let value: unknown;
    try {
      value = JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
    } catch {
      throw malformed('has a part that is not JSON');
    }
    if (typeof value !== 'object' || value === null || Array.isArray(value)) throw malformed('has a part that is not an object');
    return value as JsonObject;
  };
  const [header, claims] = [json(parts[0]!), json(parts[1]!)];
  if (header.crit !== undefined) throw malformed('names a critical header extension');
  for (const name of ['iss', 'sub'] as const) {
    if (typeof claims[name] !== 'string' || claims[name] === '') throw malformed(`has no ${name}, as a nonempty string`);
    if (/[\0\p{Cs}]/u.test(claims[name])) throw malformed(`has an ${name} with a NUL or a lone surrogate`);
  }
  for (const name of ['exp', 'iat'] as const) {
    if (typeof claims[name] !== 'number' || !Number.isFinite(claims[name])) throw malformed(`has no ${name}, as a finite number`);
  }
  if (claims.nbf !== undefined && (typeof claims.nbf !== 'number' || !Number.isFinite(claims.nbf))) throw malformed('has an nbf that is not a finite number');
  return {
    header,
    claims: claims as DecodedToken['claims'],
    signingInputHash: createHash('sha256').update(`${parts[0]}.${parts[1]}`, 'ascii').digest(),
  };
}

export async function verifyWorkloadToken(
  token: string,
  keys: JSONWebKeySet,
  expected: { issuer: string; audience: string; now: Date; maxLifetime?: number; maxAge?: number | null },
): Promise<JWTPayload & DecodedToken['claims']> {
  const options = {
    algorithms: [...WORKLOAD_ALGORITHMS],
    issuer: expected.issuer,
    clockTolerance: CLOCK_TOLERANCE_SECONDS,
    requiredClaims: ['iss', 'sub', 'exp', 'iat'],
    currentDate: expected.now,
  };
  let payload: JWTPayload;
  try {
    ({ payload } = await jwtVerify(token, createLocalJWKSet(keys), options));
  } catch (error) {
    if (!(error instanceof errors.JWKSMultipleMatchingKeys)) throw refusalOf(error);
    payload = await anyKey(token, error, options);
  }
  const issued = issuedRefusal(payload.iat!, expected.now.getTime() / 1000, expected.maxAge === null ? Infinity : (expected.maxAge ?? MAX_TOKEN_AGE_SECONDS));
  if (issued !== null) throw issued;
  if (expected.maxLifetime !== undefined && payload.exp! - payload.iat! > expected.maxLifetime) {
    throw new WorkloadTokenRefused('too_long', `the token lives longer than ${expected.maxLifetime / 60} minutes, from its iat to its exp: ask for a shorter one`);
  }
  const { aud } = payload;
  if (!(aud === expected.audience || (Array.isArray(aud) && aud.length === 1 && aud[0] === expected.audience))) {
    throw new WorkloadTokenRefused('audience', `the token is for ${JSON.stringify(aud ?? null)}, not ${expected.audience} alone`);
  }
  return payload as JWTPayload & DecodedToken['claims'];
}

export function issuedRefusal(iat: number, now: number, maxAge = MAX_TOKEN_AGE_SECONDS): WorkloadTokenRefused | null {
  if (now - iat > maxAge) {
    return new WorkloadTokenRefused('too_old', `the token was issued more than ${maxAge / 60} minutes ago`);
  }
  if (iat - now > CLOCK_TOLERANCE_SECONDS) return new WorkloadTokenRefused('too_old', 'the token says it was issued in the future');
  return null;
}

async function anyKey(token: string, matching: errors.JWKSMultipleMatchingKeys, options: Parameters<typeof jwtVerify>[2]): Promise<JWTPayload> {
  for await (const key of matching) {
    try {
      return (await jwtVerify(token, key, options)).payload;
    } catch (error) {
      if (!(error instanceof errors.JWSSignatureVerificationFailed)) throw refusalOf(error);
    }
  }
  throw new WorkloadTokenRefused('signature', "the token's signature does not verify");
}

function refusalOf(error: unknown): WorkloadTokenRefused {
  if (error instanceof errors.JWKSNoMatchingKey) return new WorkloadTokenRefused('unknown_key', "the token's key is not among the issuer's");
  if (error instanceof errors.JWTExpired) {
    return error.claim === 'iat'
      ? new WorkloadTokenRefused('too_old', `the token was issued more than ${MAX_TOKEN_AGE_SECONDS / 60} minutes ago`)
      : new WorkloadTokenRefused('expired', 'the token has expired');
  }
  if (error instanceof errors.JWTClaimValidationFailed) {
    if (error.claim === 'nbf') return new WorkloadTokenRefused('not_yet_valid', 'the token is not valid yet');
    if (error.claim === 'iat') return new WorkloadTokenRefused('too_old', 'the token says it was issued in the future');
    if (error.claim === 'iss') return new WorkloadTokenRefused('signature', 'the token is not from the binding\'s issuer');
    return new WorkloadTokenRefused('malformed', `the token's ${error.claim} is not as required`);
  }
  if (error instanceof errors.JOSEAlgNotAllowed || error instanceof errors.JOSENotSupported) {
    return new WorkloadTokenRefused('signature', 'the token is signed with an algorithm coffre does not accept');
  }
  if (error instanceof errors.JWSSignatureVerificationFailed || error instanceof errors.JWSInvalid || error instanceof errors.JWTInvalid) {
    return new WorkloadTokenRefused('signature', "the token's signature does not verify");
  }
  if (error instanceof errors.JOSEError) return new WorkloadTokenRefused('signature', `the token does not verify: ${error.code}`);
  return new WorkloadTokenRefused('signature', 'the token does not verify');
}

export const MAX_KEYS = 32;

export type KeySummary = { kid: string | null; alg: (typeof WORKLOAD_ALGORITHMS)[number]; thumbprint: string };

export type UploadedKeys = { jwks: string; digest: string; keys: KeySummary[] };

export class KeysInvalid extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'KeysInvalid';
  }
}

const PRIVATE_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'];

export async function uploadedKeys(value: unknown): Promise<UploadedKeys> {
  const listed = (value as { keys?: unknown } | null)?.keys;
  if (typeof value !== 'object' || value === null || !Array.isArray(listed)) throw new KeysInvalid('the keys are a JWKS: { "keys": [ … ] }');
  if (listed.length > MAX_KEYS) throw new KeysInvalid(`a key set holds at most ${MAX_KEYS} keys`);
  const keys: JWK[] = [];
  for (const [i, given] of listed.entries()) {
    if (typeof given !== 'object' || given === null || Array.isArray(given)) throw new KeysInvalid(`key ${i + 1} is not a JWK`);
    const jwk = given as JsonObject;
    const named = typeof jwk.kid === 'string' ? `key ${jwk.kid}` : `key ${i + 1}`;
    if (PRIVATE_MEMBERS.some((member) => member in jwk)) {
      throw new KeysInvalid(`${named} is a private or a secret key: upload the issuer's public keys only`);
    }
    if (jwk.use === 'enc') continue;
    if (jwk.use !== undefined && jwk.use !== 'sig') throw new KeysInvalid(`${named} has use ${JSON.stringify(jwk.use)}: sig, or none`);
    if (jwk.kid !== undefined && (typeof jwk.kid !== 'string' || jwk.kid === '' || jwk.kid.length > 256)) throw new KeysInvalid(`key ${i + 1}'s kid is not a string`);
    if (jwk.kid !== undefined && keys.some((key) => key.kid === jwk.kid)) throw new KeysInvalid(`two keys are ${named}`);
    let alg: KeySummary['alg'];
    let key: JWK;
    if (jwk.kty === 'RSA' && (jwk.alg === undefined || jwk.alg === 'RS256')) {
      alg = 'RS256';
      const [n, e] = [integer(jwk.n), integer(jwk.e)];
      if (n === null || e === null) throw new KeysInvalid(`${named} is an RSA key without n and e, each a base64url integer in its fewest bytes`);
      if (n.toString(2).length < 2048) throw new KeysInvalid(`${named} is an RSA key under 2048 bits`);
      if (n % 2n === 0n) throw new KeysInvalid(`${named} is not a valid RSA key`);
      if (e % 2n === 0n || e <= 65536n || e >= 2n ** 256n) throw new KeysInvalid(`${named}'s exponent is not one an RSA key signs with: odd, from 65537`);
      key = { kty: 'RSA', ...kidAndUse(jwk), alg, n: jwk.n as string, e: jwk.e as string };
    } else if (jwk.kty === 'EC' && jwk.crv === 'P-256' && (jwk.alg === undefined || jwk.alg === 'ES256')) {
      alg = 'ES256';
      if (!coordinate(jwk.x) || !coordinate(jwk.y)) throw new KeysInvalid(`${named} is an EC key without x and y, each 32 bytes in base64url`);
      key = { kty: 'EC', ...kidAndUse(jwk), alg, crv: 'P-256', x: jwk.x, y: jwk.y };
    } else {
      throw new KeysInvalid(`${named} is not an RSA key for RS256 or a P-256 key for ES256, the two coffre accepts`);
    }
    try {
      await importJWK(key, alg);
    } catch {
      throw new KeysInvalid(`${named} is not a valid ${key.kty} key`);
    }
    keys.push(key);
  }
  if (keys.length === 0) throw new KeysInvalid('the key set holds no key that signs');
  const sorted = keys.map((key) => [`${thumbprint(key)} ${JSON.stringify(key)}`, key] as const).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  const jwks = JSON.stringify({ keys: sorted.map(([, key]) => key) });
  return { jwks, digest: createHash('sha256').update(jwks, 'utf8').digest('hex'), keys: keySummaries(jwks) };
}

export function keySummaries(jwks: string): KeySummary[] {
  const { keys } = parseJsonObject(jwks);
  if (!Array.isArray(keys)) throw new KeysInvalid('expected a key set');
  return keys.map((key: JWK) => ({
    kid: key.kid ?? null,
    alg: key.kty === 'RSA' ? 'RS256' : 'ES256',
    thumbprint: thumbprint(key),
  }));
}

function thumbprint(key: JWK): string {
  const required = key.kty === 'RSA' ? { e: key.e, kty: key.kty, n: key.n } : { crv: key.crv, kty: key.kty, x: key.x, y: key.y };
  return createHash('sha256').update(JSON.stringify(required), 'utf8').digest('base64url');
}

const BASE64URL = /^[A-Za-z0-9_-]+$/;

function coordinate(value: unknown): value is string {
  if (typeof value !== 'string' || !BASE64URL.test(value)) return false;
  const bytes = Buffer.from(value, 'base64url');
  return bytes.length === 32 && bytes.toString('base64url') === value;
}

function integer(value: unknown): bigint | null {
  if (typeof value !== 'string' || !BASE64URL.test(value)) return null;
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.length === 0 || bytes[0] === 0 || bytes.toString('base64url') !== value) return null;
  return BigInt(`0x${bytes.toString('hex')}`);
}

function kidAndUse(jwk: JsonObject): Pick<JWK, 'kid' | 'use'> {
  return { ...(jwk.kid === undefined ? {} : { kid: jwk.kid as string }), ...(jwk.use === undefined ? {} : { use: 'sig' }) };
}
