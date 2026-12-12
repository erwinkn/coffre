import {
  canonicalHtu,
  fetchMethod,
  fromBase64url,
  MAX_PROOF_LENGTH,
  MAX_SIGNED_HEADERS,
  METHOD_TOKEN,
  requestDigest,
  sentTarget,
  thumbprint,
  tokenDigest,
  UNSIGNED_HEADERS,
  type ProofClaims,
  type PublicJwk,
} from '@coffre/client/dpop';

export { canonicalHtu, canonicalRequest, fetchMethod, MAX_PROOF_LENGTH, MAX_SIGNED_HEADERS, sentTarget, thumbprint, type ProofClaims, type PublicJwk } from '@coffre/client/dpop';

export const PROOF_SKEW_SECONDS = 300;

export type ProofReason = 'malformed' | 'key' | 'jkt' | 'signature' | 'htm' | 'htu' | 'ath' | 'req' | 'iat';

export type ProofRefusal = { ok: false; reason: ProofReason; message: string };

export type ParsedProof = {
  ok: true;
  jwk: PublicJwk;
  claims: ProofClaims;
  hdr: readonly string[] | null;
  signingInput: string;
  signature: Uint8Array;
};

export type VerifiedProof = { ok: true; jkt: string; jti: string; nonce: string | null; iat: number; hdr: readonly string[] | null };

export type ProofExpectation = {
  method: string;
  url: string | URL;
  jkt?: string;
  token?: string;
  content?: { headers: Headers; body: string };
  skewSeconds?: number;
  now?: number;
};

const refuse = (reason: ProofReason, message: string): ProofRefusal => ({ ok: false, reason, message });

const DECODER = new TextDecoder('utf-8', { fatal: true });
const ENCODER = new TextEncoder();
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9a-z-]+$/;
const CLAIMS = new Set(['jti', 'htm', 'htu', 'iat', 'ath', 'nonce', 'hdr', 'req']);

function jsonPart(part: string): Record<string, unknown> | null {
  const bytes = fromBase64url(part);
  if (bytes === null) return null;
  try {
    const value: unknown = JSON.parse(DECODER.decode(bytes));
    return typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

function exactly(value: Record<string, unknown>, keys: readonly string[]): boolean {
  const own = Object.keys(value);
  return own.length === keys.length && keys.every((key) => Object.hasOwn(value, key));
}

const isDigest = (value: unknown): value is string => typeof value === 'string' && fromBase64url(value)?.length === 32;

export function parseProof(proof: string): ParsedProof | ProofRefusal {
  if (proof.length > MAX_PROOF_LENGTH) return refuse('malformed', `a proof is at most ${MAX_PROOF_LENGTH} characters`);
  const parts = proof.split('.');
  if (parts.length !== 3) return refuse('malformed', 'a proof is a compact JWS: three parts');
  const [headerPart, payloadPart, signaturePart] = parts as [string, string, string];
  const header = jsonPart(headerPart);
  if (header === null || !exactly(header, ['typ', 'alg', 'jwk']) || header.typ !== 'dpop+jwt' || header.alg !== 'ES256') {
    return refuse('malformed', 'a proof\'s header is exactly { typ: "dpop+jwt", alg: "ES256", jwk }');
  }
  const jwk = header.jwk as Record<string, unknown>;
  if (
    typeof jwk !== 'object' || jwk === null || Array.isArray(jwk) || !exactly(jwk, ['kty', 'crv', 'x', 'y'])
    || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || !isCoordinate(jwk.x) || !isCoordinate(jwk.y)
  ) {
    return refuse('key', "a proof's key is a P-256 public key: exactly kty, crv, x and y");
  }
  const signature = fromBase64url(signaturePart);
  if (signature === null || signature.length !== 64) return refuse('malformed', 'an ES256 signature is 64 bytes, r then s');
  const claims = jsonPart(payloadPart);
  if (claims === null || Object.keys(claims).some((name) => !CLAIMS.has(name))) return refuse('malformed', "a proof's claims are jti, htm, htu, iat, and ath, nonce, hdr, req where they apply");
  if (typeof claims.jti !== 'string' || fromBase64url(claims.jti)?.length !== 16) return refuse('malformed', 'jti is 16 random bytes, in base64url');
  if (typeof claims.htm !== 'string' || !METHOD_TOKEN.test(claims.htm)) return refuse('malformed', 'htm is the request\'s method');
  if (typeof claims.htu !== 'string') return refuse('malformed', 'htu is the request\'s URL');
  if (!Number.isSafeInteger(claims.iat)) return refuse('malformed', 'iat is an integer, in seconds');
  if (claims.ath !== undefined && !isDigest(claims.ath)) return refuse('malformed', 'ath is a SHA-256, in base64url');
  if (claims.nonce !== undefined && (typeof claims.nonce !== 'string' || !/^[\x21-\x7e]{1,128}$/.test(claims.nonce))) {
    return refuse('malformed', 'nonce is the one coffre gave');
  }
  if ((claims.hdr === undefined) !== (claims.req === undefined)) return refuse('malformed', 'hdr and req come together');
  let hdr: string[] | null = null;
  if (claims.hdr !== undefined) {
    if (typeof claims.hdr !== 'string' || !isDigest(claims.req)) return refuse('malformed', 'hdr names headers, and req is a SHA-256');
    hdr = claims.hdr === '' ? [] : claims.hdr.split(' ');
    if (hdr.length > MAX_SIGNED_HEADERS) return refuse('malformed', `a proof signs at most ${MAX_SIGNED_HEADERS} headers`);
    if (hdr.some((name) => !HEADER_NAME.test(name) || UNSIGNED_HEADERS.has(name)) || new Set(hdr).size !== hdr.length) {
      return refuse('malformed', 'hdr names each header once, in lower case, and none the transport or the request to coffre owns');
    }
  }
  return { ok: true, jwk: jwk as PublicJwk, claims: claims as ProofClaims, hdr, signingInput: `${headerPart}.${payloadPart}`, signature };
}

function isCoordinate(value: unknown): value is string {
  return typeof value === 'string' && fromBase64url(value)?.length === 32;
}

export function verifyProof(proof: string | ParsedProof, expect: ProofExpectation): Promise<VerifiedProof | ProofRefusal> {
  return checkProof(proof, expect);
}

export function verifySessionProof(proof: ParsedProof, expect: Omit<ProofExpectation, 'token'> & { jkt: string; tokenHash: Buffer }): Promise<VerifiedProof | ProofRefusal> {
  return checkProof(proof, expect, expect.tokenHash);
}

async function checkProof(proof: string | ParsedProof, expect: ProofExpectation, tokenHash?: Buffer): Promise<VerifiedProof | ProofRefusal> {
  const parsed = typeof proof === 'string' ? parseProof(proof) : proof;
  if (!parsed.ok) return parsed;
  const { jwk, claims, hdr } = parsed;
  const jkt = await thumbprint(jwk);
  if (expect.jkt !== undefined && jkt !== expect.jkt) return refuse('jkt', 'the proof is signed by another key than the session\'s');
  let key: CryptoKey;
  try {
    key = await crypto.subtle.importKey('jwk', { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  } catch {
    return refuse('key', "the proof's key is no point on P-256");
  }
  const valid = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, parsed.signature as Uint8Array<ArrayBuffer>, ENCODER.encode(parsed.signingInput));
  if (!valid) return refuse('signature', 'the proof\'s signature does not verify');

  if (claims.htm !== fetchMethod(expect.method)) return refuse('htm', 'the proof signs another method');
  let htu: string;
  try {
    htu = canonicalHtu(expect.url);
  } catch {
    return refuse('htu', 'the request\'s URL cannot be signed');
  }
  if (claims.htu !== htu) return refuse('htu', 'the proof signs another URL');
  const signsToken = tokenHash !== undefined || expect.token !== undefined;
  if (signsToken !== (claims.ath !== undefined)) {
    return refuse('ath', !signsToken ? 'this proof signs no token' : 'the proof signs no token: ath');
  }
  if (signsToken) {
    const ath = tokenHash === undefined ? await tokenDigest(expect.token!) : tokenHash.toString('base64url');
    if (claims.ath !== ath) return refuse('ath', 'the proof signs another token');
  }
  if ((expect.content === undefined) !== (hdr === null)) {
    return refuse('req', expect.content === undefined ? 'this proof signs no request content' : 'the proof signs no request content: hdr and req');
  }
  if (expect.content !== undefined) {
    const headers: [string, string][] = [];
    for (const name of hdr!) {
      const value = expect.content.headers.get(name);
      if (value === null) return refuse('req', `the proof signs a header the request lacks: ${name}`);
      headers.push([name, value]);
    }
    let digest: string;
    try {
      digest = await requestDigest({ ...sentTarget(expect.url), headers, body: expect.content.body });
    } catch {
      return refuse('req', 'the request cannot be signed: a line break in its path, query or headers');
    }
    if (claims.req !== digest) return refuse('req', 'the proof signs another path as sent, query, header or body');
  }
  const skew = expect.skewSeconds ?? PROOF_SKEW_SECONDS;
  const now = Math.floor((expect.now ?? Date.now()) / 1000);
  if (Math.abs(now - claims.iat) > skew) return refuse('iat', `the proof was made more than ${skew} seconds from now`);
  return { ok: true, jkt, jti: claims.jti, nonce: claims.nonce ?? null, iat: claims.iat, hdr };
}

export type GateCount = { key: string; windowMs: number; most: number };

export type GateAdmission =
  | { ok: true; nonce: string }
  | { ok: false; reason: 'use_dpop_nonce'; nonce: string }
  | { ok: false; reason: 'replayed' | 'overloaded' }
  | { ok: false; reason: 'limit'; key: string; retryAfterMs: number; first: boolean };

export interface Gate {
  nonce(): Promise<string>;
  admit(request: { replay?: { session: string; jti: string; nonce: string }; counts?: readonly GateCount[] }): Promise<GateAdmission>;
}
