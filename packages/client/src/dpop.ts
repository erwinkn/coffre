import { fromBase64 } from './json.ts';
export const MAX_PROOF_LENGTH = 2048;
export const MAX_SIGNED_HEADERS = 32;

export type PublicJwk = { kty: 'EC'; crv: 'P-256'; x: string; y: string };

export type ProofKey = { privateKey: CryptoKey; jwk: PublicJwk };

export type ProofClaims = {
  jti: string;
  htm: string;
  htu: string;
  iat: number;
  ath?: string;
  nonce?: string;
  hdr?: string;
  req?: string;
};

export const UNSIGNED_HEADERS: ReadonlySet<string> = new Set([
  'accept-encoding', 'authorization', 'connection', 'content-length', 'cookie', 'dpop', 'host',
  'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade',
]);

const ENCODER = new TextEncoder();
const BASE64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const COORD = /^[A-Za-z0-9_-]{43}$/;
const PROOF_KEYS_MAX = 256;

type CachedProofKey = { jkt?: string; key?: CryptoKey };
const PROOF_KEYS = new Map<string, CachedProofKey>();

function proofKeyCacheKey(jwk: PublicJwk): string | null {
  return jwk.kty === 'EC' && jwk.crv === 'P-256' && COORD.test(jwk.x) && COORD.test(jwk.y)
    ? `${jwk.x}.${jwk.y}`
    : null;
}

function getCachedProofKey(cacheKey: string): CachedProofKey | undefined {
  const entry = PROOF_KEYS.get(cacheKey);
  if (entry === undefined) return undefined;
  PROOF_KEYS.delete(cacheKey);
  PROOF_KEYS.set(cacheKey, entry);
  return entry;
}

function putCachedProofKey(cacheKey: string, patch: CachedProofKey): void {
  const existing = PROOF_KEYS.get(cacheKey);
  if (existing !== undefined) {
    PROOF_KEYS.delete(cacheKey);
    PROOF_KEYS.set(cacheKey, { ...existing, ...patch });
    return;
  }
  if (PROOF_KEYS.size >= PROOF_KEYS_MAX) {
    const oldest = PROOF_KEYS.keys().next().value;
    if (oldest !== undefined) PROOF_KEYS.delete(oldest);
  }
  PROOF_KEYS.set(cacheKey, patch);
}

export function base64url(input: Uint8Array | string): string {
  const bytes = typeof input === 'string' ? ENCODER.encode(input) : input;
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromBase64url(text: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) return null;
  const remainder = text.length % 4;
  if (remainder !== 0) {
    const last = BASE64URL.indexOf(text.at(-1)!);
    if ((last & (remainder === 2 ? 15 : 3)) !== 0) return null;
  }
  const binary = fromBase64(text.replace(/-/g, '+').replace(/_/g, '/'));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

async function sha256(data: Uint8Array | string): Promise<Uint8Array> {
  const bytes = typeof data === 'string' ? ENCODER.encode(data) : data;
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes as Uint8Array<ArrayBuffer>));
}

export function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

export async function thumbprint(jwk: PublicJwk): Promise<string> {
  const cacheKey = proofKeyCacheKey(jwk);
  if (cacheKey !== null) {
    const cached = getCachedProofKey(cacheKey);
    if (cached?.jkt !== undefined) return cached.jkt;
  }
  const jkt = base64url(await sha256(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })));
  if (cacheKey !== null) putCachedProofKey(cacheKey, { jkt });
  return jkt;
}

export async function importProofKey(jwk: PublicJwk): Promise<CryptoKey> {
  const cacheKey = proofKeyCacheKey(jwk);
  if (cacheKey !== null) {
    const cached = getCachedProofKey(cacheKey);
    if (cached?.key !== undefined) return cached.key;
  }
  const key = await crypto.subtle.importKey(
    'jwk',
    { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y },
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify'],
  );
  if (cacheKey !== null) putCachedProofKey(cacheKey, { key });
  return key;
}

export async function generateProofKey(): Promise<ProofKey> {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  const { kty, crv, x, y } = await crypto.subtle.exportKey('jwk', pair.publicKey);
  return { privateKey: pair.privateKey, jwk: { kty: kty as 'EC', crv: crv as 'P-256', x: x!, y: y! } };
}

export const METHOD_TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;

const UNRESERVED = /^[A-Za-z0-9\-._~]$/;

export function canonicalHtu(input: string | URL): string {
  const url = new URL(String(input));
  if (url.protocol !== 'https:' && url.protocol !== 'http:') throw new TypeError(`a proof signs an http or https URL, not ${url.protocol}`);
  const raw = typeof input === 'string' ? /^[^:/\\?#]+:[/\\]{2,}[^/\\?#]*([^?#]*)/.exec(input)?.[1] ?? url.pathname : url.pathname;
  if (/%(?![0-9A-Fa-f]{2})/.test(raw)) throw new TypeError('a URL a proof signs escapes a character with % and two hex digits, never a lone %');
  const decoded = raw.replace(/%([0-9A-Fa-f]{2})/g, (_, code: string) => {
    const char = String.fromCharCode(parseInt(code, 16));
    return UNRESERVED.test(char) ? char : `%${code.toUpperCase()}`;
  });
  const merged = decoded.replace(/\\/g, '/').replace(/\/{2,}/g, '/');
  return `${url.protocol}//${url.host}${new URL(withoutDotSegments(merged.startsWith('/') ? merged : `/${merged}`), url.origin).pathname}`;
}

function withoutDotSegments(path: string): string {
  const kept: string[] = [];
  const parts = path.split('/').slice(1);
  parts.forEach((part, i) => {
    if (part !== '.' && part !== '..') kept.push(part);
    else {
      if (part === '..') kept.pop();
      if (i === parts.length - 1) kept.push('');
    }
  });
  return `/${kept.join('/')}`;
}

export function fetchMethod(method: string): string {
  if (!METHOD_TOKEN.test(method)) throw new TypeError(`${JSON.stringify(method)} is no HTTP method: a method is a token (RFC 9110, section 9.1)`);
  const upper = method.toUpperCase();
  return ['DELETE', 'GET', 'HEAD', 'OPTIONS', 'POST', 'PUT'].includes(upper) ? upper : method;
}

export async function bodyDigest(body: Uint8Array | string): Promise<string> {
  return hex(await sha256(body));
}

export const MAX_DIGESTED_BODY = 95 * 1024 * 1024;

export const JSON_MESSAGE_BYTES = 1024 * 1024;

export function contentDigest(sha256: string): string {
  if (!SHA256_HEX.test(sha256)) throw new TypeError('a Content-Digest is made from a SHA-256 in hex');
  return `sha-256=:${btoa(String.fromCharCode(...sha256.match(/../g)!.map((pair) => parseInt(pair, 16))))}:`;
}

export function declaredDigest(header: string): string | null {
  const members = header.split(',').map((member) => member.trim()).filter((member) => /^sha-256(?:[=;]|$)/.test(member));
  if (members.length === 0) return null;
  const base64 = members.length === 1 ? /^sha-256=:([A-Za-z0-9+/]{43}=):$/.exec(members[0]!)?.[1] : undefined;
  const bytes = base64 === undefined ? null : Uint8Array.from(fromBase64(base64), (char) => char.charCodeAt(0));
  if (bytes === null || btoa(String.fromCharCode(...bytes)) !== base64) throw new TypeError('Content-Digest declares a body\'s SHA-256 once, as sha-256=:<44 characters of base64>:');
  return hex(bytes);
}

export async function tokenDigest(token: string): Promise<string> {
  return base64url(await sha256(token));
}

export const UNSIGNED_BODY = 'UNSIGNED-PAYLOAD';

const SHA256_HEX = /^[0-9a-f]{64}$/;

export async function bodyLine(body: { declared: string | null; length: number | null; bytes?: Uint8Array | null }): Promise<string> {
  if (body.declared !== null && body.length !== 0) return SHA256_HEX.test(body.declared) ? body.declared : UNSIGNED_BODY;
  return bodyDigest(body.bytes ?? new Uint8Array());
}

export function canonicalRequest(request: { path: string; query: string; headers: readonly (readonly [string, string])[]; body: string }): string {
  const lines = [request.path, request.query, ...request.headers.map(([name, value]) => `${name}:${value}`)];
  if (lines.some((line) => /[\r\n]/.test(line))) throw new TypeError('a signed request holds no line break in its path, query or headers');
  if (!SHA256_HEX.test(request.body) && request.body !== UNSIGNED_BODY) throw new TypeError('a signed request\'s body is a SHA-256 in hex, or UNSIGNED_BODY');
  return `${lines.map((line) => `${line}\n`).join('')}${request.body}`;
}

export function sentTarget(url: string | URL): { path: string; query: string } {
  const parsed = new URL(String(url));
  return { path: parsed.pathname, query: parsed.search.slice(1) };
}

export async function requestDigest(request: Parameters<typeof canonicalRequest>[0]): Promise<string> {
  return base64url(await sha256(canonicalRequest(request)));
}

export function signedHeaders(headers: HeadersInit): [string, string][] {
  return [...new Headers(headers)].filter(([name]) => !UNSIGNED_HEADERS.has(name));
}

export async function createProof(
  key: ProofKey,
  request: {
    method: string;
    url: string | URL;
    token?: string;
    nonce?: string;
    content?: { headers: HeadersInit; body: string };
    iat?: number;
    jti?: string;
  },
): Promise<string> {
  const header = { typ: 'dpop+jwt', alg: 'ES256', jwk: { kty: key.jwk.kty, crv: key.jwk.crv, x: key.jwk.x, y: key.jwk.y } };
  const claims: ProofClaims = {
    jti: request.jti ?? base64url(crypto.getRandomValues(new Uint8Array(16))),
    htm: fetchMethod(request.method),
    htu: canonicalHtu(request.url),
    iat: request.iat ?? Math.floor(Date.now() / 1000),
  };
  if (request.token !== undefined) claims.ath = await tokenDigest(request.token);
  if (request.nonce !== undefined) claims.nonce = request.nonce;
  if (request.content !== undefined) {
    const headers = signedHeaders(request.content.headers);
    if (headers.length > MAX_SIGNED_HEADERS) throw new TypeError(`a proof signs at most ${MAX_SIGNED_HEADERS} headers: this request sets ${headers.length}`);
    claims.hdr = headers.map(([name]) => name).join(' ');
    claims.req = await requestDigest({ ...sentTarget(request.url), headers, body: request.content.body });
  }
  const input = `${base64url(ENCODER.encode(JSON.stringify(header)))}.${base64url(ENCODER.encode(JSON.stringify(claims)))}`;
  if (input.length + 87 > MAX_PROOF_LENGTH) throw new TypeError(`a proof is at most ${MAX_PROOF_LENGTH} characters: this request's URL or headers are too long to sign`);
  const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key.privateKey, ENCODER.encode(input));
  return `${input}.${base64url(new Uint8Array(signature))}`;
}
