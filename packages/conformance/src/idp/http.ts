import type { JsonObject } from '@coffre/client';
import type { IncomingMessage, ServerResponse } from 'node:http';

import { exportJWK, generateKeyPair, SignJWT, type CryptoKey, type JWK } from 'jose';

export type Handler = (req: IncomingMessage, res: ServerResponse, url: URL) => Promise<void> | void;

export interface Route {
  method: 'GET' | 'POST';
  path: string | RegExp;
  handler: Handler;
}

export const get = (path: Route['path'], handler: Handler): Route => ({ method: 'GET', path, handler });
export const post = (path: Route['path'], handler: Handler): Route => ({ method: 'POST', path, handler });

export type SigningAlg = 'RS256' | 'ES256';
export type IssuedKey = { alg: SigningAlg; kid: string; privateKey: CryptoKey; jwk: JWK };

export async function generateSigningKey(alg: SigningAlg, kid: string): Promise<IssuedKey> {
  const { privateKey, publicKey } = await generateKeyPair(alg, { extractable: true });
  return { alg, kid, privateKey, jwk: { ...(await exportJWK(publicKey)), kid, alg, use: 'sig' } };
}

export class KeyedIssuer {
  #keys: IssuedKey[] = [];

  async start(specs: readonly { alg: SigningAlg; kid: string }[]): Promise<void> {
    this.#keys = await Promise.all(specs.map(({ alg, kid }) => generateSigningKey(alg, kid)));
  }

  key(alg: SigningAlg = 'RS256'): IssuedKey {
    const found = this.#keys.find((candidate) => candidate.alg === alg);
    if (found === undefined) throw new Error('issuer is not started');
    return found;
  }

  jwks(): { keys: JWK[] } {
    return { keys: this.#keys.map((each) => each.jwk) };
  }

  sign(
    claims: JsonObject,
    opts: { alg?: SigningAlg; issuer: string; audience: string; expiresIn?: number; notBefore?: number; key?: CryptoKey; typ?: string },
  ): Promise<string> {
    const chosen = this.key(opts.alg ?? 'RS256');
    const now = Math.floor(Date.now() / 1000);
    const jwt = new SignJWT(claims)
      .setProtectedHeader({ alg: chosen.alg, kid: chosen.kid, ...(opts.typ === undefined ? {} : { typ: opts.typ }) })
      .setIssuedAt(typeof claims.iat === 'number' ? claims.iat : now)
      .setIssuer(opts.issuer)
      .setAudience(opts.audience)
      .setExpirationTime(typeof claims.exp === 'number' ? claims.exp : now + (opts.expiresIn ?? 900));
    if (typeof claims.nbf === 'number') jwt.setNotBefore(claims.nbf);
    else if (opts.notBefore !== undefined) jwt.setNotBefore(now + opts.notBefore);
    return jwt.sign(opts.key ?? chosen.privateKey);
  }
}

export function dispatchRoutes(routes: readonly Route[], req: IncomingMessage, res: ServerResponse, origin: string): void {
  const url = new URL(req.url ?? '/', origin);
  const matches = routes.filter((route) => (typeof route.path === 'string' ? route.path === url.pathname : route.path.test(url.pathname)));
  if (matches.length === 0) return void res.writeHead(404).end();
  const route = matches.find((each) => each.method === req.method);
  if (!route) return void res.writeHead(405, { allow: matches.map((each) => each.method).join(', ') }).end();
  Promise.resolve(route.handler(req, res, url)).catch((error: unknown) => {
    console.error(error);
    if (!res.headersSent) res.writeHead(500);
    res.end();
  });
}

export function basicCredentials(req: IncomingMessage) {
  const basic = authorizationToken(req, ['basic']);
  if (basic === undefined) return undefined;
  const decoded = Buffer.from(basic, 'base64').toString('utf8');
  const colon = decoded.indexOf(':');
  return { id: decoded.slice(0, colon), secret: decoded.slice(colon + 1), malformed: colon < 0 };
}

export function sendJson(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
  res.writeHead(status, { 'content-type': 'application/json', ...headers });
  res.end(JSON.stringify(body));
}

export function sendHtml(res: ServerResponse, status: number, html: string): void {
  res.writeHead(status, {
    'content-type': 'text/html; charset=utf-8',
    'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'",
    'x-frame-options': 'DENY',
    'cache-control': 'no-store',
  });
  res.end(html);
}

export function redirect(res: ServerResponse, location: string): void {
  res.writeHead(302, { location, 'cache-control': 'no-store' });
  res.end();
}

export function escapeHtml(value: string): string {
  return value.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;').replaceAll("'", '&#39;');
}

export async function readParams(req: IncomingMessage): Promise<URLSearchParams | null> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > 64 * 1024) return null;
    chunks.push(chunk as Buffer);
  }
  const body = Buffer.concat(chunks).toString('utf8');
  const type = (req.headers['content-type'] ?? '').split(';')[0]!.trim().toLowerCase();
  if (type === 'application/json') {
    try {
      const parsed: unknown = JSON.parse(body);
      if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return null;
      const params = new URLSearchParams();
      for (const [key, value] of Object.entries(parsed)) if (typeof value === 'string') params.set(key, value);
      return params;
    } catch {
      return null;
    }
  }
  return type === 'application/x-www-form-urlencoded' ? new URLSearchParams(body) : null;
}

export function repeatedParam(params: URLSearchParams): string | undefined {
  const seen = new Set<string>();
  for (const key of params.keys()) {
    if (seen.has(key)) return key;
    seen.add(key);
  }
  return undefined;
}

export function authorizationToken(req: IncomingMessage, schemes: readonly string[]): string | undefined {
  const match = /^(\S+) +(\S+)$/.exec(req.headers.authorization ?? '');
  return !match || !schemes.includes(match[1]!.toLowerCase()) ? undefined : match[2];
}
