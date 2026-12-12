import { hashToken, tokenKind, type AuthConfig } from '@coffre/core/identity';
import type { Presented } from '@coffre/core/vault';

export function readCookie(request: Request, name: string): string | null {
  const raw = request.headers.get('cookie');
  if (raw === null) return null;
  for (const part of raw.split(';')) {
    const separator = part.indexOf('=');
    if (separator < 0 || part.slice(0, separator).trim() !== name) continue;
    const value = part.slice(separator + 1).trim();
    try {
      return decodeURIComponent(value);
    } catch {
      return null;
    }
  }
  return null;
}

export function sessionCookieName(auth: AuthConfig): string {
  return auth.mode === 'cloudflare' || auth.signin.publicUrl.startsWith('https:')
    ? '__Host-coffre_session'
    : 'coffre_session';
}

export function sessionCookie(request: Request, auth: AuthConfig): string | null {
  if (auth.mode === 'cloudflare') return null;
  const token = readCookie(request, sessionCookieName(auth));
  return token === null || tokenKind(token) === 'personal' ? null : token;
}

export function bearerToken(request: Request): string | null {
  const match = /^Bearer\s+(\S+)$/i.exec(request.headers.get('authorization') ?? '');
  return match === null ? null : match[1]!;
}

export function cloudflareSourceIp(request: Request): string | null {
  const value = request.headers.get('cf-connecting-ip');
  if (value === null || value.length > 45) return null;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(value)) {
    return value.split('.').every((part) => Number(part) <= 255) ? value : null;
  }
  return /^[0-9a-f]+(?::[0-9a-f]*)+$/i.test(value) ? value : null;
}

export function presented(token: string, sourceIp: string | null, proof: string | null = null): Presented {
  return { token: hashToken(token).toString('hex'), proof, request: crypto.randomUUID(), ip: sourceIp };
}
