import { createHmac } from 'node:crypto';

export type Encoding = 'hex' | 'base64' | 'base64url';

export type HmacHash = 'sha256' | 'sha512';

export type Scheme = { encoding: Encoding; prefix: string; hash?: HmacHash };

export async function hmacSign(key: CryptoKey, message: Uint8Array<ArrayBuffer>, scheme: Scheme): Promise<string> {
  const mac = await crypto.subtle.sign('HMAC', key, message);
  return `${scheme.prefix}${Buffer.from(mac).toString(scheme.encoding)}`;
}

export function hmacParts(secret: Uint8Array<ArrayBuffer>, scheme: Scheme): { update(part: Uint8Array): void; signature(): string } {
  const mac = createHmac(scheme.hash === 'sha512' ? 'sha512' : 'sha256', secret);
  return {
    update: (part) => void mac.update(part),
    signature: () => `${scheme.prefix}${mac.digest(scheme.encoding)}`,
  };
}

export async function hmacVerify(key: CryptoKey, message: Uint8Array<ArrayBuffer>, signature: string, scheme: Scheme): Promise<boolean> {
  if (!signature.startsWith(scheme.prefix)) return false;
  const written = signature.slice(scheme.prefix.length);
  const macBytes = scheme.hash === 'sha512' ? 64 : 32;
  const mac = written.length > 2 * macBytes ? null : decode(written, scheme.encoding);
  return mac !== null && crypto.subtle.verify('HMAC', key, mac, message);
}

export function keyBytes(value: string, encoding: Encoding | undefined): Uint8Array<ArrayBuffer> | null {
  return encoding === undefined ? new TextEncoder().encode(value) : decode(value, encoding);
}

export function importHmacKey(secret: Uint8Array<ArrayBuffer>, usage: 'sign' | 'verify', hash?: HmacHash): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', secret, { name: 'HMAC', hash: hash === 'sha512' ? 'SHA-512' : 'SHA-256' }, false, [usage]);
}

function decode(text: string, encoding: Encoding): Uint8Array<ArrayBuffer> | null {
  if (encoding === 'hex') return /^(?:[0-9a-f]{2})*$/i.test(text) ? new Uint8Array(Buffer.from(text, 'hex')) : null;
  if (!(encoding === 'base64' ? /^[A-Za-z0-9+/]*={0,2}$/ : /^[A-Za-z0-9_-]*={0,2}$/).test(text)) return null;
  const bare = text.endsWith('==') ? text.slice(0, -2) : text.endsWith('=') ? text.slice(0, -1) : text;
  return bare.length % 4 !== 1 && (text.length === bare.length || text.length % 4 === 0) ? new Uint8Array(Buffer.from(bare, encoding)) : null;
}
