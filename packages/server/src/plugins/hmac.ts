import { createHmac } from 'node:crypto';

/**
 * An HMAC (SHA-256 by default, or SHA-512) with a secret the app never holds, in WebCrypto, so the
 * same on Workers, and a raw message's in `node:crypto`'s, a part at a time
 * (`hmacParts`): what an `hmac()` signer or verifier of the credential
 * proxy answers. The key is the
 * value's UTF-8 bytes, as Node's `createHmac('sha256', value)` takes a
 * string, or the bytes its text writes in `keyEncoding` (`keyBytes`), as
 * `Buffer.from(value, 'hex')` reads Equisafe's policy seal key. A signature is written as its scheme says, a prefix and an
 * encoding, `sha256=` and hex for Yousign's:
 *
 *   hex         lowercase, read in either case
 *   base64      with its padding, read with or without it
 *   base64url   without padding, read with or without it
 *
 * A signature is decoded, then checked by WebCrypto's own `verify`, which
 * compares in constant time (BoringSSL's `CRYPTO_memcmp`, on Node and in
 * workerd): it is the bytes that count, so base64's last character may
 * carry bits no byte reads. One in another alphabet, without its prefix,
 * or of another length, is no match.
 */

export type Encoding = 'hex' | 'base64' | 'base64url';

export type HmacHash = 'sha256' | 'sha512';

export type Scheme = { encoding: Encoding; prefix: string; hash?: HmacHash };

/** The signature of `message`, as the scheme writes it. */
export async function hmacSign(secret: Uint8Array<ArrayBuffer>, message: Uint8Array<ArrayBuffer>, scheme: Scheme): Promise<string> {
  const mac = await crypto.subtle.sign('HMAC', await keyOf(secret, 'sign', scheme.hash), message);
  return `${scheme.prefix}${Buffer.from(mac).toString(scheme.encoding)}`;
}

/**
 * The signature of a message given in parts, as they come, never held whole: a raw sign's body. Node's `createHmac`,
 * which workerd runs under `nodejs_compat` as BoringSSL's own `HMAC_Update`, a part at a time; the same key's bytes,
 * so the same signature as `hmacSign` over the parts joined.
 */
export function hmacParts(secret: Uint8Array<ArrayBuffer>, scheme: Scheme): { update(part: Uint8Array): void; signature(): string } {
  const mac = createHmac(scheme.hash === 'sha512' ? 'sha512' : 'sha256', secret);
  return {
    update: (part) => void mac.update(part),
    signature: () => `${scheme.prefix}${mac.digest(scheme.encoding)}`,
  };
}

/** Whether `signature`, as received, is the scheme's for `message`. */
export async function hmacVerify(secret: Uint8Array<ArrayBuffer>, message: Uint8Array<ArrayBuffer>, signature: string, scheme: Scheme): Promise<boolean> {
  if (!signature.startsWith(scheme.prefix)) return false;
  const written = signature.slice(scheme.prefix.length);
  const macBytes = scheme.hash === 'sha512' ? 64 : 32;
  const mac = written.length > 2 * macBytes ? null : decode(written, scheme.encoding);
  return mac !== null && crypto.subtle.verify('HMAC', await keyOf(secret, 'verify', scheme.hash), mac, message);
}

/**
 * A key's bytes, from the value that holds it: its UTF-8, or the bytes its text writes in `encoding`, read as a
 * signature is. Null for text outside the encoding's alphabet or padding, never the key a lenient decoder makes of it.
 */
export function keyBytes(value: string, encoding: Encoding | undefined): Uint8Array<ArrayBuffer> | null {
  return encoding === undefined ? new TextEncoder().encode(value) : decode(value, encoding);
}

function keyOf(secret: Uint8Array<ArrayBuffer>, usage: 'sign' | 'verify', hash?: HmacHash): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', secret, { name: 'HMAC', hash: hash === 'sha512' ? 'SHA-512' : 'SHA-256' }, false, [usage]);
}

/**
 * The bytes a signature's or key's text says, or null for text outside its encoding's alphabet or padding: Buffer's
 * decoders skip spaces, mix base64's two alphabets and stop at what they cannot read. Linear in the text, which a stored key makes up to 64 KiB.
 */
function decode(text: string, encoding: Encoding): Uint8Array<ArrayBuffer> | null {
  if (encoding === 'hex') return /^(?:[0-9a-f]{2})*$/i.test(text) ? new Uint8Array(Buffer.from(text, 'hex')) : null;
  if (!(encoding === 'base64' ? /^[A-Za-z0-9+/]*={0,2}$/ : /^[A-Za-z0-9_-]*={0,2}$/).test(text)) return null;
  const bare = text.endsWith('==') ? text.slice(0, -2) : text.endsWith('=') ? text.slice(0, -1) : text;
  return bare.length % 4 !== 1 && (text.length === bare.length || text.length % 4 === 0) ? new Uint8Array(Buffer.from(bare, encoding)) : null;
}
