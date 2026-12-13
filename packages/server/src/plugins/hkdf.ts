import { createHash } from 'node:crypto';

const ENCODER = new TextEncoder();

const PURPOSE = /^[\x20-\x7e]{1,128}$/;
const SALTS_MAX = 256;
const BASES_MAX = 256;

const SALTS = new Map<string, Uint8Array<ArrayBuffer>>();
const BASES = new Map<string, CryptoKey>();

function lruGet<V>(cache: Map<string, V>, key: string): V | undefined {
  const value = cache.get(key);
  if (value === undefined) return undefined;
  cache.delete(key);
  cache.set(key, value);
  return value;
}

function lruSet<V>(cache: Map<string, V>, key: string, value: V, max: number): void {
  cache.delete(key);
  if (cache.size >= max) {
    const oldest = cache.keys().next().value;
    if (oldest !== undefined) cache.delete(oldest);
  }
  cache.set(key, value);
}

function saltFor(project: string, environment: string, name: string): Uint8Array<ArrayBuffer> {
  const input = `coffre:hkdf:v1\0${project}\0${environment}\0${name}`;
  const cached = lruGet(SALTS, input);
  if (cached !== undefined) return cached;
  const digest = createHash('sha256').update(input).digest();
  const salt = new Uint8Array(digest.byteLength);
  salt.set(digest);
  lruSet(SALTS, input, salt, SALTS_MAX);
  return salt;
}

export function parsePurpose(given: unknown): string | null {
  return typeof given === 'string' && PURPOSE.test(given) ? given : null;
}

export function hkdfDeriver({ project, environment }: { project: string; environment: string }, name: string, secretId?: string) {
  let salt: Uint8Array<ArrayBuffer> | undefined;
  const localBases = new Map<number, CryptoKey>();
  return async (version: number, root: Uint8Array<ArrayBuffer>, purpose: string, keyId = secretId) => {
    salt ??= saltFor(project, environment, name);
    let base = localBases.get(version);
    if (base === undefined) {
      const digest = createHash('sha256').update(root).digest('base64url');
      const cacheKey = `${keyId ?? ''}\0${version}\0${root.byteLength}\0${digest}`;
      base = lruGet(BASES, cacheKey);
      if (base === undefined) {
        base = await crypto.subtle.importKey('raw', root, 'HKDF', false, ['deriveBits']);
        lruSet(BASES, cacheKey, base, BASES_MAX);
      }
      localBases.set(version, base);
    }
    const info = ENCODER.encode(purpose);
    return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, base, 256));
  };
}
