import type { ProxiedCredential } from './credential.ts';
import { base64url } from './dpop.ts';

/** The handle and session transports send the same JSON and return the same ordered metadata. */
export function hmacBatches(
  credential: string,
  compute: (body: Record<string, unknown>, what: string) => Promise<Record<string, unknown>>,
): Pick<ProxiedCredential, 'signBatch' | 'verifyBatch'> {
  async function batch(operation: 'sign' | 'verify', items: unknown[], purpose?: string) {
    const what = operation === 'sign' ? 'signed' : 'verified';
    const body = await compute({ [operation]: { credential, items, purpose } }, what);
    if (!Array.isArray(body.items) || body.items.length !== items.length) throw new Error(`coffre ${what} nothing`);
    return body.items as unknown[];
  }
  return {
    async signBatch(items, options = {}) {
      const results = await batch('sign', items.map(item => ({ ...item, message: base64url(item.message) })), options.purpose);
      return results.map(raw => {
        const entry = raw as Record<string, unknown> | null;
        if (typeof entry?.signature !== 'string' || typeof entry.version !== 'number' || (entry.alg !== 'hs256' && entry.alg !== 'hs512')) throw new Error('coffre signed nothing');
        return { signature: entry.signature, version: entry.version, alg: entry.alg };
      });
    },
    async verifyBatch(items, options = {}) {
      const results = await batch('verify', items.map(item => ({ ...item, message: base64url(item.message) })), options.purpose);
      return results.map(raw => {
        const entry = raw as Record<string, unknown> | null;
        if (entry?.valid === false) return { valid: false };
        if (entry?.valid !== true || typeof entry.version !== 'number' || typeof entry.stale !== 'boolean') throw new Error('coffre verified nothing');
        return { valid: true, version: entry.version, stale: entry.stale };
      });
    },
  };
}
