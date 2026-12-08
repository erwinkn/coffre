import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export * from './passkey-policy.ts';

const hash = (value: string | Buffer) => createHash('sha256').update(value).digest();
const tag = (key: Uint8Array, raw: Buffer) => createHmac('sha256', key).update(raw.subarray(0, 57)).digest().subarray(0, 16);

function requireKey(key: Uint8Array): void {
  if (!(key instanceof Uint8Array) || key.length === 0) throw new TypeError('expected a nonempty challenge key');
}

export function drawChallenge(key: Uint8Array, purpose: string, now = Date.now()): string {
  requireKey(key);
  if (!Number.isSafeInteger(now) || now < 0) throw new RangeError('invalid challenge time');
  const raw = Buffer.alloc(73);
  raw[0] = 1;
  raw.writeBigUInt64BE(BigInt(now), 1);
  randomBytes(16).copy(raw, 9);
  hash(purpose).copy(raw, 25);
  tag(key, raw).copy(raw, 57);
  return raw.toString('base64url');
}

type Challenge = { ok: true; drawnAt: number; digest: Buffer } | { ok: false; reason: string };

function readChallenge(challenge: string, purpose: string, key?: Uint8Array): Challenge {
  if (typeof challenge !== 'string' || challenge.length !== 98) return { ok: false, reason: 'challenge length' };
  const raw = Buffer.from(challenge, 'base64url');
  if (raw.length !== 73 || raw.toString('base64url') !== challenge || raw[0] !== 1) return { ok: false, reason: 'challenge encoding or version' };
  if (!timingSafeEqual(hash(purpose), raw.subarray(25, 57))) return { ok: false, reason: 'challenge purpose' };
  if (key !== undefined && !timingSafeEqual(tag(key, raw), raw.subarray(57))) return { ok: false, reason: 'challenge tag' };
  const drawnAt = Number(raw.readBigUInt64BE(1));
  if (!Number.isSafeInteger(drawnAt)) return { ok: false, reason: 'challenge time' };
  return { ok: true, drawnAt, digest: hash(raw) };
}

export function parseChallenge(challenge: string, purpose: string): Challenge {
  return readChallenge(challenge, purpose);
}

export function verifyChallengeTag(key: Uint8Array, challenge: string, purpose: string): Challenge {
  requireKey(key);
  return readChallenge(challenge, purpose, key);
}

