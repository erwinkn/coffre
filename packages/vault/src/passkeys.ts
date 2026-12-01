import { createHash, timingSafeEqual } from 'node:crypto';

import { isPasskeyAlgorithm, parseChallenge, PASSKEY_LIMITS as limits, type NewPasskey, type PasskeyAlgorithm, type Touch } from '@coffre/core/passkeys';

type Expected = { origin: string; rpId: string; purpose: string };
type Proof = { drawnAt: number; challengeDigest: Buffer };
type Result<T> = ({ ok: true } & T) | { ok: false; reason: string };

class InvalidPasskey extends Error {}

function bytes(text: string, min: number, max: number): Buffer<ArrayBuffer> {
  if (typeof text !== 'string' || text.length > Math.ceil(max * 4 / 3)) throw new InvalidPasskey('field size');
  const raw = Buffer.from(text, 'base64url');
  if (raw.length < min || raw.length > max || raw.toString('base64url') !== text) throw new InvalidPasskey('field size or base64url');
  return raw;
}

const hash = (value: string | Buffer) => createHash('sha256').update(value).digest();

function ceremony(input: Touch | NewPasskey, expected: Expected, type: 'webauthn.create' | 'webauthn.get') {
  if (!input || typeof input !== 'object') throw new InvalidPasskey('ceremony');
  const challenge = parseChallenge(input.challenge, expected.purpose);
  if (!challenge.ok) throw new InvalidPasskey(challenge.reason);
  const credentialId = bytes(input.credential, limits.credentialMin, limits.credentialMax);
  const clientData = bytes(input.clientData, 1, limits.clientDataMax);
  let client;
  try {
    client = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(clientData));
  } catch {
    throw new InvalidPasskey('client data');
  }
  if (!client || typeof client !== 'object' || Array.isArray(client) || client.type !== type || client.challenge !== input.challenge ||
      input.origin !== expected.origin || client.origin !== expected.origin || ('crossOrigin' in client && client.crossOrigin !== false) || 'topOrigin' in client) {
    throw new InvalidPasskey('client data');
  }
  const auth = bytes(input.authenticatorData, 37, limits.authenticatorDataMax);
  if (!timingSafeEqual(hash(expected.rpId), auth.subarray(0, 32))) throw new InvalidPasskey('relying party');
  const flags = auth[32];
  const required = type === 'webauthn.create' ? 0x45 : 0x05; // UP, UV, and AT on creation.
  if ((flags & required) !== required || ((flags & 0x10) !== 0 && (flags & 0x08) === 0)) throw new InvalidPasskey('authenticator flags');
  return { proof: { drawnAt: challenge.drawnAt, challengeDigest: challenge.digest }, credentialId, clientData, auth };
}

const ed25519 = { name: 'Ed25519' };
const es256 = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' };
const rs256 = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };
function parameters(algorithm: PasskeyAlgorithm) {
  switch (algorithm) {
    case -8: return ed25519;
    case -7: return es256;
    case -257: return rs256;
    default: throw new InvalidPasskey('public key algorithm');
  }
}

async function importKey(publicKey: Uint8Array, algorithm: PasskeyAlgorithm) {
  if (!publicKey.length || publicKey.length > limits.publicKeyMax) throw new InvalidPasskey('public key size');
  const key = await crypto.subtle.importKey('spki', Uint8Array.from(publicKey), parameters(algorithm), false, ['verify']).catch((error: unknown) => {
    if (error instanceof DOMException && (error.name === 'DataError' || error.name === 'OperationError')) throw new InvalidPasskey('public key');
    throw error;
  });
  if (algorithm === -257 && (key.algorithm as RsaKeyAlgorithm).modulusLength < 2048) throw new InvalidPasskey('RSA modulus');
  return key;
}

// DER SEQUENCE of two positive INTEGERs. Every valid P-256 length fits the short form.
function p1363(der: Buffer): Buffer<ArrayBuffer> {
  const invalid = () => new InvalidPasskey('invalid ES256 signature');
  if (der.length > 72 || der[0] !== 0x30 || der[1] !== der.length - 2) throw invalid();
  const raw = Buffer.alloc(64);
  let pos = 2;
  for (const end of [32, 64]) {
    if (der[pos++] !== 0x02) throw invalid();
    const length = der[pos++];
    if (!length || length > 33 || pos + length > der.length) throw invalid();
    let value = der.subarray(pos, pos + length);
    pos += length;
    if (value[0] >= 128) throw invalid();
    if (value[0] === 0) {
      if (value.length < 2 || value[1] < 128) throw invalid();
      value = value.subarray(1);
    }
    if (value.length > 32) throw invalid();
    value.copy(raw, end - value.length);
  }
  if (pos !== der.length) throw invalid();
  return raw;
}

// The vault MAC binds the unique credential_id to its person, so userHandle is unnecessary.
// Spending the challenge prevents replay even for synced keys that always report signCount zero.
export async function verifyPasskeyAssertion(touch: Touch, expected: Expected & {
  publicKey: Uint8Array; algorithm: PasskeyAlgorithm;
}): Promise<Result<Proof>> {
  try {
    const { proof, clientData, auth } = ceremony(touch, expected, 'webauthn.get');
    const sig = bytes(touch.signature, 1, limits.signatureMax);
    const signature = expected.algorithm === -7 ? p1363(sig) : sig;
    const key = await importKey(expected.publicKey, expected.algorithm);
    const valid = await crypto.subtle.verify(parameters(expected.algorithm), key, signature, Buffer.concat([auth, hash(clientData)])).catch((error: unknown) => {
      if (error instanceof DOMException && (error.name === 'DataError' || error.name === 'OperationError')) return false;
      throw error;
    });
    if (!valid) return { ok: false, reason: 'signature' };
    return { ok: true, ...proof };
  } catch (error) {
    if (error instanceof InvalidPasskey) return { ok: false, reason: error.message };
    throw error;
  }
}

export async function verifyPasskeyRegistration(input: NewPasskey, expected: Expected): Promise<Result<Proof & {
  credentialId: Buffer; publicKey: Buffer; algorithm: PasskeyAlgorithm; aaguid: string;
}>> {
  try {
    const { proof, credentialId, auth } = ceremony(input, expected, 'webauthn.create');
    const name = input.name;
    if (typeof name !== 'string' || !name.length || name.length > 2 * limits.nameMax || name !== name.trim() ||
        [...name].length > limits.nameMax || /[\p{Cc}\p{Cs}]/u.test(name)) throw new InvalidPasskey('passkey name');
    if (!isPasskeyAlgorithm(input.algorithm)) throw new InvalidPasskey('public key algorithm');
    if (auth.length < 55 || auth.readUInt16BE(53) !== credentialId.length || auth.length < 55 + credentialId.length ||
        !timingSafeEqual(credentialId, auth.subarray(55, 55 + credentialId.length))) throw new InvalidPasskey('credential ID');
    const publicKey = bytes(input.publicKey, 1, limits.publicKeyMax);
    await importKey(publicKey, input.algorithm);
    const aaguid = [auth.subarray(37, 41), auth.subarray(41, 43), auth.subarray(43, 45), auth.subarray(45, 47), auth.subarray(47, 53)]
      .map((part) => part.toString('hex')).join('-');
    return { ok: true, ...proof, credentialId, publicKey, algorithm: input.algorithm, aaguid };
  } catch (error) {
    if (error instanceof InvalidPasskey) return { ok: false, reason: error.message };
    throw error;
  }
}
