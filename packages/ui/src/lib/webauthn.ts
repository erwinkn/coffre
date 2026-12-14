import { fromBase64, type JsonObject } from '@coffre/client';
import { isPasskeyAlgorithm, passkeyDefaultName, type NewPasskey, type PasskeyAlgorithm, type Touch } from '@coffre/core/passkey-policy';

import { Refusal } from './coffre.ts';

export type Ceremony = { challenge: string; rpId: string; origin: string };

export class PasskeyFailure extends Refusal {}

const ALGORITHMS: readonly PasskeyAlgorithm[] = [-8, -7, -257];
export const ALGORITHM_NAMES: Record<PasskeyAlgorithm, string> = { [-8]: 'Ed25519', [-7]: 'ES256', [-257]: 'RS256' };

const TIMEOUT_MS = 5 * 60 * 1000;

export function isWebAuthnSupported(): boolean {
  return typeof window !== 'undefined' && window.isSecureContext && typeof window.PublicKeyCredential === 'function' && typeof navigator.credentials?.get === 'function';
}

type PublicKeyLike = { rawId: ArrayBuffer; response: unknown };

const isObj = (value: unknown): value is JsonObject => typeof value === 'object' && value !== null;
const isPublicKey = (value: unknown): value is PublicKeyLike =>
  isObj(value) && value.type === 'public-key' && value.rawId instanceof ArrayBuffer && 'response' in value;
const isAssertionResponse = (value: unknown): value is { clientDataJSON: ArrayBuffer; authenticatorData: ArrayBuffer; signature: ArrayBuffer } =>
  isObj(value) && value.clientDataJSON instanceof ArrayBuffer && value.authenticatorData instanceof ArrayBuffer && value.signature instanceof ArrayBuffer;
const isAttestationResponse = (value: unknown): value is {
  clientDataJSON: ArrayBuffer;
  getPublicKey: () => ArrayBuffer | null;
  getPublicKeyAlgorithm: () => number;
  getAuthenticatorData: () => ArrayBuffer;
} =>
  isObj(value)
  && value.clientDataJSON instanceof ArrayBuffer
  && typeof value.getPublicKey === 'function'
  && typeof value.getPublicKeyAlgorithm === 'function'
  && typeof value.getAuthenticatorData === 'function';

export async function assertPasskey({ challenge, rpId, origin }: Ceremony): Promise<Touch> {
  const credential = await ceremony(() =>
    navigator.credentials.get({
      publicKey: { challenge: bytesOf(challenge), rpId, userVerification: 'required', allowCredentials: [], timeout: TIMEOUT_MS },
    }),
  );
  if (!isAssertionResponse(credential.response)) throw new PasskeyFailure('The passkey could not be used. Nothing was changed; try again.');
  const { response } = credential;
  return {
    origin,
    challenge,
    credential: base64url(credential.rawId),
    clientData: base64url(response.clientDataJSON),
    authenticatorData: base64url(response.authenticatorData),
    signature: base64url(response.signature),
  };
}

export async function createPasskey({
  challenge,
  rpId,
  origin,
  userName,
  name,
  index,
}: Ceremony & { userName: string; name?: string; index?: number }): Promise<NewPasskey> {
  const credential = await ceremony(() =>
    navigator.credentials.create({
      publicKey: {
        challenge: bytesOf(challenge),
        rp: { id: rpId, name: 'coffre' },
        user: { id: crypto.getRandomValues(new Uint8Array(16)), name: userName, displayName: userName },
        pubKeyCredParams: ALGORITHMS.map((alg) => ({ type: 'public-key' as const, alg })),
        authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'required' },
        attestation: 'none',
        timeout: TIMEOUT_MS,
      },
    }),
  );
  if (!isAttestationResponse(credential.response)) {
    throw new PasskeyFailure('This browser cannot add a passkey to coffre: it does not share the passkey’s public key. Update it, or use another browser.');
  }
  const { response } = credential;
  const publicKey = response.getPublicKey();
  const algorithm = response.getPublicKeyAlgorithm();
  if (publicKey === null || !isPasskeyAlgorithm(algorithm)) {
    throw new PasskeyFailure('This authenticator made a key coffre does not accept. coffre takes Ed25519, ES256 and RS256 passkeys.');
  }
  const authenticatorData = new Uint8Array(response.getAuthenticatorData());
  return {
    origin,
    challenge,
    credential: base64url(credential.rawId),
    clientData: base64url(response.clientDataJSON),
    authenticatorData: base64url(authenticatorData),
    publicKey: base64url(publicKey),
    algorithm,
    name: name?.trim() || passkeyDefaultName(aaguidOf(authenticatorData), index),
  };
}

export function aaguidOf(authenticatorData: Uint8Array): string | null {
  if (authenticatorData.length < 53) return null;
  const hex = [...authenticatorData.subarray(37, 53)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

async function ceremony(run: () => Promise<Credential | null>): Promise<PublicKeyLike> {
  if (!isWebAuthnSupported()) {
    throw new PasskeyFailure('This browser cannot use passkeys here. Passkeys need a current browser, and coffre served over HTTPS.');
  }
  let credential: Credential | null;
  try {
    credential = await run();
  } catch (error) {
    throw new PasskeyFailure(passkeyErrorMessage(error));
  }
  if (!isPublicKey(credential)) throw new PasskeyFailure('No passkey was given. Nothing was changed.');
  return credential;
}

export function passkeyErrorMessage(error: unknown): string {
  const name = error instanceof Error ? error.name : typeof DOMException !== 'undefined' && error instanceof DOMException ? error.name : '';
  switch (name) {
    case 'NotAllowedError':
      return 'The passkey prompt was closed, timed out, or refused. Nothing was changed; try again when ready.';
    case 'AbortError':
      return 'The passkey prompt was cancelled. Nothing was changed.';
    case 'InvalidStateError':
      return 'This device already holds a passkey for you here. Use it, or add one on another device.';
    case 'NotSupportedError':
      return 'This device offers no passkey coffre accepts. coffre takes Ed25519, ES256 and RS256 passkeys.';
    case 'SecurityError':
      return 'This address cannot use passkeys. coffre must be opened at the address it is configured with, over HTTPS.';
    default:
      return 'The passkey could not be used. Nothing was changed; try again.';
  }
}

export function base64url(bytes: ArrayBuffer | Uint8Array): string {
  let binary = '';
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function bytesOf(text: string): Uint8Array<ArrayBuffer> {
  const binary = fromBase64(text.replace(/-/g, '+').replace(/_/g, '/'));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}
