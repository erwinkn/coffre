// The browser's half of a passkey: WebAuthn's two ceremonies, each the
// fields the server checks, unpadded base64url. No library: the browser
// parses the authenticator's answer itself (`getPublicKey()`, the key as
// SPKI), and the vault verifies the signature over it.
import { isPasskeyAlgorithm, passkeyDefaultName, type NewPasskey, type PasskeyAlgorithm, type Touch } from '@coffre/core/passkey-policy';

import { Refusal } from './coffre.ts';

/** What the server hands a ceremony: its challenge, and the site and origin the passkey is for. */
export type Ceremony = { challenge: string; rpId: string; origin: string };

/** A ceremony that did not end in a passkey, said for the person: `failureMessage` shows it as it is. */
export class PasskeyFailure extends Refusal {}

/** Ed25519, then ES256, then RS256: the algorithms the vault verifies, the authenticator's pick in that order. */
const ALGORITHMS: readonly PasskeyAlgorithm[] = [-8, -7, -257];
export const ALGORITHM_NAMES: Record<PasskeyAlgorithm, string> = { [-8]: 'Ed25519', [-7]: 'ES256', [-257]: 'RS256' };

/** The challenge's lifetime on the server: the prompt gives up with it. */
const TIMEOUT_MS = 5 * 60 * 1000;

/** Whether this page can use passkeys at all: a browser with WebAuthn, on HTTPS or localhost. */
export function isWebAuthnSupported(): boolean {
  return typeof window !== 'undefined' && window.isSecureContext && typeof window.PublicKeyCredential === 'function' && typeof navigator.credentials?.get === 'function';
}

/** Touch an existing passkey: sign the challenge with whichever of the person's passkeys their device offers. */
export async function assertPasskey({ challenge, rpId, origin }: Ceremony): Promise<Touch> {
  const credential = await ceremony(() =>
    navigator.credentials.get({
      publicKey: { challenge: bytesOf(challenge), rpId, userVerification: 'required', allowCredentials: [], timeout: TIMEOUT_MS },
    }),
  );
  const response = credential.response as AuthenticatorAssertionResponse;
  return {
    origin,
    challenge,
    credential: base64url(credential.rawId),
    clientData: base64url(response.clientDataJSON),
    authenticatorData: base64url(response.authenticatorData),
    signature: base64url(response.signature),
  };
}

/**
 * Make a passkey, kept by the authenticator (`residentKey`), unlocked by a
 * fingerprint, face or PIN. Its name, unless given, is the authenticator's
 * (`iCloud Keychain`), from the AAGUID its data carries, or `Passkey <index>`.
 */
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
        // A handle of its own for each passkey: a second one on the same device sits beside the first rather than replace it.
        user: { id: crypto.getRandomValues(new Uint8Array(16)), name: userName, displayName: userName },
        pubKeyCredParams: ALGORITHMS.map((alg) => ({ type: 'public-key' as const, alg })),
        authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'required' },
        attestation: 'none',
        timeout: TIMEOUT_MS,
      },
    }),
  );
  const response = credential.response as AuthenticatorAttestationResponse;
  if (typeof response.getPublicKey !== 'function' || typeof response.getPublicKeyAlgorithm !== 'function' || typeof response.getAuthenticatorData !== 'function') {
    throw new PasskeyFailure('This browser cannot add a passkey to coffre: it does not share the passkey’s public key. Update it, or use another browser.');
  }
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

/** The authenticator's model, bytes 37 to 53 of a new credential's data, as a UUID; null when there is none. */
export function aaguidOf(authenticatorData: Uint8Array): string | null {
  if (authenticatorData.length < 53) return null;
  const hex = [...authenticatorData.subarray(37, 53)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/** A ceremony's credential, or why there is none, in words. */
async function ceremony(run: () => Promise<Credential | null>): Promise<PublicKeyCredential> {
  if (!isWebAuthnSupported()) {
    throw new PasskeyFailure('This browser cannot use passkeys here. Passkeys need a current browser, and coffre served over HTTPS.');
  }
  let credential: Credential | null;
  try {
    credential = await run();
  } catch (error) {
    throw new PasskeyFailure(passkeyErrorMessage(error));
  }
  if (credential === null || credential.type !== 'public-key') throw new PasskeyFailure('No passkey was given. Nothing was changed.');
  return credential as PublicKeyCredential;
}

/** What a WebAuthn refusal means for the person. */
export function passkeyErrorMessage(error: unknown): string {
  const name = error instanceof Error || (typeof DOMException !== 'undefined' && error instanceof DOMException) ? (error as Error).name : '';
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

/** Bytes as unpadded base64url, as the server reads them. */
export function base64url(bytes: ArrayBuffer | Uint8Array): string {
  let binary = '';
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Unpadded base64url, the server's challenge, as bytes. */
export function bytesOf(text: string): Uint8Array<ArrayBuffer> {
  const binary = atob(text.replace(/-/g, '+').replace(/_/g, '/'));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}
