// Passkeys' rules and names, with no crypto of their own: what the pages
// read too (`@coffre/core/passkey-policy`), as `./passkeys.ts` re-exports
// them beside the challenges the server and the vault draw and check.
export type PasskeyPolicy = 'off' | 'optional' | 'required';
export function isPasskeyPolicy(value: unknown): value is PasskeyPolicy {
  return value === 'off' || value === 'optional' || value === 'required';
}

export type PasskeyAlgorithm = -8 | -7 | -257;
export function isPasskeyAlgorithm(value: unknown): value is PasskeyAlgorithm {
  return value === -8 || value === -7 || value === -257;
}

export const PASSKEY_FRESH_MS = 30 * 60 * 1000;
export const PASSKEY_SLIDE_MS = 5 * 60 * 1000;
export const PASSKEY_CHALLENGE_TTL_MS = 5 * 60 * 1000;
export const PASSKEY_MAX_CLOCK_SKEW_MS = 60 * 1000;
export const MAX_PASSKEYS = 10;
export const PASSKEY_LIMITS = {
  credentialMin: 16, credentialMax: 1023, clientDataMax: 1024, authenticatorDataMax: 2048,
  publicKeyMax: 600, signatureMax: 512, nameMax: 64,
} as const;

/** What the browser sends of a WebAuthn ceremony, each field unpadded base64url but the origin. */
export type Ceremony = { origin: string; challenge: string; credential: string; clientData: string; authenticatorData: string };
export type Touch = Ceremony & { signature: string };
export type NewPasskey = Ceremony & { publicKey: string; algorithm: PasskeyAlgorithm; name: string };

/** Whether a challenge drawn at `drawnAt` may still be answered at `at`. */
export function challengeFreshAt(drawnAt: number, at: number): boolean {
  return at - drawnAt <= PASSKEY_CHALLENGE_TTL_MS && drawnAt - at <= PASSKEY_MAX_CLOCK_SKEW_MS;
}

type Time = Date | number;
export function isFresh(confirmedAt: Time | null, now: number): boolean {
  const age = now - Number(confirmedAt);
  return confirmedAt !== null && age >= -PASSKEY_MAX_CLOCK_SKEW_MS && age <= PASSKEY_FRESH_MS;
}

export function shouldExtendFreshness(confirmedAt: Time | null, now: number): boolean {
  const age = now - Number(confirmedAt);
  return confirmedAt !== null && age >= PASSKEY_SLIDE_MS && age <= PASSKEY_FRESH_MS;
}

type Standing = { policy: PasskeyPolicy; enrolled: boolean };
export function browserSessionStands({ policy, enrolled, confirmedAt, createdAt, passkeysResetAt }: Standing & {
  confirmedAt: Time | null; createdAt: Time; passkeysResetAt: Time | null;
}): boolean {
  if (policy === 'off') return true;
  if (passkeysResetAt !== null && Number(createdAt) < Number(passkeysResetAt)) return false;
  return confirmedAt !== null || (policy === 'optional' && !enrolled);
}

export function nonBrowserCredentialStands({ policy, enrolled }: Standing): boolean {
  return policy !== 'required' || enrolled;
}

// Display hints from the passkey-authenticator-aaguids directory. An anonymous (zero) AAGUID stays unnamed.
const names = new Map([
  ['dd4ec289-e01d-41c9-bb89-70fa845d4bf2', 'iCloud Keychain'],
  ['ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4', 'Google Password Manager'],
  ['adce0002-35bc-c60a-648b-0b25f1f05503', 'Chrome on Mac'],
  ['08987058-cadc-4b81-b6e1-30de50dcbe96', 'Windows Hello'],
  ['9ddd1817-af5a-4672-a2b9-3e3dd95000a9', 'Windows Hello'],
  ['6028b017-b1d4-4c02-b4b3-afcdafc96bb2', 'Windows Hello'],
  ['bada5566-a7aa-401f-bd96-45619a55120d', '1Password'],
  ['d548826e-79b4-db40-a3d8-11116f7e8349', 'Bitwarden'],
  ['2fc0579f-8113-47ea-b116-bb5a8db9202a', 'YubiKey 5'],
  ['531126d6-e717-415c-9320-3d9aa6981239', 'Dashlane'],
  ['50726f74-6f6e-5061-7373-50726f746f6e', 'Proton Pass'],
]);

export function passkeyDefaultName(aaguid?: string | null, index?: number): string {
  return names.get(aaguid?.toLowerCase() ?? '') ?? (index ? `Passkey ${index}` : 'Passkey');
}
