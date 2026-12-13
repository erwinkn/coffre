import type { RouteOutput } from '@coffre/client';

export type KeyMaterial = Pick<RouteOutput<'GET /audit/keys'>, 'checks' | 'kek'>;

export type KeyKind = 'vault key' | 'signing key';

export type Verdict =
  | { kind: 'ok'; what: KeyKind; detail: string }
  | { kind: 'previous'; what: KeyKind; detail: string }
  | { kind: 'vault_id_mismatch'; what: KeyKind; expected: string; actual: string; detail: string }
  | { kind: 'wrong'; detail: string }
  | { kind: 'malformed'; detail: string };

const SIGNING_KEY_LABEL = 'coffre.vault.signing-key.v1';
const KEY_CHECK_LABEL = 'coffre.vault.key-check.v2';
const STANDARD = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const URL_SAFE = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

export function decoded(text: string): Uint8Array<ArrayBuffer> | null {
  const unpadded = text.replace(/=+$/, '');
  if (unpadded.length !== 43) return null;
  const alphabet = /^[A-Za-z0-9+/]+$/.test(unpadded) ? STANDARD : /^[A-Za-z0-9_-]+$/.test(unpadded) ? URL_SAFE : null;
  if (alphabet === null) return null;
  const key = new Uint8Array(32);
  let held = 0;
  let bits = 0;
  let at = 0;
  for (const char of unpadded) {
    held = ((held << 6) | alphabet.indexOf(char)) & 0x3fff;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      key[at] = (held >> bits) & 0xff;
      at += 1;
    }
  }
  if ((held & ((1 << bits) - 1)) !== 0) {
    key.fill(0);
    return null;
  }
  return key;
}

async function hkdf(seed: Uint8Array<ArrayBuffer>, label: string): Promise<Uint8Array<ArrayBuffer>> {
  const material = await crypto.subtle.importKey('raw', seed, 'HKDF', false, ['deriveBits']);
  const params = { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: new TextEncoder().encode(label) };
  return new Uint8Array(await crypto.subtle.deriveBits(params, material, 256));
}

export function derivedSigningKey(kek: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  return hkdf(kek, SIGNING_KEY_LABEL);
}

export async function keyCheckOf(seed: Uint8Array<ArrayBuffer>): Promise<string> {
  const check = await hkdf(seed, KEY_CHECK_LABEL);
  try {
    return Array.from(check, (byte) => byte.toString(16).padStart(2, '0')).join('');
  } finally {
    check.fill(0);
  }
}

export async function verifyKey(text: string, about: KeyMaterial, vaultId?: string): Promise<Verdict> {
  const key = decoded(text);
  if (key === null) {
    return { kind: 'malformed', detail: `not a key: one is 32 bytes in base64, 44 characters, and these ${text.length} characters are not` };
  }
  let derived: Uint8Array<ArrayBuffer> | null = null;
  try {
    derived = await derivedSigningKey(key);
    const [asVaultKey, asSigningKey] = await Promise.all([keyCheckOf(derived), keyCheckOf(key)]);
    const readings: { what: KeyKind; at: number }[] = [
      { what: 'vault key', at: about.checks.indexOf(asVaultKey) },
      { what: 'signing key', at: about.checks.indexOf(asSigningKey) },
    ];
    const reading = readings.filter(({ at }) => at >= 0).sort((a, b) => a.at - b.at)[0];
    const now = about.kek.provider === 'local' ? `vault ID ${about.kek.id}` : `${about.kek.id}, in ${about.kek.provider}`;
    if (reading === undefined) {
      return { kind: 'wrong', detail: `not this instance's: no key the vault signs or verifies with, taken as a vault key or as a signing key. The vault wraps under ${now}` };
    }
    const { what, at } = reading;
    if (at > 0) {
      return {
        kind: 'previous',
        what,
        detail: `a ${what} the vault only verifies with, not the one it signs with now: a previous one, or a vault key beside the signingKey it was given, which is the one to check. The vault wraps under ${now}`,
      };
    }
    if (vaultId !== undefined && vaultId !== about.kek.id) {
      return {
        kind: 'vault_id_mismatch',
        what,
        expected: about.kek.id,
        actual: vaultId,
        detail: `the ${what} is right, but the vault wraps under ${about.kek.id}, not ${vaultId}: keep the right ID with it`,
      };
    }
    return { kind: 'ok', what, detail: `the ${what} the vault signs with now; it wraps under ${now}${vaultId === undefined ? '' : ', as given'}` };
  } finally {
    key.fill(0);
    derived?.fill(0);
  }
}
