import { hkdfSync } from 'node:crypto';

const SIGNING_KEY_LABEL = 'coffre.vault.signing-key.v1';

export function derivedSigningKey(kek: Uint8Array): Buffer {
  return Buffer.from(hkdfSync('sha256', kek, new Uint8Array(0), SIGNING_KEY_LABEL, 32));
}

export function keyCheckOf(seed: Uint8Array): string {
  return Buffer.from(hkdfSync('sha256', seed, new Uint8Array(0), 'coffre.vault.key-check.v2', 32)).toString('hex');
}
