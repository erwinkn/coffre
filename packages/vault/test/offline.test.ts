// What the vault's keys vouch for at rest (src/offline.ts), as `coffre verify
// backup` asks it: each key in the role the vault's configuration gives it,
// a vault key for the signing key it derives, a signingKey for itself, and
// never one as the other.
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { test } from 'node:test';

import { derivedSigningKey } from '@coffre/core/kek';

import { headSignedBy, vaultKeys, type Head } from '../src/offline.ts';
import { keyOf, macOf } from '../src/rows.ts';
import { headText } from '../src/signer.ts';

const signed = (seed: Uint8Array, at: number | null = 1_790_000_000_000): Head => {
  const head = { size: 3, keptSize: 2, keptRoot: 'aa'.repeat(32), agingSize: 1, agingRoot: 'bb'.repeat(32), agingFrom: 0, signedAt: at as number };
  const key = keyOf(seed);
  return { ...head, mac: macOf(key, key.entries, headText(head)).toString('hex') };
};
const b64 = (key: Buffer) => key.toString('base64');

test('a head is found under the key each given key stands for in its role, and under no other', () => {
  const [kek, earlier, own] = [randomBytes(32), randomBytes(32), randomBytes(32)];
  const keks = [{ id: 'vault-2', key: b64(kek) }, { id: 'vault-1', key: b64(earlier) }];
  // A vault with local keys and no signingKey signs with the one its key derives, and verifies with every one's.
  assert.equal(headSignedBy(vaultKeys({ keks }), signed(derivedSigningKey(kek))), 'the key derived from vault key vault-2');
  assert.equal(headSignedBy(vaultKeys({ keks }), signed(derivedSigningKey(earlier))), 'the key derived from vault key vault-1');
  // One given a signingKey of its own signs with it.
  assert.equal(headSignedBy(vaultKeys({ keks, signingKey: b64(own) }), signed(own)), 'its signingKey');
  assert.equal(headSignedBy(vaultKeys({ keks: [], signingKey: b64(own) }), signed(own)), 'its signingKey');
  // A vault key is no signing key, nor a signing key a vault key: the vault would take neither so.
  assert.equal(headSignedBy(vaultKeys({ keks }), signed(kek)), null);
  assert.equal(headSignedBy(vaultKeys({ keks: [], signingKey: b64(kek) }), signed(derivedSigningKey(kek))), null);
});

test('a head changed after it was signed is under no key, nor one whose time has no number', () => {
  const kek = randomBytes(32);
  const keys = vaultKeys({ keks: [{ id: 'vault-1', key: b64(kek) }] });
  const head = signed(derivedSigningKey(kek));
  assert.equal(headSignedBy(keys, { ...head, size: 4 }), null);
  assert.equal(headSignedBy(keys, { ...head, signedAt: null }), null);
});

test('the keys are held to the configuration’s rules, and wiped', () => {
  assert.throws(() => vaultKeys({ keks: [{ id: 'a b', key: b64(randomBytes(32)) }] }), /the vault key's ID "a b" \(kek.id\) must be/);
  assert.throws(() => vaultKeys({ keks: [{ id: 'vault-1', key: 'abcd' }] }), /the vault key vault-1 must be 32 bytes, base64; got 3 bytes/);
  assert.throws(() => vaultKeys({ keks: [], signingKey: 'abcd' }), /the signing key must be 32 bytes/);
  const keys = vaultKeys({ keks: [{ id: 'vault-1', key: b64(randomBytes(32)) }] });
  assert.notEqual(keys.keks, null);
  keys.wipe();
  assert.ok(keys.macs.every(({ key }) => key.entries.every((byte) => byte === 0)));
  // The vault keys are KeyObjects, which nothing zeroes: let go of, so nothing opens a value with them after.
  assert.equal(keys.keks, null);
});
