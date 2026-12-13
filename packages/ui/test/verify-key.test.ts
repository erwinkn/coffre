import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';

import * as core from '@coffre/core/kek';

import { decoded, derivedSigningKey, keyCheckOf, verifyKey, type KeyMaterial } from '../src/lib/verify-key.ts';

function nodeDecoded(text: string): Buffer | null {
  const key = Buffer.from(text, 'base64');
  const unpadded = text.replace(/=+$/, '');
  return key.length === 32 && (unpadded === key.toString('base64').replace(/=+$/, '') || unpadded === key.toString('base64url')) ? key : null;
}

function fresh(): Uint8Array<ArrayBuffer> {
  return new Uint8Array(randomBytes(32));
}

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('hex');
}

test('derivedSigningKey and keyCheckOf match @coffre/core/kek byte for byte', async () => {
  const keys = [new Uint8Array(32), new Uint8Array(32).fill(0xff), ...Array.from({ length: 64 }, fresh)];
  for (const key of keys) {
    assert.equal(hex(await derivedSigningKey(key)), hex(core.derivedSigningKey(key)));
    assert.equal(await keyCheckOf(key), core.keyCheckOf(key));
  }
});

test('decoded accepts and refuses exactly what the CLI decodes', () => {
  const texts: string[] = ['', '=', 'A'.repeat(43), 'A'.repeat(44), `${'A'.repeat(43)}=`, `${'A'.repeat(42)}B`, `${'A'.repeat(42)}E=`];
  for (const key of Array.from({ length: 64 }, () => randomBytes(32))) {
    const standard = key.toString('base64');
    const url = key.toString('base64url');
    texts.push(
      standard,
      standard.slice(0, 43),
      `${standard}==`,
      url,
      `${url}=`,
      ` ${standard}`,
      `${standard}\n`,
      standard.slice(0, 42),
      `${standard.slice(0, 43)}A`,
      `${standard.slice(0, 20)}=${standard.slice(21)}`,
      `${standard.slice(0, 20)}-+${standard.slice(22)}`,
      key.subarray(0, 31).toString('base64'),
      Buffer.concat([key, Buffer.from([1])]).toString('base64'),
    );
  }
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_= ';
  for (let i = 0; i < 4000; i += 1) {
    const length = 40 + (i % 8);
    const picks = randomBytes(length);
    texts.push(Array.from(picks, (byte) => alphabet[byte % (byte % 3 === 0 ? alphabet.length : 64)]).join(''));
  }
  let accepted = 0;
  for (const text of texts) {
    const expected = nodeDecoded(text);
    const actual = decoded(text);
    assert.equal(actual === null ? null : hex(actual), expected === null ? null : expected.toString('hex'), JSON.stringify(text));
    if (actual !== null) accepted += 1;
  }
  assert.ok(accepted > 300, `only ${accepted} accepted: the cases barely test acceptance`);
});

function material(checks: string[], provider = 'local'): KeyMaterial {
  return { checks, kek: { id: provider === 'local' ? 'v-123' : 'arn:aws:kms:eu-west-3:1:key/k', provider } };
}

const vaultKeyCheck = (kek: Uint8Array) => core.keyCheckOf(core.derivedSigningKey(kek));

test('the active vault key is right, with or without its vault ID', async () => {
  const kek = fresh();
  const about = material([vaultKeyCheck(kek), core.keyCheckOf(fresh())]);
  const text = Buffer.from(kek).toString('base64');
  assert.deepEqual(await verifyKey(text, about), {
    kind: 'ok',
    what: 'vault key',
    detail: 'the vault key the vault signs with now; it wraps under vault ID v-123',
  });
  assert.deepEqual(await verifyKey(Buffer.from(kek).toString('base64url'), about, 'v-123'), {
    kind: 'ok',
    what: 'vault key',
    detail: 'the vault key the vault signs with now; it wraps under vault ID v-123, as given',
  });
});

test('the active signing key is right, and names a KMS key with its provider', async () => {
  const signing = fresh();
  const about = material([core.keyCheckOf(signing)], 'aws-kms');
  assert.deepEqual(await verifyKey(Buffer.from(signing).toString('base64'), about), {
    kind: 'ok',
    what: 'signing key',
    detail: 'the signing key the vault signs with now; it wraps under arn:aws:kms:eu-west-3:1:key/k, in aws-kms',
  });
});

test('a key the vault only verifies with is a previous one', async () => {
  const kek = fresh();
  const signing = fresh();
  const about = material([core.keyCheckOf(signing), vaultKeyCheck(kek)]);
  assert.deepEqual(await verifyKey(Buffer.from(kek).toString('base64'), about), {
    kind: 'previous',
    what: 'vault key',
    detail: 'a vault key the vault only verifies with, not the one it signs with now: a previous one, or a vault key beside the signingKey it was given, which is the one to check. The vault wraps under vault ID v-123',
  });
  const older = fresh();
  const rotated = material([vaultKeyCheck(fresh()), core.keyCheckOf(fresh()), core.keyCheckOf(older)]);
  const verdict = await verifyKey(Buffer.from(older).toString('base64'), rotated);
  assert.equal(verdict.kind, 'previous');
  assert.equal('what' in verdict && verdict.what, 'signing key');
});

test('the right key under another vault ID says which ID is right', async () => {
  const kek = fresh();
  assert.deepEqual(await verifyKey(Buffer.from(kek).toString('base64'), material([vaultKeyCheck(kek)]), 'v-999'), {
    kind: 'vault_id_mismatch',
    what: 'vault key',
    expected: 'v-123',
    actual: 'v-999',
    detail: 'the vault key is right, but the vault wraps under v-123, not v-999: keep the right ID with it',
  });
});

test("another instance's key is wrong, and a vault ID does not change that", async () => {
  const about = material([vaultKeyCheck(fresh()), core.keyCheckOf(fresh())]);
  const expected = {
    kind: 'wrong',
    detail: "not this instance's: no key the vault signs or verifies with, taken as a vault key or as a signing key. The vault wraps under vault ID v-123",
  };
  assert.deepEqual(await verifyKey(Buffer.from(fresh()).toString('base64'), about), expected);
  assert.deepEqual(await verifyKey(Buffer.from(fresh()).toString('base64'), about, 'v-999'), expected);
});

test('what is not 32 bytes of base64 is malformed, and says how long it was', async () => {
  const about = material([]);
  for (const text of ['', 'hunter2', Buffer.from(fresh()).toString('hex'), `${'A'.repeat(42)}B`]) {
    assert.deepEqual(await verifyKey(text, about), {
      kind: 'malformed',
      detail: `not a key: one is 32 bytes in base64, 44 characters, and these ${text.length} characters are not`,
    });
  }
});
