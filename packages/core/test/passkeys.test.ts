import assert from 'node:assert/strict';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import test from 'node:test';

import { browserSessionStands, challengeFreshAt, drawChallenge, isFresh, isPasskeyAlgorithm, isPasskeyPolicy,
  nonBrowserCredentialStands, parseChallenge, passkeyDefaultName, shouldExtendFreshness, verifyChallengeTag } from '../src/passkeys.ts';

test('challenge wire format and the app and vault checks', () => {
  const key = randomBytes(32);
  const purpose = 'confirm:session';
  const at = 1_798_765_432_100;
  const text = drawChallenge(key, purpose, at);
  const raw = Buffer.from(text, 'base64url');
  assert.equal(raw.length, 73);
  assert.equal(raw[0], 1);
  assert.equal(raw.readBigUInt64BE(1), BigInt(at));
  assert.deepEqual(raw.subarray(25, 57), createHash('sha256').update(purpose).digest());
  assert.deepEqual(raw.subarray(57), createHmac('sha256', key).update(raw.subarray(0, 57)).digest().subarray(0, 16));
  const result = { ok: true, drawnAt: at, digest: createHash('sha256').update(raw).digest() };
  assert.deepEqual(verifyChallengeTag(key, text, purpose), result);
  assert.deepEqual(parseChallenge(text, purpose), result);
  assert.throws(() => drawChallenge(Buffer.alloc(0), purpose), /challenge key/);
  assert.throws(() => verifyChallengeTag(Buffer.alloc(0), text, purpose), /challenge key/);
  assert.notEqual(drawChallenge(key, purpose, at), text);
  assert.equal(verifyChallengeTag(randomBytes(32), text, purpose).ok, false);
  assert.equal(parseChallenge(text, 'signin').ok, false);
  raw[72] = (raw[72] ?? 0) ^ 1;
  assert.equal(verifyChallengeTag(key, raw.toString('base64url'), purpose).ok, false);
  assert.equal(parseChallenge(raw.toString('base64url'), purpose).ok, true);
  for (const bad of [text + '=', text.slice(1), text.slice(0, -1) + '/', text.slice(0, -1) + 'B']) {
    assert.equal(parseChallenge(bad, purpose).ok, false);
  }
  raw[0] = 2;
  assert.equal(parseChallenge(raw.toString('base64url'), purpose).ok, false);
  raw[0] = 1;
  raw.writeBigUInt64BE(2n ** 54n, 1);
  assert.equal(parseChallenge(raw.toString('base64url'), purpose).ok, false);
});

test('freshness windows include their endpoints', () => {
  for (const [age, fresh, extend] of [[-60001, false, false], [-60000, true, false], [-1, true, false], [0, true, false], [299999, true, false], [300000, true, true],
    [1800000, true, true], [1800001, false, false]] as const) {
    for (const confirmed of [0, new Date(0)]) {
      assert.equal(isFresh(confirmed, age), fresh);
      assert.equal(shouldExtendFreshness(confirmed, age), extend);
    }
  }
  assert.equal(isFresh(null, 0), false);
  assert.equal(shouldExtendFreshness(null, 300000), false);
  for (const [age, valid] of [[-60001, false], [-60000, true], [300000, true], [300001, false]] as const) {
    assert.equal(challengeFreshAt(0, age), valid);
  }
});

test('standing under each policy, including sessions created at reset time', () => {
  for (const policy of ['off', 'optional', 'required'] as const) {
    assert.ok(isPasskeyPolicy(policy));
    for (const enrolled of [false, true]) {
      assert.equal(nonBrowserCredentialStands({ policy, enrolled }), policy !== 'required' || enrolled);
      for (const confirmedAt of [null, 0]) {
        const session = { policy, enrolled, confirmedAt, createdAt: new Date(10) };
        for (const passkeysResetAt of [null, 10, new Date(11)]) {
          const stands = policy === 'off' || (Number(passkeysResetAt) <= 10 && (confirmedAt !== null || (policy === 'optional' && !enrolled)));
          assert.equal(browserSessionStands({ ...session, passkeysResetAt }), stands);
        }
      }
    }
  }
  assert.equal(isPasskeyPolicy('always'), false);
  assert.deepEqual([-8, -7, -257, '-8', null, 0].map(isPasskeyAlgorithm), [true, true, true, false, false, false]);
});

test('a known AAGUID supplies the name, anonymous or unknown keys get a numbered fallback', () => {
  assert.equal(passkeyDefaultName('BADA5566-A7AA-401F-BD96-45619A55120D', 2), '1Password');
  assert.equal(passkeyDefaultName('00000000-0000-0000-0000-000000000000', 2), 'Passkey 2');
  assert.equal(passkeyDefaultName(null), 'Passkey');
});
