import { parseJsonObject } from '@coffre/core/schemas';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import test from 'node:test';

import { drawChallenge, type PasskeyAlgorithm } from '@coffre/core/passkeys';

import { verifyPasskeyAssertion, verifyPasskeyRegistration } from '../src/passkeys.ts';
import { softwareAuthenticator } from './passkeys-software.ts';

const expected = { origin: 'https://vault.example', rpId: 'vault.example', purpose: 'confirm:ada' };
const challenge = drawChallenge(randomBytes(32), expected.purpose, 1234);
const proof = { drawnAt: 1234, challengeDigest: createHash('sha256').update(Buffer.from(challenge, 'base64url')).digest() };
const encode = (raw: string | Buffer) => Buffer.from(raw).toString('base64url');

function fixture(algorithm: PasskeyAlgorithm) {
  const key = softwareAuthenticator(algorithm);
  const registration = key.registration(expected.origin, challenge);
  const assertion = key.assertion(expected.origin, challenge);
  const stored = { ...expected, algorithm, publicKey: Buffer.from(registration.publicKey, 'base64url') };
  return { registration, assertion, stored };
}

for (const algorithm of [-8, -7, -257] as const) {
  test(`registration and assertion with algorithm ${algorithm}, returning the challenge time and digest`, async () => {
    const { registration, assertion, stored } = fixture(algorithm);
    const auth = Buffer.from(registration.authenticatorData, 'base64url');
    const aaguid = auth.toString('hex', 37, 53).replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, '$1-$2-$3-$4-$5');
    assert.deepEqual(await verifyPasskeyRegistration(registration, expected), {
      ok: true, ...proof, credentialId: Buffer.from(registration.credential, 'base64url'), publicKey: stored.publicKey, algorithm, aaguid,
    });
    assert.deepEqual(await verifyPasskeyAssertion(assertion, stored), { ok: true, ...proof });
  });
}

test('both ceremonies validate the wire fields, client data, RP and authenticator flags', async () => {
  const { registration, assertion, stored } = fixture(-8);
  for (const input of [registration, assertion]) {
    const verify = (fields: Partial<typeof input>) => 'name' in input
      ? verifyPasskeyRegistration({ ...input, ...fields }, expected)
      : verifyPasskeyAssertion({ ...input, ...fields }, stored);
    const client = parseJsonObject(Buffer.from(input.clientData, 'base64url').toString());
    const auth = Buffer.from(input.authenticatorData, 'base64url');
    for (const fields of [{ type: 'payment.get' }, { origin: 'https://elsewhere.test' }, { challenge: 'other' },
      { crossOrigin: true }, { crossOrigin: null }, { topOrigin: null }]) {
      assert.deepEqual(await verify({ clientData: encode(JSON.stringify({ ...client, ...fields })) }), { ok: false, reason: 'client data' });
    }
    const f32 = auth[32] ?? 0;
    for (const flags of [f32 & ~1, f32 & ~4, f32 | 16]) {
      const bad = Buffer.from(auth);
      bad[32] = flags;
      assert.deepEqual(await verify({ authenticatorData: encode(bad) }), { ok: false, reason: 'authenticator flags' });
    }
    for (const fields of [{ origin: 'elsewhere' }, { challenge: drawChallenge(randomBytes(32), 'other') }, { clientData: encode('[]') },
      { clientData: encode('null') }, { clientData: encode('{') }, { authenticatorData: encode(auth.subarray(0, 36)) },
      { credential: encode(Buffer.alloc(15)) }, { credential: encode(Buffer.alloc(1024)) },
      { clientData: encode(Buffer.alloc(1025)) }, { authenticatorData: encode(Buffer.alloc(2049)) },
      { clientData: input.clientData + '=' }, { credential: '+/==' }, { authenticatorData: 'A' }]) {
      assert.equal((await verify(fields)).ok, false);
    }
    auth[0] = (auth[0] ?? 0) ^ 1;
    assert.deepEqual(await verify({ authenticatorData: encode(auth) }), { ok: false, reason: 'relying party' });
  }
});

test('registration checks the attested credential, name, algorithm and SPKI', async () => {
  const { registration } = fixture(-8);
  const verify = (fields: Partial<typeof registration>) => verifyPasskeyRegistration({ ...registration, ...fields }, expected);
  const auth = Buffer.from(registration.authenticatorData, 'base64url');
  for (const length of [37, 54, auth.length - 1]) assert.equal((await verify({ authenticatorData: encode(auth.subarray(0, length)) })).ok, false);
  auth[32] = (auth[32] ?? 0) & ~64;
  assert.equal((await verify({ authenticatorData: encode(auth) })).ok, false);
  auth[32] = (auth[32] ?? 0) | 64;
  auth[55] = (auth[55] ?? 0) ^ 1;
  assert.equal((await verify({ authenticatorData: encode(auth) })).ok, false);
  auth[55] = (auth[55] ?? 0) ^ 1;
  auth.writeUInt16BE(0, 53);
  assert.equal((await verify({ authenticatorData: encode(auth) })).ok, false);
  for (const name of ['', ' ', ' padded', 'control\u007f', 'nul\u0000', '\ud800', 'x'.repeat(65)]) {
    assert.equal((await verify({ name })).ok, false);
  }
  assert.equal((await verify({ name: '🔑'.repeat(64) })).ok, true);
  const weak = generateKeyPairSync('rsa', { modulusLength: 1024 }).publicKey.export({ format: 'der', type: 'spki' });
  for (const fields of [{ algorithm: -257 as const, publicKey: encode(weak) }, { algorithm: -257 as const },
    { algorithm: -9 as PasskeyAlgorithm }, { publicKey: registration.publicKey + '=' }, { publicKey: encode(Buffer.alloc(601)) }, { publicKey: encode('invalid SPKI') }]) {
    assert.equal((await verify(fields)).ok, false);
  }
});

test('assertions authenticate the raw client and authenticator bytes with the stored key', async () => {
  const { assertion, stored } = fixture(-8);
  const client = Buffer.from(assertion.clientData, 'base64url').toString();
  const auth = Buffer.from(assertion.authenticatorData, 'base64url');
  auth[36] = ((auth[36] ?? 0) + 1) & 0xff;
  for (const fields of [{ clientData: encode(client + ' ') }, { authenticatorData: encode(auth) },
    { signature: encode(randomBytes(64)) }, { signature: encode(Buffer.alloc(513)) }, { signature: assertion.signature + '=' }]) {
    assert.equal((await verifyPasskeyAssertion({ ...assertion, ...fields }, stored)).ok, false);
  }
  assert.equal((await verifyPasskeyAssertion(assertion, fixture(-8).stored)).ok, false);
});

test('ES256 rejects non-canonical DER before verifying the signature', async () => {
  const { assertion, stored } = fixture(-7);
  const valid = Buffer.from(assertion.signature, 'base64url');
  const malformed = ['300602010102010100', '30800201010201010000', '308106020101020101', '3006020180020101',
    '3006020100020101', '300702020001020101', '30050200020101', '3006020101020100', '3006020101030101',
    '3006020101020201', '30260221' + '01'.repeat(33) + '020101', '3106020101020101'];
  for (const der of [Buffer.concat([valid, Buffer.alloc(1)]), ...malformed.map((hex) => Buffer.from(hex, 'hex'))]) {
    assert.deepEqual(await verifyPasskeyAssertion({ ...assertion, signature: encode(der) }, stored), { ok: false, reason: 'invalid ES256 signature' });
  }
});
