import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';

import { seal, open, encrypt, decrypt, ENVELOPE_VERSION } from '../src/envelope.ts';
import { encodeAad, ownerKey, type SecretContext } from '../src/context.ts';
import { LocalKekProvider } from '../src/kek/local.ts';
import { KekBadClaimError } from '../src/kek/types.ts';
import { KekRegistry } from '../src/kek/registry.ts';

function fixture() {
  const projectId = randomUUID();
  const secretId = randomUUID();

  const dev = { projectId, environmentId: randomUUID(), secretId, version: 1 } satisfies SecretContext;
  const prod = { projectId, environmentId: randomUUID(), secretId, version: 1 } satisfies SecretContext;

  const keks = new KekRegistry(LocalKekProvider.generate('kek-test-1'));
  return { dev, prod, keks, projectId, secretId };
}

test('seal then open round-trips the plaintext', async () => {
  const { dev, keks } = fixture();
  const plaintext = Buffer.from('postgres://user:pw@host/db', 'utf8');

  const envelope = await seal(plaintext, dev, keks);
  assert.equal(envelope.envelopeVersion, ENVELOPE_VERSION);

  const opened = await open(envelope, dev, keks);
  assert.deepEqual(opened, plaintext);
});

test('a version opens under its own number only', async () => {
  const { dev, keks } = fixture();
  const old = await seal(Buffer.from('rotated away', 'utf8'), { ...dev, version: 1 }, keks);
  const current = await seal(Buffer.from('current', 'utf8'), { ...dev, version: 3 }, keks);
  assert.deepEqual(await open(current, { ...dev, version: 3 }, keks), Buffer.from('current', 'utf8'));

  await assert.rejects(open(old, { ...dev, version: 3 }, keks), KekBadClaimError);
  await assert.rejects(open(current, { ...dev, version: 3, sensitive: true }, keks), KekBadClaimError);
  const { version: _, ...unnumbered } = dev;
  await assert.rejects(open(current, unnumbered as typeof dev, keks), /version's number/);
  await assert.rejects(seal(Buffer.from('x'), unnumbered as typeof dev, keks), /version's number/);
});

test('a plain value opens as plain only, and a secret never as plain: relabelled, neither is handed to whoever reads the other', async () => {
  const { dev, keks } = fixture();
  const plain = await seal(Buffer.from('acct_123', 'utf8'), { ...dev, plain: true }, keks);
  const secret = await seal(Buffer.from('sk_live', 'utf8'), dev, keks);
  assert.deepEqual(await open(plain, { ...dev, plain: true }, keks), Buffer.from('acct_123', 'utf8'));
  await assert.rejects(open(secret, { ...dev, plain: true }, keks), KekBadClaimError);
  await assert.rejects(open(plain, dev, keks), KekBadClaimError);
  await assert.rejects(seal(Buffer.from('x'), { ...dev, plain: true, sensitive: true }, keks), /never with sensitive/);
});

test("a row in 0.14's format does not open, as itself or relabelled: one kept aside is not put back over a later version", async () => {
  const { dev, keks } = fixture();
  const { version: _, ...unnumbered } = dev;
  const dek = randomBytes(32);
  const wrapped = await keks.wrap(dek, unnumbered);
  const legacy = { envelopeVersion: 1, ...encrypt(Buffer.from('from 0.14', 'utf8'), dev, dek), kekProvider: wrapped.kekProvider, kekId: wrapped.kekId, kekVersion: wrapped.kekVersion, wrappedDek: wrapped.bytes };
  await assert.rejects(open(legacy, { ...dev, version: 3 }, keks), /unsupported envelope version: 1/);
  await assert.rejects(open({ ...legacy, envelopeVersion: ENVELOPE_VERSION }, { ...dev, version: 3 }, keks), KekBadClaimError);
  const again = await keks.wrap(await keks.unwrap(wrapped, unnumbered), { ...dev, version: 3 });
  const adopted = { ...legacy, envelopeVersion: ENVELOPE_VERSION, wrappedDek: again.bytes };
  assert.deepEqual(await open(adopted, { ...dev, version: 3 }, keks), Buffer.from('from 0.14', 'utf8'));
  await assert.rejects(open(adopted, { ...dev, version: 2 }, keks), KekBadClaimError);
});

test('ciphertext is not the plaintext and a fresh DEK is used per seal', async () => {
  const { dev, keks } = fixture();
  const plaintext = Buffer.from('same value both times', 'utf8');

  const a = await seal(plaintext, dev, keks);
  const b = await seal(plaintext, dev, keks);

  assert.notDeepEqual(a.ciphertext, plaintext);
  assert.notDeepEqual(a.ciphertext, b.ciphertext);
  assert.notDeepEqual(a.wrappedDek, b.wrappedDek);
});

test('a ciphertext written for dev fails to decrypt as prod', async () => {
  const { dev, prod, keks } = fixture();

  const envelope = await seal(Buffer.from('dev-only-value', 'utf8'), dev, keks);

  await assert.rejects(
    () => open(envelope, prod, keks),
    /Unsupported state or unable to authenticate data|wrapped DEK/,
    'relocating a ciphertext across environments must fail closed',
  );
});

test('a ciphertext is bound to its project and its secret id, not just its environment', async () => {
  const { dev, keks } = fixture();
  const envelope = await seal(Buffer.from('bound', 'utf8'), dev, keks);

  const otherProject = { ...dev, projectId: randomUUID() };
  const otherSecret = { ...dev, secretId: randomUUID() };

  await assert.rejects(() => open(envelope, otherProject, keks));
  await assert.rejects(() => open(envelope, otherSecret, keks));
});

test('tampering with the ciphertext is detected', async () => {
  const { dev, keks } = fixture();
  const envelope = await seal(Buffer.from('do-not-modify', 'utf8'), dev, keks);

  envelope.ciphertext[0] = (envelope.ciphertext[0] ?? 0) ^ 0xff;

  await assert.rejects(() => open(envelope, dev, keks));
});

test('tampering with the wrapped DEK is detected', async () => {
  const { dev, keks } = fixture();
  const envelope = await seal(Buffer.from('do-not-modify', 'utf8'), dev, keks);

  const last = envelope.wrappedDek.length - 1;
  envelope.wrappedDek[last] = (envelope.wrappedDek[last] ?? 0) ^ 0xff;

  await assert.rejects(() => open(envelope, dev, keks));
});

test('an envelope claiming another version of its vault key does not open', async () => {
  const { dev, keks } = fixture();
  const envelope = await seal(Buffer.from('v1 only', 'utf8'), dev, keks);
  assert.equal(envelope.kekVersion, '1');

  await assert.rejects(() => open({ ...envelope, kekVersion: '2' }, dev, keks), KekBadClaimError);
});

test('a wrapped DEK cannot be lifted onto another environment row', async () => {
  const { dev, prod, keks } = fixture();

  const devEnvelope = await seal(Buffer.from('dev', 'utf8'), dev, keks);
  const prodEnvelope = await seal(Buffer.from('prod', 'utf8'), prod, keks);

  const spliced = { ...prodEnvelope, wrappedDek: devEnvelope.wrappedDek };

  await assert.rejects(() => open(spliced, prod, keks));
});

test('AAD encoding rejects anything that is not a UUID', () => {
  const valid = randomUUID();

  assert.throws(
    () => encodeAad({ projectId: 'prod', environmentId: valid, secretId: valid }),
    /projectId must be a lowercase UUID/,
  );
  assert.throws(
    () => encodeAad({ projectId: valid, environmentId: '', secretId: valid }),
    /environmentId must be a lowercase UUID/,
  );
});

test('AAD encoding is injective across the three fields', () => {
  const a = randomUUID();
  const b = randomUUID();
  const c = randomUUID();

  const one = encodeAad({ projectId: a, environmentId: b, secretId: c });
  const two = encodeAad({ projectId: b, environmentId: a, secretId: c });

  assert.notDeepEqual(one, two);
});

test('rotation: a new primary KEK seals new rows while old rows still open', async () => {
  const { dev } = fixture();

  const oldKek = LocalKekProvider.generate('kek-2025');
  const newKek = LocalKekProvider.generate('kek-2026');

  const before = new KekRegistry(oldKek);
  const sealedUnderOld = await seal(Buffer.from('written-last-year', 'utf8'), dev, before);
  assert.equal(sealedUnderOld.kekId, 'kek-2025');

  const after = new KekRegistry(newKek, [oldKek]);

  const sealedUnderNew = await seal(Buffer.from('written-today', 'utf8'), dev, after);
  assert.equal(sealedUnderNew.kekId, 'kek-2026');

  assert.deepEqual(
    await open(sealedUnderOld, dev, after),
    Buffer.from('written-last-year', 'utf8'),
  );
});

test('removing a KEK that rows still reference fails loudly', async () => {
  const { dev } = fixture();

  const retired = LocalKekProvider.generate('kek-retired');
  const sealed = await seal(Buffer.from('v', 'utf8'), dev, new KekRegistry(retired));

  const withoutIt = new KekRegistry(LocalKekProvider.generate('kek-current'));

  await assert.rejects(
    () => open(sealed, dev, withoutIt),
    /no vault key configured for local:kek-retired/,
  );
});

test("a personal config's data key opens for its owner alone: another owner, or none, fails the wrap's AAD", async () => {
  const { dev } = fixture();
  const kek = LocalKekProvider.generate('kek-test-1');
  const dek = randomBytes(32);
  const ada = { ...dev, owner: ownerKey('user:ada@acme.example') };
  const wrapped = await kek.wrap(dek, ada);
  assert.deepEqual(await kek.unwrap(wrapped, ada), dek);
  await assert.rejects(kek.unwrap(wrapped, { ...dev, owner: ownerKey('user:bo@acme.example') }), KekBadClaimError);
  await assert.rejects(kek.unwrap(wrapped, dev), KekBadClaimError);
  assert.notDeepEqual(encodeAad(ada), encodeAad(dev));
  assert.throws(() => encodeAad({ ...dev, owner: 'user:ada@acme.example' }), /owner must be a lowercase SHA-256/);
});

test("a sensitive value's data key opens only as sensitive, and its ciphertext binds the ids alone", async () => {
  const { dev } = fixture();
  const kek = LocalKekProvider.generate('kek-test-1');
  const dek = randomBytes(32);
  const sensitive = { ...dev, sensitive: true as const };
  const wrapped = await kek.wrap(dek, sensitive);
  assert.deepEqual(await kek.unwrap(wrapped, sensitive), dek);
  await assert.rejects(kek.unwrap(wrapped, dev), KekBadClaimError);
  const sealed = encrypt(Buffer.from('v', 'utf8'), dev, dek);
  assert.equal(decrypt(sealed, sensitive, dek).toString('utf8'), 'v');
  assert.throws(() => encodeAad({ ...dev, sensitive: false as true }), /sensitive is true or absent/);
});
