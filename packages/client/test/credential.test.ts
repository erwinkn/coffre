import test from 'node:test';
import assert from 'node:assert/strict';
import { credential } from '../src/credential.ts';
import { JSON_MESSAGE_BYTES } from '../src/dpop.ts';

const url = 'https://proxy.example/use/project/dev/files';
const env = { COFFRE_CREDENTIALS: JSON.stringify({ files: url }), COFFRE_HANDLE: 'handle' };

test('a handle is sent only to a path within the credential', async () => {
  const sent: string[] = [];
  const files = credential('files', env, async (input) => {
    sent.push(input);
    return new Response();
  });
  for (const path of ['..', '/%2e%2e/other']) await assert.rejects(files.fetch(path), /leaves files's URL/);
  await files.fetch('/a/../b?q=1');
  assert.deepEqual(sent, [`${url}/b?q=1`]);
});

test('a gateway error retains its HTTP status for both JSON and raw signing requests', async () => {
  const files = credential('files', env, async () => new Response('Bad Gateway', { status: 502 }));
  await assert.rejects(files.sign('small'), /coffre signed nothing: 502/);
  await assert.rejects(files.sign(new Uint8Array(JSON_MESSAGE_BYTES + 1)), /coffre signed nothing: 502/);
});

test('a successful HTTP status preserves a JSON body error', async () => {
  const files = credential('files', env, async () => new Response('invalid JSON'));
  await assert.rejects(files.sign('small'), SyntaxError);
  await assert.rejects(files.sign(new Uint8Array(JSON_MESSAGE_BYTES + 1)), SyntaxError);
});

test('encrypt, decrypt, sign, verify, and jwks support purpose, version, details, and backwards-compatible signatures', async () => {
  const sent: { url: string; body?: Record<string, unknown> }[] = [];
  const cred = credential('auth', { COFFRE_CREDENTIALS: JSON.stringify({ auth: 'https://proxy.example/use/project/dev/auth' }), COFFRE_HANDLE: 'handle' }, async (input, init) => {
    const parsed = typeof init?.body === 'string' ? (JSON.parse(init.body) as Record<string, unknown>) : undefined;
    sent.push({ url: input, body: parsed });
    if (parsed?.encrypt) return Response.json({ iv: 'AAAAAAAAAAAAAAAA', ciphertext: 'Y2lwaGVy', tag: 'AAAAAAAAAAAAAAAAAAAAAA', version: 2, alg: 'a256gcm' });
    if (parsed?.decrypt) return Response.json({ plaintext: 'cGxhaW4', version: 1, stale: true });
    if (parsed?.sign) return Response.json({ signature: 'sig-1', version: 3, alg: 'EdDSA', kid: 'v3-0123456789abcdef' });
    if (parsed?.verify) return Response.json({ valid: true, version: 1, stale: true });
    if (parsed?.jwks) return Response.json({ keys: [{ kty: 'OKP', crv: 'Ed25519', x: 'abc', alg: 'EdDSA', kid: 'v3-0123456789abcdef', use: 'sig', version: 3, active: true }] });
    return Response.json({ signature: 'raw-sig', version: 1, alg: 'hs256' });
  });

  const sealed = await cred.encrypt('plain', { aad: 'a', purpose: 'tok' });
  assert.equal(sealed.version, 2);
  assert.equal(sealed.alg, 'a256gcm');
  assert.deepEqual(sent.at(-1)!.body, { encrypt: { credential: 'auth', plaintext: 'cGxhaW4', aad: 'YQ', purpose: 'tok' } });

  // decrypt automatically forwards sealed.version and supports details: true.
  const opened = await cred.decrypt(sealed, { aad: 'a', purpose: 'tok', details: true });
  assert.ok(opened !== null);
  assert.equal(Buffer.from(opened.plaintext).toString(), 'plain');
  assert.equal(opened.version, 1);
  assert.equal(opened.stale, true);
  assert.deepEqual(sent.at(-1)!.body, {
    decrypt: { credential: 'auth', iv: 'AAAAAAAAAAAAAAAA', ciphertext: 'Y2lwaGVy', tag: 'AAAAAAAAAAAAAAAAAAAAAA', aad: 'YQ', purpose: 'tok', version: 2 },
  });

  // Backwards-compatible decrypt with positional aad returns Uint8Array.
  const plain = await cred.decrypt({ iv: sealed.iv, ciphertext: sealed.ciphertext, tag: sealed.tag }, 'a');
  assert.equal(Buffer.from(plain!).toString(), 'plain');

  const sig = await cred.sign('msg', { purpose: 'p', details: true });
  assert.deepEqual(sig, { signature: 'sig-1', version: 3, alg: 'EdDSA', kid: 'v3-0123456789abcdef' });
  assert.equal(await cred.sign('msg'), 'sig-1');

  const rawSig = await cred.sign(new Uint8Array(JSON_MESSAGE_BYTES + 1), { purpose: 'raw-p', details: true });
  assert.deepEqual(rawSig, { signature: 'raw-sig', version: 1, alg: 'hs256' });
  assert.match(sent.at(-1)!.url, /\?sign=auth&purpose=raw-p$/);

  assert.deepEqual(await cred.verify('msg', 'sig-1', { purpose: 'p', version: 1, details: true }), { valid: true, version: 1, stale: true });
  assert.equal(await cred.verify('msg', 'sig-1'), true);

  const jwks = await cred.jwks();
  assert.equal(jwks.keys.length, 1);
  assert.equal(jwks.keys[0]!.kid, 'v3-0123456789abcdef');
});

test('sign format, rewrap, encryptBatch, decryptBatch, and rewrapBatch round-trip cleanly', async () => {
  const sent: { url: string; body?: Record<string, unknown> }[] = [];
  const cred = credential('box', { COFFRE_CREDENTIALS: JSON.stringify({ box: 'https://proxy.example/use/project/dev/box' }), COFFRE_HANDLE: 'handle' }, async (input, init) => {
    const parsed = typeof init?.body === 'string' ? (JSON.parse(init.body) as Record<string, unknown>) : undefined;
    sent.push({ url: input, body: parsed });
    if (parsed?.sign) return Response.json({ signature: 'p1363-sig', version: 1, alg: 'ES256', kid: 'v1-0123456789abcdef' });
    if (parsed?.rewrap && 'items' in (parsed.rewrap as object)) {
      return Response.json({
        items: [
          { iv: 'AAAAAAAAAAAAAAAA', ciphertext: 'Y2lwaGVyMg', tag: 'AAAAAAAAAAAAAAAAAAAAAA', version: 2, alg: 'a256gcm' },
          { ciphertext: null },
        ],
      });
    }
    if (parsed?.rewrap) {
      const req = parsed.rewrap as { version?: number };
      if (req.version === 99) return Response.json({ ciphertext: null });
      return Response.json({ iv: 'AAAAAAAAAAAAAAAA', ciphertext: 'Y2lwaGVyMg', tag: 'AAAAAAAAAAAAAAAAAAAAAA', version: 2, alg: 'a256gcm' });
    }
    if (parsed?.encrypt && 'items' in (parsed.encrypt as object)) {
      return Response.json({
        items: [
          { iv: 'AAAAAAAAAAAAAAAA', ciphertext: 'Y2lwaGVyMQ', tag: 'AAAAAAAAAAAAAAAAAAAAAA', version: 1, alg: 'a256gcm' },
          { iv: 'AAAAAAAAAAAAAAAA', ciphertext: 'Y2lwaGVyMg', tag: 'AAAAAAAAAAAAAAAAAAAAAA', version: 1, alg: 'a256gcm' },
        ],
      });
    }
    if (parsed?.decrypt && 'items' in (parsed.decrypt as object)) {
      return Response.json({
        items: [
          { plaintext: 'b25l', version: 1, stale: true },
          { plaintext: null },
        ],
      });
    }
    return Response.json({ error: 'unexpected' }, { status: 400 });
  });

  // sign with format: 'p1363'.
  const p1363 = await cred.sign('msg', { format: 'p1363', details: true });
  assert.deepEqual(p1363, { signature: 'p1363-sig', version: 1, alg: 'ES256', kid: 'v1-0123456789abcdef' });
  assert.deepEqual(sent.at(-1)!.body, { sign: { credential: 'box', message: 'bXNn', format: 'p1363' } });

  // encryptBatch.
  const enc = await cred.encryptBatch([{ plaintext: 'one', aad: 'a1' }, { plaintext: 'two', purpose: 'override' }], { purpose: 'shared' });
  assert.equal(enc.length, 2);
  assert.equal(enc[0]!.version, 1);
  assert.equal(enc[0]!.alg, 'a256gcm');
  assert.deepEqual(sent.at(-1)!.body, {
    encrypt: {
      credential: 'box',
      purpose: 'shared',
      items: [{ plaintext: 'b25l', aad: 'YTE' }, { plaintext: 'dHdv', purpose: 'override' }],
    },
  });

  // decryptBatch (plain and details: true).
  const decPlain = await cred.decryptBatch(enc, { purpose: 'shared' });
  assert.equal(Buffer.from(decPlain[0]!).toString(), 'one');
  assert.equal(decPlain[1], null);
  const decDetails = await cred.decryptBatch(enc, { purpose: 'shared', details: true });
  assert.deepEqual(decDetails[0], { plaintext: new Uint8Array(Buffer.from('one')), version: 1, stale: true });
  assert.equal(decDetails[1], null);

  // rewrap (success + null).
  const rew = await cred.rewrap(enc[0]!, { aad: 'a1', purpose: 'shared' });
  assert.ok(rew !== null);
  assert.equal(rew.version, 2);
  assert.equal(rew.alg, 'a256gcm');
  assert.deepEqual(sent.at(-1)!.body, {
    rewrap: {
      credential: 'box',
      iv: 'AAAAAAAAAAAAAAAA',
      ciphertext: 'Y2lwaGVyMQ',
      tag: 'AAAAAAAAAAAAAAAAAAAAAA',
      version: 1,
      aad: 'YTE',
      purpose: 'shared',
    },
  });
  assert.equal(await cred.rewrap(enc[0]!, { version: 99 }), null);

  // rewrapBatch (mixed success + null).
  const rewBatch = await cred.rewrapBatch(enc, { purpose: 'shared' });
  assert.equal(rewBatch[0]?.version, 2);
  assert.equal(rewBatch[1], null);
});

test('HMAC batch clients reject incomplete or malformed results', async () => {
  let reply: unknown;
  const mac = credential('mac', { COFFRE_CREDENTIALS: '{"mac":"https://proxy.example/use/p/dev/mac"}', COFFRE_HANDLE: 'handle' }, async () => Response.json(reply));
  for (reply of [{}, { items: [] }, { items: [null] }, { items: [{ signature: 'sig', alg: 'ES256', version: 1 }] }]) {
    await assert.rejects(mac.signBatch([{ message: 'a' }]), /coffre signed nothing/);
  }
  for (reply of [{ items: [] }, { items: [{ valid: true, version: 1 }] }]) {
    await assert.rejects(mac.verifyBatch([{ message: 'a', signature: 'sig' }]), /coffre verified nothing/);
  }
});

test('the HMAC batch SDK preserves unexpected item fields for server validation', async () => {
  const mac = credential('mac', { COFFRE_CREDENTIALS: '{"mac":"https://proxy.example/use/p/dev/mac"}', COFFRE_HANDLE: 'handle' }, async (_, init) => {
    const { sign } = JSON.parse(String(init?.body));
    assert.deepEqual(sign.items, [{ message: 'YQ', version: 1 }]);
    return Response.json({ message: 'unrecognized field "version"' }, { status: 400 });
  });
  const pinned = { message: 'a', version: 1 };
  await assert.rejects(mac.signBatch([pinned]), /unrecognized field/);
});

test('batch verification preserves version getters and rejects a version supplied in options', async () => {
  class Pinned {
    message = 'a';
    signature = 's';
    get version() { return 1; }
    get purpose() { return 'p'; }
  }
  const mac = credential('mac', { COFFRE_CREDENTIALS: '{"mac":"https://proxy.example/use/p/dev/mac"}', COFFRE_HANDLE: 'handle' }, async (_, init) => {
    const { verify } = JSON.parse(String(init?.body));
    assert.deepEqual(verify.items, [{ message: 'YQ', signature: 's', purpose: 'p', version: 1 }]);
    return Response.json({ items: [{ valid: true, stale: true, version: 1 }] });
  });
  assert.deepEqual(await mac.verifyBatch([new Pinned()]), [{ valid: true, stale: true, version: 1 }]);
  const options = { purpose: 'p', version: 1 };
  await assert.rejects(mac.verifyBatch([new Pinned()], options), /options accept only purpose/);
  await assert.rejects(mac.signBatch([{ message: 'a' }], options), /options accept only purpose/);
});
