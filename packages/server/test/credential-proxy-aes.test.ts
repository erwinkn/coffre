// AES-256-GCM through the handle: a cipher's key stays in coffre, and the
// app asks it to encrypt or decrypt, `credential(name).encrypt(plaintext, aad)`. Here both directions against Node's
// createCipheriv, Equisafe's three stored formats, each built as its backend builds it, one answer for every failed
// decrypt, the key's length checked after decoding, and no plaintext, AAD or key in the log, an error or the console.
//
// 0.14.7's assertions, on 0.16: each encrypt or decrypt is one `use` of the vault,
// naming the cipher as its upstream, and the proxy keeps no key; the vault logs a credential's use of a key once a
// minute, `secret.read` with `detail.credential` the cipher's name.
import assert from 'node:assert/strict';
import { createCipheriv, createDecipheriv, createHash, hkdfSync, randomBytes } from 'node:crypto';
import { after, beforeEach, test, type TestContext } from 'node:test';

import { credential as proxied } from '@coffre/client/credential';
import { generateToken } from '@coffre/core/identity';
import type { UseInput } from '@coffre/core/vault';
import { rowsOf } from '@coffre/db/dialect';
import { credential, emptyDatabase, environment, grant, instance, principal, project, rewrite, role, rows, secret, value, write } from '@coffre/vault/testing';
import { sql } from 'drizzle-orm';

import { aesGcm, credentialProxy, hmac, privateKey, type CredentialProxyOptions, type Encoding } from '../src/plugins/credential-proxy.ts';
import { deriveHkdfKey } from '../src/plugins/hkdf.ts';
import { testProxy } from './proxy-source.ts';
import { openApp, PUBLIC_URL } from './app-fixture.ts';

const ADA = 'user:ada';

// Equisafe's two root keys, and the AES keys its backend derives from them, each stored in coffre as its 32 bytes in hex.
const ROOT_ENCRYPTION_KEY = 'equisafe-root-encryption-key-7c1f0e9a';
const POLICY_SEAL_KEY = '3f9a0c2e7b14d85a6c0e9f3b2a71d4c8e5f60a1b9c2d3e4f5a6b7c8d9e0f1a2b';
const hkdf = (key: string | Buffer, info: string) => Buffer.from(hkdfSync('sha256', key, Buffer.alloc(0), info, 32));
const KEYS = {
  // payer-session.crypto.ts: HKDF-SHA256 of the root key's UTF-8, an empty salt.
  PAYER_SESSION_KEY: hkdf(ROOT_ENCRYPTION_KEY.trim(), 'equisafe/gas-station/payer-session'),
  // billing-token.crypto.ts: the root key's SHA-256.
  BILLING_TOKEN_KEY: createHash('sha256').update(ROOT_ENCRYPTION_KEY.trim()).digest(),
  // signature-cipher.util.ts: HKDF-SHA256 of the seal key's bytes, read as hex.
  POLICY_SIGNATURE_KEY: hkdf(Buffer.from(POLICY_SEAL_KEY, 'hex'), 'equisafe/policy-engine/approval-decision-signature'),
  SMALL_KEY: Buffer.alloc(32, 0xa5),
  WIDE_KEY: Buffer.alloc(32, 0x3c),
};
const options: CredentialProxyOptions = {
  credentials: {},
  ciphers: {
    'payer-session': aesGcm('PAYER_SESSION_KEY', { keyEncoding: 'hex' }),
    'billing-tokens': aesGcm('BILLING_TOKEN_KEY', { keyEncoding: 'hex' }),
    'policy-signatures': aesGcm('POLICY_SIGNATURE_KEY', { keyEncoding: 'hex' }),
    small: aesGcm('SMALL_KEY', { keyEncoding: 'base64url', maxBytes: 32 }),
    wide: aesGcm('WIDE_KEY', { keyEncoding: 'base64' }),
    'derived-a': aesGcm('BILLING_TOKEN_KEY', { keyEncoding: 'hex', hkdf: true }),
    'derived-b': aesGcm('BILLING_TOKEN_KEY', { keyEncoding: 'hex', hkdf: true }),
  },
  signers: { 'iframe-token': hmac('IFRAME_TOKEN_SECRET', { encoding: 'base64url' }) },
  verifiers: { yousign: hmac('YOUSIGN_WEBHOOK_SECRET', { encoding: 'hex' }) },
};

const app = await openApp({ plugins: [testProxy(options)] });
const { world } = app;
after(() => app.close());

const market = project('market');
const dev = environment(market, 'dev');
const staging = environment(market, 'staging');
const bad = environment(market, 'bad');

// Keys of 31 and 33 bytes, one outside its alphabet, and one a passphrase: none is AES-256's.
const BAD = {
  PAYER_SESSION_KEY: KEYS.PAYER_SESSION_KEY.subarray(0, 31).toString('hex'),
  BILLING_TOKEN_KEY: Buffer.concat([KEYS.BILLING_TOKEN_KEY, Buffer.from([7])]).toString('hex'),
  POLICY_SIGNATURE_KEY: `${KEYS.POLICY_SIGNATURE_KEY.toString('hex').slice(0, 62)}zz`,
  SMALL_KEY: ROOT_ENCRYPTION_KEY,
};

/** market/bad's SMALL_KEY, which a test writes again. */
let badSmall: { id: string };

/** What the console says while a test runs, every line of it. */
const said: string[] = [];

beforeEach(async () => {
  await emptyDatabase(world.owner);
  for (const kept of [world.memory.reads, world.memory.callers, world.memory.logged, world.memory.touched, world.refused]) kept.clear();
  said.length = 0;
  answered.length = 0;
  const badRows = Object.entries(BAD).map(([key, text]) => value(world, secret(bad, key), text));
  badSmall = badRows.find((row) => row.key === 'SMALL_KEY')!;
  await write(
    world,
    ...rows('policy', instance()),
    ...rows('roles', role(true, 'owner', ['secret.read']), role(true, 'member', []), role(false, 'developer', ['secret.read', 'secret.use', 'secret.write']), role(false, 'viewer', ['secret.read', 'secret.use'])),
    ...rows('projects', market),
    ...rows('environments', dev, staging, bad),
    ...rows('principals', principal(ADA)),
    ...rows('grants', grant(ADA, 'developer', { project: market })),
    ...rows(
      'secrets',
      value(world, secret(dev, 'PAYER_SESSION_KEY'), KEYS.PAYER_SESSION_KEY.toString('hex')),
      value(world, secret(dev, 'BILLING_TOKEN_KEY'), KEYS.BILLING_TOKEN_KEY.toString('hex')),
      value(world, secret(dev, 'POLICY_SIGNATURE_KEY'), KEYS.POLICY_SIGNATURE_KEY.toString('hex'), { sensitive: true }),
      value(world, secret(dev, 'SMALL_KEY'), KEYS.SMALL_KEY.toString('base64url')),
      value(world, secret(dev, 'WIDE_KEY'), KEYS.WIDE_KEY.toString('base64')),
      value(world, secret(dev, 'IFRAME_TOKEN_SECRET'), 'iframe_secret_0123456789'),
      value(world, secret(dev, 'YOUSIGN_WEBHOOK_SECRET'), 'ys_whsec_0123456789'),
      // Identical raw key bytes in another environment to prove HKDF domain separation across environments.
      value(world, secret(staging, 'BILLING_TOKEN_KEY'), KEYS.BILLING_TOKEN_KEY.toString('hex')),
      ...badRows,
    ),
  );
  await world.owner.execute(sql`DELETE FROM log_pending`);
  await app.request('/livez');
  await app.request('/api/me', { headers: { authorization: 'Bearer nobody' } });
  app.calls.length = 0;
  app.inputs.length = 0;
});

/** What `coffre run` gives the app for `path`: a handle of Ada's made for it, and its plan's environment, with the handle. */
async function run(place = dev): Promise<Record<string, string>> {
  const handle = generateToken('handle');
  await write(world, ...rows('credentials', credential(handle, ADA, {
    kind: 'handle',
    scope: JSON.stringify([{ projectId: market.id, environmentId: place.id, role: 'viewer' }]),
    places: JSON.stringify([{ environmentId: place.id, personal: false }]),
    expiresAt: new Date(Date.now() + 3_600_000),
  })));
  const answer = await app.request(`/use/market/${place.slug}`, { headers: { authorization: `Bearer ${handle}` } });
  assert.equal(answer.status, 200, await answer.clone().text());
  const plan = (await answer.json()) as { env: Record<string, string>; credentials: Record<string, string> };
  return { ...plan.env, COFFRE_CREDENTIALS: JSON.stringify(plan.credentials), COFFRE_HANDLE: handle };
}

/** Every answer coffre gave, as status, headers and body. */
const answered: string[] = [];

const used = (env: Record<string, string>, name: string) =>
  proxied(name, env, async (input, init) => {
    const answer = await app.request(input.replace(PUBLIC_URL, ''), init);
    const text = await answer.text();
    answered.push(`${answer.status} ${JSON.stringify([...answer.headers])} ${text}`);
    return new Response(text, { status: answer.status, headers: answer.headers });
  });

/** The JSON endpoint as anyone holding the handle asks it: status and body as text. */
async function ask(env: Record<string, string>, body: unknown, path = '/use/market/dev'): Promise<[number, string]> {
  const answer = await app.request(path, { method: 'POST', headers: { authorization: `Bearer ${env.COFFRE_HANDLE}`, 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const text = await answer.text();
  answered.push(`${answer.status} ${JSON.stringify([...answer.headers])} ${text}`);
  return [answer.status, text];
}

/** The vault's log entries not yet signed in, each its body parsed. */
const pending = async () => (await rowsOf<{ body: string }>(world.owner, sql`SELECT body FROM log_pending ORDER BY id`)).map(({ body }) => JSON.parse(body) as { action: string; credential: string; detail: { purpose?: string; credential?: string; keys?: { key: string }[] } });

const b64u = (bytes: Uint8Array | string) => Buffer.from(bytes).toString('base64url');

function nodeEncrypt(key: Buffer, plaintext: Buffer | string, aad?: string) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
  if (aad !== undefined) cipher.setAAD(Buffer.from(aad));
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { iv, ciphertext, tag: cipher.getAuthTag() };
}

function nodeDecrypt(key: Buffer, sealed: { iv: Uint8Array; ciphertext: Uint8Array; tag: Uint8Array }, aad?: string): Buffer {
  const decipher = createDecipheriv('aes-256-gcm', key, sealed.iv, { authTagLength: 16 });
  if (aad !== undefined) decipher.setAAD(Buffer.from(aad));
  decipher.setAuthTag(sealed.tag);
  return Buffer.concat([decipher.update(sealed.ciphertext), decipher.final()]);
}

test("coffre encrypts as Node's createCipheriv('aes-256-gcm') does, and decrypts what it makes, with and without AAD; each IV is coffre's own", async () => {
  const env = await run();
  // The app holds the handle where each key was, and finds each cipher by name.
  for (const key of Object.keys(KEYS)) assert.equal(env[key], env.COFFRE_HANDLE, key);
  assert.deepEqual(Object.keys(JSON.parse(env.COFFRE_CREDENTIALS!) as object).sort(), ['billing-tokens', 'derived-a', 'derived-b', 'iframe-token', 'payer-session', 'policy-signatures', 'small', 'wide', 'yousign']);
  const payer = used(env, 'payer-session');
  const binary = Buffer.from(Array.from({ length: 3000 }, (_, at) => (at * 37) % 256));
  for (const [plaintext, aad] of [['a pimlico refresh token', 'workspace-1'], ['no aad', undefined], ['', 'empty plaintext'], [binary, 'bytes']] as const) {
    const sealed = await payer.encrypt(plaintext, aad);
    assert.deepEqual([sealed.iv.length, sealed.tag.length, sealed.ciphertext.length], [12, 16, Buffer.from(plaintext).length]);
    assert.deepEqual(nodeDecrypt(KEYS.PAYER_SESSION_KEY, sealed, aad), Buffer.from(plaintext), 'Node decrypts what coffre encrypted');
    assert.deepEqual(Buffer.from((await payer.decrypt(sealed, aad))!), Buffer.from(plaintext));
    const made = nodeEncrypt(KEYS.PAYER_SESSION_KEY, Buffer.from(plaintext), aad);
    assert.deepEqual(Buffer.from((await payer.decrypt(made, aad))!), Buffer.from(plaintext), 'coffre decrypts what Node encrypted');
    // AAD given as bytes is the same AAD.
    if (aad !== undefined) assert.deepEqual(Buffer.from((await payer.decrypt(made, Buffer.from(aad)))!), Buffer.from(plaintext));
  }
  // Two encrypts of one plaintext: two IVs, so two ciphertexts.
  const [one, two] = [await payer.encrypt('same', 'aad'), await payer.encrypt('same', 'aad')];
  assert.notDeepEqual(one.iv, two.iv);
  assert.notDeepEqual(one.ciphertext, two.ciphertext);
  // No caller gives the IV: one sent is refused, never used, and the vault is not asked.
  const before = app.calls.length;
  const [status, text] = await ask(env, { encrypt: { credential: 'payer-session', plaintext: b64u('x'), iv: b64u(Buffer.alloc(12)) } });
  assert.equal(status, 400, text);
  assert.match(text, /draws its own IV/);
  assert.deepEqual(app.calls.slice(before), []);
});

test("Equisafe's three stored formats decrypt through coffre once each derived key is stored as hex, and coffre's encrypts are theirs again", async () => {
  const env = await run();
  // payer-session.crypto.ts: `ps1:` then base64url of IV, ciphertext and tag; the AAD its row's.
  const aad = 'workspace-42:pimlico';
  const ps = nodeEncrypt(KEYS.PAYER_SESSION_KEY, 'refresh-token-abc', aad);
  const stored = `ps1:${Buffer.concat([ps.iv, ps.ciphertext, ps.tag]).toString('base64url')}`;
  const bytes = Buffer.from(stored.slice(4), 'base64url');
  const parts = { iv: bytes.subarray(0, 12), ciphertext: bytes.subarray(12, -16), tag: bytes.subarray(-16) };
  assert.equal(Buffer.from((await used(env, 'payer-session').decrypt(parts, aad))!).toString('utf8'), 'refresh-token-abc');
  // billing-token.crypto.ts: `btv1:iv:tag:ciphertext`, each base64; no AAD.
  const bt = nodeEncrypt(KEYS.BILLING_TOKEN_KEY, 'pennylane-api-token');
  const billing = ['btv1', bt.iv.toString('base64'), bt.tag.toString('base64'), bt.ciphertext.toString('base64')].join(':');
  const [, iv, tag, data] = billing.split(':');
  assert.equal(Buffer.from((await used(env, 'billing-tokens').decrypt({ iv: Buffer.from(iv!, 'base64'), ciphertext: Buffer.from(data!, 'base64'), tag: Buffer.from(tag!, 'base64') }))!).toString('utf8'), 'pennylane-api-token');
  // signature-cipher.util.ts: `v1:` then base64url of IV, ciphertext and tag; the AAD the decision's.
  const decision = 'approval-decision:7f3e';
  const sig = nodeEncrypt(KEYS.POLICY_SIGNATURE_KEY, '0xdeadbeef-signature', decision);
  const sealed = Buffer.from(`v1:${Buffer.concat([sig.iv, sig.ciphertext, sig.tag]).toString('base64url')}`.slice(3), 'base64url');
  assert.equal(Buffer.from((await used(env, 'policy-signatures').decrypt({ iv: sealed.subarray(0, 12), ciphertext: sealed.subarray(12, -16), tag: sealed.subarray(-16) }, decision))!).toString('utf8'), '0xdeadbeef-signature');
  // And the other way: coffre encrypts, the backend's own decipher reads the format it builds.
  const mine = await used(env, 'billing-tokens').encrypt('new-token');
  assert.equal(nodeDecrypt(KEYS.BILLING_TOKEN_KEY, mine).toString('utf8'), 'new-token');
  // One cipher's ciphertext under another's key decrypts to nothing.
  assert.equal(await used(env, 'billing-tokens').decrypt(ps, aad), null);
});

test('a flipped bit in the tag, the IV, the AAD or the ciphertext, or another key, answers exactly { plaintext: null }, the same bytes for each', async () => {
  const env = await run();
  const aad = Buffer.from('row-1');
  const good = nodeEncrypt(KEYS.PAYER_SESSION_KEY, 'secret plaintext', 'row-1');
  const flip = (bytes: Buffer, at = 0) => Buffer.from(bytes.map((byte, i) => (i === at ? byte ^ 1 : byte)));
  const asked = (part: { iv?: Buffer; ciphertext?: Buffer; tag?: Buffer; aad?: Buffer }, name = 'payer-session') =>
    ask(env, { decrypt: { credential: name, iv: b64u(part.iv ?? good.iv), ciphertext: b64u(part.ciphertext ?? good.ciphertext), tag: b64u(part.tag ?? good.tag), aad: b64u(part.aad ?? aad) } });
  assert.deepEqual(await asked({}), [200, JSON.stringify({ plaintext: b64u('secret plaintext'), version: 1, stale: false })]);
  const answers = [
    await asked({ tag: flip(good.tag) }), await asked({ tag: flip(good.tag, 15) }),
    await asked({ iv: flip(good.iv) }), await asked({ iv: flip(good.iv, 11) }),
    await asked({ aad: flip(aad) }), await asked({ aad: Buffer.alloc(0) }),
    await asked({ ciphertext: flip(good.ciphertext) }), await asked({ ciphertext: flip(good.ciphertext, good.ciphertext.length - 1) }),
    await asked({}, 'billing-tokens'), await asked({}, 'policy-signatures'),
  ];
  for (const one of answers) assert.deepEqual(one, [200, '{"plaintext":null}']);
  // And with the success's headers: only whether the body holds a plaintext tells them apart. (Each response's CSP
  // carries a nonce of its own, drawn at random, which tells nothing.)
  const headers = answered.slice(-11).map((line) => line.slice(4, line.indexOf(']] ') + 2).replace(/'nonce-[^']*'/, "'nonce'"));
  for (const one of headers) assert.equal(one, headers[0]);
  // Malformed asks are 400s, not decrypts: not base64url, an IV that is not 12 bytes, a tag that is not 16. None asks the vault.
  const before = app.calls.length;
  for (const decrypt of [
    { iv: '!!', ciphertext: b64u(good.ciphertext), tag: b64u(good.tag) },
    { iv: b64u(good.iv.subarray(1)), ciphertext: b64u(good.ciphertext), tag: b64u(good.tag) },
    { iv: b64u(Buffer.concat([good.iv, Buffer.alloc(1)])), ciphertext: b64u(good.ciphertext), tag: b64u(good.tag) },
    { iv: b64u(good.iv), ciphertext: b64u(good.ciphertext), tag: b64u(good.tag.subarray(1)) },
    { iv: b64u(good.iv), ciphertext: b64u(good.ciphertext) },
    { iv: b64u(good.iv), ciphertext: 'a', tag: b64u(good.tag) },
    { iv: b64u(good.iv), ciphertext: b64u(good.ciphertext), tag: b64u(good.tag), aad: 12 },
  ]) {
    assert.equal((await ask(env, { decrypt: { credential: 'payer-session', ...decrypt } }))[0], 400, JSON.stringify(decrypt));
  }
  assert.equal((await ask(env, { encrypt: { credential: 'payer-session', plaintext: 'not base64url!' } }))[0], 400);
  assert.deepEqual(app.calls.slice(before), []);
});

test("a cipher takes its maxBytes, the plaintext with its AAD, and no more: 413; JSON's 1 MiB is its ceiling", async () => {
  const env = await run();
  const small = used(env, 'small');
  assert.equal((await small.encrypt(Buffer.alloc(32))).ciphertext.length, 32);
  assert.equal((await small.encrypt(Buffer.alloc(20), Buffer.alloc(12))).ciphertext.length, 20);
  const before = app.calls.length;
  for (const [plaintext, aad] of [[33, 0], [20, 13]] as const) {
    const [status, text] = await ask(env, { encrypt: { credential: 'small', plaintext: b64u(Buffer.alloc(plaintext)), aad: b64u(Buffer.alloc(aad)) } });
    assert.equal(status, 413, text);
    assert.match(text, /small encrypts 32 bytes at most, with its AAD/);
  }
  const [status] = await ask(env, { decrypt: { credential: 'small', iv: b64u(Buffer.alloc(12)), ciphertext: b64u(Buffer.alloc(33)), tag: b64u(Buffer.alloc(16)) } });
  assert.equal(status, 413);
  assert.deepEqual(app.calls.slice(before), [], 'refused before the vault is asked');
  // 64 KiB unless set.
  assert.equal((await used(env, 'payer-session').encrypt(Buffer.alloc(64 * 1024))).ciphertext.length, 64 * 1024);
  assert.equal((await ask(env, { encrypt: { credential: 'payer-session', plaintext: b64u(Buffer.alloc(64 * 1024 + 1)) } }))[0], 413);
});

test('a key of 31 or 33 bytes, outside its encoding, or a passphrase is a 409 that names the key and never its value', async () => {
  const env = await run(bad);
  for (const [name, key] of [['payer-session', 'PAYER_SESSION_KEY'], ['billing-tokens', 'BILLING_TOKEN_KEY'], ['policy-signatures', 'POLICY_SIGNATURE_KEY'], ['small', 'SMALL_KEY']] as const) {
    for (const body of [{ encrypt: { credential: name, plaintext: b64u('x') } }, { decrypt: { credential: name, iv: b64u(Buffer.alloc(12)), ciphertext: '', tag: b64u(Buffer.alloc(16)) } }]) {
      const [status, text] = await ask(env, body, '/use/market/bad');
      assert.equal(status, 409, text);
      assert.match(text, new RegExp(`market/bad's ${key} is no AES-256 key, which ${name} reads as exactly 32 bytes`));
      assert.ok(!text.includes(BAD[key]) && !text.includes(BAD[key].slice(4, 20)), `${key}'s value in ${text}`);
    }
  }
  // A key the environment lacks is no key of the wrong length: the use says what is missing.
  const [missing, lacks] = await ask(env, { encrypt: { credential: 'wide', plaintext: b64u('x') } }, '/use/market/bad');
  assert.equal(missing, 409, lacks);
  assert.match(lacks, /market\/bad holds no WIDE_KEY, which wide needs/);
  // Base64 and base64url keys that decode cleanly to 31 and 33 bytes: their 409 comes from the length alone.
  let wide: ReturnType<typeof value> | null = null;
  for (const length of [31, 33]) {
    const bytes = Buffer.alloc(length, 0x5a);
    const values = { SMALL_KEY: bytes.toString('base64url'), WIDE_KEY: bytes.toString('base64') };
    await rewrite(world, badSmall, values.SMALL_KEY);
    if (wide === null) {
      wide = value(world, secret(bad, 'WIDE_KEY'), values.WIDE_KEY);
      await write(world, ...rows('secrets', wide));
    } else await rewrite(world, wide, values.WIDE_KEY);
    const fresh = await run(bad);
    for (const [name, key] of [['small', 'SMALL_KEY'], ['wide', 'WIDE_KEY']] as const) {
      const [status, text] = await ask(fresh, { encrypt: { credential: name, plaintext: b64u('x') } }, '/use/market/bad');
      assert.equal(status, 409, text);
      assert.match(text, new RegExp(`market/bad's ${key} is no AES-256 key, which ${name} reads as exactly 32 bytes`));
      assert.ok(!text.includes(values[key].slice(4, 20)), `${key}'s value in ${text}`);
    }
  }
});

test('a cipher is no signer, verifier or credential, and none of those is a cipher: a 404 that says which map holds the name', async () => {
  const env = await run();
  const msg = b64u('m');
  const before = app.calls.length;
  const expect = async (body: unknown, pattern: RegExp) => {
    const [status, text] = await ask(env, body);
    assert.equal(status, 404, text);
    assert.match(text, pattern);
  };
  await expect({ sign: { credential: 'payer-session', message: msg } }, /payer-session is a cipher, which encrypts and decrypts/);
  await expect({ verify: { credential: 'payer-session', message: msg, signature: 'x' } }, /payer-session is a cipher, which encrypts and decrypts/);
  await expect({ encrypt: { credential: 'iframe-token', plaintext: msg } }, /encrypt names a cipher.*iframe-token is a signer/);
  await expect({ decrypt: { credential: 'yousign', iv: '', ciphertext: '', tag: '' } }, /decrypt names a cipher.*yousign is a verifier/);
  await expect({ encrypt: { credential: 'nope', plaintext: msg } }, /encrypt names a cipher of this instance's/);
  await assert.rejects(used(env, 'iframe-token').encrypt('x'), /encrypt names a cipher/);
  // A cipher's URL, as a credential's would be, reaches nothing; nor does a raw sign name it.
  const path = await app.request('/use/market/dev/payer-session/x', { headers: { 'x-coffre-handle': env.COFFRE_HANDLE! } });
  assert.equal(path.status, 404);
  assert.match(await path.text(), /payer-session is a cipher, which reaches no upstream/);
  const raw = await app.request('/use/market/dev?sign=payer-session', { method: 'POST', headers: { authorization: `Bearer ${env.COFFRE_HANDLE}`, 'content-type': 'application/octet-stream', 'content-length': '1' }, body: 'x' });
  assert.equal(raw.status, 404);
  assert.match(await raw.text(), /payer-session is a cipher/);
  assert.deepEqual(app.calls.slice(before), [], 'no name of the wrong kind asks the vault');
});

test("each encrypt and decrypt is one use, the cipher named, and logged by the vault once a minute per handle and key; no plaintext, AAD, IV or key in the log, an error or the console", async () => {
  const lines = ['log', 'info', 'warn', 'error', 'debug'] as const;
  const original = Object.fromEntries(lines.map((line) => [line, console[line]]));
  for (const line of lines) console[line] = (...args: unknown[]) => void said.push(args.map((arg) => (arg instanceof Error ? `${arg.message} ${arg.stack}` : typeof arg === 'string' ? arg : JSON.stringify(arg))).join(' '));
  answered.length = 0;
  const PLAINTEXT = 'card-4242-4242-4242-4242';
  const AAD = 'workspace-aad-91c2';
  const ivs: string[] = [];
  try {
    const env = await run();
    const payer = used(env, 'payer-session');
    const before = app.calls.length;
    for (let i = 0; i < 4; i++) {
      const sealed = await payer.encrypt(PLAINTEXT, AAD);
      ivs.push(b64u(sealed.iv), Buffer.from(sealed.iv).toString('hex'));
      assert.equal(Buffer.from((await payer.decrypt(sealed, AAD))!).toString(), PLAINTEXT);
      assert.equal(await payer.decrypt({ ...sealed, tag: new Uint8Array(16) }, AAD), null);
    }
    // Nothing is kept: every request asks the vault again, each time naming the cipher.
    assert.deepEqual(app.calls.slice(before), Array.from({ length: 12 }, () => 'use'));
    const inputs = app.inputs.slice(before) as { keys: string[]; purpose: string; upstream: UseInput['upstream'] }[];
    for (const input of inputs) assert.deepEqual([input.keys, input.purpose, input.upstream], [['PAYER_SESSION_KEY'], 'use', { credential: 'payer-session' }]);
    // Twelve uses, one entry: the vault's once a minute.
    const entries = (await pending()).filter((entry) => entry.action === 'secret.read' && entry.detail.purpose === 'use');
    assert.deepEqual(entries.map((entry) => [entry.detail.credential, entry.detail.keys!.map((key) => key.key)]), [['payer-session', ['PAYER_SESSION_KEY']]]);
    // Errors of every kind, each carrying the plaintext and AAD: none says them back.
    const broken = await run(bad);
    for (const name of ['payer-session', 'small', 'iframe-token', 'yousign', 'nope']) {
      for (const [handle, path] of [[env, '/use/market/dev'], [broken, '/use/market/bad']] as const) {
        await ask(handle, { encrypt: { credential: name, plaintext: b64u(PLAINTEXT.repeat(3)), aad: b64u(AAD) } }, path);
        await ask(handle, { encrypt: { credential: name, plaintext: b64u(PLAINTEXT), aad: b64u(AAD), iv: b64u(Buffer.alloc(12)) } }, path);
        await ask(handle, { decrypt: { credential: name, iv: b64u('short'), ciphertext: b64u(PLAINTEXT), tag: b64u(AAD), aad: b64u(AAD) } }, path);
        await ask(handle, { sign: { credential: name, message: b64u(PLAINTEXT) } }, path);
      }
    }
  } finally {
    for (const line of lines) console[line] = original[line]!;
  }
  const log = [
    ...(await rowsOf<{ body: string }>(world.owner, sql`SELECT body FROM log_pending ORDER BY id`)).map((row) => row.body),
    ...(await rowsOf<{ body: string }>(world.owner, sql`SELECT body FROM log ORDER BY seq`)).map((row) => row.body),
  ];
  assert.ok(log.length > 0, 'the log holds the uses');
  // What coffre said that is no decrypt's own answer: its errors and refusals, the log, the console.
  const errors = answered.filter((one) => !one.startsWith('200 '));
  assert.ok(errors.length > 30, `${errors.length} errors`);
  const everything = [...errors, ...log, ...said].join('\n');
  for (const [what, form] of [
    ['plaintext', PLAINTEXT], ['plaintext', b64u(PLAINTEXT)], ['plaintext', Buffer.from(PLAINTEXT).toString('base64')], ['aad', AAD], ['aad', b64u(AAD)],
    ...Object.entries(KEYS).flatMap(([key, bytes]) => [[key, bytes.toString('hex')], [key, bytes.toString('base64')], [key, bytes.toString('base64url')], [key, bytes.toString('hex').slice(8, 40)]]),
    ...Object.entries(BAD).map(([key, value]) => [key, value]),
  ]) {
    assert.ok(!everything.includes(form!), `${what} leaked as ${form}`);
  }
  for (const iv of ivs) assert.ok(!log.join('\n').includes(iv), 'an IV in the log');
});

test('the configuration refuses what is no AES-256-GCM with a key of known encoding', () => {
  const refused = (more: Partial<CredentialProxyOptions>, pattern: RegExp) => assert.throws(() => credentialProxy({ credentials: {}, ...more }), pattern);
  refused({ ciphers: { x: { kind: 'aes-gcm', key: 'KEY' } as never } }, /cipher\.keyEncoding.*hex.*base64url/);
  refused({ ciphers: { x: aesGcm('KEY', { keyEncoding: 'utf8' as Encoding }) } }, /cipher\.keyEncoding.*hex.*base64url/);
  for (const option of ['derive', 'iv', 'tagLength', 'mode']) refused({ ciphers: { x: { ...aesGcm('KEY', { keyEncoding: 'hex' }), [option]: 1 } as never } }, new RegExp(`cipher: .*Unrecognized key.*${option}`));
  refused({ ciphers: { x: hmac('KEY', { encoding: 'hex' }) as never } }, /cipher\.kind.*aes-gcm/);
  refused({ signers: { x: aesGcm('KEY', { keyEncoding: 'hex' }) as never } }, /signer\.kind/);
  refused({ ciphers: { x: aesGcm('not a key', { keyEncoding: 'hex' }) } }, /names the key that holds its key, BILLING_TOKEN_KEY/);
  refused({ ciphers: { X: aesGcm('KEY', { keyEncoding: 'hex' }) } }, /a cipher's name is lowercase/);
  refused({ signers: { x: privateKey('KEY') }, ciphers: { x: aesGcm('KEY', { keyEncoding: 'hex' }) } }, /x names a signer and a cipher/);
  refused({ verifiers: { x: hmac('KEY', { encoding: 'hex' }) }, ciphers: { x: aesGcm('KEY', { keyEncoding: 'hex' }) } }, /x names a verifier and a cipher/);
  refused({ credentials: { x: { upstream: 'https://api.example', inject: { kind: 'header', name: 'x-key', template: '{KEY}' } } }, ciphers: { x: aesGcm('KEY', { keyEncoding: 'hex' }) } }, /x names a credential and a cipher/);
  refused({ ciphers: { x: aesGcm('KEY', { keyEncoding: 'hex', limit: { perMinute: 0 } }) } }, /limit is \{ perMinute\?, perDay\? \}/);
  for (const maxBytes of [0, 1.5, 1024 * 1024 + 1]) refused({ ciphers: { x: aesGcm('KEY', { keyEncoding: 'hex', maxBytes }) } }, /maxBytes is a whole number of bytes, 1 MiB at most/);
  assert.doesNotThrow(() => credentialProxy({ credentials: {}, ciphers: { x: aesGcm('KEY', { keyEncoding: 'base64', maxBytes: 1024 * 1024, hkdf: true }) } }));
});

test('aesGcm with hkdf: true derives domain-separated subkeys by project, environment, credential name, and purpose; non-hkdf rejects purpose', async () => {
  const devEnv = await run(dev);
  const stagingEnv = await run(staging);
  const derivedA = used(devEnv, 'derived-a');
  const derivedB = used(devEnv, 'derived-b');
  const derivedStaging = used(stagingEnv, 'derived-a');

  const sealed = await derivedA.encrypt('payer-secret', { aad: 'row-1', purpose: 'payer-session' });
  assert.equal(sealed.version, 1);
  assert.equal(sealed.alg, 'a256gcm');

  // Verify the derived key matches the exact HKDF-SHA256 formula.
  const expectedSalt = createHash('sha256').update('coffre:hkdf:v1\0market\0dev\0derived-a').digest();
  const expectedKey = Buffer.from(hkdfSync('sha256', KEYS.BILLING_TOKEN_KEY, expectedSalt, 'payer-session', 32));
  assert.equal(nodeDecrypt(expectedKey, sealed, 'row-1').toString('utf8'), 'payer-secret');

  // Same cipher + same purpose decrypts cleanly.
  const opened = await derivedA.decrypt(sealed, { aad: 'row-1', purpose: 'payer-session', details: true });
  assert.ok(opened !== null);
  assert.equal(Buffer.from(opened.plaintext).toString('utf8'), 'payer-secret');
  assert.equal(opened.version, 1);
  assert.equal(opened.stale, false);

  // Different purpose, different credential name, or different environment (same raw key bytes!) cannot decrypt.
  assert.equal(await derivedA.decrypt(sealed, { aad: 'row-1', purpose: 'other-purpose' }), null);
  assert.equal(await derivedB.decrypt(sealed, { aad: 'row-1', purpose: 'payer-session' }), null);
  assert.equal(await derivedStaging.decrypt(sealed, { aad: 'row-1', purpose: 'payer-session' }), null);

  // Validation: missing, empty, overlong, control-char, or non-ASCII purpose -> 400 before vault is asked.
  const before = app.calls.length;
  for (const badPurpose of [undefined, '', 'a'.repeat(129), 'has\0nul', 'has\nnewline', 'has\ttab', 'del\x7f', 'non-ascii-é', 42]) {
    const enc = await ask(devEnv, { encrypt: { credential: 'derived-a', plaintext: b64u('x'), ...(badPurpose === undefined ? {} : { purpose: badPurpose }) } });
    assert.equal(enc[0], 400, `encrypt bad purpose ${JSON.stringify(badPurpose)}: ${enc[1]}`);
    const dec = await ask(devEnv, { decrypt: { credential: 'derived-a', iv: b64u(sealed.iv), ciphertext: b64u(sealed.ciphertext), tag: b64u(sealed.tag), ...(badPurpose === undefined ? {} : { purpose: badPurpose }) } });
    assert.equal(dec[0], 400, `decrypt bad purpose ${JSON.stringify(badPurpose)}: ${dec[1]}`);
  }
  // Passing purpose to a non-hkdf cipher fails closed with 400.
  assert.equal((await ask(devEnv, { encrypt: { credential: 'billing-tokens', plaintext: b64u('x'), purpose: 'p' } }))[0], 400);
  assert.equal((await ask(devEnv, { decrypt: { credential: 'billing-tokens', iv: b64u(sealed.iv), ciphertext: b64u(sealed.ciphertext), tag: b64u(sealed.tag), purpose: 'p' } }))[0], 400);
  assert.deepEqual(app.calls.slice(before), []);
});

test('versioned encrypt, rotate, decrypt (stale flag), and prune lifecycle on aesGcm', async () => {
  const token = generateToken('personal');
  await write(world, ...rows('credentials', credential(token, ADA, { kind: 'personal', scope: JSON.stringify([{ projectId: market.id, environmentId: null, role: 'developer' }]) })));
  const api = (method: string, path: string, body: unknown) =>
    app.request(`/api${path}`, { method, headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: JSON.stringify(body) });

  const env = await run(dev);
  const cipher = used(env, 'billing-tokens');
  const v1Sealed = await cipher.encrypt('v1-secret', 'aad-1');
  assert.equal(v1Sealed.version, 1);
  assert.equal(v1Sealed.alg, 'a256gcm');

  // Rotate BILLING_TOKEN_KEY to version 2.
  const keyV2 = Buffer.alloc(32, 0xee).toString('hex');
  assert.equal((await api('PATCH', '/secrets/market/dev', { BILLING_TOKEN_KEY: keyV2 })).status, 200);
  world.memory.reads.clear();

  // Decrypting v1 explicitly succeeds and reports stale: true.
  const openedV1 = await cipher.decrypt(v1Sealed, { aad: 'aad-1', details: true });
  assert.ok(openedV1 !== null);
  assert.equal(Buffer.from(openedV1.plaintext).toString('utf8'), 'v1-secret');
  assert.equal(openedV1.version, 1);
  assert.equal(openedV1.stale, true);

  // Decrypting v1 ciphertext without a version (uses current v2) fails closed with null.
  assert.equal(await cipher.decrypt({ iv: v1Sealed.iv, ciphertext: v1Sealed.ciphertext, tag: v1Sealed.tag }, 'aad-1'), null);

  // New encryptions use v2 and decrypt as stale: false.
  const v2Sealed = await cipher.encrypt('v2-secret', 'aad-2');
  assert.equal(v2Sealed.version, 2);
  const openedV2 = await cipher.decrypt(v2Sealed, { aad: 'aad-2', details: true });
  assert.ok(openedV2 !== null);
  assert.equal(Buffer.from(openedV2.plaintext).toString('utf8'), 'v2-secret');
  assert.equal(openedV2.version, 2);
  assert.equal(openedV2.stale, false);

  // Prune versions below 2: decrypting v1 now fails closed identically to a tampered tag.
  const pruned = await api('POST', '/secrets/market/dev/BILLING_TOKEN_KEY/prune', { minVersion: 2 });
  assert.equal(pruned.status, 200, await pruned.clone().text());
  const prunedBody = (await pruned.json()) as { operationId: string; key: string; minVersion: number; currentVersion: number };
  assert.deepEqual({ key: prunedBody.key, minVersion: prunedBody.minVersion, currentVersion: prunedBody.currentVersion }, { key: 'BILLING_TOKEN_KEY', minVersion: 2, currentVersion: 2 });
  world.memory.reads.clear();

  const [prunedStatus, prunedText] = await ask(env, { decrypt: { credential: 'billing-tokens', iv: b64u(v1Sealed.iv), ciphertext: b64u(v1Sealed.ciphertext), tag: b64u(v1Sealed.tag), aad: b64u('aad-1'), version: 1 } });
  assert.deepEqual([prunedStatus, prunedText], [200, '{"plaintext":null}']);
  const [futureStatus, futureText] = await ask(env, { decrypt: { credential: 'billing-tokens', iv: b64u(v2Sealed.iv), ciphertext: b64u(v2Sealed.ciphertext), tag: b64u(v2Sealed.tag), aad: b64u('aad-2'), version: 99 } });
  assert.deepEqual([futureStatus, futureText], [200, '{"plaintext":null}']);

  // Version validation: encrypt rejects version; decrypt rejects non-positive / non-integer version before vault is asked.
  const before = app.calls.length;
  assert.equal((await ask(env, { encrypt: { credential: 'billing-tokens', plaintext: b64u('x'), version: 1 } }))[0], 400);
  for (const badVersion of [0, -1, 1.5, '1', 2 ** 31, null]) {
    assert.equal((await ask(env, { decrypt: { credential: 'billing-tokens', iv: b64u(v2Sealed.iv), ciphertext: b64u(v2Sealed.ciphertext), tag: b64u(v2Sealed.tag), version: badVersion } }))[0], 400, String(badVersion));
  }
  assert.deepEqual(app.calls.slice(before), []);
});

test('AES decrypt and rewrap, scalar and batch, can still open v1 after 34 rotations until it is pruned', async () => {
  const token = generateToken('personal');
  await write(world, ...rows('credentials', credential(token, ADA, { kind: 'personal', scope: JSON.stringify([{ projectId: market.id, environmentId: null, role: 'developer' }]) })));
  const headers = { authorization: `Bearer ${token}`, 'content-type': 'application/json' };
  const cipher = used(await run(dev), 'billing-tokens');
  const plaintext = new TextEncoder().encode('first');
  const first = await cipher.encrypt(plaintext);
  for (let version = 2; version <= 35; version++) {
    const body = JSON.stringify({ BILLING_TOKEN_KEY: Buffer.alloc(32, version).toString('hex') });
    assert.equal((await app.request('/api/secrets/market/dev', { method: 'PATCH', headers, body })).status, 200);
  }
  world.memory.reads.clear();
  assert.deepEqual(await cipher.decrypt(first), plaintext);
  const before = app.inputs.length;
  assert.deepEqual(await cipher.decryptBatch([first]), [plaintext]);
  const current = await cipher.encrypt('today');
  assert.deepEqual(await cipher.decryptBatch([current, first, first]), [new TextEncoder().encode('today'), plaintext, plaintext]);
  const rewrapped = [await cipher.rewrap(first), ...await cipher.rewrapBatch([first])];
  assert.deepEqual((app.inputs.slice(before) as UseInput[]).map(input => [input.version, input.includeVersions]), [
    ['live', [1]], [undefined, undefined], ['live', [1, 35]], ['live', [1]], ['live', [1]],
  ]);
  for (const next of rewrapped) {
    assert.ok(next);
    assert.equal(next.version, 35);
    assert.deepEqual(await cipher.decrypt(next), plaintext);
  }

  const pruned = await app.request('/api/secrets/market/dev/BILLING_TOKEN_KEY/prune', { method: 'POST', headers, body: JSON.stringify({ minVersion: 2 }) });
  assert.equal(pruned.status, 200);
  assert.equal(await cipher.decrypt(first), null);
  assert.equal(await cipher.rewrap(first), null);
  assert.deepEqual(await cipher.decryptBatch([first]), [null]);
  assert.deepEqual(await cipher.rewrapBatch([first]), [null]);
});

test('rewrap re-encrypts live ciphertexts under current version in one vault call without ever returning plaintext, and fails closed with { ciphertext: null }', async () => {
  const token = generateToken('personal');
  await write(world, ...rows('credentials', credential(token, ADA, { kind: 'personal', scope: JSON.stringify([{ projectId: market.id, environmentId: null, role: 'developer' }]) })));
  const api = (method: string, path: string, body: unknown) =>
    app.request(`/api${path}`, { method, headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: JSON.stringify(body) });

  const env = await run(dev);
  const cipher = used(env, 'billing-tokens');
  const derived = used(env, 'derived-a');

  const PLAINTEXT = 'super-secret-rewrap-payload-9911';
  const v1 = await cipher.encrypt(PLAINTEXT, 'aad-row-1');
  const v1Hkdf = await derived.encrypt(PLAINTEXT, { aad: 'aad-hkdf', purpose: 'billing-tok' });

  // Rotate BILLING_TOKEN_KEY to version 2.
  const keyV2 = Buffer.alloc(32, 0xdd);
  assert.equal((await api('PATCH', '/secrets/market/dev', { BILLING_TOKEN_KEY: keyV2.toString('hex') })).status, 200);
  world.memory.reads.clear();

  // Single rewrap: 1 vault call, fresh IV, version 2, decrypts under v2, plaintext never in response.
  const beforeCalls = app.calls.length;
  const [rewrapStatus, rewrapRaw] = await ask(env, {
    rewrap: {
      credential: 'billing-tokens',
      iv: b64u(v1.iv),
      ciphertext: b64u(v1.ciphertext),
      tag: b64u(v1.tag),
      aad: b64u('aad-row-1'),
      version: 1,
    },
  }, '/compute/market/dev');
  assert.equal(rewrapStatus, 200, rewrapRaw);
  assert.deepEqual(app.calls.slice(beforeCalls), ['use']);
  assert.equal(rewrapRaw.includes(PLAINTEXT), false);
  assert.equal(rewrapRaw.includes(b64u(PLAINTEXT)), false);
  assert.equal(rewrapRaw.includes('plaintext'), false);

  const rewrapped = await cipher.rewrap(v1, 'aad-row-1');
  assert.ok(rewrapped !== null);
  assert.equal(rewrapped.version, 2);
  assert.equal(rewrapped.alg, 'a256gcm');
  assert.notDeepEqual(rewrapped.iv, v1.iv);
  assert.equal(nodeDecrypt(keyV2, rewrapped, 'aad-row-1').toString('utf8'), PLAINTEXT);

  // Rewrap on current version (v2 -> v2) refreshes IV cleanly.
  const refreshed = await cipher.rewrap(rewrapped, 'aad-row-1');
  assert.ok(refreshed !== null);
  assert.equal(refreshed.version, 2);
  assert.notDeepEqual(refreshed.iv, rewrapped.iv);
  assert.equal(nodeDecrypt(keyV2, refreshed, 'aad-row-1').toString('utf8'), PLAINTEXT);

  // HKDF rewrap: right purpose succeeds under v2 derived subkey; wrong purpose fails closed { ciphertext: null }.
  const rewrappedHkdf = await derived.rewrap(v1Hkdf, { aad: 'aad-hkdf', purpose: 'billing-tok' });
  assert.ok(rewrappedHkdf !== null);
  assert.equal(rewrappedHkdf.version, 2);
  assert.equal(rewrappedHkdf.alg, 'a256gcm');
  const openedHkdf = await derived.decrypt(rewrappedHkdf, { aad: 'aad-hkdf', purpose: 'billing-tok', details: true });
  assert.ok(openedHkdf !== null);
  assert.equal(Buffer.from(openedHkdf.plaintext).toString('utf8'), PLAINTEXT);
  assert.equal(openedHkdf.version, 2);
  assert.equal(openedHkdf.stale, false);
  assert.equal(await derived.rewrap(v1Hkdf, { aad: 'aad-hkdf', purpose: 'wrong-purpose' }), null);

  // Prune v1 -> fail-closed oracle-free { ciphertext: null }, identical to tampered tag / wrong AAD / unknown version.
  assert.equal((await api('POST', '/secrets/market/dev/BILLING_TOKEN_KEY/prune', { minVersion: 2 })).status, 200);
  world.memory.reads.clear();

  const flip = (bytes: Uint8Array) => Buffer.from(bytes.map((b, i) => (i === 0 ? b ^ 1 : b)));
  for (const body of [
    { credential: 'billing-tokens', iv: b64u(v1.iv), ciphertext: b64u(v1.ciphertext), tag: b64u(v1.tag), aad: b64u('aad-row-1'), version: 1 },
    { credential: 'billing-tokens', iv: b64u(rewrapped.iv), ciphertext: b64u(rewrapped.ciphertext), tag: b64u(rewrapped.tag), aad: b64u('aad-row-1'), version: 99 },
    { credential: 'billing-tokens', iv: b64u(rewrapped.iv), ciphertext: b64u(rewrapped.ciphertext), tag: b64u(flip(rewrapped.tag)), aad: b64u('aad-row-1'), version: 2 },
    { credential: 'billing-tokens', iv: b64u(rewrapped.iv), ciphertext: b64u(rewrapped.ciphertext), tag: b64u(rewrapped.tag), aad: b64u('wrong-aad'), version: 2 },
    { credential: 'derived-a', iv: b64u(rewrappedHkdf.iv), ciphertext: b64u(rewrappedHkdf.ciphertext), tag: b64u(rewrappedHkdf.tag), aad: b64u('aad-hkdf'), version: 2, purpose: 'wrong-purpose' },
  ]) {
    assert.deepEqual(await ask(env, { rewrap: body }, '/compute/market/dev'), [200, '{"ciphertext":null}']);
  }

  // Validation before asking the vault: non-cipher -> 404; missing/bad version, bad purpose -> 400; oversize -> 413.
  const beforeRefusal = app.calls.length;
  assert.equal((await ask(env, { rewrap: { credential: 'iframe-token', iv: b64u(v1.iv), ciphertext: '', tag: b64u(v1.tag), version: 1 } }))[0], 404);
  assert.equal((await ask(env, { rewrap: { credential: 'yousign', iv: b64u(v1.iv), ciphertext: '', tag: b64u(v1.tag), version: 1 } }))[0], 404);
  for (const badVersion of [undefined, 0, -1, 1.5, '1', 2 ** 31, null]) {
    const req: Record<string, unknown> = { credential: 'billing-tokens', iv: b64u(v1.iv), ciphertext: '', tag: b64u(v1.tag) };
    if (badVersion !== undefined) req.version = badVersion;
    assert.equal((await ask(env, { rewrap: req }))[0], 400, String(badVersion));
  }
  assert.equal((await ask(env, { rewrap: { credential: 'billing-tokens', iv: b64u(v1.iv), ciphertext: '', tag: b64u(v1.tag), version: 2, purpose: 'nope' } }))[0], 400);
  assert.equal((await ask(env, { rewrap: { credential: 'derived-a', iv: b64u(v1.iv), ciphertext: '', tag: b64u(v1.tag), version: 2 } }))[0], 400);
  assert.equal((await ask(env, { rewrap: { credential: 'small', iv: b64u(Buffer.alloc(12)), ciphertext: b64u(Buffer.alloc(33)), tag: b64u(Buffer.alloc(16)), version: 1 } }))[0], 413);
  assert.deepEqual(app.calls.slice(beforeRefusal), []);
});

test('scalar and singleton AES calls agree on AAD, tampering and fresh IVs', async () => {
  const cipher = used(await run(), 'derived-a');
  const purpose = 'row';
  for (const aad of [undefined, 'row-id']) {
    const scalar = await cipher.encrypt('value', { aad, purpose });
    const [batch] = await cipher.encryptBatch([{ plaintext: 'value', aad }], { purpose });
    assert.ok(batch);
    assert.notDeepEqual(batch.iv, scalar.iv);
    for (const sealed of [scalar, batch]) {
      const expected = { plaintext: new TextEncoder().encode('value'), version: 1, stale: false };
      assert.deepEqual(await cipher.decrypt(sealed, { aad, purpose, details: true }), expected);
      assert.deepEqual(await cipher.decryptBatch([{ ...sealed, aad }], { purpose, details: true }), [expected]);
      const next = await cipher.rewrap(sealed, { aad, purpose });
      const [other] = await cipher.rewrapBatch([{ ...sealed, aad }], { purpose });
      assert.ok(next && other);
      assert.equal(new Set([sealed, next, other].map(item => b64u(item.iv))).size, 3);
      for (const item of [next, other]) assert.deepEqual(await cipher.decrypt(item, { aad, purpose, details: true }), expected);
      assert.equal(await cipher.decrypt(sealed, { aad: 'wrong', purpose }), null);
      assert.deepEqual(await cipher.decryptBatch([{ ...sealed, aad: 'wrong' }], { purpose }), [null]);
      assert.equal(await cipher.rewrap(sealed, { aad: 'wrong', purpose }), null);
      assert.deepEqual(await cipher.rewrapBatch([{ ...sealed, aad: 'wrong' }], { purpose }), [null]);
    }
  }
});

test('malformed current and historical AES keys conflict even when authentication would fail', async () => {
  const token = generateToken('personal');
  await write(world, ...rows('credentials', credential(token, ADA, { kind: 'personal', scope: JSON.stringify([{ projectId: market.id, environmentId: null, role: 'developer' }]) })));
  const env = await run();
  const rotate = async (value: string) => {
    const headers = { authorization: `Bearer ${token}`, 'content-type': 'application/json' };
    assert.equal((await app.request('/api/secrets/market/dev', { method: 'PATCH', headers, body: JSON.stringify({ BILLING_TOKEN_KEY: value }) })).status, 200);
    world.memory.reads.clear();
  };
  const conflict = async (operation: string, version: number) => {
    const item = { iv: b64u(Buffer.alloc(12)), tag: b64u(Buffer.alloc(16)), ciphertext: '', version };
    for (const fields of [item, { items: [item] }]) {
      const [status, text] = await ask(env, { [operation]: { credential: 'billing-tokens', ...fields } });
      assert.equal(status, 409, text);
      assert.match(text, /BILLING_TOKEN_KEY is no AES-256 key/);
    }
  };
  await rotate('00');
  await conflict('decrypt', 2);
  await conflict('rewrap', 99); // Validate the destination before looking for the source.
  await rotate(KEYS.BILLING_TOKEN_KEY.toString('hex'));
  await conflict('decrypt', 2);
  await conflict('rewrap', 2);
});

function countAesSetup(t: TestContext) {
  const digest = t.mock.method(crypto.subtle, 'digest');
  const imported = t.mock.method(crypto.subtle, 'importKey');
  const derive = t.mock.method(crypto.subtle, 'deriveBits');
  return (bases: number, usages: KeyUsage[][]) => {
    const salts = digest.mock.calls.filter(call => new TextDecoder().decode(call.arguments[1]) === 'coffre:hkdf:v1\0market\0dev\0derived-a');
    const imports = imported.mock.calls.map(call => call.arguments);
    assert.equal(salts.length, 1);
    assert.equal(imports.filter(args => args[2] === 'HKDF').length, bases);
    assert.equal(derive.mock.callCount(), usages.length);
    assert.deepEqual(imports.filter(args => args[2] === 'AES-GCM').map(args => args[4]), usages);
    for (const method of [digest, imported, derive]) method.mock.resetCalls();
  };
}

test('AES shares setup within one use, even for 256 distinct purposes', async t => {
  const derived = used(await run(), 'derived-a');
  const check = countAesSetup(t);
  const inputs = Array.from({ length: 256 }, (_, i) => ({ plaintext: `item-${i}`, aad: `aad-${i}` }));
  const before = app.calls.length;
  const shared = await derived.encryptBatch(inputs, { purpose: 'shared' });
  assert.equal(new Set(shared.map(s => b64u(s.iv))).size, 256);
  check(1, [['encrypt']]);
  const opened = await derived.decryptBatch(shared.map((s, i) => ({ ...s, aad: inputs[i]!.aad })), { purpose: 'shared', details: true });
  assert.deepEqual(opened, inputs.map(({ plaintext }) => ({ plaintext: new TextEncoder().encode(plaintext), version: 1, stale: false })));
  check(1, [['decrypt']]);
  const distinct = inputs.map((input, i) => ({ ...input, purpose: `purpose-${i}` }));
  const sealed = await derived.encryptBatch(distinct);
  check(1, distinct.map(() => ['encrypt']));
  assert.deepEqual(app.calls.slice(before), ['use', 'use', 'use']);
  for (const [i, { purpose, plaintext, aad }] of distinct.entries()) {
    const key = await deriveHkdfKey(KEYS.BILLING_TOKEN_KEY, 'market', 'dev', 'derived-a', purpose);
    assert.deepEqual(nodeDecrypt(Buffer.from(key), sealed[i]!, aad), Buffer.from(plaintext));
  }
});

test('batch encrypt, decrypt, and rewrap preserve item order across rotations and enforce validation and payload caps', async t => {
  const token = generateToken('personal');
  await write(world, ...rows('credentials', credential(token, ADA, { kind: 'personal', scope: JSON.stringify([{ projectId: market.id, environmentId: null, role: 'developer' }]) })));
  const api = (method: string, path: string, body: unknown) =>
    app.request(`/api${path}`, { method, headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: JSON.stringify(body) });

  const env = await run(dev);
  const derived = used(env, 'derived-a');
  const small = used(env, 'small');

  // Shared top-level purpose + per-item purpose override + rotation + mixed valid/invalid/pruned items.
  const v1Mixed = await derived.encryptBatch(
    [
      { plaintext: 'shared-v1', aad: 'a0' },
      { plaintext: 'override-v1', aad: 'a1', purpose: 'custom-purpose' },
    ],
    { purpose: 'default-purpose' },
  );
  // Rotate BILLING_TOKEN_KEY to v2.
  const keyV2 = Buffer.alloc(32, 0xaa).toString('hex');
  assert.equal((await api('PATCH', '/secrets/market/dev', { BILLING_TOKEN_KEY: keyV2 })).status, 200);
  world.memory.reads.clear();

  const v2Item = await derived.encrypt('current-v2', { aad: 'a2', purpose: 'default-purpose' });
  const tamperedTag = Buffer.from(v1Mixed[0]!.tag);
  tamperedTag[0] = tamperedTag[0]! ^ 1;

  // Mixed batch decrypt: v1 (stale: true), v1 with override purpose (stale: true), v2 (stale: false), v2 omitted version, tampered -> null, unknown v99 -> null.
  const beforeMixDec = app.calls.length;
  const mixDec = await derived.decryptBatch(
    [
      { ...v1Mixed[0]!, aad: 'a0' },
      { ...v1Mixed[1]!, aad: 'a1', purpose: 'custom-purpose' },
      { ...v2Item, aad: 'a2' },
      { iv: v2Item.iv, ciphertext: v2Item.ciphertext, tag: v2Item.tag, aad: 'a2' },
      { ...v1Mixed[0]!, tag: tamperedTag, aad: 'a0' },
      { ...v2Item, version: 99, aad: 'a2' },
    ],
    { purpose: 'default-purpose', details: true },
  );
  assert.deepEqual(app.calls.slice(beforeMixDec), ['use']);
  assert.deepEqual(
    mixDec.map((entry) => (entry === null ? null : [Buffer.from(entry.plaintext).toString('utf8'), entry.version, entry.stale])),
    [
      ['shared-v1', 1, true],
      ['override-v1', 1, true],
      ['current-v2', 2, false],
      ['current-v2', 2, false],
      null,
      null,
    ],
  );

  // Mixed batch rewrap: v1 -> v2, v1 override -> v2, tampered -> null, unknown v99 -> null, in 1 vault use call.
  const check = countAesSetup(t);
  const beforeMixRewrap = app.calls.length;
  const mixRewrap = await derived.rewrapBatch(
    [
      { ...v1Mixed[0]!, aad: 'a0' },
      { ...v1Mixed[1]!, aad: 'a1', purpose: 'custom-purpose' },
      { ...v1Mixed[0]!, tag: tamperedTag, aad: 'a0' },
      { ...v2Item, version: 99, aad: 'a2' },
    ],
    { purpose: 'default-purpose' },
  );
  assert.deepEqual(app.calls.slice(beforeMixRewrap), ['use']);
  check(2, Array.from({ length: 4 }, () => ['encrypt', 'decrypt'])); // Two versions, two purposes each.
  await derived.rewrap(v1Mixed[0]!, { aad: 'a0', purpose: 'default-purpose' });
  check(2, [['encrypt', 'decrypt'], ['encrypt']]);
  assert.equal(mixRewrap[0]?.version, 2);
  assert.equal(mixRewrap[1]?.version, 2);
  assert.equal(mixRewrap[2], null);
  assert.equal(mixRewrap[3], null);

  // Prune v1: rewrapped v2 items still decrypt, while old v1 items fail closed in batch decrypt & rewrap.
  assert.equal((await api('POST', '/secrets/market/dev/BILLING_TOKEN_KEY/prune', { minVersion: 2 })).status, 200);
  world.memory.reads.clear();
  const afterPruneDec = await derived.decryptBatch(
    [
      { ...mixRewrap[0]!, aad: 'a0' },
      { ...mixRewrap[1]!, aad: 'a1', purpose: 'custom-purpose' },
      { ...v1Mixed[0]!, aad: 'a0' },
    ],
    { purpose: 'default-purpose' },
  );
  assert.deepEqual(
    afterPruneDec.map((p) => (p === null ? null : Buffer.from(p).toString('utf8'))),
    ['shared-v1', 'override-v1', null],
  );
  const afterPruneRewrap = await derived.rewrapBatch([{ ...v1Mixed[0]!, aad: 'a0' }], { purpose: 'default-purpose' });
  assert.deepEqual(afterPruneRewrap, [null]);

  // Payload cap across batch items: `small` has maxBytes: 32.
  const okSmall = await small.encryptBatch([{ plaintext: 'a'.repeat(10), aad: 'b'.repeat(6) }, { plaintext: 'c'.repeat(16) }]);
  assert.equal(okSmall.length, 2);

  // Validation errors (400) and payload-cap (413) refused before asking the vault.
  const beforeRefusal = app.calls.length;
  // Total 33 > 32 across two small items -> 413.
  assert.equal((await ask(env, { encrypt: { credential: 'small', items: [{ plaintext: b64u('a'.repeat(17)) }, { plaintext: b64u('b'.repeat(16)) }] } }))[0], 413);
  assert.equal((await ask(env, { decrypt: { credential: 'small', items: [{ iv: b64u(Buffer.alloc(12)), ciphertext: b64u('a'.repeat(17)), tag: b64u(Buffer.alloc(16)) }, { iv: b64u(Buffer.alloc(12)), ciphertext: b64u('b'.repeat(16)), tag: b64u(Buffer.alloc(16)) }] } }))[0], 413);
  assert.equal((await ask(env, { rewrap: { credential: 'small', items: [{ iv: b64u(Buffer.alloc(12)), ciphertext: b64u('a'.repeat(17)), tag: b64u(Buffer.alloc(16)), version: 1 }, { iv: b64u(Buffer.alloc(12)), ciphertext: b64u('b'.repeat(16)), tag: b64u(Buffer.alloc(16)), version: 1 }] } }))[0], 413);

  // Empty, 257 items, non-array items, mixed top-level fields, strict item fields, missing purpose -> 400.
  for (const body of [
    { encrypt: { credential: 'small', items: [] } },
    { decrypt: { credential: 'small', items: [] } },
    { rewrap: { credential: 'small', items: [] } },
    { encrypt: { credential: 'billing-tokens', items: Array.from({ length: 257 }, () => ({ plaintext: '' })) } },
    ...['decrypt', 'rewrap'].map(operation => ({ [operation]: { credential: 'small', items: Array(257).fill({ iv: b64u(Buffer.alloc(12)), tag: b64u(Buffer.alloc(16)), ciphertext: '', version: 1 }) } })),
    { encrypt: { credential: 'small', items: 'not-array' } },
    { encrypt: { credential: 'small', items: [{ plaintext: '' }], plaintext: '' } },
    { encrypt: { credential: 'small', items: [{ plaintext: '' }], aad: '' } },
    { decrypt: { credential: 'small', items: [{ iv: b64u(Buffer.alloc(12)), ciphertext: '', tag: b64u(Buffer.alloc(16)) }], version: 1 } },
    { rewrap: { credential: 'small', items: [{ iv: b64u(Buffer.alloc(12)), ciphertext: '', tag: b64u(Buffer.alloc(16)), version: 1 }], iv: b64u(Buffer.alloc(12)) } },
    { encrypt: { credential: 'small', items: [null] } },
    { encrypt: { credential: 'small', items: [{ plaintext: '', extra: 1 }] } },
    { encrypt: { credential: 'small', items: [{ plaintext: '', iv: b64u(Buffer.alloc(12)) }] } },
    { decrypt: { credential: 'small', items: [{ iv: b64u(Buffer.alloc(12)), ciphertext: '', tag: b64u(Buffer.alloc(16)), extra: 1 }] } },
    { rewrap: { credential: 'small', items: [{ iv: b64u(Buffer.alloc(12)), ciphertext: '', tag: b64u(Buffer.alloc(16)) }] } },
    { encrypt: { credential: 'derived-a', items: [{ plaintext: '' }] } },
    { encrypt: { credential: 'derived-a', purpose: '', items: [{ plaintext: '', purpose: 'ok' }] } },
    { encrypt: { credential: 'small', purpose: 'nope', items: [{ plaintext: '' }] } },
    { encrypt: { credential: 'small', items: [{ plaintext: '', purpose: 'nope' }] } },
  ]) {
    assert.equal((await ask(env, body))[0], 400, JSON.stringify(body).slice(0, 120));
  }
  assert.deepEqual(app.calls.slice(beforeRefusal), []);
});
