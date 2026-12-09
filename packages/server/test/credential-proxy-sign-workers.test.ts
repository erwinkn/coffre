// A raw sign in workerd, as on Cloudflare: a 12 MiB message, the ceiling (SumSub's document upload is 10.1 MiB at most), signs as Node's createHmac signs it, and the
// isolate holds none of it. `workers/sign-worker.ts` mounts the credential proxy's own route, under wrangler's local
// workerd, with a stand-in for coffre's side.
import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac, generateKeyPairSync, hkdfSync } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { once } from 'node:events';
import { createServer, type AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { unstable_dev, type Unstable_DevWorker } from 'wrangler';
import { WebSocket } from 'ws';

const SECRET = 'sumsub_sk_0f1e2d3c4b5a69788796a5b4c3d2e1f0';
const AES_ROOT_KEY = Buffer.alloc(32, 0x42).toString('hex');
const AES_ROOT_KEY_V2 = Buffer.alloc(32, 0x84).toString('hex');
const ED_PRIVATE_KEY = generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');
const P256_PRIVATE_KEY = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
const HANDLE = `coffre_use_${'h'.repeat(43)}`;
/** ts + method + path, then the file: the message SumSub's document upload signs, 12 MiB in all, the ceiling. */
const MESSAGE = (() => {
  const head = Buffer.from('1761480000POST/resources/applicants/abc/info/idDoc');
  const file = Buffer.alloc(12 * 1024 * 1024 - head.length);
  for (let i = 0; i + 4 <= file.length; i += 4) file.writeUInt32LE((i * 2654435761) >>> 0, i);
  return Buffer.concat([head, file]);
})();

let dir: string;
let worker: Unstable_DevWorker;
let at: string;
/** workerd's inspector, for the heap its isolate holds. */
let inspector: number;

before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'coffre-sign-worker-'));
  writeFileSync(join(dir, 'wrangler.json'), JSON.stringify({
    name: 'coffre-sign-workers-test',
    compatibility_date: '2026-08-06',
    compatibility_flags: ['nodejs_compat'],
    vars: { SUMSUB_SECRET_KEY: SECRET, ED_PRIVATE_KEY, P256_PRIVATE_KEY, AES_ROOT_KEY, AES_ROOT_KEY_V2 },
  }));
  // Bundled from the packages' sources, as the tests read them.
  process.env.WRANGLER_BUILD_CONDITIONS = 'coffre:source,workerd,worker,browser';
  const free = createServer().listen(0, '127.0.0.1');
  await once(free, 'listening');
  inspector = (free.address() as AddressInfo).port;
  free.close();
  worker = await unstable_dev(fileURLToPath(new URL('./workers/sign-worker.ts', import.meta.url)), {
    config: join(dir, 'wrangler.json'),
    local: true, ip: '127.0.0.1', port: 0, inspectorPort: inspector, persist: false, logLevel: 'error',
    experimental: { disableExperimentalWarning: true, disableDevRegistry: true },
  });
  at = `http://${worker.address}:${worker.port}`;
}, { timeout: 120_000 });

after(async () => {
  await worker?.stop();
  if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
});

/** `bytes` in parts of 64 KiB, as an app's upload sends them; past `pause.at` bytes, nothing more until `pause.until` resolves. */
function parts(bytes: Uint8Array, pause?: { at: number; until: Promise<unknown>; reached: () => void }): ReadableStream<Uint8Array> {
  let sent = 0;
  return new ReadableStream<Uint8Array>({
    pull: async (out) => {
      if (pause !== undefined && sent >= pause.at) {
        pause.reached();
        await pause.until;
        pause = undefined;
      }
      if (sent >= bytes.length) return out.close();
      out.enqueue(bytes.subarray(sent, sent + 64 * 1024));
      sent += 64 * 1024;
    },
  });
}

/** A raw sign of `message` (`MESSAGE`) by sumsub-key, its digest declared, as `@coffre/client` sends it. */
function sign(body: ReadableStream<Uint8Array>, message: Uint8Array = MESSAGE): Promise<Response> {
  return fetch(`${at}/use/market/dev?sign=sumsub-key`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${HANDLE}`,
      'content-type': 'application/octet-stream',
      'content-length': String(message.length),
      'content-digest': `sha-256=:${createHash('sha256').update(message).digest('base64')}:`,
    },
    body,
    duplex: 'half',
  } as RequestInit);
}

test("a 12 MiB message, the ceiling, signs raw in workerd as Node's createHmac signs it", { timeout: 60_000 }, async () => {
  const answer = await sign(parts(MESSAGE));
  assert.deepEqual([answer.status, await answer.json()], [200, { signature: createHmac('sha256', SECRET).update(MESSAGE).digest('hex'), version: 1, alg: 'hs256' }]);
});

test('WebCrypto privateKey sign, jwks, and HKDF-SHA256 aesGcm & hmac work identically in workerd', { timeout: 60_000 }, async () => {
  const post = (body: unknown) =>
    fetch(`${at}/compute/market/dev`, {
      method: 'POST',
      headers: { authorization: `Bearer ${HANDLE}`, 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });

  // privateKey sign + jwks in workerd (Ed25519 + P-256 live versions, zero private JWK fields).
  const msg = new TextEncoder().encode('workerd-jwt-payload');
  const signedResp = await post({ sign: { credential: 'auth-key', message: Buffer.from(msg).toString('base64url') } });
  assert.equal(signedResp.status, 200, await signedResp.clone().text());
  const signed = (await signedResp.json()) as { signature: string; version: number; alg: string; kid: string };
  assert.equal(signed.version, 2);
  assert.equal(signed.alg, 'EdDSA');
  assert.match(signed.kid, /^v2-[A-Za-z0-9_-]{16}$/);

  const jwksResp = await post({ jwks: { credential: 'auth-key' } });
  assert.equal(jwksResp.status, 200, await jwksResp.clone().text());
  const jwks = (await jwksResp.json()) as { keys: Record<string, unknown>[] };
  assert.deepEqual(jwks.keys.map((k) => [k.version, k.alg, k.active]), [[2, 'EdDSA', true], [1, 'ES256', false]]);
  assert.equal(jwks.keys[0]!.kid, signed.kid);
  for (const k of jwks.keys) {
    for (const priv of ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'ext', 'key_ops']) assert.equal(Object.hasOwn(k, priv), false);
  }
  const pub = await crypto.subtle.importKey('jwk', jwks.keys[0]!, { name: 'Ed25519' }, false, ['verify']);
  assert.equal(await crypto.subtle.verify({ name: 'Ed25519' }, pub, Buffer.from(signed.signature, 'base64url'), msg), true);

  // HKDF-SHA256 hmac & aesGcm in workerd match Node's hkdfSync.
  const macResp = await post({ sign: { credential: 'hkdf-mac', message: Buffer.from('hello').toString('base64url'), purpose: 'cookie' } });
  assert.equal(macResp.status, 200);
  const mac = (await macResp.json()) as { signature: string; version: number; alg: string };
  const salt = createHash('sha256').update('coffre:hkdf:v1\0market\0dev\0hkdf-mac').digest();
  const expectedKey = Buffer.from(hkdfSync('sha256', SECRET, salt, 'cookie', 32));
  assert.deepEqual(mac, { signature: createHmac('sha256', expectedKey).update('hello').digest('hex'), version: 1, alg: 'hs256' });

  const encResp = await post({ encrypt: { credential: 'hkdf-cipher', plaintext: Buffer.from('secret').toString('base64url'), purpose: 'vault-token' } });
  assert.equal(encResp.status, 200);
  const enc = (await encResp.json()) as { iv: string; ciphertext: string; tag: string; version: number; alg: string };
  assert.equal(enc.version, 2);
  assert.equal(enc.alg, 'a256gcm');
  const decResp = await post({ decrypt: { credential: 'hkdf-cipher', iv: enc.iv, ciphertext: enc.ciphertext, tag: enc.tag, purpose: 'vault-token', version: 2 } });
  assert.deepEqual(await decResp.json(), { plaintext: Buffer.from('secret').toString('base64url'), version: 2, stale: false });

  // HMAC SHA-512 in workerd matches Node's createHmac('sha512').
  const mac512Resp = await post({ sign: { credential: 'sha512-mac', message: Buffer.from('hello').toString('base64url') } });
  assert.equal(mac512Resp.status, 200);
  const expected512 = `sha512=${createHmac('sha512', SECRET).update('hello').digest('hex')}`;
  assert.deepEqual(await mac512Resp.json(), { signature: expected512, version: 1, alg: 'hs512' });
  const verify512Resp = await post({ verify: { credential: 'sha512-mac', message: Buffer.from('hello').toString('base64url'), signature: expected512 } });
  assert.deepEqual(await verify512Resp.json(), { valid: true, version: 1, stale: false });

  // ES256 format: 'p1363' in workerd produces 64-byte IEEE P1363 r||s directly verifiable by WebCrypto.
  const p256JwksResp = await post({ jwks: { credential: 'p256-key' } });
  const p256Jwks = (await p256JwksResp.json()) as { keys: Record<string, unknown>[] };
  const p1363Resp = await post({ sign: { credential: 'p256-key', message: Buffer.from(msg).toString('base64url'), format: 'p1363' } });
  assert.equal(p1363Resp.status, 200);
  const p1363 = (await p1363Resp.json()) as { signature: string; version: number; alg: string; kid: string };
  assert.equal(p1363.alg, 'ES256');
  const p1363Bytes = Buffer.from(p1363.signature, 'base64url');
  assert.equal(p1363Bytes.byteLength, 64);
  const p256Pub = await crypto.subtle.importKey('jwk', p256Jwks.keys[0]!, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  assert.equal(await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, p256Pub, p1363Bytes, msg), true);

  // Batch encrypt, rewrap, and batch decrypt in workerd.
  const batchEncResp = await post({
    encrypt: {
      credential: 'hkdf-cipher',
      purpose: 'batch-p',
      items: [{ plaintext: Buffer.from('alpha').toString('base64url'), aad: Buffer.from('a1').toString('base64url') }, { plaintext: Buffer.from('beta').toString('base64url') }],
    },
  });
  assert.equal(batchEncResp.status, 200);
  const batchEnc = (await batchEncResp.json()) as { items: { iv: string; ciphertext: string; tag: string; version: number; alg: string }[] };
  assert.equal(batchEnc.items.length, 2);
  const rewrapResp = await post({
    rewrap: {
      credential: 'hkdf-cipher',
      purpose: 'batch-p',
      items: [
        { iv: batchEnc.items[0]!.iv, ciphertext: batchEnc.items[0]!.ciphertext, tag: batchEnc.items[0]!.tag, version: 2, aad: Buffer.from('a1').toString('base64url') },
        { iv: batchEnc.items[1]!.iv, ciphertext: batchEnc.items[1]!.ciphertext, tag: batchEnc.items[1]!.tag, version: 99 },
      ],
    },
  });
  assert.equal(rewrapResp.status, 200);
  const rewrapped = (await rewrapResp.json()) as { items: ({ iv: string; ciphertext: string; tag: string; version: number; alg: string } | { ciphertext: null })[] };
  assert.ok('iv' in rewrapped.items[0]!);
  assert.deepEqual(rewrapped.items[1], { ciphertext: null });
  const batchDecResp = await post({
    decrypt: {
      credential: 'hkdf-cipher',
      purpose: 'batch-p',
      items: [{ iv: rewrapped.items[0]!.iv, ciphertext: rewrapped.items[0]!.ciphertext, tag: rewrapped.items[0]!.tag, version: 2, aad: Buffer.from('a1').toString('base64url') }],
    },
  });
  assert.deepEqual(await batchDecResp.json(), { items: [{ plaintext: Buffer.from('alpha').toString('base64url'), version: 2, stale: false }] });
});

/**
 * What workerd's isolate holds, in bytes, through its inspector: its objects and the buffers behind them, outside its
 * heap, which would hold a body's bytes. Garbage not collected (`HeapProfiler.collectGarbage` gets no answer here, from a
 * Worker's isolate): a raw sign reads into one buffer, so it makes little, and a body held would only add to it.
 */
async function heapHeld(): Promise<number> {
  const [target] = (await (await fetch(`http://127.0.0.1:${inspector}/json`)).json()) as { webSocketDebuggerUrl: string }[];
  const cdp = new WebSocket(target!.webSocketDebuggerUrl);
  await once(cdp, 'open');
  let id = 0;
  type Usage = { usedSize: number; backingStorageSize: number };
  const call = (method: string) =>
    new Promise<{ result?: Usage }>((resolve) => {
      const mine = ++id;
      cdp.on('message', (data: Buffer) => {
        const answer = JSON.parse(data.toString()) as { id?: number; result?: Usage };
        if (answer.id === mine) resolve(answer);
      });
      cdp.send(JSON.stringify({ id: mine, method, params: {} }));
    });
  try {

    const { usedSize, backingStorageSize } = (await call('Runtime.getHeapUsage')).result!;
    assert.equal(typeof backingStorageSize, 'number', "the inspector says what the isolate's buffers hold");
    return usedSize + backingStorageSize;
  } finally {
    cdp.close();
  }
}

test('the isolate holds none of a raw message as it signs it: 9 MiB in, its heap is as it was', { timeout: 60_000 }, async () => {
  // A sign first: the isolate, and its inspector's target, start with its first request. A short one, so that `before`
  // holds no body-sized garbage a collection during the next sign could hide a held body behind.
  const warm = Buffer.from('warm');
  assert.equal((await sign(parts(warm), warm)).status, 200);
  const before = await heapHeld();
  let resume!: () => void;
  let reached!: () => void;
  const paused = new Promise<void>((resolve) => (reached = resolve));
  const answer = sign(parts(MESSAGE, { at: 9 * 1024 * 1024, until: new Promise<void>((resolve) => (resume = resolve)), reached: () => reached() }));
  await paused;
  // What was sent has reached the isolate, and been signed and let go: a body held would show 9 MiB here (it does, with
  // each part kept).
  await new Promise((resolve) => setTimeout(resolve, 500));
  const during = await heapHeld();
  resume();
  const signed = await answer;
  assert.deepEqual([signed.status, await signed.json()], [200, { signature: createHmac('sha256', SECRET).update(MESSAGE).digest('hex'), version: 1, alg: 'hs256' }]);
  assert.ok(during - before < 2 * 1024 * 1024, `the isolate grew by ${during - before} bytes with 9 MiB of the message in`);
});
