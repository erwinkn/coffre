import { parseJson, type JsonObject } from '@coffre/client';
import assert from 'node:assert/strict';
import { createDecipheriv, createHash, createHmac, generateKeyPairSync, verify } from 'node:crypto';
import { after, beforeEach, test } from 'node:test';

import { bodyDigest, contentDigest, createProof, generateProofKey, thumbprint, type ProofKey } from '@coffre/client/dpop';
import { generateToken, github, signin } from '@coffre/core/identity';
import { rowsOf } from '@coffre/db/dialect';
import { amend, binding, credential, emptyDatabase, environment, grant, instance, principal, project, role, rows, secret, session, value, write } from '@coffre/vault/testing';
import { sql } from 'drizzle-orm';

import { processGates, type Gates } from '../src/gate.ts';
import { aesGcm, hmac, privateKey, sigv4 } from '../src/plugins/credential-proxy.ts';
import { processLimits } from '../src/workloads/limits.ts';
import { testProxy } from './proxy-source.ts';
import { openApp, PUBLIC_URL } from './app-fixture.ts';

const ADA = 'user:ada';
const DEPLOY = 'token:deploy';
const pair = generateKeyPairSync('ed25519');
const SIGNING_KEY = pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
const WEBHOOK_SECRET = 'whsec-0123456789abcdef';
const CIPHER_KEY = Buffer.alloc(32, 9);
const AWS_ID = 'AKIAREAL0123456789AB';

const proxy = testProxy({
  credentials: { s3: { upstream: 'https://s3.eu-west-3.example', inject: sigv4({ accessKeyId: '{AWS_ACCESS_KEY_ID}', secretAccessKey: '{AWS_SECRET_ACCESS_KEY}', region: 'eu-west-3', service: 's3' }) } },
  signers: { 'metered-key': privateKey('SIGNING_KEY', { limit: (service) => service === DEPLOY ? { perMinute: 1 } : undefined }), 'dfns-key': privateKey('SIGNING_KEY'), 'sumsub-key': hmac('WEBHOOK_SECRET', { encoding: 'hex' }) },
  verifiers: { webhook: hmac('WEBHOOK_SECRET', { encoding: 'hex', prefix: 'sha256=' }) },
  ciphers: { tokens: aesGcm('CIPHER_KEY', { keyEncoding: 'hex', limit: { perMinute: 2 } }) },
});

let held = processGates();
const asked: string[] = [];
const gates: Gates = (service) => {
  asked.push(service);
  return held(service);
};
const auth = signin({ providers: [github({ clientId: 'gh-id', clientSecret: 'gh-secret' })], workloads: { limits: processLimits() } });
const app = await openApp({ auth, workloads: {}, gates, plugins: [proxy] });
const { world } = app;
after(() => app.close());

const market = project('market');
const prod = environment(market, 'prod');
const ON_PROD = JSON.stringify([{ projectId: market.id, environmentId: prod.id, role: 'developer' }]);
const b64 = (text: string | Buffer) => Buffer.from(text).toString('base64url');

let handle: string;
let handleId: string;
type Held = { token: string; key: ProofKey; id: string };
let deploy: Held;
let deployBinding: ReturnType<typeof binding>;

async function sessionOf(more: Parameters<typeof session>[2] = {}): Promise<Held> {
  const key = await generateProofKey();
  const token = generateToken('workload');
  const row = session(token, deployBinding, { jkt: await thumbprint(key.jwk), scope: ON_PROD, places: JSON.stringify([{ environmentId: prod.id }]), expiresAt: new Date(Date.now() + 3_600_000), ...more });
  await write(world, ...rows('credentials', row));
  return { token, key, id: row.id };
}

beforeEach(async () => {
  await emptyDatabase(world.owner);
  for (const kept of [world.memory.reads, world.memory.callers, world.memory.logged, world.memory.touched, world.refused]) kept.clear();
  held = processGates();
  handle = generateToken('handle');
  const handleRow = credential(handle, ADA, { kind: 'handle', scope: ON_PROD, places: JSON.stringify([{ environmentId: prod.id, personal: false }]), expiresAt: new Date(Date.now() + 3_600_000) });
  handleId = handleRow.id;
  deployBinding = binding(DEPLOY, { policy: '{}', scope: ON_PROD });
  await write(
    world,
    ...rows('policy', instance()),
    ...rows('roles', role(true, 'owner', ['secret.read']), role(true, 'member', []), role(false, 'developer', ['secret.read', 'secret.use', 'secret.write'])),
    ...rows('projects', market),
    ...rows('environments', prod),
    ...rows('principals', principal(ADA), principal(DEPLOY)),
    ...rows('grants', grant(ADA, 'developer', { project: market }), grant(DEPLOY, 'developer', { project: market })),
    ...rows('secrets',
      value(world, secret(prod, 'SIGNING_KEY'), SIGNING_KEY, { sensitive: true }), value(world, secret(prod, 'WEBHOOK_SECRET'), WEBHOOK_SECRET),
      value(world, secret(prod, 'CIPHER_KEY'), CIPHER_KEY.toString('hex')), value(world, secret(prod, 'AWS_ACCESS_KEY_ID'), AWS_ID, { plain: true }), value(world, secret(prod, 'AWS_SECRET_ACCESS_KEY'), 'aws-real-secret')),
    ...rows('bindings', deployBinding),
    ...rows('credentials', handleRow),
  );
  deploy = await sessionOf();
  await app.request('/livez');
  await app.request('/api/me', { headers: { authorization: 'Bearer nobody' } });
  await world.owner.execute(sql`DELETE FROM log_pending`);
  app.calls.length = 0;
  asked.length = 0;
  await app.request('/use');
});

async function cost(run: () => Promise<Response>): Promise<[Response, string[], number, string[]]> {
  const [calls, statements, gated] = [app.calls.length, app.statements, asked.length];
  const result = await run();
  return [result, app.calls.slice(calls), app.statements - statements, asked.slice(gated)];
}

const failed = async (response: Response) => [response.status, ((await response.clone().json()) as { reason?: string }).reason];
const json = async <T = JsonObject>(response: Response): Promise<T> => {
  assert.equal(response.status, 200, await response.clone().text());
  return (await response.json()) as T;
};

const asHandle = (body: unknown, path = '/compute/market/prod') => app.request(path, { method: 'POST', headers: { authorization: `Bearer ${handle}`, 'content-type': 'application/json' }, body: JSON.stringify(body) });

async function asSession(who: Held, body: unknown, path = '/compute', options: { signed?: unknown } = {}): Promise<Response> {
  const bytes = Buffer.from(JSON.stringify(body));
  const signedBytes = options.signed === undefined ? bytes : Buffer.from(JSON.stringify(options.signed));
  const headers = { 'content-type': 'application/json' };
  const proof = await createProof(who.key, { method: 'POST', url: `${PUBLIC_URL}${path}`, token: who.token, nonce: await held(DEPLOY).nonce(), content: { headers, body: await bodyDigest(signedBytes) } });
  return app.request(path, { method: 'POST', headers: { authorization: `DPoP ${who.token}`, dpop: proof, ...headers }, body: bytes });
}

async function logged(): Promise<(string | undefined)[]> {
  const bodies = await rowsOf<{ body: string }>(world.owner, sql`SELECT body FROM log_pending ORDER BY id`);
  return bodies.map(({ body }) => {
    const { credential, host } = (parseJson(body) as { detail: { credential?: string; host?: string } }).detail;
    return host === undefined ? credential : `${credential} ${host}`;
  });
}

const later = () => {
  world.memory.reads.clear();
  world.memory.callers.clear();
};

const SIGN = { sign: { credential: 'dfns-key', message: b64('transfer 10') } };
const ASKS = {
  presign: { presign: { credential: 's3', path: '/bucket/report.pdf', expiresIn: 60 } },
  sign: SIGN,
  jwks: { jwks: { credential: 'dfns-key' } },
  hmac: { sign: { credential: 'sumsub-key', message: b64('hello') } },
  verify: { verify: { credential: 'webhook', message: b64('{"event":"paid"}'), signature: `sha256=${createHmac('sha256', WEBHOOK_SECRET).update('{"event":"paid"}').digest('hex')}` } },
  encrypt: { encrypt: { credential: 'tokens', plaintext: b64('pennylane-token'), aad: b64('workspace-1') } },
};

test("a session's ask: one cold statement routes it, warm calls use zero, its gate takes the proof once, then one use; each makes what a handle's does, logged under its name", async () => {
  const made: Record<string, JsonObject> = {};
  const seen = new Set<string>();
  for (const [name, body] of Object.entries(ASKS)) {
    for (const path of ['/compute', '/compute/market/prod']) {
      const [answer, calls, statements, gated] = await cost(() => asSession(deploy, body, path));
      made[name] = await json(answer);
      const expectedStatements = seen.has(path) ? 0 : 1;
      seen.add(path);
      assert.deepEqual([calls, statements, gated], [['use'], expectedStatements, [DEPLOY]], `${name} at ${path}`);
      assert.equal(answer.headers.get('dpop-nonce'), await held(DEPLOY).nonce());
    }
  }
  assert.match(made.presign!.url as string, new RegExp(`^https://s3\\.eu-west-3\\.example/bucket/report\\.pdf\\?.*X-Amz-Credential=${AWS_ID}`));
  assert.ok(verify(undefined, Buffer.from('transfer 10'), pair.publicKey, Buffer.from(made.sign!.signature as string, 'base64url')));
  assert.equal(made.sign!.alg, 'EdDSA');
  assert.equal(made.sign!.version, 1);
  assert.equal((made.jwks!.keys as { kid: string; active: boolean }[])[0]!.kid, made.sign!.kid);
  assert.equal((made.jwks!.keys as { kid: string; active: boolean }[])[0]!.active, true);
  assert.equal(made.hmac!.signature, createHmac('sha256', WEBHOOK_SECRET).update('hello').digest('hex'));
  assert.equal(made.verify!.valid, true);
  const { iv, ciphertext, tag } = made.encrypt as { iv: string; ciphertext: string; tag: string };
  const decipher = createDecipheriv('aes-256-gcm', CIPHER_KEY, Buffer.from(iv, 'base64url'));
  decipher.setAAD(Buffer.from('workspace-1'));
  decipher.setAuthTag(Buffer.from(tag, 'base64url'));
  assert.equal(Buffer.concat([decipher.update(Buffer.from(ciphertext, 'base64url')), decipher.final()]).toString(), 'pennylane-token');
  assert.deepEqual(await logged(), ['s3 s3.eu-west-3.example', 'dfns-key', 'sumsub-key', 'webhook', 'tokens']);
  const text = (await rowsOf<{ body: string }>(world.owner, sql`SELECT body FROM log_pending`)).map((row) => row.body).join('\n');
  for (const leaked of ['transfer 10', 'pennylane', WEBHOOK_SECRET, b64('transfer 10')]) assert.ok(!text.includes(leaked), leaked);
  const [answer, calls, statements] = await cost(() => asHandle(SIGN));
  assert.ok(verify(undefined, Buffer.from('transfer 10'), pair.publicKey, Buffer.from((await json(answer)).signature as string, 'base64url')));
  assert.deepEqual([calls, statements], [['use'], 0]);
});

test('the proof signs what is asked: another message under it, or none, is refused, and the vault hears nothing', async () => {
  const other = { sign: { credential: 'dfns-key', message: b64('transfer 9999') } };
  const [refused, calls] = await cost(() => asSession(deploy, other, '/use', { signed: SIGN }));
  assert.deepEqual([...(await failed(refused)), calls], [401, 'req', []]);
  assert.equal((await asSession(deploy, SIGN, '/use')).status, 200);
  assert.equal((await asHandle(SIGN, '/use/market/prod')).status, 200);
  const shorthand = await json(await asHandle(SIGN, '/compute'));
  assert.ok(verify(undefined, Buffer.from('transfer 10'), pair.publicKey, Buffer.from(shorthand.signature as string, 'base64url')));
  const [nobody, nobodyCalls] = await cost(() => app.request('/use/market/prod', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(SIGN) }));
  assert.deepEqual([(await failed(nobody))[0], nobodyCalls], [401, []]);
});

test("a session's raw message is bound by its Content-Digest, which its proof signs; other bytes, or none declared, sign nothing", async () => {
  const body = Buffer.from('1761480000POST/resources/applicants/abc/info/idDoc');
  const digest = createHash('sha256').update(body).digest('hex');
  const url = `${PUBLIC_URL}/use?sign=sumsub-key`;
  const raw = async (bytes: Buffer, headers: Record<string, string>, signed = headers) => {
    const proof = await createProof(deploy.key, { method: 'POST', url, token: deploy.token, nonce: await held(DEPLOY).nonce(), content: { headers: signed, body: digest } });
    return app.request('/use?sign=sumsub-key', { method: 'POST', headers: { authorization: `DPoP ${deploy.token}`, dpop: proof, 'content-type': 'application/octet-stream', 'content-length': String(bytes.length), ...headers }, body: new Uint8Array(bytes) });
  };
  const declared = { 'content-digest': contentDigest(digest) };
  const [signed, calls, statements] = await cost(() => raw(body, declared));
  assert.equal((await json(signed)).signature, createHmac('sha256', WEBHOOK_SECRET).update(body).digest('hex'));
  assert.deepEqual([calls, statements], [['use'], 1]);
  const [undeclared, undeclaredCalls] = await cost(() => raw(body, {}));
  assert.deepEqual([(await failed(undeclared))[0], undeclaredCalls], [400, []]);
  const [unsigned, unsignedCalls] = await cost(() => raw(body, { ...declared, 'x-other': 'one' }, { 'x-other': 'one' }));
  assert.deepEqual([(await failed(unsigned))[0], unsignedCalls], [400, []]);
  const tampered = Buffer.from(body);
  tampered[0] = 0x30;
  const [other, otherCalls] = await cost(() => raw(tampered, declared));
  assert.deepEqual([(await failed(other))[0], otherCalls], [400, ['use']]);
});

test("a signer's per-service function limit still applies beside serialized definitions", async () => {
  const request = { sign: { ...SIGN.sign, credential: 'metered-key' } };
  await json(await asSession(deploy, request));
  const [limited, calls] = await cost(() => asSession(deploy, request));
  assert.deepEqual([...(await failed(limited)), calls], [429, 'limit', []]);
});

test("a cipher's limit is the gate's: past it, 429 and nothing opened", async () => {
  for (let i = 0; i < 2; i++) await json(await asSession(deploy, ASKS.encrypt));
  const [limited, calls] = await cost(() => asSession(deploy, ASKS.encrypt));
  assert.deepEqual([...(await failed(limited)), calls], [429, 'limit', []]);
  for (let i = 0; i < 3; i++) await json(await asHandle(ASKS.encrypt));
});

test("a narrowed session makes nothing past its limits: the vault holds it to its credentials, the app to its methods and paths", async () => {
  const narrowed = (constraints: object) => sessionOf({ ancestors: JSON.stringify([deploy.id]), constraints: JSON.stringify(constraints) });
  const s3Only = await narrowed({ credentials: ['s3'] });
  for (const name of ['sign', 'jwks', 'hmac', 'verify', 'encrypt'] as const) {
    const [refused, calls] = await cost(() => asSession(s3Only, ASKS[name]));
    assert.deepEqual([(await failed(refused))[0], calls], [403, ['use']], name);
  }
  const paths = await narrowed({ credentials: ['s3', 'dfns-key'], methods: ['GET'], paths: ['/bucket/public'] });
  await json(await asSession(paths, { presign: { credential: 's3', path: '/bucket/public/a.pdf' } }));
  for (const body of [{ presign: { credential: 's3', path: '/bucket/private/a.pdf' } }, { presign: { credential: 's3', path: '/bucket/public/a.pdf', method: 'HEAD' } }, SIGN]) {
    const [refused, calls] = await cost(() => asSession(paths, body));
    assert.deepEqual([...(await failed(refused)), calls], [403, 'narrowed', ['use']], JSON.stringify(body));
  }
});

test('a revoked handle, or a signer frozen in its place, makes nothing at its next ask; nothing is kept to make it', async () => {
  await json(await asHandle(SIGN));
  await amend(world, 'environments', sql`id = ${prod.id}`, { frozenCredentials: ['dfns-key'] });
  later();
  for (const ask of [() => asHandle(SIGN), () => asSession(deploy, SIGN)]) assert.equal((await failed(await ask()))[0], 403);
  await json(await asHandle(ASKS.hmac));
  await amend(world, 'credentials', sql`id = ${handleId}`, { revokedAt: new Date(), revokedBy: ADA });
  later();
  const [revoked, calls] = await cost(() => asHandle(ASKS.hmac));
  assert.deepEqual([(await failed(revoked))[0], calls], [401, ['use']]);
});

test("a presigned URL lasts no longer than its credential's end, the vault's word: a handle's, a session's hard end, a session above it's", async () => {
  const lasting = async (answer: Response) => {
    const { url, expiresAt } = await json<{ url: string; expiresAt: string }>(answer);
    return { seconds: Number(new URL(url).searchParams.get('X-Amz-Expires')), expiresAt: Date.parse(expiresAt) };
  };
  const PRESIGN = { presign: { credential: 's3', path: '/bucket/report.pdf', expiresIn: 3600 } };
  assert.equal((await lasting(await asHandle({ presign: { ...PRESIGN.presign, expiresIn: 900 } }))).seconds, 900);
  const end = Date.now() + 120_000;
  await amend(world, 'credentials', sql`id = ${handleId}`, { expiresAt: new Date(end) });
  later();
  const capped = await lasting(await asHandle(PRESIGN));
  assert.ok(capped.seconds <= 120 && capped.seconds >= 118, String(capped.seconds));
  assert.ok(capped.expiresAt <= end);
  const brief = await sessionOf({ notAfter: new Date(Date.now() + 60_000) });
  assert.ok((await lasting(await asSession(brief, PRESIGN))).seconds <= 60);
  await amend(world, 'credentials', sql`id = ${deploy.id}`, { notAfter: new Date(Date.now() + 30_000) });
  const child = await sessionOf({ ancestors: JSON.stringify([deploy.id]) });
  later();
  assert.ok((await lasting(await asSession(child, PRESIGN))).seconds <= 30);
  const subtle = crypto.subtle;
  const sign = subtle.sign.bind(subtle);
  let slowed = false;
  subtle.sign = (async (...args: Parameters<typeof sign>) => {
    if (!slowed) {
      slowed = true;
      await new Promise((resolve) => setTimeout(resolve, 1_200));
    }
    return sign(...args);
  }) as typeof subtle.sign;
  let slow: { url: string; expiresAt: string };
  try {
    slow = await json(await asHandle(PRESIGN));
  } finally {
    subtle.sign = sign;
  }
  assert.ok(slowed);
  const query = new URL(slow.url).searchParams;
  const at = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/.exec(query.get('X-Amz-Date')!)!;
  const urlEnd = Date.UTC(+at[1]!, +at[2]! - 1, +at[3]!, +at[4]!, +at[5]!, +at[6]!) + Number(query.get('X-Amz-Expires')) * 1000;
  assert.equal(Date.parse(slow.expiresAt), urlEnd);
  assert.ok(urlEnd <= end);
  await amend(world, 'credentials', sql`id = ${handleId}`, { expiresAt: new Date(Date.now() + 500) });
  later();
  assert.equal((await failed(await asHandle(PRESIGN)))[0], 401);
});

test("a raw message signs nothing once its credential has ended, though it came within the minute: a handle's end, a session's hard end, a session above it's", async () => {
  const body = Buffer.alloc(64 * 1024, 'r');
  const digest = createHash('sha256').update(body).digest('hex');
  const signature = createHmac('sha256', WEBHOOK_SECRET).update(body).digest('hex');
  const slow = (until: number) => {
    let sent = 0;
    return new ReadableStream<Uint8Array>({
      pull: async (out) => {
        if (sent === body.length) return out.close();
        if (sent > 0) while (Date.now() <= until) await new Promise((resolve) => setTimeout(resolve, 25));
        out.enqueue(new Uint8Array(body.subarray(sent, sent + body.length / 2)));
        sent += body.length / 2;
      },
    }, { highWaterMark: 0 });
  };
  const headers = { 'content-type': 'application/octet-stream', 'content-length': String(body.length), 'content-digest': contentDigest(digest) };
  const ask = async (who: Held | 'handle', bytes: BodyInit) => {
    if (who === 'handle') return app.request('/use/market/prod?sign=sumsub-key', { method: 'POST', headers: { authorization: `Bearer ${handle}`, ...headers }, body: bytes, duplex: 'half' } as RequestInit);
    const proof = await createProof(who.key, { method: 'POST', url: `${PUBLIC_URL}/use?sign=sumsub-key`, token: who.token, nonce: await held(DEPLOY).nonce(), content: { headers: { 'content-digest': headers['content-digest'] }, body: digest } });
    return app.request('/use?sign=sumsub-key', { method: 'POST', headers: { authorization: `DPoP ${who.token}`, dpop: proof, ...headers }, body: bytes, duplex: 'half' } as RequestInit);
  };
  const ending = async (end: number, who: Held | 'handle', label: string) => {
    later();
    assert.equal((await json(await ask(who, new Uint8Array(body)))).signature, signature, label);
    later();
    const [late, calls] = await cost(() => ask(who, slow(end)));
    const text = await late.clone().text();
    assert.deepEqual([...(await failed(late)), calls], [503, 'late', ['use']], `${label}: ${text}`);
    assert.ok(!text.includes(signature), label);
  };
  const end = () => Date.now() + 1_500;
  const handleEnd = end();
  await amend(world, 'credentials', sql`id = ${handleId}`, { expiresAt: new Date(handleEnd) });
  await ending(handleEnd, 'handle', 'a handle');
  const briefEnd = end();
  await ending(briefEnd, await sessionOf({ notAfter: new Date(briefEnd) }), "a session's hard end");
  const aboveEnd = end();
  await amend(world, 'credentials', sql`id = ${deploy.id}`, { notAfter: new Date(aboveEnd) });
  await ending(aboveEnd, await sessionOf({ ancestors: JSON.stringify([deploy.id]) }), 'a session above it');
});
