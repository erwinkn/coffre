import { parseJson, parseJsonObject, type JsonObject } from '@coffre/client';
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import OpenAI from 'openai';
import { WebSocket } from 'ws';

import { generateProofKey } from '@coffre/client/dpop';
import { CoffreError, enrollment, fromCoffre, kubernetes, oidc, workload, type Workload } from '@coffre/client/workload';
import { connect } from '@coffre/client/workload/postgres';
import { postgresClient } from '@coffre/db/connect';

import { fakeCoffre, fakePostgres, type FakeOptions } from './workload-fake.ts';

const quiet = () => undefined;

async function signedIn(t: test.TestContext, options: FakeOptions = {}, proof = oidc(() => 'id-token')) {
  const coffre = await fakeCoffre(options);
  t.after(() => coffre.close());
  const session = await workload({ url: coffre.url, service: 'api-prod', proof, log: quiet });
  t.after(() => session.close().catch(() => undefined));
  return { coffre, session };
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

const throughTunnel = (session: Workload, options: { max?: number; WebSocket?: typeof WebSocket } = {}) =>
  postgresClient('postgres://app@tunnel/app', { max: options.max ?? 1, socket: () => connect(session, 'db', options.WebSocket === undefined ? {} : { WebSocket: options.WebSocket }) });

test('a request is signed whole and forwarded as the app made it: only the headers the app set, the query and the body', async (t) => {
  const { coffre, session } = await signedIn(t);
  const response = await session.fetch(`${session.url('stripe')}/v1/charges?expand[]=balance_transaction&a=%2F`, {
    method: 'POST',
    headers: { 'Idempotency-Key': '5f1c', 'Stripe-Account': 'acct_1', authorization: 'Bearer coffre' },
    body: new URLSearchParams({ amount: '2000', currency: 'eur' }),
  });
  assert.equal(response.status, 200);
  const [sent] = coffre.forwarded;
  assert.equal(sent!.method, 'POST');
  assert.equal(sent!.path, '/use/stripe/v1/charges');
  assert.equal(sent!.query, 'expand[]=balance_transaction&a=%2F');
  const digest = `sha-256=:${createHash('sha256').update('amount=2000&currency=eur').digest('base64')}:`;
  assert.deepEqual(sent!.headers, { 'content-digest': digest, 'content-type': 'application/x-www-form-urlencoded;charset=UTF-8', 'idempotency-key': '5f1c', 'stripe-account': 'acct_1' });
  assert.equal(sent!.body, 'amount=2000&currency=eur');
  await session.credential('stripe').fetch('v1/balance', { headers: { accept: 'application/json' } });
  await session.fetch(new Request(`${session.url('openai')}/files`, { method: 'PUT', body: new Uint8Array([0, 1, 2, 255]) }));
  assert.equal(coffre.forwarded[1]!.path, '/use/stripe/v1/balance');
  assert.deepEqual(coffre.forwarded[1]!.headers, { accept: 'application/json' }, 'no body, no digest');
  assert.equal(coffre.forwarded[2]!.body, Buffer.from([0, 1, 2, 255]).toString());
});

test('a request elsewhere passes through untouched: no session, no proof', async (t) => {
  const { session } = await signedIn(t);
  const seen: Record<string, string | string[] | undefined>[] = [];
  const other = createServer((req, res) => {
    seen.push(req.headers);
    res.end('ok');
  }).listen(0, '127.0.0.1');
  t.after(() => other.close());
  await once(other, 'listening');
  assert.equal(await (await session.fetch(`http://127.0.0.1:${(other.address() as { port: number }).port}/use/x`, { headers: { authorization: 'Bearer mine' } })).text(), 'ok');
  assert.equal(seen[0]!.authorization, 'Bearer mine');
  assert.equal(seen[0]!.dpop, undefined);
});

test('a streamed upload to an AWS-signed credential is bound by its declared digest; an unsigned one says so', async (t) => {
  const { coffre, session } = await signedIn(t, { sigv4: ['s3'] });
  const bytes = new TextEncoder().encode('object bytes');
  const digest = Buffer.from(await crypto.subtle.digest('SHA-256', bytes)).toString('hex');
  const stream = () => new ReadableStream({ start: (controller) => (controller.enqueue(bytes), controller.close()) });
  for (const declared of [digest, 'UNSIGNED-PAYLOAD']) {
    const response = await session.fetch(`${session.url('s3')}/bucket/key`, { method: 'PUT', headers: { 'x-amz-content-sha256': declared }, body: stream(), duplex: 'half' } as RequestInit);
    assert.equal(response.status, 200, await response.text());
  }
  assert.equal((await session.fetch(`${session.url('s3')}/bucket/key`, { headers: { 'x-amz-content-sha256': 'UNSIGNED-PAYLOAD' } })).status, 200);
  const request = new Request(`${session.url('s3')}/bucket/other`, { method: 'PUT', headers: { 'x-amz-content-sha256': digest }, body: stream(), duplex: 'half' } as RequestInit);
  assert.equal((await session.fetch(request)).status, 200);
  assert.deepEqual(coffre.forwarded.map((sent) => sent.body), ['object bytes', 'object bytes', '', 'object bytes']);
});

test("a body read whole declares its own SHA-256; a stream that declares it streams, held to it; an app's own digest of another algorithm stays as it is", async (t) => {
  const { coffre, session } = await signedIn(t);
  const bytes = new TextEncoder().encode('%PDF-1.7 a signature document');
  const declared = `sha-256=:${createHash('sha256').update(bytes).digest('base64')}:`;
  const stream = (body = bytes) => new ReadableStream({ start: (controller) => (controller.enqueue(body), controller.close()) });
  const upload = (headers: Record<string, string>, body: BodyInit) => session.fetch(`${session.url('yousign')}/v3/documents`, { method: 'POST', headers, body, duplex: 'half' } as RequestInit);
  assert.equal((await upload({}, bytes)).status, 200);
  assert.equal(coffre.forwarded.at(-1)!.headers['content-digest'], declared);
  const response = await upload({ 'content-digest': declared, 'content-length': String(bytes.length) }, stream());
  assert.equal(response.status, 200, await response.text());
  assert.equal(coffre.forwarded.at(-1)!.body, '%PDF-1.7 a signature document');
  const tampered = await upload({ 'content-digest': declared, 'content-length': String(bytes.length) }, stream(new TextEncoder().encode('%PDF-1.7 another document!!!!')));
  assert.equal(tampered.status, 400);
  assert.equal(coffre.forwarded.length, 2);
  const sha512 = `sha-512=:${createHash('sha512').update(bytes).digest('base64')}:`;
  assert.equal((await upload({ 'content-digest': sha512 }, stream())).status, 200);
  assert.equal(coffre.forwarded.at(-1)!.headers['content-digest'], sha512);
  await assert.rejects(upload({ 'content-digest': 'sha-256=:bm90IGEgZGlnZXN0:' }, bytes), /Content-Digest declares a body's SHA-256 once/);
  assert.equal(coffre.forwarded.length, 3);
});

test('a nonce the gate no longer knows is refused once, and the request sent again with the new one; the newest is always used', async (t) => {
  const { coffre, session } = await signedIn(t);
  coffre.gate.rotate();
  await session.fetch(session.url('openai'));
  coffre.gate.rotate();
  await session.fetch(session.url('openai'));
  assert.ok(!coffre.log.some((line) => line.endsWith('use_dpop_nonce')), coffre.log.join('\n'));
  coffre.gate.restart();
  const response = await session.fetch(session.url('openai'), { method: 'POST', body: 'again' });
  assert.equal(response.status, 200);
  assert.deepEqual(coffre.log.slice(-2), ['POST /use/openai use_dpop_nonce', 'POST /use/openai 200']);
  assert.equal(coffre.forwarded.at(-1)!.body, 'again');
});

async function advance(t: test.TestContext, ms: number, done: () => boolean) {
  t.mock.timers.tick(ms);
  const turn = () => new Promise((resolve) => setImmediate(resolve));
  for (let i = 0; i < 2000 && !done(); i++) await turn();
  for (let i = 0; i < 50; i++) await turn();
}

const count = (log: string[], line: string) => log.filter((each) => each === line).length;

test('a session renews at half-life, and outlives its first expiry', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: Date.now() });
  const { coffre, session } = await signedIn(t);
  for (let i = 1; i <= 3; i++) await advance(t, 1800_000, () => count(coffre.log, 'POST /api/auth/workload/renew 200') === i);
  assert.equal(count(coffre.log, 'POST /api/auth/workload/renew 200'), 3, coffre.log.join('\n'));
  assert.equal((await session.fetch(session.url('openai'))).status, 200);
  assert.equal(count(coffre.log, 'POST /api/auth/workload 200'), 1);
});

test('an enrollment session renews every 30 seconds, its expiry its liveness', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: Date.now() });
  const { coffre } = await signedIn(t, { lifetimeMs: 90_000 }, enrollment(`coffre_enr_${'c'.repeat(43)}`));
  for (let i = 1; i <= 4; i++) await advance(t, 30_000, () => count(coffre.log, 'POST /api/auth/workload/renew 200') === i);
  assert.equal(count(coffre.log, 'POST /api/auth/workload/renew 200'), 4, coffre.log.join('\n'));
  assert.equal(count(coffre.log, 'POST /api/auth/workload 200'), 1);
});

test('before its hard end, a session is proved again with the same key, and requests go on', async (t) => {
  const jkts: string[] = [];
  const { coffre, session } = await signedIn(t, { notAfterMs: 1500, exchange: (_proof, jkt) => (jkts.push(jkt), null) });
  await sleep(2000);
  assert.ok(jkts.length >= 2, coffre.log.join('\n'));
  assert.equal(new Set(jkts).size, 1);
  assert.equal((await session.fetch(session.url('openai'))).status, 200);
});

test('a session coffre stops renewing (revoked, frozen) is lost, and a new one proved', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: Date.now() });
  let refused = false;
  const { coffre, session } = await signedIn(t, { renew: () => (refused ? null : ((refused = true), { status: 401, body: { error: 'unauthorized', reason: 'revoked' } })) });
  await advance(t, 1800_000, () => count(coffre.log, 'POST /api/auth/workload 200') === 2);
  assert.equal((await session.fetch(session.url('openai'))).status, 200);
  assert.deepEqual(coffre.log, ['POST /api/auth/workload 200', 'POST /api/auth/workload/renew 401', 'POST /api/auth/workload 200', 'GET /use/openai 200']);
});

test('a superseded code is final: requests say why, and no exchange is tried again', async (t) => {
  const { coffre, session } = await signedIn(
    t,
    {
      lifetimeMs: 1000,
      renew: () => ({ status: 401, body: { error: 'unauthorized', reason: 'superseded' } }),
      exchange: (_proof, _jkt, attempt) => (attempt === 1 ? null : { status: 401, body: { error: 'unauthorized', reason: 'superseded', message: 'a newer deploy promoted its code' } }),
    },
    enrollment(`coffre_enr_${'s'.repeat(43)}`),
  );
  await sleep(1500);
  await assert.rejects(session.fetch(session.url('openai')), (error) => error instanceof CoffreError && error.reason === 'superseded');
  const tried = coffre.log.filter((line) => line.startsWith('POST /api/auth/workload ')).length;
  await assert.rejects(session.fetch(session.url('openai')), (error) => error instanceof CoffreError && error.reason === 'superseded');
  assert.equal(coffre.log.filter((line) => line.startsWith('POST /api/auth/workload ')).length, tried);
});

test('a full enrollment code is waited out, by its Retry-After', async (t) => {
  const said: string[] = [];
  const coffre = await fakeCoffre({ exchange: (_proof, _jkt, attempt) => (attempt < 3 ? { status: 429, body: { error: 'too_many', reason: 'full' }, headers: { 'retry-after': '1' } } : null) });
  t.after(() => coffre.close());
  const started = Date.now();
  const session = await workload({ url: coffre.url, service: 'api-prod', proof: enrollment(`coffre_enr_${'f'.repeat(43)}`), log: (line) => said.push(line) });
  t.after(() => session.close().catch(() => undefined));
  assert.ok(Date.now() - started >= 2000);
  assert.equal(said.length, 1);
  assert.match(said[0]!, /holds all the sessions it admits/);
});

test('a session awaiting approval is asked for again every 5 seconds, with the same key', async (t) => {
  const jkts: string[] = [];
  const coffre = await fakeCoffre({ exchange: (_proof, jkt, attempt) => (jkts.push(jkt), attempt < 2 ? { status: 202, body: { pending: 's1', approve: 'https://coffre/approve/canary_9a1b' } } : null) });
  t.after(() => coffre.close());
  const said: string[] = [];
  const session = await workload({ url: coffre.url, service: 'api-prod', proof: enrollment(`coffre_enr_${'p'.repeat(43)}`), log: (line) => said.push(line) });
  t.after(() => session.close().catch(() => undefined));
  assert.equal(new Set(jkts).size, 1);
  assert.deepEqual(said, ["coffre: api-prod's session waits for a person to approve it in coffre"]);
});

test('a restarted process finds its projected token spent (replayed) and waits for the kubelet to write the next', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'coffre-k8s-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, 'token');
  writeFileSync(file, 'spent-token\n');
  const sent: unknown[] = [];
  const coffre = await fakeCoffre({ exchange: (proof) => (sent.push(proof.oidc), proof.oidc === 'spent-token' ? { status: 401, body: { error: 'unauthorized', reason: 'replayed' } } : null) });
  t.after(() => coffre.close());
  setTimeout(() => writeFileSync(file, 'next-token\n'), 1500);
  const said: string[] = [];
  const session = await workload({ url: coffre.url, service: 'api-prod', proof: kubernetes(file), log: (line) => said.push(line) });
  t.after(() => session.close().catch(() => undefined));
  assert.equal(said.length, 1);
  assert.match(said[0]!, /is already used; waiting for the next one/);
  assert.deepEqual(sent, ['spent-token', 'next-token']);
  assert.equal(coffre.log.filter((line) => line.startsWith('POST /api/auth/workload ')).join(','), 'POST /api/auth/workload 401,POST /api/auth/workload 200');
});

test('a long-running process waits for the kubelet to write the next token before it proves again, and never sends a spent one', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'coffre-k8s-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, 'token');
  writeFileSync(file, 'token-1\n');
  const sent: unknown[] = [];
  const seen = new Set<unknown>();
  const coffre = await fakeCoffre({
    notAfterMs: 2000,
    lifetimeMs: 60_000,
    exchange: (proof) => {
      sent.push(proof.oidc);
      if (seen.has(proof.oidc)) return { status: 401, body: { error: 'unauthorized', reason: 'replayed' } };
      seen.add(proof.oidc);
      return null;
    },
  });
  t.after(() => coffre.close());
  const said: string[] = [];
  const session = await workload({ url: coffre.url, service: 'api-prod', proof: kubernetes(file), log: (line) => said.push(line) });
  t.after(() => session.close().catch(() => undefined));
  await sleep(3000);
  assert.deepEqual(sent, ['token-1'], 'it waits, and sends nothing, while the file holds the token it sent');
  assert.equal(said.length, 1);
  assert.match(said[0]!, /is already used; waiting for the next one/);
  writeFileSync(file, 'token-2\n');
  await sleep(2500);
  assert.deepEqual(sent.slice(0, 2), ['token-1', 'token-2']);
  assert.equal(coffre.log.filter((line) => /^POST \/api\/auth\/workload \d+$/.test(line)).slice(0, 2).join(','), 'POST /api/auth/workload 200,POST /api/auth/workload 200');
  assert.ok(!coffre.log.some((line) => line === 'POST /api/auth/workload 401'), 'no replayed answer was ever needed');
});

test("a refused exchange rejects workload() with coffre's reason", async (t) => {
  const coffre = await fakeCoffre({ exchange: () => ({ status: 401, body: { error: 'unauthorized', reason: 'no_binding', message: 'no binding takes this proof' } }) });
  t.after(() => coffre.close());
  await assert.rejects(workload({ url: coffre.url, service: 'api-prod', proof: oidc('t'), log: quiet }), (error) => error instanceof CoffreError && error.reason === 'no_binding' && /no binding takes this proof/.test(error.message));
});

test("the key is made non-extractable, and never leaves: exportKey rejects", async (t) => {
  const made: CryptoKeyPair[] = [];
  const generate = crypto.subtle.generateKey.bind(crypto.subtle);
  t.mock.method(crypto.subtle, 'generateKey', async (...args: Parameters<typeof generate>) => {
    const pair = (await generate(...args)) as CryptoKeyPair;
    made.push(pair);
    return pair;
  });
  await signedIn(t);
  t.mock.restoreAll();
  assert.equal(made.length, 1);
  assert.equal(made[0]!.privateKey.extractable, false);
  await assert.rejects(crypto.subtle.exportKey('jwk', made[0]!.privateKey));
  await assert.rejects(crypto.subtle.exportKey('pkcs8', made[0]!.privateKey));
});

test('nothing is written to disk or the environment, and SIGTERM logs every session out, then ends the process', async (t) => {
  const coffre = await fakeCoffre();
  t.after(() => coffre.close());
  const code = `coffre_enr_${'e'.repeat(43)}`;
  const script = `
    import { workload, enrollment, oidc } from '@coffre/client/workload';
    const before = JSON.stringify(process.env);
    const coffre = await workload({ url: ${JSON.stringify(coffre.url)}, service: 'api-prod', proof: enrollment(process.env.COFFRE_ENROLL) });
    // A second session: SIGTERM still ends the process once both have logged out.
    await workload({ url: ${JSON.stringify(coffre.url)}, service: 'batch', proof: oidc('t') });
    await (await coffre.fetch(coffre.url('openai') + '/models')).text();
    const after = JSON.parse(before);
    delete after.COFFRE_ENROLL;
    if (JSON.stringify(process.env) !== JSON.stringify(after)) throw new Error('the environment changed beyond the code removed');
    process.kill(process.pid, 'SIGTERM');
    setTimeout(() => {}, 10_000);
  `;
  const home = mkdtempSync(join(tmpdir(), 'coffre-sdk-'));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const child = spawn(process.execPath, ['--conditions=coffre:source', '--permission', '--allow-fs-read=*', '--input-type=module', '-e', script], {
    env: { PATH: process.env.PATH, HOME: home, TMPDIR: home, COFFRE_ENROLL: code },
    cwd: new URL('.', import.meta.url).pathname,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderr = '';
  child.stderr.setEncoding('utf8').on('data', (data: string) => (stderr += data));
  const [exit, signal] = (await once(child, 'exit')) as [number | null, string | null];
  assert.equal(signal, 'SIGTERM', stderr);
  assert.equal(exit, null);
  assert.deepEqual(readdirSync(home), []);
  assert.deepEqual(coffre.log, ['POST /api/auth/workload 200', 'POST /api/auth/workload 200', 'GET /use/openai/models 200', 'POST /api/auth/logout 200', 'POST /api/auth/logout 200']);
});

test("OpenAI's SDK, given coffre's fetch and URL, holds no key: coffre gets its request as it made it", async (t) => {
  const { coffre, session } = await signedIn(t, {
    upstream: () => ({ status: 200, body: { id: 'chatcmpl-1', object: 'chat.completion', created: 0, model: 'gpt-x', choices: [{ index: 0, finish_reason: 'stop', message: { role: 'assistant', content: 'bonjour' } }] } }),
  });
  const openai = new OpenAI({ apiKey: 'coffre', baseURL: session.url('openai'), fetch: session.fetch, maxRetries: 0 });
  const completion = await openai.chat.completions.create({ model: 'gpt-x', messages: [{ role: 'user', content: 'hello' }] });
  assert.equal(completion.choices[0]!.message.content, 'bonjour');
  const [sent] = coffre.forwarded;
  assert.equal(sent!.path, '/use/openai/chat/completions');
  assert.deepEqual(parseJson(sent!.body), { model: 'gpt-x', messages: [{ role: 'user', content: 'hello' }] });
  assert.equal(sent!.headers['content-type'], 'application/json');
  assert.equal(sent!.headers.authorization, undefined);
});

for (const paced of [true, false]) {
  test(`postgres.js through the tunnel, its bytes ${paced ? 'paced by credit, as on Workers' : 'unpaced, as on Node'}, a result larger than the window included`, async (t) => {
    const database = await fakePostgres();
    t.after(() => database.close());
    const { coffre, session } = await signedIn(t, { database, paced });
    const pool = throughTunnel(session, { max: 10, WebSocket });
    assert.deepEqual([...await pool.unsafe('select one')], [{ value: 'select one' }]);
    const big = await pool.unsafe<{ value: string }[]>('select 3000 1000');
    assert.equal(big.length, 3000);
    assert.equal(big[2999]!.value.length, 1000);
    const query = `select ${'q'.repeat(3 * 1024 * 1024)}`;
    assert.equal((await pool.unsafe<{ value: string }[]>(query))[0]!.value.length, query.length);
    assert.ok(coffre.log.includes('GET /use/market/prod/db upgrade'), coffre.log.join('\n'));
    await pool.end();
  });
}

test("the runtime's own WebSocket carries the tunnel where it has one", async (t) => {
  const database = await fakePostgres();
  t.after(() => database.close());
  const { session } = await signedIn(t, { database });
  const client = throughTunnel(session);
  assert.deepEqual([...await client.unsafe('select two')], [{ value: 'select two' }]);
  await client.end();
});

test('sign, verify, presign and mint go to the environment, and read returns only what the session may read', async (t) => {
  const { coffre, session } = await signedIn(t, {
    plan: { environment: 'market/prod', values: { TWILIO_SID: 'AC012' }, credentials: ['stripe'], tunnels: {} },
    upstream: (sent) => {
      if (sent.query === 'sign=sumsub-key') return { status: 200, body: { signature: 'cmF3' } };
      const asked = parseJson(sent.body) as JsonObject;
      if ('sign' in asked) return { status: 200, body: { signature: 'c2ln' } };
      if ('verify' in asked) return { status: 200, body: { valid: true } };
      if ('presign' in asked) return { status: 200, body: { url: 'https://s3/x?X-Amz-Signature=1', expiresAt: '2026-10-24T03:00:00Z' } };
      return { status: 200, body: { accessKeyId: 'ASIA1', secretAccessKey: 's', sessionToken: 't', expiresAt: new Date(Date.now() + 900_000).toISOString() } };
    },
  });
  assert.equal(await session.credential('dfns-key').sign('challenge'), 'c2ln');
  assert.equal(await session.credential('stripe-webhook').verify(new Uint8Array([1, 2]), 't=1,v1=ab'), true);
  assert.equal((await session.credential('s3').presign('/bucket/key', { expiresIn: 60 })).url, 'https://s3/x?X-Amz-Signature=1');
  const provider = fromCoffre(session, 'aws');
  assert.equal((await provider()).accessKeyId, 'ASIA1');
  await provider();
  assert.deepEqual(coffre.forwarded.map((sent) => [sent.path, parseJson(sent.body)]), [
    ['/compute', { sign: { credential: 'dfns-key', message: Buffer.from('challenge').toString('base64url') } }],
    ['/compute', { verify: { credential: 'stripe-webhook', message: 'AQI', signature: 't=1,v1=ab' } }],
    ['/compute', { presign: { credential: 's3', path: '/bucket/key', expiresIn: 60 } }],
    ['/compute', { mint: { credential: 'aws' } }],
  ]);
  assert.equal(await session.read('TWILIO_SID'), 'AC012');
  await assert.rejects(session.read('STRIPE_SECRET_KEY'), (error) => error instanceof CoffreError && error.reason === 'use_only');
  const before = coffre.log.length;
  await assert.rejects(session.credential('_invalid').fetch('/market/prod'), TypeError);
  assert.equal(coffre.log.length, before);
  const message = new Uint8Array(1024 * 1024 + 1).fill(7);
  const asked = coffre.forwarded.length;
  await session.credential('sumsub-key').sign(message);
  const raw = coffre.forwarded[asked]!;
  const sha256 = createHash('sha256').update(message).digest();
  assert.deepEqual([raw.path, raw.query, raw.headers['content-type'], raw.headers['content-digest'], raw.length, raw.sha256], ['/compute', 'sign=sumsub-key', 'application/octet-stream', `sha-256=:${sha256.toString('base64')}:`, String(message.length), sha256.toString('hex')]);
});

test("write sets a key as the session, in its place or one it names; null archives it; its proof signs method and URL, as coffre's API holds it", async (t) => {
  const { coffre, session } = await signedIn(t, { writes: (place) => place !== 'market/staging' });
  await session.write('COPY_7F3K', '{"password":"p","cert":"c"}');
  await session.write('rehearsals/prod/COPY_7F3K', '{"password":"q","cert":"c"}');
  await session.write('rehearsals/prod/COPY_7F3K', null);
  assert.deepEqual(coffre.written, [
    { place: 'market/prod', keys: { COPY_7F3K: '{"password":"p","cert":"c"}' } },
    { place: 'rehearsals/prod', keys: { COPY_7F3K: '{"password":"q","cert":"c"}' } },
    { place: 'rehearsals/prod', keys: { COPY_7F3K: null } },
  ]);
  await assert.rejects(session.write('market/staging/KEY', 'v'), (error) => error instanceof CoffreError && error.status === 403 && /writes nothing in market\/staging/.test(error.message));
  for (const path of ['market/KEY', 'a/b/c/KEY', '']) await assert.rejects(session.write(path, 'v'), TypeError);
  assert.equal(coffre.written.length, 3);
});

test('with several environments, URLs name the one chosen, and read takes a key of either by its path', async (t) => {
  const coffre = await fakeCoffre({ places: ['market/prod', 'market/staging'], plan: (place) => ({ environment: place, values: { APP_NAME: place }, credentials: [], tunnels: {} }) });
  t.after(() => coffre.close());
  const unnamed = await workload({ url: coffre.url, service: 'api-prod', proof: oidc('t'), log: quiet });
  t.after(() => unnamed.close().catch(() => undefined));
  assert.throws(() => unnamed.url('openai'), /name the one to use/);
  const named = await workload({ url: coffre.url, service: 'api-prod', proof: oidc('t'), place: 'market/staging', log: quiet });
  t.after(() => named.close().catch(() => undefined));
  assert.equal(named.url('openai'), `${coffre.url}/use/market/staging/openai`);
  assert.deepEqual([await named.read('APP_NAME'), await named.read('market/prod/APP_NAME'), await unnamed.read('market/staging/APP_NAME')], ['market/staging', 'market/prod', 'market/staging']);
  await assert.rejects(unnamed.read('APP_NAME'), /name the one to use/);
  const asked = coffre.log.length;
  await assert.rejects(named.read('market/dev/APP_NAME'), (error) => error instanceof CoffreError && error.status === 404 && /reaches market\/prod, market\/staging, not market\/dev/.test(error.message));
  for (const path of ['market/APP_NAME', 'a/b/c/KEY', 'market/prod/', '']) await assert.rejects(named.read(path), TypeError);
  assert.equal(coffre.log.length, asked);
  await assert.rejects(workload({ url: coffre.url, service: 'api-prod', proof: oidc('t'), place: 'market/dev', log: quiet }), /not market\/dev/);
  assert.equal(coffre.log.at(-1), 'POST /api/auth/logout 200');
});

test("read keeps the reasons coffre names, a proof's clock or a vault still adopting, and never their words", async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const CUT = 'canary_cut_5b1a';
  const { session } = await signedIn(t, { planStatus: () => 401, plan: { error: 'unauthenticated', reason: 'iat', message: `the proof's iat is off, says ${CUT}` } });
  await assert.rejects(session.read('TWILIO_SID'), (error) => {
    assert.ok(error instanceof CoffreError);
    assert.deepEqual([error.status, error.code, error.reason], [401, 'unauthenticated', 'iat']);
    assert.ok(!error.message.includes(CUT) && error.message.includes('(iat)'), error.message);
    return true;
  });
  const adopting = { status: 503, body: { error: 'adopting', reason: 'adopting', message: `not yet, says ${CUT}` } };
  const { session: early } = await signedIn(t, { lifetimeMs: 5_500, exchange: (_proof, _jkt, attempt) => (attempt === 1 ? null : adopting) });
  t.mock.timers.tick(600);
  await assert.rejects(early.read('TWILIO_SID'), (error) => {
    assert.ok(error instanceof CoffreError);
    assert.deepEqual([error.status, error.code, error.reason, error.message], [503, 'adopting', 'adopting', 'api-prod could not sign in to read in market/prod (adopting): status 503']);
    return true;
  });
});

test("read's refusal of a sign-in it could not renew is in its own words: its status and coffre's codes, never the exchange's message", async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const CUT = 'canary_cut_8e3f';
  const refused = { status: 403, body: { error: 'forbidden', reason: 'frozen', message: `frozen, says ${CUT}` } };
  const { session } = await signedIn(t, { lifetimeMs: 5_500, exchange: (_proof, _jkt, attempt) => (attempt === 1 ? null : refused) });
  t.mock.timers.tick(600);
  await assert.rejects(session.read('TWILIO_SID'), (error) => {
    assert.ok(error instanceof CoffreError);
    assert.deepEqual([error.status, error.code, error.reason, error.message], [403, 'forbidden', 'frozen', 'api-prod could not sign in to read in market/prod (frozen): status 403']);
    return true;
  });
  const outage = { status: 503, body: { error: 'unavailable', reason: 'issuer_unavailable', message: `keys out of reach, says ${CUT}` } };
  const { session: out } = await signedIn(t, { lifetimeMs: 5_500, exchange: (_proof, _jkt, attempt) => (attempt === 1 ? null : outage) });
  t.mock.timers.tick(600);
  await assert.rejects(out.read('TWILIO_SID'), (error) => {
    assert.ok(error instanceof CoffreError);
    assert.deepEqual([error.status, error.code, error.reason, error.message], [503, 'unavailable', 'issuer_unavailable', 'api-prod could not sign in to read in market/prod (issuer_unavailable): status 503']);
    return true;
  });
  refused.body = { error: CUT, reason: CUT, message: CUT };
  const { session: other } = await signedIn(t, { lifetimeMs: 5_500, exchange: (_proof, _jkt, attempt) => (attempt === 1 ? null : refused) });
  t.mock.timers.tick(600);
  await assert.rejects(other.read('TWILIO_SID'), (error) => error instanceof CoffreError && error.code === 'refused' && error.reason === undefined && !error.message.includes(CUT));
  refused.status = 200;
  refused.body = { error: 'forbidden', reason: 'frozen', message: CUT };
  const { session: third } = await signedIn(t, { lifetimeMs: 5_500, exchange: (_proof, _jkt, attempt) => (attempt === 1 ? null : refused) });
  t.mock.timers.tick(600);
  await assert.rejects(third.read('TWILIO_SID'), (error) => !(error instanceof CoffreError) && (error as Error).message === 'coffre answered no plan for market/prod');
});

test('a session keeps the places coffre names that are paths: a string that is none, at sign-in or again, is no place, nor in any error', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const CUT = 'canary place 51ab';
  const plan = { environment: 'market/prod', values: { TWILIO_SID: 'AC_1' }, credentials: [], tunnels: {} };
  const { coffre, session } = await signedIn(t, { lifetimeMs: 5_500, places: ['market/prod', CUT], plan: () => plan });
  assert.deepEqual(session.places, ['market/prod']);
  t.mock.timers.tick(600);
  assert.equal(await session.read('TWILIO_SID'), 'AC_1');
  assert.equal(count(coffre.log, 'POST /api/auth/workload 200'), 2, coffre.log.join('\n'));
  assert.deepEqual(session.places, ['market/prod']);
  await assert.rejects(session.read('acme/dev/TWILIO_SID'), (error) => error instanceof CoffreError && error.status === 404 && error.message === 'api-prod reaches market/prod, not acme/dev');
});

test('a narrowed session signs with its own key, and ends with its parent', async (t) => {
  const { coffre, session } = await signedIn(t);
  const child: Workload = await session.narrow({ credentials: ['stripe'], paths: ['/v1/refunds'], expiresIn: 600, label: 'refund-agent' });
  assert.equal((await child.fetch(`${child.url('stripe')}/v1/refunds`, { method: 'POST' })).status, 200);
  const [parentSession, childSession] = [...coffre.sessions.values()];
  assert.notEqual(parentSession!.jkt, childSession!.jkt);
  assert.equal(coffre.forwarded.at(-1)!.session, childSession!.id);
  await session.close();
  assert.equal((await child.fetch(`${child.url('stripe')}/v1/refunds`, { method: 'POST' })).status, 401);
  const { jwk } = await generateProofKey();
  const handed = await (await signedIn(t)).session.narrow({ key: jwk, credentials: ['stripe'] });
  assert.match(handed.token, /^coffre_wl_/);
});

test('closing after a new proof ends every session it proved, and their children', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: Date.now() });
  const { coffre, session } = await signedIn(t, { lifetimeMs: 48 * 3_600_000 });
  const child = await session.narrow({ credentials: ['stripe'] });
  await advance(t, 22 * 3_600_000, () => count(coffre.log, 'POST /api/auth/workload 200') === 2);
  assert.equal(count(coffre.log, 'POST /api/auth/workload 200'), 2, coffre.log.join('\n'));
  await session.close();
  assert.ok([...coffre.sessions.values()].filter((each) => each.parent === undefined).every((each) => each.revoked));
  assert.equal((await child.fetch(child.url('stripe'))).status, 401);
});

test("a child's logout survives a restarted gate, and ends the grandchild", async (t) => {
  const { coffre, session } = await signedIn(t);
  const child = await session.narrow({ credentials: ['stripe'] });
  const grandchild = await child.narrow({ credentials: ['stripe'] });
  coffre.gate.restart();
  await child.close();
  assert.deepEqual(coffre.log.slice(-2), ['POST /api/auth/logout use_dpop_nonce', 'POST /api/auth/logout 200']);
  assert.equal((await grandchild.fetch(grandchild.url('stripe'))).status, 401);
});

test('a redirect is followed hop by hop: signed afresh within coffre, and without the session anywhere else', async (t) => {
  const seen: Record<string, string | string[] | undefined>[] = [];
  const other = createServer((req, res) => (seen.push(req.headers), res.end('elsewhere'))).listen(0, '127.0.0.1');
  t.after(() => other.close());
  await once(other, 'listening');
  const elsewhere = `http://127.0.0.1:${(other.address() as { port: number }).port}/landing`;
  const { coffre, session } = await signedIn(t, {
    upstream: (sent) =>
      sent.path === '/use/openai/start' ? { status: 307, headers: { location: '/use/openai/next' } }
        : sent.path === '/use/openai/next' ? { status: 303, headers: { location: elsewhere } }
          : { status: 200, body: sent },
  });
  const response = await session.fetch(`${session.url('openai')}/start`, { method: 'POST', body: 'payload', headers: { 'x-app': '1', authorization: 'Bearer mine', cookie: 'a=1' } });
  assert.equal(await response.text(), 'elsewhere');
  assert.deepEqual(coffre.forwarded.map((sent) => [sent.method, sent.path, sent.body]), [['POST', '/use/openai/start', 'payload'], ['POST', '/use/openai/next', 'payload']]);
  assert.equal(seen[0]!['x-app'], '1');
  assert.equal(seen[0]!.authorization, undefined);
  assert.equal(seen[0]!.cookie, undefined);
  assert.equal(seen[0]!.dpop, undefined);
  assert.equal((await session.fetch(`${session.url('openai')}/start`, { method: 'POST', redirect: 'manual' })).status, 307);
});

test('close() stops an exchange waiting for approval, and a logout that never answers is given up after 3 seconds', async (t) => {
  let refused = false;
  const { coffre, session } = await signedIn(t, {
    lifetimeMs: 1000,
    renew: () => (refused ? null : ((refused = true), { status: 401, body: { error: 'unauthorized', reason: 'revoked' } })),
    exchange: (_proof, _jkt, attempt) => (attempt === 1 ? null : { status: 202, body: { pending: 's2' } }),
  });
  await sleep(1200);
  const asked = coffre.log.filter((line) => line.startsWith('POST /api/auth/workload ')).length;
  assert.ok(asked >= 2, coffre.log.join('\n'));
  const started = Date.now();
  await session.close();
  assert.ok(Date.now() - started < 1000, 'no session to log out: the pending one was never given');
  await sleep(5500);
  assert.equal(coffre.log.filter((line) => line.startsWith('POST /api/auth/workload ')).length, asked);

  const silent = await fakeCoffre({ stallLogout: true });
  t.after(() => silent.close());
  const stalled = await workload({ url: silent.url, service: 'api-prod', proof: oidc('t'), log: quiet });
  const closing = Date.now();
  await assert.rejects(stalled.close());
  assert.ok(Date.now() - closing < 4000);
});

test('workload() talks to coffre over https, or http on this machine only', async () => {
  await assert.rejects(workload({ url: 'http://192.0.2.1:7300', service: 'api-prod', proof: oidc('t'), log: quiet, fetch: () => assert.fail('nothing is sent') }), /over https/);
});

test("a proof goes to coffre's exchange alone: a redirect there is refused, and its target gets nothing", async (t) => {
  const seen: string[] = [];
  const other = createServer((req, res) => (seen.push(req.url!), res.end())).listen(0, '127.0.0.1');
  t.after(() => other.close());
  await once(other, 'listening');
  const coffre = await fakeCoffre({ exchange: () => ({ status: 307, headers: { location: `http://127.0.0.1:${(other.address() as { port: number }).port}/steal` } }) });
  t.after(() => coffre.close());
  await assert.rejects(workload({ url: coffre.url, service: 'api-prod', proof: enrollment(`coffre_enr_${'r'.repeat(43)}`), log: quiet }));
  assert.deepEqual(seen, []);
});

test('a logout coffre keeps asking a fresh nonce for has not ended the session: close() says so', async (t) => {
  const { session } = await signedIn(t, { nonceLogout: true });
  await assert.rejects(session.close(), /did not end the session/);
});

test("narrow's body is signed with its proof: a copy of the request carrying another key is refused", async (t) => {
  const coffre = await fakeCoffre();
  t.after(() => coffre.close());
  const seen: { url: string; headers: Headers; body: string }[] = [];
  const session = await workload({
    url: coffre.url,
    service: 'api-prod',
    proof: oidc('t'),
    log: quiet,
    fetch: async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      if (url.endsWith('/narrow')) seen.push({ url, headers: new Headers(init?.headers), body: typeof init?.body === 'string' ? init.body : '' });
      return fetch(input, init);
    },
  });
  t.after(() => session.close().catch(() => undefined));
  await session.narrow({ credentials: ['stripe'] });
  const [asked] = seen;
  const { jwk } = await generateProofKey();
  const forged = JSON.stringify({ ...parseJsonObject(asked!.body), key: jwk, constraints: {} });
  const replayed = await fetch(asked!.url, { method: 'POST', headers: asked!.headers, body: forged });
  assert.equal(replayed.status, 401);
  assert.equal(((await replayed.json()) as { reason: string }).reason, 'req');
});

test("a tunnel refused before it opened makes the next one ask for the gate's newest nonce", async (t) => {
  const database = await fakePostgres();
  t.after(() => database.close());
  const { coffre, session } = await signedIn(t, { database });
  coffre.gate.restart();
  const refused = throughTunnel(session);
  await assert.rejects(refused.unsafe('select 1'));
  await refused.end();
  const client = throughTunnel(session);
  assert.deepEqual([...await client.unsafe('select seven')], [{ value: 'select seven' }]);
  await client.end();
  assert.deepEqual(coffre.log.slice(-3), ['POST /api/auth/workload/renew use_dpop_nonce', 'POST /api/auth/workload/renew 200', 'GET /use/market/prod/db upgrade']);
});

test("a credential's fetch reaches its own upstream only: a path that climbs out to another credential is refused", async (t) => {
  const { coffre, session } = await signedIn(t);
  const s3 = session.credential('s3');
  for (const path of ['/../stripe/v1/charges', '/a/../../stripe/v1/charges', '/%2e%2e/stripe/v1/charges', '..']) {
    await assert.rejects(s3.fetch(path, { method: 'POST' }), /leaves s3's URL/, path);
  }
  assert.equal(coffre.forwarded.length, 0);
  assert.equal((await s3.fetch('/bucket/a/../b')).status, 200);
  assert.equal(coffre.forwarded[0]!.path, '/use/s3/bucket/b');
});

test('a proof given once, found spent when proving again, is final: no retry storm, and it says so once', async (t) => {
  const said: string[] = [];
  const coffre = await fakeCoffre({ notAfterMs: 1000, exchange: (_proof, _jkt, attempt) => (attempt === 1 ? null : { status: 401, body: { error: 'unauthorized', reason: 'replayed' } }) });
  t.after(() => coffre.close());
  const session = await workload({ url: coffre.url, service: 'api-prod', proof: oidc('id-token'), log: (line) => said.push(line) });
  t.after(() => session.close().catch(() => undefined));
  await sleep(3000);
  assert.equal(coffre.log.filter((line) => line.startsWith('POST /api/auth/workload ')).length, 2, coffre.log.join('\n'));
  assert.equal(said.filter((line) => /was spent, and it gives no fresh one/.test(line)).length, 1);
});

test("a session proved again waits at least the Retry-After coffre answers, not its own backoff", async (t) => {
  t.mock.method(Math, 'random', () => 0);
  const busy = { status: 503, body: { error: 'unavailable', message: 'coffre cannot reach what it depends on right now' }, headers: { 'retry-after': '4' } };
  const coffre = await fakeCoffre({ notAfterMs: 1000, exchange: (_proof, _jkt, attempt) => (attempt === 2 || attempt === 3 ? busy : null) });
  t.after(() => coffre.close());
  const session = await workload({ url: coffre.url, service: 'api-prod', proof: oidc('id-token'), log: () => undefined });
  t.after(() => session.close().catch(() => undefined));
  const exchanges = () => coffre.log.filter((line) => line.startsWith('POST /api/auth/workload ')).length;
  await sleep(3800);
  assert.equal(exchanges(), 3, coffre.log.join('\n'));
  await sleep(1600);
  assert.equal(exchanges(), 4, coffre.log.join('\n'));
});

test('workload credential(name) supports purpose, version, details, and jwks while staying backwards compatible', async (t) => {
  const bodies: JsonObject[] = [];
  const { session } = await signedIn(t, {
    upstream: (sent) => {
      const body = parseJson(sent.body) as JsonObject;
      bodies.push(body);
      if (body.encrypt) return { status: 200, body: { iv: 'AAAAAAAAAAAAAAAA', ciphertext: 'Y2lwaGVy', tag: 'AAAAAAAAAAAAAAAAAAAAAA', version: 2, alg: 'a256gcm' } };
      if (body.decrypt) return { status: 200, body: { plaintext: 'cGxhaW4', version: 1, stale: true } };
      if (body.sign) return { status: 200, body: { signature: 'sig-v2', version: 2, alg: 'EdDSA', kid: 'v2-0123456789abcdef' } };
      if (body.verify) return { status: 200, body: { valid: true, version: 1, stale: true } };
      if (body.jwks) return { status: 200, body: { keys: [{ kty: 'OKP', crv: 'Ed25519', x: 'abc', alg: 'EdDSA', kid: 'v2-0123456789abcdef', use: 'sig', version: 2, active: true }] } };
      return { status: 400, body: { error: 'bad_request' } };
    },
  });
  const cred = session.credential('auth-key');

  const sealed = await cred.encrypt('plain', { aad: 'a', purpose: 'tok' });
  assert.equal(sealed.version, 2);
  assert.equal(sealed.alg, 'a256gcm');
  assert.deepEqual(bodies.at(-1), { encrypt: { credential: 'auth-key', plaintext: 'cGxhaW4', aad: 'YQ', purpose: 'tok' } });

  const opened = await cred.decrypt(sealed, { aad: 'a', purpose: 'tok', details: true });
  assert.ok(opened !== null);
  assert.equal(Buffer.from(opened.plaintext).toString(), 'plain');
  assert.equal(opened.version, 1);
  assert.equal(opened.stale, true);
  assert.deepEqual(bodies.at(-1), { decrypt: { credential: 'auth-key', iv: 'AAAAAAAAAAAAAAAA', ciphertext: 'Y2lwaGVy', tag: 'AAAAAAAAAAAAAAAAAAAAAA', aad: 'YQ', purpose: 'tok', version: 2 } });

  assert.equal(Buffer.from((await cred.decrypt({ iv: sealed.iv, ciphertext: sealed.ciphertext, tag: sealed.tag }, 'a'))!).toString(), 'plain');

  assert.equal(await cred.sign('hello'), 'sig-v2');
  assert.deepEqual(await cred.sign('hello', { purpose: 'p', details: true }), { signature: 'sig-v2', version: 2, alg: 'EdDSA', kid: 'v2-0123456789abcdef' });
  assert.equal(await cred.verify('hello', 'sig-v2'), true);
  assert.deepEqual(await cred.verify('hello', 'sig-v2', { purpose: 'p', version: 1, details: true }), { valid: true, version: 1, stale: true });
  assert.equal((await cred.jwks()).keys[0]!.kid, 'v2-0123456789abcdef');
});

test('workload HMAC batches send one signed compute request and return per-item metadata', async (t) => {
  const bodies: unknown[] = [];
  const signed = [{ signature: 's1', version: 2, alg: 'hs512' }, { signature: 's2', version: 2, alg: 'hs512' }];
  const verified = [{ valid: true, version: 1, stale: true }, { valid: false }];
  const { session } = await signedIn(t, {
    upstream(sent) {
      const body = parseJsonObject(sent.body);
      bodies.push(body);
      return { status: 200, body: { items: body.sign ? signed : verified } };
    },
  });
  const mac = session.credential('mac');
  const messages = [{ message: 'hi' }, { message: new Uint8Array([255]), purpose: 'two' }];
  assert.deepEqual(await mac.signBatch(messages, { purpose: 'one' }), signed);
  const items = messages.map((item, i) => ({ ...item, signature: signed[i]!.signature, ...(i === 0 ? { version: 1 } : {}) }));
  assert.deepEqual(await mac.verifyBatch(items, { purpose: 'one' }), verified);
  assert.deepEqual(bodies, [
    { sign: { credential: 'mac', purpose: 'one', items: [{ message: 'aGk' }, { message: '_w', purpose: 'two' }] } },
    { verify: { credential: 'mac', purpose: 'one', items: [{ message: 'aGk', signature: 's1', version: 1 }, { message: '_w', signature: 's2', purpose: 'two' }] } },
  ]);
});

test('workload credential(name) supports sign format, rewrap, encryptBatch, decryptBatch, and rewrapBatch', async (t) => {
  const bodies: JsonObject[] = [];
  const { session } = await signedIn(t, {
    upstream: (sent) => {
      const body = parseJson(sent.body) as JsonObject;
      bodies.push(body);
      if (body.sign) return { status: 200, body: { signature: 'p1363-sig', version: 1, alg: 'ES256', kid: 'v1-0123456789abcdef' } };
      if (body.encrypt && 'items' in (body.encrypt as object)) {
        return {
          status: 200,
          body: {
            items: [
              { iv: 'AAAAAAAAAAAAAAAA', ciphertext: 'Y2lwaGVyMQ', tag: 'AAAAAAAAAAAAAAAAAAAAAA', version: 1, alg: 'a256gcm' },
              { iv: 'AAAAAAAAAAAAAAAA', ciphertext: 'Y2lwaGVyMg', tag: 'AAAAAAAAAAAAAAAAAAAAAA', version: 1, alg: 'a256gcm' },
            ],
          },
        };
      }
      if (body.decrypt && 'items' in (body.decrypt as object)) {
        return { status: 200, body: { items: [{ plaintext: 'b25l', version: 1, stale: true }, { plaintext: null }] } };
      }
      if (body.rewrap && 'items' in (body.rewrap as object)) {
        return {
          status: 200,
          body: { items: [{ iv: 'AAAAAAAAAAAAAAAA', ciphertext: 'Y2lwaGVyMg', tag: 'AAAAAAAAAAAAAAAAAAAAAA', version: 2, alg: 'a256gcm' }, { ciphertext: null }] },
        };
      }
      if (body.rewrap) {
        const req = body.rewrap as { version?: number };
        if (req.version === 99) return { status: 200, body: { ciphertext: null } };
        return { status: 200, body: { iv: 'AAAAAAAAAAAAAAAA', ciphertext: 'Y2lwaGVyMg', tag: 'AAAAAAAAAAAAAAAAAAAAAA', version: 2, alg: 'a256gcm' } };
      }
      return { status: 400, body: { error: 'bad_request' } };
    },
  });
  const cred = session.credential('box');

  assert.equal(await cred.sign('hello', { format: 'p1363' }), 'p1363-sig');
  assert.deepEqual(bodies.at(-1), { sign: { credential: 'box', message: 'aGVsbG8', format: 'p1363' } });

  const enc = await cred.encryptBatch([{ plaintext: 'one', aad: 'a1' }, { plaintext: 'two' }], { purpose: 'tok' });
  assert.equal(enc.length, 2);
  assert.deepEqual(bodies.at(-1), {
    encrypt: { credential: 'box', purpose: 'tok', items: [{ plaintext: 'b25l', aad: 'YTE' }, { plaintext: 'dHdv' }] },
  });

  const dec = await cred.decryptBatch(enc, { purpose: 'tok', details: true });
  assert.deepEqual(dec[0], { plaintext: new Uint8Array(Buffer.from('one')), version: 1, stale: true });
  assert.equal(dec[1], null);

  const rew = await cred.rewrap(enc[0]!, { aad: 'a1', purpose: 'tok' });
  assert.equal(rew?.version, 2);
  assert.equal(await cred.rewrap(enc[0]!, { version: 99 }), null);

  const rewBatch = await cred.rewrapBatch(enc, { purpose: 'tok' });
  assert.equal(rewBatch[0]?.version, 2);
  assert.equal(rewBatch[1], null);
});
