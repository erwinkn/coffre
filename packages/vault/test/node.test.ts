import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { Agent, createServer, request } from 'node:http';
import type { Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { inspect } from 'node:util';

import { KekCancelledError, KekRefusedError, KekUnavailableError } from '@coffre/core/kek';
import { isUnavailable, isUnreachable } from '@coffre/db/dialect';

import { failureOf } from '../src/failure.ts';
import { connectVault, serveVault } from '../src/node.ts';
import { openTestVault } from './database.ts';

const NOBODY = { token: '00'.repeat(32), proof: null, request: null, ip: null, project: 'market', environment: 'prod', mine: false, keys: null, purpose: 'reveal' as const, upstream: null };

function call(socket: string, agent: Agent): Promise<Socket> {
  return new Promise((resolve, reject) => {
    const req = request({ socketPath: socket, agent, method: 'POST', path: '/use', headers: { 'content-type': 'application/json' } }, (res) => {
      res.resume();
      res.on('end', () => (res.statusCode === 200 ? resolve(req.socket as Socket) : reject(new Error(`status ${res.statusCode}`))));
    });
    req.on('error', reject);
    req.end(JSON.stringify([NOBODY]));
  });
}

test('the vault leaves an idle connection open for the server to reuse: it never races the next call by ending it', async () => {
  const db = await openTestVault();
  const dir = mkdtempSync(join(tmpdir(), 'coffre-vault-socket-'));
  const vault = await serveVault({
    socket: join(dir, 'vault.sock'),
    database: db.db,
    kek: { id: 'test-kek-1', key: Buffer.alloc(32, 7).toString('base64') },
    owners: ['root@acme.example'],
    workloads: null,
  }, { wake: () => {} });
  const agent = new Agent({ keepAlive: true });
  try {
    const first = await call(vault.socket, agent);
    await new Promise((resolve) => setTimeout(resolve, 6_500));
    assert.equal(first.destroyed, false, 'the vault ended the idle connection');
    assert.equal(await call(vault.socket, agent), first, 'the next call went on a new connection');
  } finally {
    agent.destroy();
    await vault.close();
    await db.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a body that is no JSON is 400, and its words, which JSON quotes, never reach the log', async (t) => {
  const db = await openTestVault();
  const dir = mkdtempSync(join(tmpdir(), 'coffre-vault-socket-'));
  const vault = await serveVault({
    socket: join(dir, 'vault.sock'),
    database: db.db,
    kek: { id: 'test-kek-1', key: Buffer.alloc(32, 7).toString('base64') },
    owners: ['root@acme.example'],
    workloads: null,
  }, { wake: () => {} });
  const logged: unknown[][] = [];
  t.mock.method(console, 'error', (...args: unknown[]) => void logged.push(args));
  try {
    for (const body of ['coffre-canary', '{"coffre-canary": 1}']) {
      const answer = await new Promise<{ status?: number; text: string }>((resolve, reject) => {
        const req = request({ socketPath: vault.socket, method: 'POST', path: '/use', headers: { 'content-type': 'application/json' } }, (res) => {
          let text = '';
          res.on('data', (chunk) => (text += chunk));
          res.on('end', () => resolve({ ...(res.statusCode === undefined ? {} : { status: res.statusCode }), text }));
        });
        req.on('error', reject);
        req.end(body);
      });
      assert.deepEqual(answer, { status: 400, text: JSON.stringify({ error: 'the arguments must be a JSON array' }) }, body);
    }
    assert.ok(!inspect(logged, { depth: null }).includes('coffre-canary'), 'the body in the log');
  } finally {
    await vault.close();
    await db.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the vault's database not answering crosses the socket as the outage it is, with its code; a bug, as a bug", async () => {
  const lock = new Error('Failed query: select "principal" … params: fake', { cause: Object.assign(new Error('canceling statement due to lock timeout'), { code: '55P03' }) });
  assert.deepEqual(failureOf(lock), { status: 503, body: { error: lock.message, code: '55P03' } });
  assert.equal(failureOf(new Error('Connection terminated unexpectedly')).body.code, '08006');
  const full = new Error('Failed query: select 1', { cause: Object.assign(new Error('Timed out while waiting for an open slot in the pool.'), { code: '58000' }) });
  assert.deepEqual(failureOf(full), { status: 503, body: { error: full.message, code: '53000' } });
  assert.equal(failureOf(new Error('Failed to acquire a connection from the pool.')).body.code, '53000');
  assert.deepEqual([isUnavailable({ code: '53000' }), isUnreachable({ code: '53000' })], [true, false]);
  assert.deepEqual(failureOf(Object.assign(new Error('invalid input syntax for type uuid: "connection timeout"'), { code: '22P02' })), {
    status: 500,
    body: { error: 'invalid input syntax for type uuid: "connection timeout"', code: '22P02' },
  });

  const dir = mkdtempSync(join(tmpdir(), 'coffre-vault-socket-'));
  try {
    const socket = join(dir, 'vault.sock');
    const bugged = () => failureOf(Object.assign(new Error('invalid input syntax for type uuid: "connection timeout"'), { code: '22P02' }));
    const answers = [failureOf(lock), bugged(), failureOf(lock), bugged()];
    const paths: (string | undefined)[] = [];
    const server = createServer((req, res) => {
      paths.push(req.url);
      const { status, body } = answers.shift()!;
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
    });
    await new Promise<void>((resolve) => server.listen(socket, resolve));
    try {
      const vault = connectVault(socket);
      const busy = await vault.use(NOBODY).then(() => assert.fail('answered'), (error: unknown) => error);
      assert.equal(isUnavailable(busy), true);
      const bug = await vault.use(NOBODY).then(() => assert.fail('answered'), (error: unknown) => error);
      assert.equal(isUnavailable(bug), false);
      const peeked = () => vault.peek(NOBODY).then(() => assert.fail('answered'), (error: unknown) => isUnavailable(error));
      assert.deepEqual([await peeked(), await peeked()], [true, false]);
      answers.push(failureOf(lock), bugged());
      const weighed = () => vault.weigh({ ...NOBODY, op: 'secret.write', keys: [] } as never).then(() => assert.fail('answered'), (error: unknown) => isUnavailable(error));
      assert.deepEqual([await weighed(), await weighed()], [true, false]);
      assert.deepEqual(paths.map((path) => path?.split('/').at(-1)), ['use', 'use', 'peek', 'peek', 'weigh', 'weigh']);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
    const gone = await connectVault(join(dir, 'nobody.sock')).use(NOBODY).then(() => assert.fail('answered'), (error: unknown) => error);
    assert.match(String((gone as Error).message), /is unreachable/);
    assert.equal(isUnavailable(gone), true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a key service's failure crosses the socket with its name: an outage the app answers 503, a refusal 500", async () => {
  const down = new KekUnavailableError('KMS Decrypt failed 3 times: ThrottlingException');
  const refused = new KekRefusedError('KMS Decrypt failed: AccessDeniedException');
  assert.deepEqual(failureOf(down), { status: 503, body: { error: down.message, name: 'KekUnavailableError' } });
  assert.deepEqual(failureOf(new KekCancelledError(true)), { status: 503, body: { error: 'key operation was cancelled', name: 'KekCancelledError' } });
  assert.deepEqual(failureOf(refused), { status: 500, body: { error: refused.message, name: 'KekRefusedError' } });
  assert.equal(failureOf(new Error('sealing failed', { cause: down })).body.name, 'KekUnavailableError');

  const dir = mkdtempSync(join(tmpdir(), 'coffre-vault-socket-'));
  try {
    const socket = join(dir, 'vault.sock');
    const answers = [failureOf(down), failureOf(refused)];
    const server = createServer((_req, res) => {
      const { status, body } = answers.shift()!;
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
    });
    await new Promise<void>((resolve) => server.listen(socket, resolve));
    try {
      const vault = connectVault(socket);
      const failed = () => vault.use(NOBODY).then(() => assert.fail('answered'), (error: unknown) => error as Error);
      assert.deepEqual([(await failed()).name, (await failed()).name], ['KekUnavailableError', 'KekRefusedError']);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
