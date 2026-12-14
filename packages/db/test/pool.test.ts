import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { once } from 'node:events';
import { createServer, type AddressInfo } from 'node:net';

import { sql } from 'drizzle-orm';

import { createDatabase } from '../src/database.ts';
import { isUnavailable, rowsOf } from '../src/dialect.ts';
import { HyperdrivePool } from '../src/hyperdrive.ts';
import postgres, { type TransactionSql } from '../src/postgres-js/index.ts';
import { postgresClient, postgresOptions, postgresSession, SessionLost } from '../src/postgres.ts';

const DATABASE = `postgresql://coffre_owner:local-dev-only@127.0.0.1:${process.env.COFFRE_POSTGRES_PORT ?? '55432'}/${process.env.COFFRE_TEST_DATABASE ?? 'coffre_test'}`;

test('a statement takes the connection idle the shortest: one after another, they keep to one backend', async () => {
  const client = postgresClient(DATABASE, { max: 4 });
  try {
    const opened = await Promise.all(Array.from({ length: 4 }, () => client.unsafe('select pg_backend_pid() as pid, pg_sleep(0.05)')));
    assert.equal(new Set(opened.map(([row]) => row!.pid)).size, 4);
    const pids = new Set<number>();
    for (let i = 0; i < 20; i += 1) pids.add((await client.unsafe('select pg_backend_pid() as pid'))[0]!.pid as number);
    assert.equal(pids.size, 1, `20 statements, one after another, on ${pids.size} backends`);
  } finally {
    await client.end();
  }
});

test('a Node process done with its queries exits at once: its idle connections hold it open no longer, its statements until they answer', async () => {
  const script = `
    const { postgresClient } = await import(${JSON.stringify(new URL('../src/postgres.ts', import.meta.url).href)});
    const client = postgresClient(${JSON.stringify(DATABASE)}, { max: 2, idle_timeout: 10 });
    const pause = () => new Promise((resolve) => setTimeout(resolve, 50));
    // A wait that holds nothing open: across it, only a held connection's socket keeps the process alive.
    const idle = () => new Promise((resolve) => setTimeout(resolve, 50).unref());
    const round = (a, b) => Promise.all([client.unsafe(\`select pg_sleep(0.3), \${a} as n\`), client.unsafe(\`select pg_sleep(0.3), \${b} as n\`)]);
    const answers = [...(await round(1, 2))];
    // Both connections idle, unref'd: taken again, each holds the process open until its statement answers.
    await pause();
    answers.push(...(await round(3, 4)));
    // A transaction's connection, between its statements, is not idle, nor is a reserved one.
    await pause();
    answers.push([await client.begin(async (tx) => {
      await tx.unsafe('select 1');
      await idle();
      return (await tx.unsafe('select pg_sleep(0.3), 5 as n'))[0];
    })]);
    const reserved = await client.reserve();
    await reserved.unsafe('select 1');
    await idle();
    answers.push(await reserved.unsafe('select 6 as n'));
    reserved.release();
    console.log(answers.map(([row]) => row.n).join(','));
  `;
  const started = performance.now();
  const output = await new Promise<string>((resolve, reject) =>
    execFile(process.execPath, ['--conditions=coffre:source', '--input-type=module', '--eval', script], { timeout: 20_000 }, (error, stdout, stderr) =>
      error ? reject(new Error(`${error.message}\n${stderr}`)) : resolve(stdout),
    ),
  );
  const seconds = (performance.now() - started) / 1000;
  assert.equal(output.trim(), '1,2,3,4,5,6');
  assert.ok(seconds < 5, `the process exited ${seconds.toFixed(1)} s after it started, its two connections idle`);
});

test("a transaction's BEGIN queued behind as many statements as a connection pipelines still learns its connection, and ends its transaction", async () => {
  const client = postgres({ ...postgresOptions(DATABASE), max: 1, max_pipeline: 2, onnotice: () => {} });
  try {
    await client.unsafe('select 1');
    const before = [client.unsafe('select pg_sleep(0.05)').execute(), client.unsafe('select 1').execute()];
    const inside = await client.begin(async (tx) => (await tx.unsafe('select 2 as n'))[0]!.n);
    await Promise.all(before);
    assert.equal(inside, 2);
    const [first] = await client.unsafe('select now() as at');
    await new Promise((resolve) => setTimeout(resolve, 20));
    const [second] = await client.unsafe('select now() as at');
    assert.notDeepEqual(first!.at, second!.at, 'the connection was left inside the transaction');
  } finally {
    await client.end();
  }
});

test('a session lost between statements refuses the next, rather than dial a connection that holds none of what it set', async () => {
  const owner = postgresClient(DATABASE, { max: 1 });
  const session = postgresSession(DATABASE, { application_name: 'coffre-session-test' });
  try {
    await session.unsafe("SET lock_timeout = '5s'");
    await session.unsafe('BEGIN');
    const rows = await session.unsafe<{ pid: number }[]>('select pg_backend_pid() as pid');
    const pid = rows[0]!.pid;
    await owner.unsafe('select pg_terminate_backend($1)', [pid]);
    for (let tries = 0; ; tries += 1) {
      const answer = await session.unsafe('select 1').then(() => 'answered', (error: unknown) => error);
      if (answer instanceof SessionLost) break;
      assert.ok(tries < 50 && answer !== 'answered', `a statement after the session was lost: ${answer instanceof Error ? answer.message : String(answer)}`);
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    await assert.rejects(session.unsafe('COMMIT'), SessionLost);
    await assert.rejects(session.begin(async (tx) => tx.unsafe('select 1')), SessionLost);
    const countRows = await owner.unsafe<{ n: number }[]>("select count(*)::int as n from pg_stat_activity where application_name = 'coffre-session-test'");
    assert.equal(countRows[0]!.n, 0);
  } finally {
    await session.end();
    await owner.end();
  }
});

test('a connection lost under a query: the query fails, and the client closes without another query to open it again', { timeout: 10_000 }, async () => {
  const owner = postgresClient(DATABASE, { max: 1 });
  try {
    for (const client of [postgresClient(DATABASE, { max: 2, application_name: 'coffre-lost-test' }), new HyperdrivePool(DATABASE)]) {
      const db = createDatabase(client);
      const running = db.execute(sql`select pg_sleep(5)`).then(() => 'answered', (error: Error) => error);
      for (let tries = 0; ; tries += 1) {
        const rows = await owner.unsafe<{ n: number }[]>("select count(*)::int as n from pg_stat_activity where query = 'select pg_sleep(5)' and state = 'active'");
        if (rows[0]!.n > 0) break;
        assert.ok(tries < 100, 'the query never ran');
        await new Promise((resolve) => setTimeout(resolve, 10));
      }
      await owner.unsafe("select pg_terminate_backend(pid) from pg_stat_activity where query = 'select pg_sleep(5)'");
      assert.ok((await running) instanceof Error);
      await client.end();
    }
  } finally {
    await owner.end();
  }
});

test('a connection closed while it opens, with no error said, fails its query at once, as an outage, and is not dialled again', { timeout: 10_000 }, async () => {
  let dials = 0;
  const server = createServer((socket) => {
    dials += 1;
    socket.once('data', () => socket.end());
    socket.on('error', () => {});
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const url = `postgresql://u:p@127.0.0.1:${(server.address() as AddressInfo).port}/coffre`;
  try {
    for (const client of [postgresClient(url, { max: 1 }), new HyperdrivePool(url)]) {
      dials = 0;
      const failed = await createDatabase(client).execute(sql`select 1`).then(() => null, (error: unknown) => error);
      assert.ok(isUnavailable(failed), `answered as an outage: ${String(failed)}`);
      assert.equal(dials, 1, 'dialled again');
      await client.end();
    }
  } finally {
    server.close();
    await once(server, 'close');
  }
});

test('a client closed while its connection opens, then hung up on, closes', { timeout: 10_000 }, async () => {
  const server = createServer((socket) => {
    socket.once('data', () => setTimeout(() => socket.end(), 50));
    socket.on('error', () => {});
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  try {
    const client = postgresClient(`postgresql://u:p@127.0.0.1:${(server.address() as AddressInfo).port}/coffre`, { max: 1 });
    const asked = client.unsafe('select 1').execute().then(() => null, (error: unknown) => error);
    await new Promise((resolve) => setTimeout(resolve, 10));
    const closing = client.end();
    assert.ok(isUnavailable(await asked));
    assert.equal(await Promise.race([closing.then(() => 'closed'), new Promise((resolve) => setTimeout(resolve, 2000, 'waiting'))]), 'closed');
  } finally {
    server.close();
    await once(server, 'close');
  }
});

test("a URL's bounds reach the server as the connection starts, as node-postgres sent them", async () => {
  const client = postgresClient(`${DATABASE}?statement_timeout=1234&lock_timeout=567&idle_in_transaction_session_timeout=89000`, { max: 1 });
  try {
    const [row] = await client.unsafe("select current_setting('statement_timeout') as statement, current_setting('lock_timeout') as lock, current_setting('idle_in_transaction_session_timeout') as idle");
    assert.deepEqual({ ...row }, { statement: '1234ms', lock: '567ms', idle: '89s' });
  } finally {
    await client.end();
  }
});

test('a client ending when its connection is cut opens no other for what waited: those fail, and the client closes', { timeout: 10_000 }, async () => {
  const owner = postgresClient(DATABASE, { max: 1 });
  const client = postgres({ ...postgresOptions(DATABASE), max: 1, max_pipeline: 1, onnotice: () => {}, connection: { application_name: 'coffre-ending-test' } });
  try {
    const asked = ['select pg_sleep(5)', 'select 2', 'select 3'].map((text) => client.unsafe(text).execute().then(() => 'answered', (error: unknown) => (error as { code?: string }).code));
    for (let tries = 0; ; tries += 1) {
      const rows = await owner.unsafe<{ n: number }[]>("select count(*)::int as n from pg_stat_activity where application_name = 'coffre-ending-test' and state = 'active'");
      if (rows[0]!.n > 0) break;
      assert.ok(tries < 100, 'the first statement never ran');
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    const closing = client.end();
    await owner.unsafe("select pg_terminate_backend(pid) from pg_stat_activity where application_name = 'coffre-ending-test'");
    await closing;
    const answers = await Promise.all(asked);
    assert.equal(answers[0], 'CONNECTION_CLOSED');
    assert.ok(answers.slice(1).every((answer) => answer === 'CONNECTION_CLOSED' || answer === 'CONNECTION_ENDED'), answers.join());
    await new Promise((resolve) => setTimeout(resolve, 200));
    const after = await owner.unsafe<{ n: number }[]>("select count(*)::int as n from pg_stat_activity where application_name = 'coffre-ending-test'");
    assert.equal(after[0]!.n, 0);
  } finally {
    await owner.end();
  }
});

test('an ending client reserves no connection; one reserved before, released after, ends with it', { timeout: 10_000 }, async () => {
  const owner = postgresClient(DATABASE, { max: 1 });
  const backends = async () => (await owner.unsafe<{ n: number }[]>("select count(*)::int as n from pg_stat_activity where application_name = 'coffre-reserve-test'"))[0]!.n;
  try {
    const client = postgresClient(DATABASE, { max: 2, application_name: 'coffre-reserve-test' });
    await client.unsafe('select 1');
    const closing = client.end();
    await new Promise((resolve) => setImmediate(resolve));
    await assert.rejects(client.reserve(), { code: 'CONNECTION_ENDED' });
    await closing;
    const other = postgresClient(DATABASE, { max: 2, application_name: 'coffre-reserve-test' });
    const reserved = await other.reserve();
    await reserved.unsafe('select 1');
    const ending = other.end();
    const late = other.reserve();
    reserved.release();
    (await late).release();
    assert.equal(await Promise.race([ending.then(() => 'ended'), new Promise((resolve) => setTimeout(resolve, 2000, 'waiting'))]), 'ended');
    await new Promise((resolve) => setTimeout(resolve, 100));
    assert.equal(await backends(), 0);
  } finally {
    await owner.end();
  }
});

test("a connection cut while it answers leaves nothing of that answer to the next query: its error, its rows", { timeout: 15_000 }, async () => {
  const owner = postgresClient(DATABASE, { max: 1 });
  const client = postgresClient(DATABASE, { max: 1, application_name: 'coffre-cut-test' });
  try {
    const cut = client.unsafe('select n, pg_sleep(case when n = 3 then 5 else 0 end) from generate_series(1, 3) n').execute().then(() => null, (error: unknown) => error);
    for (let tries = 0; ; tries += 1) {
      const rows = await owner.unsafe<{ n: number }[]>("select count(*)::int as n from pg_stat_activity where application_name = 'coffre-cut-test' and wait_event = 'PgSleep'");
      if (rows[0]!.n > 0) break;
      assert.ok(tries < 200, 'the statement never waited');
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    await owner.unsafe("select pg_terminate_backend(pid) from pg_stat_activity where application_name = 'coffre-cut-test'");
    assert.ok(await cut);
    assert.deepEqual([...await client.unsafe('select 7 as seven')], [{ seven: 7 }]);
    assert.deepEqual([...await client.unsafe('select 8 as eight')], [{ eight: 8 }]);
  } finally {
    await client.end();
    await owner.end();
  }
});

async function fakeServer(answer: (socket: import('node:net').Socket) => void, then?: (socket: import('node:net').Socket, data: Buffer) => void) {
  const server = createServer((socket) => {
    socket.on('error', () => {});
    socket.once('data', () => {
      answer(socket);
      if (then) socket.on('data', (data: Buffer) => then(socket, data));
    });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return { url: `postgresql://u:p@127.0.0.1:${(server.address() as AddressInfo).port}/coffre`, close: async () => { server.close(); await once(server, 'close'); } };
}

const message = (type: string, ...parts: Buffer[]) => {
  const body = Buffer.concat(parts);
  const header = Buffer.alloc(5);
  header.write(type, 0);
  header.writeInt32BE(body.length + 4, 1);
  return Buffer.concat([header, body]);
};
const int32 = (n: number) => { const b = Buffer.alloc(4); b.writeInt32BE(n); return b; };

async function leavesNothingUnhandled(work: () => Promise<void>): Promise<unknown[]> {
  const unhandled: unknown[] = [];
  const hear = (reason: unknown) => void unhandled.push(reason);
  process.on('unhandledRejection', hear);
  try {
    await work();
    await new Promise((resolve) => setTimeout(resolve, 50));
  } finally {
    process.off('unhandledRejection', hear);
  }
  return unhandled;
}

test('an opening the client cannot finish fails its query and closes, with nothing left unhandled: a TLS key it cannot read, a SCRAM message it cannot, a sign-in it has not, a socket it cannot make', { timeout: 10_000 }, async () => {
  const tls = await fakeServer((socket) => socket.write('S'));
  const scram = await fakeServer(
    (socket) => socket.write(message('R', int32(10), Buffer.from('SCRAM-SHA-256\0\0'))),
    (socket) => socket.write(message('R', int32(11), Buffer.from('r=nonce,i=4096'))),
  );
  const gss = await fakeServer((socket) => socket.write(message('R', int32(7))));
  try {
    const unhandled = await leavesNothingUnhandled(async () => {
      const keyless = postgres({ ...postgresOptions(tls.url), ssl: { key: 'not a key', cert: 'not a cert' }, max: 1, connect_timeout: 5 });
      await assert.rejects(keyless.unsafe('select 1'), { code: 'ERR_OSSL_PEM_NO_START_LINE' });
      await assert.rejects(keyless.unsafe('select 1'), { code: 'ERR_OSSL_PEM_NO_START_LINE' });
      await keyless.end();
      const saltless = postgres({ ...postgresOptions(scram.url), max: 1, connect_timeout: 5 });
      await assert.rejects(saltless.unsafe('select 1'));
      await assert.rejects(saltless.unsafe('select 1'));
      await saltless.end();
      const kerberos = postgres({ ...postgresOptions(gss.url), max: 1, connect_timeout: 0 });
      await assert.rejects(kerberos.unsafe('select 1'), { code: 'AUTH_TYPE_NOT_SUPPORTED' });
      await assert.rejects(kerberos.unsafe('select 1'), { code: 'AUTH_TYPE_NOT_SUPPORTED' });
      await kerberos.end();
      const socketless = postgres({ ...postgresOptions(DATABASE), socket: () => Promise.reject(new Error('no socket')), max: 1 });
      await assert.rejects(socketless.unsafe('select 1'), { message: 'no socket' });
      await assert.rejects(socketless.unsafe('select 1'), { message: 'no socket' });
      await socketless.end();
    });
    assert.deepEqual(unhandled, []);
  } finally {
    await tls.close();
    await scram.close();
    await gss.close();
  }
});

test('a COPY reaching the client fails, and leaves the connection to the next statement', async () => {
  const client = postgresClient(DATABASE, { max: 1 });
  try {
    await assert.rejects(client.unsafe('copy (select 1) to stdout'), { code: 'COPY_NOT_SUPPORTED' });
    await client.unsafe('create temporary table copied (n int)');
    await assert.rejects(client.unsafe('copy copied from stdin'));
    assert.deepEqual([...await client.unsafe('select count(*)::int as n from copied')], [{ n: 0 }]);
  } finally {
    await client.end();
  }
});

test('a BEGIN that fails runs none of its transaction outside it: not the statements sent with it, nor any after', async () => {
  const sent: string[] = [];
  const client = postgres({ ...postgresOptions(DATABASE), max: 1, onnotice: () => {}, debug: (_: number, text: string, values: unknown[]) => void sent.push([text, ...values].join(' ')) });
  try {
    await client.unsafe('create temporary table kept (n int)');
    const refused = { code: '42601' };
    await assert.rejects(client.begin('isolation level bogus', (tx) => tx.unsafe('insert into kept values ($1)', [1])), refused);
    await assert.rejects(client.begin('isolation level bogus', (tx) => tx.unsafe('insert into kept values (2)')), refused);
    await assert.rejects(client.begin('isolation level bogus', (tx) => [tx.unsafe('insert into kept values ($1)', [3]), tx.unsafe('insert into kept values ($1)', [4])]), refused);
    let after: unknown;
    await assert.rejects(client.begin('isolation level bogus', async (tx) => {
      await Promise.allSettled([tx.unsafe('insert into kept values ($1)', [5])]);
      after = await tx.unsafe('insert into kept values ($1)', [6]).catch((e: unknown) => e);
    }), refused);
    assert.equal((after as { code?: string }).code, 'TRANSACTION_NOT_BEGUN');
    const begin = 'begin isolation level bogus';
    assert.deepEqual(sent.slice(1), [begin, 'insert into kept values ($1) 1', begin, 'insert into kept values (2)', begin, 'insert into kept values ($1) 3', 'insert into kept values ($1) 4', begin, 'insert into kept values ($1) 5']);
    assert.deepEqual([...await client.unsafe('select count(*)::int as n from kept')], [{ n: 0 }]);
    await client.begin((tx) => tx.unsafe('insert into kept values ($1)', [7]));
    assert.deepEqual([...await client.unsafe('select n from kept')], [{ n: 7 }]);
  } finally {
    await client.end();
  }
});

test('a transaction that asks nothing sends nothing, and one that asks sends BEGIN with its first statement', async () => {
  const sent: string[] = [];
  const client = postgres({ ...postgresOptions(DATABASE), max: 1, onnotice: () => {}, debug: (_: number, text: string) => void sent.push(text) });
  try {
    await client.unsafe('select 1');
    sent.length = 0;
    assert.equal(await client.begin(() => 'nothing'), 'nothing');
    await assert.rejects(client.begin(() => Promise.reject(new Error('before any statement'))), { message: 'before any statement' });
    assert.deepEqual(sent, []);
    await client.begin('read only', async (tx) => {
      await tx.unsafe('select $1::int', [1]);
      await tx.unsafe('select 2');
    });
    assert.deepEqual(sent, ['begin read only', 'select $1::int', 'select 2', 'commit']);
    const [modes] = await client.begin('isolation level repeatable read read only', async (tx) => {
      const [first] = await tx.unsafe<[{ ro: string; level: string }]>("select current_setting('transaction_read_only') as ro, current_setting('transaction_isolation') as level");
      const [second] = await tx.unsafe<[{ ro: string }]>('select current_setting($1) as ro', ['transaction_read_only']);
      return [{ ...first, after: second.ro }];
    });
    assert.deepEqual(modes, { ro: 'on', level: 'repeatable read', after: 'on' });
  } finally {
    await client.end();
  }
});

function sending(name: string) {
  const sent: string[] = [];
  const client = postgres({ ...postgresOptions(DATABASE), max: 1, onnotice: () => {}, connection: { application_name: name }, debug: (_: number, text: string, values: unknown[]) => void sent.push([text, ...values].join(' ')) });
  return { client, sent };
}

async function cutWhileAsleep(owner: ReturnType<typeof postgresClient>, name: string): Promise<void> {
  for (let tries = 0; ; tries += 1) {
    const rows = await owner.unsafe<{ n: number }[]>("select count(*)::int as n from pg_stat_activity where application_name = $1 and datname = current_database() and wait_event = 'PgSleep'", [name]);
    if (rows[0]!.n > 0) break;
    assert.ok(tries < 300, 'the statement never slept');
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  await owner.unsafe('select pg_terminate_backend(pid) from pg_stat_activity where application_name = $1 and datname = current_database()', [name]);
}

test('a first statement that cannot be written takes its BEGIN with it, and what was asked beside it is not sent', async () => {
  const { client, sent } = sending('coffre-unwritten');
  try {
    await client.unsafe('create temporary table kept (n int)');
    sent.length = 0;
    await assert.rejects(client.begin((tx) => [tx.unsafe('insert into kept values ($1)', [undefined]), tx.unsafe('insert into kept values (2)')]), { code: 'UNDEFINED_VALUE' });
    assert.deepEqual(sent, []);
    assert.deepEqual([...await client.unsafe('select count(*)::int as n from kept')], [{ n: 0 }]);
  } finally {
    await client.end();
  }
});

test('a statement asked of a transaction once it has ended is not sent, so it opens no transaction on the pool\'s connection', async () => {
  const { client, sent } = sending('coffre-late');
  const other = postgresClient(DATABASE, { max: 1 });
  try {
    await client.unsafe('create table late (n int)');
    let tx!: TransactionSql;
    await client.begin((t) => void (tx = t));
    await assert.rejects(tx.unsafe('insert into late values ($1)', [1]), { code: 'TRANSACTION_ENDED' });
    await client.begin(async (t) => void (await (tx = t).unsafe('select 1')));
    await assert.rejects(tx.unsafe('insert into late values ($1)', [2]), { code: 'TRANSACTION_ENDED' });
    assert.ok(!sent.some((text) => text.startsWith('insert')));
    await client.unsafe('insert into late values ($1)', [9]);
    assert.deepEqual([...await other.unsafe('select n from late')], [{ n: 9 }]);
  } finally {
    await Promise.allSettled([client.unsafe('drop table if exists late')]);
    await client.end();
    await other.end();
  }
});

test('a connection cut under a transaction, in a statement or its COMMIT: nothing more of it is sent, and the next transaction is whole', { timeout: 30_000 }, async () => {
  const owner = postgresClient(DATABASE, { max: 1 });
  const { client, sent } = sending('coffre-tx-cut');
  try {
    await owner.unsafe('drop table if exists cut, slow; drop function if exists slow()', [], { simple: true });
    await owner.unsafe('create table cut (n int)');
    await owner.unsafe('create table slow (n int)');
    await owner.unsafe("create function slow() returns trigger language plpgsql as $$ begin perform pg_sleep(5); return null; end $$");
    await owner.unsafe('create constraint trigger slow after insert on slow deferrable initially deferred for each row execute function slow()');

    let late: unknown;
    const first = client.begin(async (tx) => {
      await tx.unsafe('insert into cut values ($1)', [60]);
      await Promise.allSettled([tx.unsafe('select pg_sleep(5)')]);
      late = await tx.unsafe('insert into cut values ($1)', [66]).then(() => 'sent', (e: unknown) => (e as { code?: string }).code);
    });
    const second = client.begin((tx) => tx.unsafe('insert into cut values ($1)', [70]));
    const firstCut = assert.rejects(first, { code: 'CONNECTION_CLOSED' });
    await cutWhileAsleep(owner, 'coffre-tx-cut');
    await firstCut;
    await second;
    assert.equal(late, 'CONNECTION_CLOSED');
    assert.deepEqual([...await owner.unsafe('select n from cut order by n')], [{ n: 70 }]);

    const committing = client.begin((tx) => tx.unsafe('insert into slow values ($1)', [1]));
    const commitCut = assert.rejects(committing, { code: 'CONNECTION_CLOSED' });
    await cutWhileAsleep(owner, 'coffre-tx-cut');
    await commitCut;
    assert.deepEqual([...await owner.unsafe('select count(*)::int as n from slow')], [{ n: 0 }]);
    assert.ok(!sent.includes('rollback'), 'no rollback for a connection gone');
    assert.ok(!sent.some((text) => text.startsWith('insert into cut values ($1) 66')));
    assert.deepEqual([...await client.unsafe('select 1 as one')], [{ one: 1 }]);
  } finally {
    await client.end();
    await Promise.allSettled([owner.unsafe('drop table if exists cut, slow; drop function if exists slow()', [], { simple: true })]);
    await owner.end();
  }
});

test('a transaction under way when its client is asked to end commits whole, and the client ends after it', async () => {
  const owner = postgresClient(DATABASE, { max: 1 });
  const { client } = sending('coffre-tx-ending');
  try {
    await owner.unsafe('create table ending (n int)');
    const done = client.begin(async (tx) => {
      await tx.unsafe('select pg_sleep(0.1)');
      await tx.unsafe('insert into ending values ($1)', [80]);
      await tx.unsafe('insert into ending values ($1)', [81]);
    });
    await new Promise((resolve) => setTimeout(resolve, 20));
    const ended = client.end();
    await done;
    await ended;
    assert.deepEqual([...await owner.unsafe('select n from ending order by n')], [{ n: 80 }, { n: 81 }]);
  } finally {
    await Promise.allSettled([owner.unsafe('drop table if exists ending')]);
    await owner.end();
  }
});

test('a transaction begins as asked: its mode, a savepoint first, a statement described first', async () => {
  const { client, sent } = sending('coffre-tx-forms');
  try {
    await client.unsafe('create temporary table forms (n int)');
    const [{ level }] = await client.begin('isolation level serializable', (tx) => tx.unsafe<[{ level: string }]>('select current_setting($1) as level', ['transaction_isolation']));
    assert.equal(level, 'serializable');
    await client.begin((tx) => tx.savepoint((sp) => sp.unsafe('insert into forms values ($1)', [90])));
    await client.begin((tx) => tx.unsafe("insert into forms select ($1::jsonb->>'n')::int", [{ n: 91 }]));
    await assert.rejects(client.begin('isolation level bogus', (tx) => tx.unsafe("insert into forms select ($1::jsonb->>'n')::int", [{ n: 92 }])), { code: '42601' });
    assert.deepEqual([...await client.unsafe('select n from forms order by n')], [{ n: 90 }, { n: 91 }]);
    const savepointed = sent.indexOf('savepoint "s0"');
    assert.deepEqual(sent.slice(savepointed - 1, savepointed + 3), ['begin ', 'savepoint "s0"', 'insert into forms values ($1) 90', 'commit']);
  } finally {
    await client.end();
  }
});

test('a held connection whose lifetime ends meanwhile closes once given back, and the client ends', { timeout: 10_000 }, async () => {
  for (const hold of ['transaction', 'reserve'] as const) {
    const client = postgres({ ...postgresOptions(DATABASE), max: 1, max_lifetime: 0.2, onnotice: () => {} });
    if (hold === 'transaction') {
      await client.begin((tx) => tx.unsafe('select pg_sleep(0.4)'));
    } else {
      const reserved = await client.reserve();
      await reserved.unsafe('select pg_sleep(0.4)');
      reserved.release();
    }
    assert.equal(await Promise.race([client.end().then(() => 'ended'), new Promise((resolve) => setTimeout(resolve, 3000, 'waiting'))]), 'ended', hold);
  }
});

test('a transaction fails as its statements did, waited for or not, and keeps none of them', async () => {
  const { client } = sending('coffre-tx-failed');
  try {
    await client.unsafe('create temporary table failed (n int)');
    await assert.rejects(client.begin((tx) => {
      void tx.unsafe('insert into failed values ($1)', [1]).execute();
      void tx.unsafe('select 1/0').execute();
      return 'ok';
    }), { code: '22012' });
    await assert.rejects(client.begin('isolation level bogus', (tx) => {
      void tx.unsafe('insert into failed values ($1)', [2]).execute();
      return 'ok';
    }), { code: '42601' });
    await assert.rejects(client.begin((tx) => [
      tx.unsafe('select pg_sleep(0.05)'),
      tx.unsafe('select $1', Array(65534).fill(1)),
      tx.unsafe('insert into failed values ($1)', [3]),
    ]), { code: 'MAX_PARAMETERS_EXCEEDED' });
    assert.deepEqual([...await client.unsafe('select count(*)::int as n from failed')], [{ n: 0 }]);
  } finally {
    await client.end();
  }
});

test('one connection: the pool\'s statements around a transaction stay out of it, and what waits behind its BEGIN is all of it', async () => {
  const client = postgres({ ...postgresOptions(DATABASE), max: 1, max_pipeline: 2, onnotice: () => {} });
  try {
    await client.unsafe('create temporary table around (n int)');
    const before = client.unsafe('insert into around values ($1)', [1]);
    const rolledBack = client.begin(async (tx) => {
      await Promise.all([10, 11, 12, 13, 14, 15].map((n) => tx.unsafe('insert into around values ($1)', [n])));
      throw new Error('roll back');
    }).then(() => 'committed', (e: Error) => e.message);
    const after = client.unsafe('insert into around values ($1)', [2]);
    await before;
    assert.equal(await rolledBack, 'roll back');
    await after;
    assert.deepEqual([...await client.unsafe('select n from around order by n')], [{ n: 1 }, { n: 2 }]);
  } finally {
    await client.end();
  }
});

test('what a transaction\'s work asks once its end is decided is not sent: not behind its COMMIT, not behind its ROLLBACK', async () => {
  const { client, sent } = sending('coffre-tx-decided');
  try {
    await client.unsafe('drop table if exists decided');
    await client.unsafe('create table decided (n int)');
    const refused: string[] = [];
    const later = (tx: TransactionSql, n: number) => tx.unsafe('select pg_sleep(0.05)').then(() => tx.unsafe('insert into decided values ($1)', [n])).catch((e: { code?: string }) => void refused.push(String(e.code)));
    await assert.rejects(client.begin((tx) => void later(tx, 1)), { code: 'TRANSACTION_UNFINISHED' });
    await assert.rejects(client.begin(async (tx) => {
      await tx.unsafe('insert into decided values ($1)', [100]);
      void later(tx, 2);
      throw new Error('roll back');
    }), { message: 'roll back' });
    const drizzled = postgresClient(DATABASE, { max: 1 });
    const db = createDatabase(drizzled);
    await assert.rejects(db.transaction(async (tx) => {
      await Promise.all([
        (async () => {
          await tx.execute(sql`select 1`);
          throw new Error('branch');
        })(),
        (async () => {
          await tx.execute(sql`select pg_sleep(0.05)`);
          await Promise.allSettled([tx.execute(sql`insert into decided values (3)`)]);
        })(),
      ]);
    }), { message: 'branch' }).finally(() => {
      void drizzled.end();
    });
    await new Promise((resolve) => setTimeout(resolve, 150));
    assert.deepEqual(refused, ['TRANSACTION_ENDED', 'TRANSACTION_ENDED']);
    assert.deepEqual([...await client.unsafe('select count(*)::int as n from decided')], [{ n: 0 }]);
    for (const end of ['commit', 'rollback']) {
      const at = sent.indexOf(end);
      if (at >= 0) assert.ok(!sent[at + 1]?.startsWith('insert'), `${end} then ${sent[at + 1]}`);
    }
  } finally {
    await Promise.allSettled([client.unsafe('drop table if exists decided')]);
    await client.end();
  }
});

test('a statement the client cannot write, left unwaited behind the first, rolls the transaction back', async () => {
  const { client } = sending('coffre-tx-unwritable');
  try {
    await client.unsafe('create temporary table unwritable (n int)');
    await assert.rejects(client.begin((tx) => {
      void tx.unsafe('insert into unwritable values ($1)', [1]).execute();
      void tx.unsafe('select $1', Array(65534).fill(1)).execute();
      return 'ok';
    }), { code: 'MAX_PARAMETERS_EXCEEDED' });
    assert.deepEqual([...await client.unsafe('select count(*)::int as n from unwritable')], [{ n: 0 }]);
  } finally {
    await client.end();
  }
});

test('a transaction Postgres did not commit whole does not resolve: a savepoint\'s failure left behind, its work cut short', async () => {
  const { client } = sending('coffre-tx-whole');
  try {
    await client.unsafe('create temporary table whole (n int)');
    await assert.rejects(client.begin(async (tx) => {
      await tx.unsafe('insert into whole values ($1)', [1]);
      await tx.savepoint((sp) => {
        void assert.rejects(sp.unsafe('select 1/0'), { code: '22012' });
        return 'ok';
      });
      return 'ok';
    }), { code: '22012' });
    await assert.rejects(client.begin((tx) => {
      void (async () => {
        await tx.unsafe('insert into whole values ($1)', [2]);
        await Promise.allSettled([tx.unsafe('insert into whole values ($1)', [3])]);
      })();
      return 'ok';
    }), { code: 'TRANSACTION_UNFINISHED' });
    assert.deepEqual([...await client.unsafe('select count(*)::int as n from whole')], [{ n: 0 }]);
    const outside = await client.unsafe('select nonsense_column').catch((e: unknown) => (e as { position?: string }).position);
    const first = await client.begin((tx) => tx.unsafe('select nonsense_column')).catch((e: { position?: string }) => e.position);
    assert.equal(first, outside);
    assert.equal(outside, '8');
  } finally {
    await client.end();
  }
});

test('a connection cut as a transaction\'s BEGIN goes: nothing of it runs, and the pool\'s next statement runs on the next connection', { timeout: 30_000 }, async () => {
  const owner = postgresClient(DATABASE, { max: 1 });
  const { client, sent } = sending('coffre-tx-cut-begin');
  try {
    await owner.unsafe('drop table if exists cutbegin');
    await owner.unsafe('create table cutbegin (n int)');
    const cut = client.begin((tx) => Promise.all([tx.unsafe('select pg_sleep(5)'), tx.unsafe('insert into cutbegin values ($1)', [1])]));
    const after = client.unsafe('insert into cutbegin values ($1)', [2]);
    const cutFails = assert.rejects(cut, { code: 'CONNECTION_CLOSED' });
    await cutWhileAsleep(owner, 'coffre-tx-cut-begin');
    await cutFails;
    await after;
    assert.deepEqual([...await owner.unsafe('select n from cutbegin')], [{ n: 2 }]);
    assert.ok(sent.includes('insert into cutbegin values ($1) 2'));
  } finally {
    await client.end();
    await Promise.allSettled([owner.unsafe('drop table if exists cutbegin')]);
    await owner.end();
  }
});

test('a transaction\'s error says what failed: a first statement\'s syntax, the failure that aborted it after a savepoint', async () => {
  const { client } = sending('coffre-tx-blame');
  try {
    const syntax = await client.begin((tx) => tx.unsafe('selec 1')).then(
      () => assert.fail('resolved'),
      (e: { code?: string; query?: string; position?: string }) => e,
    );
    assert.deepEqual([syntax.code, syntax.query, syntax.position], ['42601', 'selec 1', '1']);
    await assert.rejects(client.begin(async (tx) => {
      await assert.rejects(tx.savepoint((sp) => sp.unsafe('select 1/0')), { code: '22012' });
      await tx.savepoint((sp) => {
        void assert.rejects(sp.unsafe("select 'x'::int"), { code: '22P02' });
        return 'ok';
      });
    }), { code: '22P02' });
  } finally {
    await client.end();
  }
});

function laterOn(tx: TransactionSql, text: string, values: unknown[] = []): void {
  const query = tx.unsafe(text, values);
  query.later = true;
  void query.execute();
}

test("a COMMIT goes with the writes left to `later` only if each can go in their group: one the client cannot send fails the transaction, which keeps nothing (review r1 of #452)", { timeout: 15_000 }, async () => {
  const client = postgres({ ...postgresOptions(DATABASE), max: 1 });
  try {
    await client.unsafe('create temporary table alone (n int)');
    const many = Array.from({ length: 65_534 }, (_, i) => i);
    await assert.rejects(client.begin(async (tx) => {
      await tx.unsafe('insert into alone values ($1)', [1]);
      laterOn(tx, 'insert into alone values ($1)', [2]);
      laterOn(tx, `select ${many.map((i) => `$${i + 1}::int`).join(', ')}`, many);
    }), { code: 'MAX_PARAMETERS_EXCEEDED' });
    assert.deepEqual([...await client.unsafe('select count(*)::int as n from alone')], [{ n: 0 }]);
  } finally {
    await client.end();
  }
});

test("a group the client cannot write, its COMMIT in it, rolls the transaction back: the connection goes back to the pool idle (review r1 of #452)", { timeout: 15_000 }, async () => {
  const client = postgres({ ...postgresOptions(DATABASE), max: 1 });
  const other = postgres({ ...postgresOptions(DATABASE), max: 1 });
  try {
    await other.unsafe('drop table if exists unwritten');
    await other.unsafe('create table unwritten (n int, at timestamptz)');
    await assert.rejects(client.begin(async (tx) => {
      await tx.unsafe('insert into unwritten values ($1, now())', [1]);
      laterOn(tx, 'insert into unwritten values ($1, $2)', [2, new Date('not a date')]);
      laterOn(tx, 'insert into unwritten values ($1, now())', [3]);
    }), RangeError);
    assert.deepEqual([...await client.unsafe("select now() = statement_timestamp() as idle")], [{ idle: true }]);
    assert.deepEqual([...await other.unsafe('select count(*)::int as n from unwritten')], [{ n: 0 }]);
  } finally {
    await Promise.allSettled([other.unsafe('drop table if exists unwritten')]);
    await Promise.all([client.end(), other.end()]);
  }
});

test("no COMMIT goes with the writes left to `later` while a statement something awaits is unanswered: what it asks after is refused, and the transaction rolls back (review r1 of #452)", { timeout: 15_000 }, async () => {
  const client = postgres({ ...postgresOptions(DATABASE), max: 1 });
  try {
    await client.unsafe('create temporary table pending (n int)');
    let after: unknown;
    await assert.rejects(client.begin(async (tx) => {
      await tx.unsafe('insert into pending values ($1)', [1]);
      void tx.unsafe('select pg_sleep(0.2)').then(async () => {
        after = await tx.unsafe('insert into pending values ($1)', [2]).catch((e: unknown) => e);
      });
      await new Promise((resolve) => setTimeout(resolve, 20));
      laterOn(tx, 'insert into pending values ($1)', [3]);
    }), { code: 'TRANSACTION_UNFINISHED' });
    assert.ok(after instanceof Error);
    assert.deepEqual([...await client.unsafe('select count(*)::int as n from pending')], [{ n: 0 }]);
  } finally {
    await client.end();
  }
});

test("a statement left to `later` whose answer the client cannot read, once Postgres ran it, fails alone: the COMMIT behind it stands, and the transaction says it committed (reviews r5, r6 of #452)", { timeout: 15_000 }, async () => {
  const client = postgres({ ...postgresOptions(DATABASE), max: 1 });
  try {
    await client.unsafe('create temporary table unread (n int)');
    const kept = async () => [...await client.unsafe('select n from unread order by n')].map((row) => row.n);
    await client.begin(async (tx) => {
      await tx.unsafe('insert into unread values ($1)', [1]);
      laterOn(tx, 'copy (insert into unread values (2) returning n) to stdout');
      laterOn(tx, '-- a comment\rcopy (insert into unread values (3) returning n) to stdout');
    });
    assert.deepEqual(await kept(), [1, 2, 3]);
    const integers = client.options.parsers[23];
    client.options.parsers[23] = () => {
      throw new Error('cannot decode integer');
    };
    await client.begin(async (tx) => {
      await tx.unsafe('insert into unread values (4)');
      laterOn(tx, 'insert into unread values (5) returning n');
    });
    await assert.rejects(client.begin(async (tx) => {
      await tx.unsafe('insert into unread values (6)');
      await tx.unsafe('insert into unread values (7) returning n');
    }), /cannot decode integer/);
    client.options.parsers[23] = integers!;
    assert.deepEqual(await kept(), [1, 2, 3, 4, 5]);
  } finally {
    await client.end();
  }
});

test("an empty statement in a group answers in its place: each result and error stays its own statement's (review r5 of #452)", { timeout: 15_000 }, async () => {
  const client = postgres({ ...postgresOptions(DATABASE), max: 1 });
  try {
    const answers = await client.begin((tx) => Promise.all([tx.unsafe('-- nothing', [], { simple: false }), tx.unsafe('select 7 as n', [], { simple: false })]));
    assert.deepEqual(answers.map((rows) => [...rows]), [[], [{ n: 7 }]]);
    let settled: PromiseSettledResult<unknown>[] = [];
    await assert.rejects(client.begin(async (tx) => {
      settled = await Promise.allSettled([tx.unsafe('-- nothing', [], { simple: false }), tx.unsafe('select 1 / $1::int', [0]), tx.unsafe('select 3', [], { simple: false })]);
    }), { code: '22012' });
    assert.deepEqual(settled.map((outcome) => (outcome.status === 'fulfilled' ? 'answered' : (outcome.reason as { code?: string }).code)), ['answered', '22012', '25P02']);
  } finally {
    await client.end();
  }
});

test("a COMMIT folded with `later` writes is settled by Postgres's command: one the client failed to read with it (a notice's callback) still committed (review r7 of #452)", { timeout: 15_000 }, async () => {
  const client = postgres({ ...postgresOptions(DATABASE), max: 1, onnotice: () => {
    throw new Error('notice callback failed');
  } });
  try {
    await client.unsafe('create temporary table noticed (n int)');
    await client.unsafe("create function pg_temp.noticed() returns trigger language plpgsql as $$ begin raise notice 'checked'; return null; end $$");
    await client.unsafe('create constraint trigger noticed after insert on noticed deferrable initially deferred for each row execute function pg_temp.noticed()');
    await client.begin(async (tx) => {
      await tx.unsafe('select 1');
      laterOn(tx, 'insert into noticed values ($1)', [1]);
    });
    assert.deepEqual([...await client.unsafe('select n from noticed')], [{ n: 1 }]);
  } finally {
    await client.end();
  }
});

test("a pool's group of reads fails whole when the client cannot read one of their answers, never answering part of it (review r7 of #452)", { timeout: 15_000 }, async () => {
  const client = postgres({ ...postgresOptions(DATABASE), max: 1 });
  const integers = client.options.parsers[23]!;
  client.options.parsers[23] = (x: string) => {
    if (x === '2') throw new Error('cannot decode 2');
    return integers(x);
  };
  try {
    await assert.rejects(client.group([{ query: 'select n from (values (1), (2), (3)) v(n)' }, { query: 'select 4 as n' }]), /cannot decode 2/);
  } finally {
    client.options.parsers[23] = integers;
    await client.end();
  }
});

test("a transaction's statements go in the order they were started, whatever order they were built in (review r7 of #452)", { timeout: 15_000 }, async () => {
  const client = postgres({ ...postgresOptions(DATABASE), max: 1 });
  try {
    await client.unsafe('create temporary table started (n int)');
    const [, [counted]] = await client.begin((tx) => {
      const count = tx.unsafe('select count(*)::int as n from started');
      const insert = tx.unsafe('insert into started values (1)');
      return Promise.all([insert, count]);
    });
    assert.deepEqual(counted, { n: 1 });
  } finally {
    await client.end();
  }
});

test('a statement sent prepared is parsed once on its connection, by a name every connection gives it; one that fails as it runs is not parsed again, one whose Parse failed is', async () => {
  const [one, two] = [postgresClient(DATABASE, { max: 1 }), postgresClient(DATABASE, { max: 1 })];
  const named = async (client: typeof one) => (await client.unsafe(`select name, statement from pg_prepared_statements where statement like '%as w424_n%'`)) as { name: string }[];
  try {
    const asked = (client: typeof one, value: number) => client.unsafe('select 6 / $1::int as w424_n', [value], { prepare: true });
    assert.deepEqual([...(await asked(one, 1))], [{ w424_n: 6 }]);
    assert.deepEqual([...(await asked(one, 2))], [{ w424_n: 3 }]);
    await assert.rejects(asked(one, 0), { code: '22012' });
    assert.deepEqual([...(await asked(one, 3))], [{ w424_n: 2 }]);
    const [mine] = await named(one);
    assert.equal((await named(one)).length, 1);
    assert.match(mine!.name, /^coffre_[0-9a-f]{8}$/);
    await asked(two, 6);
    assert.deepEqual((await named(two)).map(({ name }) => name), [mine!.name]);
    for (let i = 0; i < 2; i += 1) await assert.rejects(one.unsafe('select 6 / $1::int as w424_n from nowhere', [1], { prepare: true }), { code: '42P01' });
    await one.unsafe('select 6 / $1::int as w424_m', [1]);
    assert.equal((await one.unsafe(`select count(*)::int as n from pg_prepared_statements where statement like '%w424_m%'`))[0]!.n, 0);
  } finally {
    await Promise.all([one.end(), two.end()]);
  }
});

test('a name goes without its Parse only for the statement parsed under it, once Postgres has said so: one sent meanwhile, or whose hash another holds, goes unnamed', async () => {
  const client = postgresClient(DATABASE, { max: 1 });
  const held = async () => (await client.unsafe(`select name, statement from pg_prepared_statements where name like 'coffre_%' order by statement`)) as { name: string; statement: string }[];
  try {
    const [first, second] = ['select 939224607::bigint as n', 'select 76824201::bigint as n'];
    assert.deepEqual([...(await client.unsafe(first, [], { prepare: true }))], [{ n: '939224607' }]);
    const answers = await Promise.all([client.unsafe(second, [], { prepare: true }), client.unsafe(second, [], { prepare: true })]);
    assert.deepEqual(answers.map((rows) => [...rows]), [[{ n: '76824201' }], [{ n: '76824201' }]]);
    assert.deepEqual((await held()).map(({ name, statement }) => [name, statement]), [['coffre_25588cb2', first]]);
    const third = (value: number) => client.unsafe('select $1::int * 2 as w424_p', [value], { prepare: true });
    assert.deepEqual((await Promise.all([third(1), third(2), third(3)])).map((rows) => [...rows]), [[{ w424_p: 2 }], [{ w424_p: 4 }], [{ w424_p: 6 }]]);
    assert.deepEqual([...(await third(4))], [{ w424_p: 8 }]);
    assert.equal((await held()).filter(({ statement }) => statement.includes('w424_p')).length, 1);
  } finally {
    await client.end();
  }
});

test('rowsOf asked to prepare sends its statement named, through the database\'s execute; in a transaction, unnamed', async () => {
  const client = postgresClient(DATABASE, { max: 1 });
  const db = createDatabase(client);
  const named = async (tag: string) => (await rowsOf<{ n: number }>(db, sql`select count(*)::int as n from pg_prepared_statements where statement like ${`%${tag}%`} and name like 'coffre_%'`))[0]!.n;
  try {
    for (const n of [1, 2]) assert.deepEqual(await rowsOf(db, sql`select ${n}::int as w424_rows`, { prepare: true }), [{ w424_rows: n }]);
    assert.equal(await named('w424_rows'), 1);
    await db.transaction(async (tx) => {
      await rowsOf(tx, sql`select 1 as w424_begun`);
      await rowsOf(tx, sql`select ${1}::int as w424_tx`, { prepare: true });
    });
    assert.equal(await named('w424_tx'), 0);
  } finally {
    await client.end();
  }
});
