import type { JsonObject } from '@coffre/client';
import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { inspect } from 'node:util';

import { openDatabase } from '@coffre/db/connect';
import { sql } from 'drizzle-orm';

import { ApiError, toErrorBody } from '../src/api/errors.ts';
import { errorResponse } from '../src/http.ts';
import { TEST_OWNER_DATABASE_URL } from './db/connections.ts';

const { db, close } = await openDatabase(TEST_OWNER_DATABASE_URL);
after(() => close());

const UNAVAILABLE = { status: 503, body: { error: 'unavailable', message: 'coffre cannot reach what it depends on right now; try again in a moment' } };
const INTERNAL = { status: 500, body: { error: 'internal_error', message: 'something went wrong; see the server log' } };

function logs(t: { mock: { method: (object: Console, name: 'error', fn: (...args: unknown[]) => void) => void } }): unknown[][] {
  const logged: unknown[][] = [];
  t.mock.method(console, 'error', (...args: unknown[]) => void logged.push(args));
  return logged;
}

const failed = <T>(work: () => Promise<T>) => work().then(() => assert.fail('the query ran'), (thrown: unknown) => thrown);

test("an unhandled database error is logged with its query and Postgres's code, never its parameters", async (t) => {
  const value = 'coffre-canary-not-for-the-log\n    at private-request-value (frame.js:1:1)';
  const error = await failed(() => db.select({ v: sql`${value}` }).from(sql`no_such_table`));
  assert.ok(String((error as Error).stack).includes('private-request-value'));
  const logged = logs(t);
  assert.deepEqual(toErrorBody(error), INTERNAL);
  assert.equal(logged.length, 1);
  const [label, line] = logged[0] as [string, JsonObject];
  assert.equal(label, 'unhandled API error');
  assert.ok(!inspect(logged, { depth: null }).includes('coffre-canary'), 'a parameter in the log');
  assert.ok(!inspect(logged, { depth: null }).includes('private-request-value'), 'a parameter in the stack');
  const message = line.message;
  assert.ok(typeof message === 'string');
  assert.match(message, /^Failed query: select \$1 from no_such_table$/);
  assert.ok(typeof line.stack === 'string' && line.stack.includes('logged.test.ts'), 'no stack');
  assert.ok(!String(line.stack).includes('Failed query'), 'the stack repeats the message');
  const cause = line.cause as JsonObject;
  assert.deepEqual([cause.code, cause.severity, typeof cause.routine], ['42P01', 'ERROR', 'string']);
  assert.equal(cause.message, "Postgres's words are left out: they may quote a value");
});

test('a value Postgres quotes, a cast it could not make or a row a constraint refused, never reaches the log, nor one an error rebuilt across a call quotes', async (t) => {
  const value = 'coffre-canary-cast';
  const cast = await failed(() => db.execute(sql`SELECT ${value}::uuid`));
  const twice = await failed(() => db.transaction(async (tx) => {
    await tx.execute(sql`CREATE TEMPORARY TABLE kept (key text CONSTRAINT kept_key_unique UNIQUE) ON COMMIT DROP`);
    await tx.execute(sql`INSERT INTO kept VALUES (${value}), (${value})`);
  }));
  const rebuilt = [Object.assign(new Error(`invalid input syntax for type uuid: "${value}"`), { code: '22P02' }), new Error(`Failed query: select $1\nparams: ${value}`)];
  for (const error of [cast, twice, ...rebuilt]) assert.ok(inspect(error, { depth: null }).includes(value));
  const logged = logs(t);
  for (const error of [cast, twice, ...rebuilt]) assert.deepEqual(toErrorBody(error), INTERNAL);
  assert.equal(logged.length, 4);
  assert.ok(!inspect(logged, { depth: null }).includes(value), 'a value in the log');
  const [castLine, twiceLine, rebuiltLine, drizzleLine] = logged.map(([, line]) => line as JsonObject);
  assert.deepEqual([(castLine!.cause as JsonObject).code, (twiceLine!.cause as JsonObject).constraint, rebuiltLine!.code], ['22P02', 'kept_key_unique', '22P02']);
  assert.equal(drizzleLine!.message, 'Failed query: select $1');
});

test('a broken constraint is logged by its name and its table, and not the row that broke it', async (t) => {
  const value = 'coffre-canary-twice';
  const error = await failed(() => db.transaction(async (tx) => {
    await tx.execute(sql`CREATE TEMPORARY TABLE kept (key text CONSTRAINT kept_key_unique UNIQUE) ON COMMIT DROP`);
    await tx.execute(sql`INSERT INTO kept VALUES (${value})`);
    await tx.execute(sql`INSERT INTO kept VALUES (${value})`);
  }));
  const logged = logs(t);
  assert.deepEqual(toErrorBody(error), INTERNAL);
  const [label, line] = logged[0] as [string, JsonObject];
  assert.equal(label, 'unhandled API error');
  const cause = line.cause as JsonObject;
  assert.deepEqual([cause.code, cause.constraint, cause.table], ['23505', 'kept_key_unique', 'kept']);
  assert.ok(!JSON.stringify(logged).includes(value), 'the row in the log');
});

test("a database that does not answer is 503 unavailable, the request's to ask again, and a statement that gave up waiting is logged apart", (t) => {
  const logged = logs(t);
  const pool = new Error('Failed query: select "secret_versions"."id" …', {
    cause: Object.assign(new Error('Timed out while waiting for an open slot in the pool.'), { code: '58000', severity: 'FATAL' }),
  });
  const acquire = new Error('Failed query: select 1', { cause: new Error('Failed to acquire a connection from the pool.') });
  const lock = new Error('Failed query: select "principal" …', { cause: Object.assign(new Error('canceling statement due to lock timeout'), { code: '55P03' }) });
  for (const error of [pool, acquire, new Error('Connection terminated unexpectedly'), Object.assign(new Error('sorry, too many clients already'), { code: '53300' }), lock]) {
    assert.deepEqual(toErrorBody(error), UNAVAILABLE, error.message);
  }
  assert.deepEqual(logged.map(([label]) => label), [...Array(4).fill('a dependency did not answer'), 'a statement gave up waiting']);
  assert.deepEqual(logged.map(([, line]) => (line as { failure?: string }).failure), ['pool full', 'pool full', 'unreachable', 'pool full', 'gave up waiting']);

  logged.length = 0;
  const quoted = Object.assign(new Error('Failed query: update members set note = $1\nparams: connection terminated'), {
    query: 'update members set note = $1',
    params: ['connection terminated'],
    cause: Object.assign(new Error('insert or update violates foreign key constraint'), { code: '23503' }),
  });
  for (const error of [
    Object.assign(new Error('syntax error at or near "selec"'), { code: '42601' }),
    quoted,
    Object.assign(new Error('invalid input syntax for type uuid: "connection timeout"'), { code: '22P02' }),
    Object.assign(new Error('bind message supplies 1 parameters, but prepared statement "" requires 2'), { code: '08P01' }),
  ]) {
    assert.deepEqual(toErrorBody(error), INTERNAL, error.message);
  }
  assert.deepEqual(logged.map(([label]) => label), Array(4).fill('unhandled API error'));
  assert.equal((logged[1]![1] as { message: string }).message, 'Failed query: update members set note = $1');
});

test("a moment's 503 says when to ask again, 5 seconds, and nothing else does", (t) => {
  logs(t);
  const lock = new Error('Failed query: select "principal" …', { cause: Object.assign(new Error('canceling statement due to lock timeout'), { code: '55P03' }) });
  for (const error of [lock, new ApiError('unavailable', 'coffre cannot check who you are right now'), new ApiError('adopting', "coffre's vault has not taken over its database yet")]) {
    const response = errorResponse(error, { 'x-kept': 'yes' });
    assert.deepEqual([response.status, response.headers.get('retry-after'), response.headers.get('x-kept')], [503, '5', 'yes'], error.message);
  }
  assert.equal(errorResponse(new ApiError('unavailable', 'the vault holds another key', 'wrong_kek')).headers.get('retry-after'), null);
  assert.equal(errorResponse(new ApiError('migrating', 'migrate first'), { 'retry-after': '30' }).headers.get('retry-after'), '30');
  assert.equal(errorResponse(new ApiError('unavailable', 'coffre cannot reach what it depends on right now'), { 'retry-after': '30' }).headers.get('retry-after'), '30');
  for (const error of [new ApiError('forbidden', 'no'), new ApiError('tampered', 'a row'), new ApiError('too_many_requests', 'later'), new Error('a bug')]) {
    assert.equal(errorResponse(error).headers.get('retry-after'), null, error.message);
  }
});
