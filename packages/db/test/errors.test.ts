import type { JsonObject } from '@coffre/core/schemas';
import test from 'node:test';
import assert from 'node:assert/strict';

import { gaveUp, gaveUpCode, isUnavailable, isUnreachable } from '../src/dialect.ts';

const coded = (message: string, code: string, more: JsonObject = {}) => Object.assign(new Error(message), { code, ...more });
const failedQuery = (cause: unknown) => new Error('Failed query: select 1\nparams: ', { cause });

test('classification stops at a repeated cause and still sees a driver code inside a wrapper', () => {
  const error = new Error('outer');
  const inner = { cause: error, code: '42P01' };
  error.cause = inner;
  assert.equal(isUnavailable(error), false);
  inner.code = '57014';
  assert.equal(gaveUpCode(error), '57014');
});

test('a database that cannot be reached, or that dropped the connection, is unreachable: by its code, or by the words of what says none', () => {
  for (const error of [
    coded('connect ECONNREFUSED 127.0.0.1:1', 'ECONNREFUSED'),
    coded('write EPIPE', 'EPIPE'),
    coded('write CONNECTION_CLOSED', 'CONNECTION_CLOSED'),
    coded('connection failure', '08006'),
    coded('the database system is shutting down', '57P03'),
    new Error('query failed', { cause: coded('terminating connection due to administrator command', '57P01') }),
    new Error('Connection terminated unexpectedly'),
    new Error('Network connection lost.'),
    new Error("The Workers runtime canceled this request because it detected that your Worker's code had hung"),
    new Error('Server connection attempt failed: destination_unavailable'),
  ]) {
    assert.equal(isUnreachable(error), true, error.message);
    assert.equal(isUnavailable(error), true, error.message);
  }
});

test('an answer from the database is no outage, whatever its words: a missing ledger, a denied permission, a wrong query, a broken protocol', () => {
  for (const error of [
    coded('relation "drizzle.__drizzle_migrations" does not exist', '42P01'),
    coded('permission denied for schema drizzle', '42501'),
    coded('syntax error at or near "selec"', '42601'),
    coded('invalid input syntax for type uuid: "connection timeout"', '22P02'),
    coded('bind message supplies 1 parameters, but prepared statement "" requires 2', '08P01'),
    Object.assign(new Error('Failed query: update members set note = $1\nparams: connection terminated'), {
      query: 'update members set note = $1',
      params: ['connection terminated'],
      cause: coded('insert or update violates foreign key constraint', '23503'),
    }),
    coded('Timed out while waiting for an open slot in the pool.', '42P01'),
    new Error('a bug'),
    null,
    'connection terminated',
  ]) {
    assert.equal(isUnreachable(error), false, String(error));
    assert.equal(isUnavailable(error), false, String(error));
  }
});

test('a statement that gave up waiting had its connection: unavailable, but never unreachable, so the migration door does not let it through', () => {
  for (const [code, message] of [['55P03', 'canceling statement due to lock timeout'], ['57014', 'canceling statement due to statement timeout']] as const) {
    const error = failedQuery(coded(message, code));
    assert.deepEqual([gaveUp(error), gaveUpCode(error), isUnavailable(error), isUnreachable(error)], [true, code, true, false], code);
  }
  assert.deepEqual([gaveUp(coded('connection failure', '08006')), gaveUpCode(new Error('a bug'))], [false, undefined]);
});
