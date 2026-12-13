import assert from 'node:assert/strict';
import test from 'node:test';

import { createClient } from '@coffre/client';

import type { People } from '../src/checks/people.ts';
import { using } from '../src/database.ts';
import { cutAndRestore, writesAgree } from '../src/checks/audit.ts';
import type { Deployment } from '../src/harness.ts';
import { scratch } from './scratch.ts';

const BY = '"actor":"user:writer@acme.example","request":"request-1"';

async function versions(t: test.TestContext, written: number[], by = BY): Promise<Deployment> {
  const database = await scratch(t);
  const sql = await database();
  const keys = written.map((version) => `{"key":"API_KEY","secret":"secret","version":${version}}`).join(',');
  await sql.exec(`
    CREATE TABLE projects (id TEXT, slug TEXT);
    CREATE TABLE secrets (id TEXT, project_id TEXT, key TEXT);
    CREATE TABLE secret_versions (id TEXT, secret_id TEXT, version INTEGER);
    CREATE TABLE log (seq BIGINT, body TEXT);
    CREATE TABLE log_pending (id BIGINT, body TEXT);
    INSERT INTO projects VALUES ('project', 'conformance');
    INSERT INTO secrets VALUES ('secret', 'project', 'API_KEY');
    INSERT INTO secret_versions VALUES ('v1', 'secret', 1), ('v2', 'secret', 2);
    INSERT INTO log VALUES (0, '{"action":"secret.write",${by}${by === '' ? '' : ','}"detail":{"keys":[${keys}]}}');
    INSERT INTO log_pending VALUES (1, '{"action":"secret.write",${BY},"detail":{"keys":[{"key":"API_KEY","secret":"secret","version":2}]}}');
  `);
  await sql.close();
  return { database } as Deployment;
}

test('every stored version with its one write entry, signed or waiting, passes conformance', async (t) => {
  await writesAgree(await versions(t, [1]));
});

test('a stored version without a write entry fails conformance', async (t) => {
  await assert.rejects(writesAgree(await versions(t, [])), /a stored version has no unique write entry/);
});

test('a stored version written twice fails conformance', async (t) => {
  await assert.rejects(writesAgree(await versions(t, [1, 2])), /a stored version has no unique write entry/);
});

test('a committed write that names no actor or no request fails conformance', async (t) => {
  for (const by of ['', '"actor":null,"request":null', '"actor":"user:writer@acme.example"', '"request":"request-1"', '"actor":"","request":"request-1"']) {
    await assert.rejects(writesAgree(await versions(t, [1], by)), /names no actor or no request/, by);
  }
});

for (const tree of ['kept', 'aging'] as const) {
  test(`a cut of the ${tree} tree needs a hole in that tree, and puts the row back on failure`, async (t) => {
    const database = await scratch(t);
    await using(database(), (sql) => sql.exec(`
      CREATE TABLE log_pending (id BIGINT);
      CREATE TABLE log (seq BIGINT PRIMARY KEY, kept BOOLEAN, leaf BIGINT, body TEXT);
      INSERT INTO log VALUES (0, true, 0, 'change'), (1, false, 0, 'use');
    `));
    let calls = 0;
    const deployment = { database, output: () => calls++ === 0 ? '' : `- cut ${tree}:` } as Deployment;
    const other = tree === 'kept' ? 'aging' : 'kept';
    const api = createClient({ url: 'http://conformance.test', transport: async () => {
      const remaining = await using(database(), (sql) => sql.query('SELECT kept FROM log'));
      assert.deepEqual(remaining, [{ kept: tree !== 'kept' }]);
      return Response.json({ entries: [], holes: [{ above: null, below: null, [other]: 1, [tree]: 0 }] });
    } });
    await assert.rejects(cutAndRestore(deployment, { admin: { api } } as People, tree), /does not lack the entry/);
    const rows = await using(database(), (sql) => sql.query('SELECT body FROM log ORDER BY seq'));
    assert.deepEqual(rows, [{ body: 'change' }, { body: 'use' }]);
  });
}
