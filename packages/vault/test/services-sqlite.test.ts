import assert from 'node:assert/strict';
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import test from 'node:test';

import { sql } from 'drizzle-orm';
import { SQLiteSyncDialect } from 'drizzle-orm/sqlite-core';

import { sensitivePlaces } from '../src/ops/services.ts';

test('SQLite resolves a fork’s effective sensitive keys before reporting the reference’s project', (t) => {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  db.exec(`
    CREATE TABLE environments (id PRIMARY KEY, project_id, slug, owner, parent_id);
    CREATE TABLE secrets (id PRIMARY KEY, project_id, environment_id, key, nature, source_id, archived_at);
    CREATE TABLE dismissed_keys (environment_id, key, restored_at);
    INSERT INTO environments VALUES ('base', 'app', 'base', NULL, NULL), ('fork', 'app', 'fork', NULL, 'base');
    INSERT INTO secrets VALUES ('source', 'other', 'remote', 'KEY', 'sensitive', NULL, NULL),
                               ('ref', 'app', 'base', 'LINK', NULL, 'source', NULL);
    INSERT INTO dismissed_keys VALUES ('base', 'LINK', NULL), ('fork', 'LINK', NULL);
  `);
  const query = new SQLiteSyncDialect().sqlToQuery(sensitivePlaces(sql`('app')`));
  const places = db.prepare(query.sql);
  const found = () => places.all(...query.params as SQLInputValue[]).map(({ project, environment }) => `${project}/${environment}`).sort();
  assert.deepEqual(found(), ['app/base']);
  db.exec("UPDATE dismissed_keys SET restored_at = 1 WHERE environment_id = 'fork'");
  assert.deepEqual(found(), ['app/base', 'app/fork']);
  db.exec("INSERT INTO secrets VALUES ('local', 'app', 'fork', 'LINK', 'secret', NULL, NULL)");
  assert.deepEqual(found(), ['app/base']);
  db.exec("UPDATE secrets SET archived_at = 1 WHERE id = 'local'");
  assert.deepEqual(found(), ['app/base', 'app/fork']);
});
