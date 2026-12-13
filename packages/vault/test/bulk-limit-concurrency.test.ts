import assert from 'node:assert/strict';
import test from 'node:test';

import { openDatabase } from '@coffre/db/connect';
import { rowsOf } from '@coffre/db/dialect';
import { sql } from 'drizzle-orm';

import { memoryOf, use, type Serving } from '../src/use.ts';
import { emptyDatabase, openTestVault, VAULT_URL, type TestVault } from './database.ts';
import { ask, credential, environment, grant, principal, project, role, rows, secret, user, value, write } from './world.ts';

let vault: TestVault;
const ada = user('ada');
const bo = user('bo');

async function seedWorld(): Promise<void> {
  await emptyDatabase(vault.owner);
  const market = project('market');
  const prod = environment(market, 'prod');
  const first = value(vault, secret(prod, 'FIRST_KEY'), 'first-secret');
  const second = value(vault, secret(prod, 'SECOND_KEY'), 'second-secret');
  await write(
    vault,
    ...rows('projects', market),
    ...rows('environments', prod),
    ...rows('secrets', first, second),
    ...rows('roles', role(true, 'member', []), role(false, 'viewer', ['secret.read'])),
    ...rows('principals', principal(ada), principal(bo)),
    ...rows('grants', grant(ada, 'viewer', { project: market }), grant(bo, 'viewer', { project: market })),
    ...rows('credentials', credential('ada', ada), credential('bo', bo)),
  );
}

test.before(async () => {
  vault = await openTestVault({ cap: { count: 1, windowMs: 15 * 60_000 }, memory: memoryOf(0) });
});

test.after(async () => {
  await vault?.close();
});

test('two concurrent use() calls by the same principal serialize on the per-principal advisory lock and cannot bypass bulkLimit', async () => {
  await seedWorld();
  const [connA, connB, blocker] = await Promise.all([openDatabase(VAULT_URL), openDatabase(VAULT_URL), openDatabase(VAULT_URL)]);
  try {
    const serving = (db: Serving['db']): Serving => ({
      db,
      keys: vault.keys,
      keks: vault.keks,
      cap: { count: 1, windowMs: 15 * 60_000 },
      passkeys: 'off',
      workloads: { noReads: false, useOnly: false },
      memory: memoryOf(0),
      refused: new Map(),
      now: vault.now,
      wake: vault.wake,
    });

    const lockKey = `coffre:exposures:${ada}`;
    let releaseLock!: () => void;
    let lockHeld!: () => void;
    const locked = new Promise<void>((resolve) => {
      lockHeld = resolve;
    });
    const gate = new Promise<void>((resolve) => {
      releaseLock = resolve;
    });

    const holding = blocker.db.transaction(async (tx) => {
      await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtextextended(${lockKey}, 0))`);
      lockHeld();
      await gate;
    });
    await locked;

    const callA = use(serving(connA.db), ask('ada', 'market/prod', ['FIRST_KEY']));
    const callB = use(serving(connB.db), ask('ada', 'market/prod', ['SECOND_KEY']));

    let waiting = 0;
    for (let i = 0; i < 100 && waiting < 2; i++) {
      const [row] = await rowsOf<{ n: number }>(
        vault.owner,
        sql`SELECT count(*)::int AS n
            FROM pg_locks
            WHERE locktype = 'advisory'
              AND NOT granted
              AND objsubid = 1
              AND ((classid::bigint << 32) | (objid::bigint & 4294967295)) = hashtextextended(${lockKey}, 0)`,
      );
      waiting = row?.n ?? 0;
      if (waiting < 2) await new Promise((resolve) => setTimeout(resolve, 10));
    }
    assert.equal(waiting, 2, 'both concurrent use() calls should wait on the same principal advisory lock');

    const otherPrincipal = await use(serving(vault.db), ask('bo', 'market/prod', ['FIRST_KEY']));
    assert.ok('values' in otherPrincipal, 'a different principal must not be blocked by ada’s advisory lock');

    releaseLock();
    await holding;

    const results = await Promise.all([callA, callB]);
    const allowed = results.filter((result) => 'values' in result);
    const refused = results.filter((result) => 'refused' in result);
    assert.equal(allowed.length, 1, `expected exactly 1 allowed call, got ${JSON.stringify(results)}`);
    assert.deepEqual(refused, [{ refused: 'bulk_limit' }]);

    const [exposures] = await rowsOf<{ n: number }>(
      vault.owner,
      sql`SELECT count(*)::int AS n FROM exposures WHERE principal = ${ada}`,
    );
    assert.equal(exposures?.n, 1, 'exposures must hold at most cap.count rows for the principal');
  } finally {
    await Promise.all([connA.close(), connB.close(), blocker.close()]);
  }
});
