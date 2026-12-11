// Versioned `vault.use()` and monotonic `secret.prune`: historical version
// opens, `'live'` multi-version opens (capped at 32), monotonic floor
// enforcement, input validation, cache isolation, and signer mirror checks.
import assert from 'node:assert/strict';
import { after, beforeEach, test } from 'node:test';

import type { Presented, SecretPrune, SecretWrite, Upstream, UseInput } from '@coffre/core/vault';
import { rowsOf } from '@coffre/db/dialect';
import { sql } from 'drizzle-orm';

import { entryOf } from '../src/entry.ts';
import { openLocalVault } from '../src/local.ts';
import { Signer } from '../src/signer.ts';
import { answer, peek, read } from '../src/use.ts';
import { emptyDatabase, memoryStore, openTestVault } from './database.ts';
import { ask, credential, environment, grant, instance, principal, project, rewrite, role, rows, secret, tokenOf, user, value, write } from './world.ts';

const world = await openTestVault();
const vault = openLocalVault(world.db, world, { wake: world.wake, now: world.now });
after(() => world.close());

const [ada, bo, cy, dee, ci] = [user('ada'), user('bo'), user('cy'), user('dee'), 'token:ci'];
const UPSTREAM: Upstream = { credential: 'kms' };

let prodId: string;
let kekId: string;
let signer: Signer;

beforeEach(async () => {
  await emptyDatabase(world.owner);
  for (const kept of [world.memory.reads, world.memory.callers, world.memory.logged, world.memory.touched, world.memory.refusals, world.memory.unlogged, world.refused]) kept.clear();
  world.memory.downAt = -Infinity;
  world.woken.length = 0;
  signer = await Signer.open({ db: world.db, keys: world.keys, now: world.now, store: memoryStore(), keepUsesDays: 90 });

  const market = project('market');
  const billing = project('billing');
  const prod = environment(market, 'prod');
  const staging = environment(market, 'staging', { parentId: prod.id });
  const guarded = environment(market, 'guarded', { protected: true });
  const billed = environment(billing, 'prod');
  prodId = prod.id;

  const kek = value(world, secret(prod, 'KEK'), 'kek-v1', { sensitive: true });
  kekId = kek.id;
  const signing = value(world, secret(prod, 'SIGNING_KEY'), 'sig-v1', { sensitive: true });
  const hollow = secret(prod, 'HOLLOW');
  const archived = value(world, secret(prod, 'ARCHIVED', { archivedAt: new Date(Date.UTC(2026, 10, 1)) }), 'old');
  const source = value(world, secret(billed, 'SHARED_KEY'), 'shared-v1', { sensitive: true });
  const link = secret(prod, 'LINK', { sourceId: source.id });
  const guardedKey = value(world, secret(guarded, 'GUARDED_KEY'), 'g-v1');

  const viewerScope = JSON.stringify([{ projectId: market.id, environmentId: null, role: 'viewer' }]);
  const devScope = JSON.stringify([{ projectId: market.id, environmentId: null, role: 'developer' }]);

  await write(
    world,
    ...rows('projects', market, billing),
    ...rows('environments', prod, staging, guarded, billed),
    ...rows('secrets', kek, signing, hollow, archived, source, link, guardedKey),
    ...rows(
      'roles',
      role(false, 'developer', ['secret.read', 'secret.use', 'secret.write']),
      role(false, 'contributor', ['secret.read', 'secret.use', 'secret.write'], ['secret.read', 'secret.use']),
      role(false, 'viewer', ['secret.read', 'secret.use'], ['secret.use']),
      role(true, 'owner', ['secret.read', 'secret.use', 'secret.write']),
      role(true, 'member', []),
    ),
    ...rows('principals', principal(ada), principal(bo), principal(cy), principal(dee, { role: 'owner' }), principal(ci)),
    ...rows('policy', instance()),
    ...rows(
      'grants',
      grant(ada, 'developer', { project: market }),
      grant(ada, 'developer', { project: billing }),
      grant(bo, 'viewer', { project: market }),
      grant(cy, 'contributor', { project: market }),
      grant(ci, 'developer', { project: market }),
    ),
    ...rows(
      'credentials',
      credential('ada-cli', ada),
      credential('bo-cli', bo),
      credential('cy-cli', cy),
      credential('dee-cli', dee),
      credential('ada-pat-view', ada, { kind: 'personal', scope: viewerScope }),
      credential('ada-handle', ada, { kind: 'handle', scope: devScope }),
      credential('ci-token', ci, { scope: devScope }),
    ),
  );
  // Rotate KEK to v2, SIGNING_KEY to v2 & v3, SHARED_KEY to v2, GUARDED_KEY to v2.
  await rewrite(world, kek, 'kek-v2');
  await rewrite(world, signing, 'sig-v2');
  await rewrite(world, signing, 'sig-v3');
  await rewrite(world, source, 'shared-v2');
  await rewrite(world, guardedKey, 'g-v2');
  for (const hash of world.woken.splice(0)) await signer.wake(hash);
  await signer.run(true);
  assert.deepEqual(await signer.take(), []);
});

const shown = (label: string): Presented => ({ token: tokenOf(label).toString('hex'), proof: null, request: 'req-1', ip: '192.0.2.7' });
const prune = (label: string, key: string, minVersion: number, more: Partial<SecretPrune> = {}): Presented & SecretPrune =>
  ({ ...shown(label), op: 'secret.prune', project: 'market', environment: 'prod', key, minVersion, ...more });
const writeKeys = (label: string, keys: SecretWrite['keys'], more: Partial<SecretWrite> = {}): Presented & SecretWrite =>
  ({ ...shown(label), op: 'secret.write', project: 'market', environment: 'prod', keys, ...more });
const useVersion = (label: string, keys: string[] | null, version?: number | 'live', more: Partial<UseInput> = {}): UseInput =>
  ({ ...shown(label), project: 'market', environment: 'prod', mine: false, keys, purpose: 'use', upstream: UPSTREAM, ...(version === undefined ? {} : { version }), ...more });

const lastKeptEntry = async () => {
  const [row] = await rowsOf<{ kept: boolean; body: string; mac: Buffer }>(world.owner, sql`SELECT kept, body, mac FROM log_pending WHERE kept ORDER BY id DESC LIMIT 1`);
  return entryOf(world.keys, row!)!;
};

test('a use that finishes after a prune cannot put the old version back in memory', async () => {
  const request = ask('bo-cli', 'market/prod', ['KEK'], { purpose: 'use', upstream: UPSTREAM, version: 1 });
  const old = await read(world, request);
  assert.ok('answer' in await vault.change(prune('ada-cli', 'KEK', 2)));
  assert.ok('values' in await answer(world, request, old));
  const next = await vault.use(useVersion('bo-cli', ['KEK'], 1));
  assert.ok('values' in next);
  assert.deepEqual(next.values, [{ key: 'KEK', refused: 'unknown_version' }]);
});

test('secret.prune advances min_version monotonically, refuses lowering or invalid states, and keeps signer mirror clean', async () => {
  // Pruning to minVersion: 1 on an unpruned secret (min_version IS NULL) is an idempotent no-op without mutating the row.
  const [unprunedBefore] = await rowsOf<{ updated_at: string; min_version: number | null }>(world.owner, sql`SELECT updated_at, min_version FROM secrets WHERE environment_id = ${prodId} AND key = 'SIGNING_KEY'`);
  world.tick(5000);
  assert.deepEqual(await vault.change(prune('ada-cli', 'SIGNING_KEY', 1)), { answer: { key: 'SIGNING_KEY', minVersion: 1, currentVersion: 3 } });
  const [unprunedAfter] = await rowsOf<{ updated_at: string; min_version: number | null }>(world.owner, sql`SELECT updated_at, min_version FROM secrets WHERE environment_id = ${prodId} AND key = 'SIGNING_KEY'`);
  assert.deepEqual(unprunedAfter, unprunedBefore);
  assert.equal(unprunedAfter!.min_version, null);

  // Advance SIGNING_KEY floor from default (1) -> 2.
  assert.deepEqual(await vault.change(prune('ada-cli', 'SIGNING_KEY', 2)), { answer: { key: 'SIGNING_KEY', minVersion: 2, currentVersion: 3 } });
  const entry = await lastKeptEntry();
  assert.deepEqual([entry.action, entry.actor, entry.detail], ['secret.prune', ada, { key: 'SIGNING_KEY', from: 1, minVersion: 2 }]);
  assert.ok(entry.objects.some((object) => object.startsWith('secret:')));

  // Idempotent when repeating the same minVersion: succeeds without mutating the row.
  const [beforeUpdated] = await rowsOf<{ updated_at: string; min_version: number }>(world.owner, sql`SELECT updated_at, min_version FROM secrets WHERE environment_id = ${prodId} AND key = 'SIGNING_KEY'`);
  world.tick(5000);
  assert.deepEqual(await vault.change(prune('ada-cli', 'SIGNING_KEY', 2)), { answer: { key: 'SIGNING_KEY', minVersion: 2, currentVersion: 3 } });
  const [afterUpdated] = await rowsOf<{ updated_at: string; min_version: number }>(world.owner, sql`SELECT updated_at, min_version FROM secrets WHERE environment_id = ${prodId} AND key = 'SIGNING_KEY'`);
  assert.deepEqual(afterUpdated, beforeUpdated);

  // Monotonic floor: lowering minVersion is refused (`looser`), never resurrects pruned versions.
  assert.deepEqual(await vault.change(prune('ada-cli', 'SIGNING_KEY', 1)), { refused: 'looser' });

  // Restoring a pruned version is also refused (`unknown_version`), while restoring >= minVersion works.
  assert.deepEqual(await vault.change(writeKeys('ada-cli', [{ key: 'SIGNING_KEY', restore: 1 }])), { refused: 'unknown_version' });
  assert.ok('answer' in (await vault.change(writeKeys('ada-cli', [{ key: 'SIGNING_KEY', restore: 2 }]))));

  // Exceeding currentVersion (now 4) is refused (`unknown_version`).
  assert.deepEqual(await vault.change(prune('ada-cli', 'SIGNING_KEY', 5)), { refused: 'unknown_version' });
  // Advancing further to 4 works.
  assert.deepEqual(await vault.change(prune('ada-cli', 'SIGNING_KEY', 4)), { answer: { key: 'SIGNING_KEY', minVersion: 4, currentVersion: 4 } });

  // Refused on archived, reference, empty/no_value, and unknown keys.
  assert.deepEqual(await vault.change(prune('ada-cli', 'ARCHIVED', 1)), { refused: 'archived' });
  assert.deepEqual(await vault.change(prune('ada-cli', 'LINK', 1)), { refused: 'is_reference' });
  assert.deepEqual(await vault.change(prune('ada-cli', 'HOLLOW', 1)), { refused: 'no_value' });
  assert.deepEqual(await vault.change(prune('ada-cli', 'MISSING', 1)), { refused: 'unknown_key' });

  // Authorization checks: viewer, read-only PAT, contributor on protected env, handle, unknown caller, service on personal config.
  assert.deepEqual(await vault.change(prune('bo-cli', 'KEK', 2)), { refused: 'no_access' });
  assert.deepEqual(await vault.change(prune('ada-pat-view', 'KEK', 2)), { refused: 'no_access' });
  assert.deepEqual(await vault.change(prune('cy-cli', 'GUARDED_KEY', 2, { environment: 'guarded' })), { refused: 'no_access' });
  assert.deepEqual(await vault.change(prune('ada-handle', 'KEK', 2)), { refused: 'unauthenticated' });
  assert.deepEqual(await vault.change(prune('nobody', 'KEK', 2)), { refused: 'unauthenticated' });
  assert.deepEqual(await vault.change(prune('ci-token', 'KEK', 2, { mine: true })), { refused: 'not_a_person' });
  // Developer on protected env and Owner without explicit grant succeed.
  assert.deepEqual(await vault.change(prune('ada-cli', 'GUARDED_KEY', 2, { environment: 'guarded' })), { answer: { key: 'GUARDED_KEY', minVersion: 2, currentVersion: 2 } });
  assert.deepEqual(await vault.change(prune('dee-cli', 'KEK', 2)), { answer: { key: 'KEK', minVersion: 2, currentVersion: 2 } });

  // Personal config (`mine: true`): owner can prune their own config's secret.
  assert.ok('answer' in (await vault.change(writeKeys('ada-cli', [{ key: 'LOCAL', value: 'v1' }], { mine: true }))));
  assert.ok('answer' in (await vault.change(writeKeys('ada-cli', [{ key: 'LOCAL', value: 'v2' }], { mine: true }))));
  assert.deepEqual(await vault.change(prune('ada-cli', 'LOCAL', 2, { mine: true })), { answer: { key: 'LOCAL', minVersion: 2, currentVersion: 2 } });
  assert.equal((await lastKeptEntry()).detail.personal, 'prod');

  // Signer mirror verifies every row and log entry cleanly.
  for (const hash of world.woken.splice(0)) await signer.wake(hash);
  await signer.run(true);
  assert.deepEqual(await signer.take(), []);
});

test('secret.prune rejects invalid contract inputs with TypeError before reading the database', async () => {
  for (const minVersion of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 31, '2' as unknown as number]) {
    await assert.rejects(vault.change(prune('ada-cli', 'KEK', minVersion)), TypeError, String(minVersion));
  }
  await assert.rejects(vault.change(prune('ada-cli', 'bad key', 1)), TypeError);
  await assert.rejects(vault.change(prune('ada-cli', 'KEK', 1, { mine: 'yes' as unknown as boolean })), TypeError);
  assert.equal(world.woken.length, 0);
});

test('converting a pruned secret to a reference preserves min_version against resurrection, and regenerating with a new recipe preserves min_version and older versions', async () => {
  // Write a generated secret with recipe bytes:32:hex, rotate with a new recipe bytes:64:base64url, prune to v2, then rotate again with another recipe.
  assert.ok('answer' in (await vault.change(writeKeys('ada-cli', [{ key: 'GEN', value: 'g1', generated: { recipe: 'bytes:32:hex' } }]))));
  assert.ok('answer' in (await vault.change(writeKeys('ada-cli', [{ key: 'GEN', value: 'g2', generated: { recipe: 'bytes:64:base64url' } }]))));
  assert.deepEqual(await vault.change(prune('ada-cli', 'GEN', 2)), { answer: { key: 'GEN', minVersion: 2, currentVersion: 2 } });
  assert.ok('answer' in (await vault.change(writeKeys('ada-cli', [{ key: 'GEN', value: 'g3', generated: { recipe: 'bytes:16:hex' } }]))));

  const [genRow] = await rowsOf<{ current_version: number; min_version: number | null; recipe: string | null }>(
    world.owner,
    sql`SELECT current_version, min_version, recipe FROM secrets WHERE environment_id = ${prodId} AND key = 'GEN'`,
  );
  assert.deepEqual(genRow, { current_version: 3, min_version: 2, recipe: 'bytes:16:hex' });

  // Older live version v2 is still readable; pruned v1 is refused.
  const v2 = await vault.use(useVersion('ada-cli', ['GEN'], 2));
  assert.ok(!('refused' in v2));
  assert.deepEqual(v2.values, [{ key: 'GEN', secret: (v2.values[0] as { secret: string }).secret, version: 2, currentVersion: 3, nature: 'secret', value: 'g2' }]);
  const v1 = await vault.use(useVersion('ada-cli', ['GEN'], 1));
  assert.ok(!('refused' in v1));
  assert.deepEqual(v1.values, [{ key: 'GEN', refused: 'unknown_version' }]);

  // Converting GEN (with min_version = 2) to a reference preserves min_version = 2 so pruned v1 can never be resurrected!
  assert.ok('answer' in (await vault.change(writeKeys('ada-cli', [{ key: 'GEN', ref: { project: 'billing', environment: 'prod', key: 'SHARED_KEY' } }]))));
  const [refRow] = await rowsOf<{ current_version: number | null; min_version: number | null; source_id: string | null }>(
    world.owner,
    sql`SELECT current_version, min_version, source_id FROM secrets WHERE environment_id = ${prodId} AND key = 'GEN'`,
  );
  assert.equal(refRow!.current_version, null);
  assert.equal(refRow!.min_version, 2);
  assert.ok(refRow!.source_id !== null);

  // Attempting to restore pruned v1 while it is a reference is refused (`unknown_version`).
  assert.deepEqual(await vault.change(writeKeys('ada-cli', [{ key: 'GEN', restore: 1 }])), { refused: 'unknown_version' });

  // Writing a new value (v4) over the reference still keeps min_version = 2 and refuses reading or restoring v1.
  assert.ok('answer' in (await vault.change(writeKeys('ada-cli', [{ key: 'GEN', value: 'g4' }]))));
  const [afterBack] = await rowsOf<{ current_version: number | null; min_version: number | null }>(
    world.owner,
    sql`SELECT current_version, min_version FROM secrets WHERE environment_id = ${prodId} AND key = 'GEN'`,
  );
  assert.deepEqual(afterBack, { current_version: 4, min_version: 2 });
  const v1After = await vault.use(useVersion('ada-cli', ['GEN'], 1));
  assert.ok(!('refused' in v1After));
  assert.deepEqual(v1After.values, [{ key: 'GEN', refused: 'unknown_version' }]);
  const liveAfter = await vault.use(useVersion('ada-cli', ['GEN'], 'live'));
  assert.ok(!('refused' in liveAfter));
  assert.deepEqual(
    liveAfter.values.map((item) => ('refused' in item ? item : [item.version, item.currentVersion, item.value])),
    [[4, 4, 'g4'], [3, 4, 'g3'], [2, 4, 'g2']],
  );
});

test('versioned vault.use opens historical versions, reports currentVersion, and fails closed after secret.prune or tampering', async () => {
  // Open v1 after rotating to v2: reports version 1, currentVersion 2, and preserves v1's authenticated nature (`sensitive`).
  const v1 = await vault.use(useVersion('bo-cli', ['KEK'], 1));
  assert.ok(!('refused' in v1), JSON.stringify(v1));
  assert.deepEqual(v1.values, [{ key: 'KEK', secret: kekId, version: 1, currentVersion: 2, nature: 'sensitive', value: 'kek-v1' }]);

  // Open v2 (current): reports version 2, currentVersion 2, nature secret (from rewrite).
  const v2 = await vault.use(useVersion('bo-cli', ['KEK'], 2));
  assert.ok(!('refused' in v2), JSON.stringify(v2));
  assert.deepEqual(v2.values, [{ key: 'KEK', secret: kekId, version: 2, currentVersion: 2, nature: 'secret', value: 'kek-v2' }]);

  // Default (unversioned) use does not attach currentVersion.
  const current = await vault.use(useVersion('bo-cli', ['KEK']));
  assert.ok(!('refused' in current));
  assert.deepEqual(current.values, [{ key: 'KEK', secret: kekId, version: 2, nature: 'secret', value: 'kek-v2' }]);

  // Version past currentVersion -> unknown_version; hollow secret -> no_value.
  const future = await vault.use(useVersion('bo-cli', ['KEK'], 3));
  assert.ok(!('refused' in future));
  assert.deepEqual(future.values, [{ key: 'KEK', refused: 'unknown_version' }]);
  const hollow = await vault.use(useVersion('bo-cli', ['HOLLOW'], 1));
  assert.ok(!('refused' in hollow));
  assert.deepEqual(hollow.values, [{ key: 'HOLLOW', refused: 'no_value' }]);

  // Works through a reference (follows source_id).
  const viaRef = await vault.use(useVersion('bo-cli', ['LINK'], 1));
  assert.ok(!('refused' in viaRef));
  assert.ok('value' in viaRef.values[0]!);
  assert.equal(viaRef.values[0].version, 1);
  assert.equal(viaRef.values[0].currentVersion, 2);
  assert.equal(viaRef.values[0].value, 'shared-v1');

  // Prune KEK to minVersion 2: immediately (without clock tick!) v1 returns unknown_version while v2 still succeeds.
  assert.ok('answer' in (await vault.change(prune('ada-cli', 'KEK', 2))));
  const prunedV1 = await vault.use(useVersion('bo-cli', ['KEK'], 1));
  assert.ok(!('refused' in prunedV1));
  assert.deepEqual(prunedV1.values, [{ key: 'KEK', refused: 'unknown_version' }]);
  const stillV2 = await vault.use(useVersion('bo-cli', ['KEK'], 2));
  assert.ok(!('refused' in stillV2));
  assert.deepEqual(stillV2.values, [{ key: 'KEK', secret: kekId, version: 2, currentVersion: 2, nature: 'secret', value: 'kek-v2' }]);

  // Deleting an in-range secret_versions row behind the vault returns `unreadable` rather than `unknown_version`.
  await world.owner.execute(sql`DELETE FROM secret_versions WHERE secret_id = ${kekId} AND version = 2`);
  world.memory.reads.clear();
  const deletedRow = await vault.use(useVersion('bo-cli', ['KEK'], 2));
  assert.ok(!('refused' in deletedRow));
  assert.deepEqual(deletedRow.values, [{ key: 'KEK', refused: 'unreadable' }]);

  // Tampering with min_version behind the vault invalidates secrets.mac and fails closed!
  await world.owner.execute(sql`UPDATE secrets SET min_version = 1 WHERE id = ${kekId}`);
  world.memory.reads.clear();
  assert.deepEqual(await vault.change(prune('ada-cli', 'KEK', 2)), { refused: 'unreadable' });
  const tampered = await vault.use(useVersion('bo-cli', ['KEK'], 1));
  assert.ok(!('refused' in tampered));
  assert.deepEqual(tampered.values, [{ key: 'KEK', refused: 'unknown_key' }]);
});

test("version: 'live' returns all versions >= min_version newest-first, capped at 32, and respects inheritance and references", async () => {
  // SIGNING_KEY has v1, v2, v3 -> returns [3, 2, 1].
  const allThree = await vault.use(useVersion('bo-cli', ['SIGNING_KEY'], 'live'));
  assert.ok(!('refused' in allThree), JSON.stringify(allThree));
  assert.deepEqual(
    allThree.values.map((item) => ('refused' in item ? item : [item.version, item.currentVersion, item.value])),
    [[3, 3, 'sig-v3'], [2, 3, 'sig-v2'], [1, 3, 'sig-v1']],
  );

  // Prune to minVersion 2 -> omits v1 and returns [3, 2].
  assert.ok('answer' in (await vault.change(prune('ada-cli', 'SIGNING_KEY', 2))));
  const liveAfterPrune = await vault.use(useVersion('bo-cli', ['SIGNING_KEY'], 'live'));
  assert.ok(!('refused' in liveAfterPrune));
  assert.deepEqual(
    liveAfterPrune.values.map((item) => ('refused' in item ? item : [item.version, item.currentVersion, item.value])),
    [[3, 3, 'sig-v3'], [2, 3, 'sig-v2']],
  );

  // Hollow secret -> no_value; reference -> source's live versions.
  const hollow = await vault.use(useVersion('bo-cli', ['HOLLOW'], 'live'));
  assert.ok(!('refused' in hollow));
  assert.deepEqual(hollow.values, [{ key: 'HOLLOW', refused: 'no_value' }]);

  const viaRef = await vault.use(useVersion('bo-cli', ['LINK'], 'live'));
  assert.ok(!('refused' in viaRef));
  assert.deepEqual(
    viaRef.values.map((item) => ('refused' in item ? item : [item.version, item.currentVersion, item.value])),
    [[2, 2, 'shared-v2'], [1, 2, 'shared-v1']],
  );

  // Cap at 32 newest versions, AND verify a parent with 35 versions does not starve a child fork's 2 versions.
  for (let i = 1; i <= 35; i += 1) {
    assert.ok('answer' in (await vault.change(writeKeys('ada-cli', [{ key: 'MANY', value: `p-${i}` }]))));
  }
  assert.ok('answer' in (await vault.change(writeKeys('ada-cli', [{ key: 'MANY', value: 's-1' }], { environment: 'staging' }))));
  assert.ok('answer' in (await vault.change(writeKeys('ada-cli', [{ key: 'MANY', value: 's-2' }], { environment: 'staging' }))));

  const capped = await vault.use(useVersion('bo-cli', ['MANY'], 'live'));
  assert.ok(!('refused' in capped));
  assert.equal(capped.values.length, 32);
  assert.deepEqual(
    capped.values.map((item) => ('refused' in item ? -1 : item.version)),
    Array.from({ length: 32 }, (_, i) => 35 - i),
  );
  assert.equal((capped.values[0] as { currentVersion: number }).currentVersion, 35);

  const forked = await vault.use(useVersion('bo-cli', ['MANY'], 'live', { environment: 'staging' }));
  assert.ok(!('refused' in forked));
  assert.deepEqual(
    forked.values.map((item) => ('refused' in item ? item : [item.version, item.currentVersion, item.value])),
    [[2, 2, 's-2'], [1, 2, 's-1']],
  );
});

test('versioned use input validation rejects invalid purpose, upstream, keys, version, and peek()', async () => {
  const bad: Partial<UseInput>[] = [
    { purpose: 'reveal', version: 1 },
    { purpose: 'run', version: 1 },
    { purpose: 'compare', version: 1 },
    { purpose: 'expose', version: 'live' },
    { upstream: null, version: 1 },
    { upstream: null, version: 'live' },
    { keys: null, version: 1 },
    { keys: [], version: 1 },
    { keys: ['KEK', 'SIGNING_KEY'], version: 1 },
    { keys: ['KEK', 'SIGNING_KEY'], version: 'live' },
    { version: 0 },
    { version: -1 },
    { version: 1.5 },
    { version: Number.NaN },
    { version: 2 ** 31 },
    { version: 'all' as unknown as 'live' },
    { version: undefined, includeVersions: [1] },
    { version: 1, includeVersions: [1] },
    { version: 'live', includeVersions: Array(257).fill(1) },
    { version: 'live', includeVersions: [0] },
    { version: 'live', includeVersions: Array(1) },
    { version: 'live', includeVersions: [2 ** 31] },
  ];
  for (const overrides of bad) {
    await assert.rejects(vault.use(useVersion('bo-cli', ['KEK'], 1, overrides)), TypeError, JSON.stringify(overrides));
  }
  await assert.rejects(vault.peek(useVersion('bo-cli', ['KEK'], 1)), TypeError);
  await assert.rejects(vault.peek(useVersion('bo-cli', ['KEK'], 'live')), TypeError);
  // Direct engine peek() also rejects version.
  await assert.rejects(peek(world, { token: tokenOf('bo-cli'), bound: null, project: 'market', environment: 'prod', mine: false, keys: ['KEK'], purpose: 'use', upstream: UPSTREAM, proof: null, request: null, ip: null, version: 1 }), TypeError);
});

test('memory cache isolates version: undefined, version: 1, version: 2, and version: live', async () => {
  assert.equal(world.memory.reads.size, 0);

  const cur = await vault.use(useVersion('bo-cli', ['SIGNING_KEY']));
  const v1 = await vault.use(useVersion('bo-cli', ['SIGNING_KEY'], 1));
  const v2 = await vault.use(useVersion('bo-cli', ['SIGNING_KEY'], 2));
  const live = await vault.use(useVersion('bo-cli', ['SIGNING_KEY'], 'live'));

  assert.equal(world.memory.reads.size, 4, 'each version mode gets its own cache entry');
  assert.ok(!('refused' in cur) && 'value' in cur.values[0]! && cur.values[0].value === 'sig-v3' && cur.values[0].currentVersion === undefined);
  assert.ok(!('refused' in v1) && 'value' in v1.values[0]! && v1.values[0].value === 'sig-v1' && v1.values[0].version === 1 && v1.values[0].currentVersion === 3);
  assert.ok(!('refused' in v2) && 'value' in v2.values[0]! && v2.values[0].value === 'sig-v2' && v2.values[0].version === 2 && v2.values[0].currentVersion === 3);
  assert.ok(!('refused' in live) && live.values.length === 3);

  // Repeat calls within memorySeconds hit cache without adding entries and still return their own isolated versions.
  const v1Again = await vault.use(useVersion('bo-cli', ['SIGNING_KEY'], 1));
  const curAgain = await vault.use(useVersion('bo-cli', ['SIGNING_KEY']));
  assert.equal(world.memory.reads.size, 4);
  assert.ok(!('refused' in v1Again) && 'value' in v1Again.values[0]! && v1Again.values[0].value === 'sig-v1');
  assert.ok(!('refused' in curAgain) && 'value' in curAgain.values[0]! && curAgain.values[0].value === 'sig-v3');
});
