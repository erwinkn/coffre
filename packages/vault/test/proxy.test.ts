import assert from 'node:assert/strict';
import { after, beforeEach, test } from 'node:test';
import { asProxyRouteName, asSha256Hex } from '@coffre/core/brands';
import { proxyRoutesDigest } from '@coffre/core/vault';
import { logPending, proxyRoutes } from '@coffre/db/schema';
import { desc, sql } from 'drizzle-orm';

import { entryOf } from '../src/entry.ts';
import { openLocalVault } from '../src/local.ts';
import { sealedBy } from '../src/rows.ts';
import { MIRRORED } from '../src/signer.ts';
import { emptyDatabase, openTestVault } from './database.ts';
import { credential, grant, principal, project, role, rows, tokenOf, user, write } from './world.ts';

const world = await openTestVault();
const vault = openLocalVault(world.db, world, world);
after(() => world.close());
const owner = user('owner');
const empty = proxyRoutesDigest([]);
const shown = (who = 'owner') => ({ token: tokenOf(who).toString('hex'), ip: null, request: null, proof: null });
const save = (name: string, definition: string | null, routes = empty, who = 'owner') => vault.change({ ...shown(who), op: 'proxy.save', name, definition, routes });
const listed = () => world.owner.select().from(proxyRoutes);
const digest = async () => proxyRoutesDigest(await listed());

beforeEach(async () => {
  await emptyDatabase(world.owner);
  const market = project('market');
  const admin = user('admin');
  const service = 'token:ci';
  await write(world,
    ...rows('projects', market),
    ...rows('roles', role(true, 'owner', ['project.manage']), role(true, 'member', []), role(false, 'owner', ['project.manage'])),
    ...rows('principals', principal(owner, { role: 'owner' }), principal(admin), principal(service, { role: 'owner' })),
    ...rows('grants', grant(admin, 'owner', { project: market })),
    ...rows('credentials', credential('owner', owner), credential('admin', admin), credential('pat', owner, { kind: 'personal', scope: '[]' }), credential('service', service), credential('old', owner, { generation: 1 })));
});

test('saves, edits and deletes only against the listed table, sealing and logging the exact definition', async () => {
  assert.ok(MIRRORED.includes(proxyRoutes));
  const saved = await save('payments', '{"kind":"credential"}');
  const savedAt = new Date(world.now());
  assert.deepEqual(saved, { answer: { name: 'payments', savedAt: savedAt.toISOString() } });
  const [row] = await listed();
  assert.ok(row && sealedBy(world.keys, proxyRoutes, row));
  assert.deepEqual([row.savedBy, row.savedAt, row.digest], [owner, savedAt, tokenOf(row.definition).toString('hex')]);
  const [entry] = await world.owner.select().from(logPending).orderBy(desc(logPending.id)).limit(1);
  assert.deepEqual(entryOf(world.keys, entry!)?.detail, { name: row.name, savedAt: savedAt.toISOString(), definition: row.definition });
  assert.deepEqual(await save('other', '{}'), { refused: 'stale' });
  assert.ok('answer' in await save('payments', '[]', await digest()));
  await write(world, ...rows('projects', project('payments')));
  assert.deepEqual(await save('payments', '{}', await digest()), { refused: 'exists' });
  assert.ok('answer' in await save('payments', null, await digest()));
  assert.deepEqual(await listed(), []);
  assert.deepEqual(await save('payments', null), { refused: 'unknown_route' });
});

test('deletion does not parse the stored definition', async () => {
  const definition = 'legacy text';
  await write(world, ...rows('proxyRoutes', { name: asProxyRouteName('legacy'), definition, digest: asSha256Hex(tokenOf(definition).toString('hex')), savedAt: new Date(world.now()), savedBy: owner }));
  assert.ok('answer' in await save('legacy', null, await digest()));
  assert.deepEqual(await listed(), []);
});

test('only an instance Owner on their current personal session edits routes', async () => {
  for (const who of ['admin', 'pat', 'service', 'old']) assert.ok('refused' in await save('payments', '{}', empty, who), who);
  assert.deepEqual(await listed(), []);
});

test('a project and a route cannot acquire the same slug by save, create or rename', async () => {
  assert.deepEqual(await save('market', '{}'), { refused: 'exists' });
  assert.ok('answer' in await save('payments', '{}'));
  assert.deepEqual(await vault.change({ ...shown(), op: 'project.update', project: 'market', slug: 'payments' }), { refused: 'exists' });
  assert.deepEqual(await vault.change({ ...shown(), op: 'project.create', project: 'payments' }), { refused: 'exists' });
});

test('bounds apply to UTF-8 bytes and to new rows at capacity', async () => {
  for (const [name, definition] of [['1invalid', '{}'], ['valid', 'invalid'], ['valid', JSON.stringify('é'.repeat(4096))]] as const) {
    await assert.rejects(save(name, definition));
  }
  const exact = JSON.stringify('é'.repeat(4095));
  assert.ok('answer' in await save('full', exact));
  const [row] = await listed();
  await write(world, ...rows('proxyRoutes', ...Array.from({ length: 127 }, (_, i) => ({ ...row!, name: asProxyRouteName(`route-${i}`), definition: '{}', digest: asSha256Hex(tokenOf('{}').toString('hex')) }))));
  const routes = await digest();
  assert.deepEqual(await save('extra', '{}', routes), { refused: 'route_limit' });
  assert.ok('answer' in await save('full', '{}', routes));
});

test('concurrent saves starting from the same table can commit only one', async () => {
  const results = await Promise.all([save('first', '{}'), save('second', '{}')]);
  assert.equal(results.filter((result) => 'answer' in result).length, 1);
  assert.deepEqual(results.find((result) => 'refused' in result), { refused: 'stale' });
});

test('restoring an archived project waits for a route using its slug to be removed', async () => {
  const restore = () => vault.change({ ...shown(), op: 'project.restore', project: 'market' });
  assert.ok('answer' in await vault.change({ ...shown(), op: 'project.archive', project: 'market' }));
  assert.ok('answer' in await save('market', '{}'));
  assert.deepEqual(await restore(), { refused: 'exists' });
  assert.ok('answer' in await save('market', null, await digest()));
  assert.ok('answer' in await restore());
});

test('a save refuses a table containing an unsealed row', async () => {
  assert.ok('answer' in await save('payments', '{}'));
  await world.owner.execute(sql`UPDATE proxy_routes SET saved_by = 'forged'`);
  assert.deepEqual(await save('payments', '[]', await digest()), { refused: 'tampered' });
});
