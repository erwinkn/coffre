import assert from 'node:assert/strict';
import { after, beforeEach, test } from 'node:test';

import { rowsOf } from '@coffre/db/dialect';
import { sql } from 'drizzle-orm';

import { entryOf, type Entry } from '../src/entry.ts';
import { credentials, roles } from '@coffre/db/schema';
import { keyOf, macOf, seal, sealedBy, shapeOf } from '../src/rows.ts';
import { memoryOf, read, use, type Ask } from '../src/use.ts';
import { emptyDatabase, openTestVault } from './database.ts';
import { amend, ask, binding, environment, grant, instance, principal, project, role, rows, secret, value, write } from './world.ts';

const vault = await openTestVault();
after(() => vault.close());

const [EDGE, GHOST] = ['token:edge', 'token:ghost'];
const READS = ['secret.read', 'secret.use'];

async function world() {
  const [market, billing] = [project('market'), project('billing')];
  const [prod, staging, dev] = [environment(market, 'prod'), environment(market, 'staging'), environment(market, 'dev')];
  const billed = environment(billing, 'prod');
  const values = await Promise.all([prod, staging, dev, billed].map((place) => value(vault, secret(place, 'DATABASE_URL'), `postgres://${place.slug}`)));
  const flag = value(vault, secret(prod, 'FLAG'), 'on', { plain: true });
  const scoped = (...places: { id: string; projectId: string }[]) => JSON.stringify(places.map((place) => ({ projectId: place.projectId, environmentId: place.id, role: 'viewer' })));
  const cloudflare = (scope: string) => binding(EDGE, { profile: 'cloudflare', issuer: 'urn:coffre:cloudflare', jwksUri: 'urn:coffre:cloudflare', policy: '{}', scope });
  const [onProd, onStaging] = [cloudflare(scoped(prod)), cloudflare(scoped(staging))];
  const github = binding(EDGE, { policy: '{}', scope: JSON.stringify([{ projectId: market.id, environmentId: null, role: 'viewer' }]) });
  await write(
    vault,
    ...rows('projects', market, billing),
    ...rows('environments', prod, staging, dev, billed),
    ...rows('secrets', ...values, flag),
    ...rows('roles', role(true, 'member', []), role(false, 'viewer', READS)),
    ...rows('policy', instance()),
    ...rows('principals', principal(EDGE), principal(GHOST)),
    ...rows('grants', grant(EDGE, 'viewer', { project: market }), grant(EDGE, 'viewer', { project: billing }), grant(GHOST, 'viewer', { project: market })),
    ...rows('bindings', onProd, onStaging, github),
  );
  return { market, prod, staging, dev, onProd, onStaging, github };
}

let w: Awaited<ReturnType<typeof world>>;
beforeEach(async () => {
  await emptyDatabase(vault.owner);
  Object.assign(vault, { memory: memoryOf(0), cap: { count: 1000, windowMs: 15 * 60_000 }, workloads: { noReads: false, useOnly: false } });
  w = await world();
  await vault.owner.execute(sql`DELETE FROM log_pending`);
  vault.woken.length = 0;
});

const bound = (service: string, place: string, keys: readonly string[] | null, more: Partial<Ask> = {}): Ask =>
  ({ ...ask('unused', place, keys, { purpose: 'use', upstream: { credential: 'echo', host: 'api.echo.example' }, ip: null }), token: null, proof: null, bound: service, ...more });

async function got(asked: Ask): Promise<Record<string, string> | string> {
  const result = await use(vault, asked);
  return 'refused' in result ? result.refused : Object.fromEntries(result.values.map((each) => [each.key, 'refused' in each ? `refused: ${each.refused}` : each.value.toString()]));
}
const logged = async (): Promise<Entry[]> => (await rowsOf<{ kept: boolean; body: string; mac: Buffer }>(vault.owner, sql`SELECT kept, body, mac FROM log_pending ORDER BY id`)).map((row) => entryOf(vault.keys, row)!);

test("a binding call uses a key where a cloudflare binding of its service reaches, logged as the service's, naming its bindings and no credential", async () => {
  const result = await use(vault, bound(EDGE, 'market/prod', ['DATABASE_URL', 'FLAG']));
  assert.ok(!('refused' in result), JSON.stringify(result));
  const first = [w.onProd.id, w.onStaging.id].sort()[0];
  assert.deepEqual([result.principal, result.credential, result.workload?.profile, result.workload?.binding], [EDGE, `binding:${first}`, 'cloudflare', first]);
  assert.deepEqual(result.values.map((each) => ('refused' in each ? each.refused : each.value.toString())), ['postgres://prod', 'on']);
  assert.ok(Math.abs(Date.parse(result.expiresAt) - vault.now() - 3_600_000) < 5000);
  const [entry, ...more] = await logged();
  assert.deepEqual(more, []);
  assert.deepEqual([entry!.action, entry!.actor, entry!.credential, entry!.ip], ['secret.read', EDGE, null, null]);
  for (const object of [`principal:${EDGE}`, `binding:${w.onProd.id}`, `binding:${w.onStaging.id}`]) assert.ok(entry!.objects.includes(object), object);
  assert.ok(!entry!.objects.some((object) => object.startsWith('credential:')));
  assert.equal((entry!.detail as { purpose: string }).purpose, 'use');
  assert.deepEqual(await got(bound(EDGE, 'market/staging', ['DATABASE_URL'])), { DATABASE_URL: 'postgres://staging' });
});

test("a service binding uses its service's current grants, even when its scope names a different role", async () => {
  vault.memory = memoryOf(2);
  const request = bound(EDGE, 'market/prod', ['DATABASE_URL']);
  const before = await got(request);
  assert.deepEqual(before, { DATABASE_URL: 'postgres://prod' });
  await write(vault, ...rows('roles', role(false, 'edge-reader', ['secret.use'], [])));
  await amend(vault, 'environments', sql`id = ${w.prod.id}`, { protected: true });
  await amend(vault, 'grants', sql`principal = ${EDGE}`, { role: 'edge-reader', expiresAt: new Date(vault.now() + 1000) });
  const { seen } = await read(vault, request);
  assert.deepEqual(seen.role.map((row) => row.id).sort(), ['edge-reader', 'member']);
  assert.deepEqual(await got({ ...request, fresh: true }), before);
  vault.tick(1000);
  assert.equal(await got(request), 'no_access');
});

test("nowhere a cloudflare binding does not reach, whatever the service's grants or its other bindings", async () => {
  assert.equal(await got(bound(EDGE, 'market/dev', ['DATABASE_URL'])), 'no_access');
  assert.equal(await got(bound(EDGE, 'billing/prod', ['DATABASE_URL'])), 'no_access');
  assert.equal(await got(bound(GHOST, 'market/prod', ['DATABASE_URL'])), 'unauthenticated');
  assert.equal(await got(bound('token:nobody', 'market/prod', ['DATABASE_URL'])), 'unauthenticated');
  Object.assign(vault, { workloads: null });
  assert.equal(await got(bound(EDGE, 'market/prod', ['DATABASE_URL'])), 'unauthenticated');
  assert.deepEqual(await logged(), []);
});

test('a binding call is handed nothing back, and has no personal config', async () => {
  for (const purpose of ['reveal', 'run', 'expose', 'compare']) assert.equal(await got(bound(EDGE, 'market/prod', ['FLAG'], { purpose })), 'use_only', purpose);
  assert.equal(await got(bound(EDGE, 'market/prod', ['DATABASE_URL'], { mine: true })), 'no_access');
  assert.deepEqual(await logged(), []);
});

test('a binding revoked, frozen or edited behind the vault takes its scope with it; frozen everywhere, the call is told so', async () => {
  await amend(vault, 'bindings', sql`id = ${w.onProd.id}`, { revokedAt: new Date(), revokedBy: 'user:root@acme.example' });
  assert.equal(await got(bound(EDGE, 'market/prod', ['DATABASE_URL'])), 'no_access');
  assert.deepEqual(await got(bound(EDGE, 'market/staging', ['DATABASE_URL'])), { DATABASE_URL: 'postgres://staging' });
  await vault.owner.execute(sql`UPDATE bindings SET scope = ${JSON.stringify([{ projectId: w.market.id, environmentId: w.prod.id, role: 'viewer' }])} WHERE id = ${w.onStaging.id}`);
  assert.equal(await got(bound(EDGE, 'market/prod', ['DATABASE_URL'])), 'unauthenticated');
  assert.equal(await got(bound(EDGE, 'market/staging', ['DATABASE_URL'])), 'unauthenticated');
});

test('a freeze stops a binding call: its binding, all of its service, or every workload', async () => {
  await amend(vault, 'bindings', sql`id = ${w.onProd.id}`, { frozenAt: new Date() });
  assert.equal(await got(bound(EDGE, 'market/prod', ['DATABASE_URL'])), 'no_access');
  await amend(vault, 'bindings', sql`id = ${w.onStaging.id}`, { frozenAt: new Date() });
  assert.equal(await got(bound(EDGE, 'market/staging', ['DATABASE_URL'])), 'frozen');
  await amend(vault, 'bindings', sql`TRUE`, { frozenAt: null });
  await amend(vault, 'principals', sql`id = ${EDGE}`, { frozenAt: new Date() });
  assert.equal(await got(bound(EDGE, 'market/prod', ['DATABASE_URL'])), 'frozen');
  await amend(vault, 'principals', sql`id = ${EDGE}`, { frozenAt: null });
  await amend(vault, 'policy', sql`TRUE`, { workloadsFrozenAt: new Date() });
  assert.equal(await got(bound(EDGE, 'market/prod', ['DATABASE_URL'])), 'frozen');
  await amend(vault, 'policy', sql`TRUE`, { workloadsFrozenAt: null });
  assert.deepEqual(await got(bound(EDGE, 'market/prod', ['DATABASE_URL'])), { DATABASE_URL: 'postgres://prod' });
  await vault.owner.execute(sql`DELETE FROM policy`);
  assert.equal(await got(bound(EDGE, 'market/prod', ['DATABASE_URL'])), 'frozen');
});

test('where the instance lets no binding list reads, a cloudflare binding that lists them stands on nothing', async () => {
  await amend(vault, 'bindings', sql`id = ${w.onProd.id}`, { policy: JSON.stringify({ reads: { [w.prod.id]: { keys: '*' } } }) });
  Object.assign(vault, { workloads: { noReads: true, useOnly: false } });
  assert.equal(await got(bound(EDGE, 'market/prod', ['DATABASE_URL'])), 'no_access');
  await amend(vault, 'bindings', sql`id = ${w.onStaging.id}`, { policy: JSON.stringify({ reads: { [w.staging.id]: { keys: '*' } } }) });
  assert.equal(await got(bound(EDGE, 'market/staging', ['DATABASE_URL'])), 'no_reads');
});

test("a member removed since its binding was made: the binding's generation is gone", async () => {
  await amend(vault, 'principals', sql`id = ${EDGE}`, { generation: 1 });
  assert.equal(await got(bound(EDGE, 'market/prod', ['DATABASE_URL'])), 'unauthenticated');
});

test('streaming row MAC matches canonical JSON across all column kinds and rejects tampered MAC lengths', () => {
  const key = keyOf(Buffer.alloc(32, 7));
  const reference = (table: typeof credentials | typeof roles, row: object) => {
    const shape = shapeOf(table);
    const entries = Object.entries(row);
    const fields: [string, unknown][] = [];
    for (const column of shape.sealed) {
      const val = entries.find(([k]) => k === column.key)?.[1] ?? null;
      if (val === null) continue;
      fields.push([column.name, column.kind === 'time' ? (val as Date).getTime() : column.kind === 'bytes' ? (val as Buffer).toString('hex') : val]);
    }
    return macOf(key, key.rows, JSON.stringify([shape.name, ...fields]));
  };
  const credRow = {
    id: '00000000-0000-4000-8000-000000000001',
    kind: 'workload',
    principal: 'token:api',
    generation: 2,
    tokenHash: Buffer.from('00ff10ab', 'hex'),
    label: 'ci "runner" \\ \n é 😀',
    jkt: 'jkt-1',
    scope: '[]',
    places: null,
    ancestors: null,
    constraints: null,
    enrollmentId: null,
    client: null,
    challenge: null,
    identityId: null,
    createdBy: 'binding:00000000-0000-4000-8000-000000000002',
    createdAt: new Date(1_700_000_000_123),
    expiresAt: new Date(1_700_003_600_456),
    notAfter: new Date(1_700_086_400_789),
    confirmedAt: null,
    approvedAt: null,
    approvedBy: null,
    frozenAt: null,
    revokedAt: null,
    revokedBy: null,
    lastUsedAt: new Date(1_700_000_999_000),
    lastUsedIp: '10.0.0.1',
  };
  const credMac = seal(key, credentials, credRow);
  assert.deepEqual(credMac, reference(credentials, credRow));
  assert.equal(sealedBy([key], credentials, { ...credRow, mac: credMac } as Parameters<typeof sealedBy<typeof credentials>>[2]), key);
  assert.equal(sealedBy([key], credentials, { ...credRow, mac: Buffer.alloc(10) } as Parameters<typeof sealedBy<typeof credentials>>[2]), undefined);
  const roleRow = {
    id: 'custom',
    instance: false,
    name: 'Custom "Role"',
    description: 'line1\nline2',
    permissions: ['secret.read', 'secret.use'],
    protected: ['secret.use'],
    updatedAt: new Date(1_700_000_000_000),
  };
  const roleMac = seal(key, roles, roleRow);
  assert.deepEqual(roleMac, reference(roles, roleRow));
  assert.equal(sealedBy([key], roles, { ...roleRow, mac: roleMac } as Parameters<typeof sealedBy<typeof roles>>[2]), key);
});
