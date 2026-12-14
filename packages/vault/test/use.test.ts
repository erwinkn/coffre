import type { Permission } from '@coffre/core/access';
import { asProxyRouteName, asSha256Hex, newEnrollmentId } from '@coffre/core/brands';
import { parseJson } from '@coffre/core/schemas';
import { randomUUID } from 'node:crypto';
import assert from 'node:assert/strict';
import { after, beforeEach, test } from 'node:test';

import { rowsOf } from '@coffre/db/dialect';
import { roles } from '@coffre/db/schema';
import { sql } from 'drizzle-orm';

import { entryOf, type Entry } from '../src/entry.ts';
import { Busy } from '../src/change.ts';
import { KekRegistry, KekUnavailableError, type KekProvider } from '@coffre/core/kek';
import { proxyRoutesDigest, type Upstream } from '@coffre/core/vault';

import { memoryOf, peek, recall, read, answer, use, type Ask, type Value } from '../src/use.ts';
import { emptyDatabase, openTestVault } from './database.ts';
import { amend, ask, binding, credential, dismissed, environment, grant, identity, instance, principal, project, rewrite, role, rows, secret, session, tokenOf, user, value, write } from './world.ts';

const vault = await openTestVault();
after(() => vault.close());
const { db, keks } = vault;

const [ada, bo, cy, dee, ci] = [user('ada'), user('bo'), user('cy'), user('dee'), 'token:ci'];
const READS = ['secret.read', 'secret.use'];

async function world() {
  const [market, billing] = [project('market'), project('billing')];
  const prod = environment(market, 'prod');
  const staging = environment(market, 'staging', { parentId: prod.id });
  const adas = environment(market, 'staging-ada', { parentId: staging.id, owner: ada });
  const guarded = environment(market, 'vault', { protected: true });
  const billed = environment(billing, 'prod');

  const token = value(vault, secret(billed, 'API_TOKEN'), 'billing-token');
  const first = value(vault, secret(prod, 'DATABASE_URL'), 'postgres://old');
  const stripe = value(vault, secret(prod, 'STRIPE_KEY'), 'sk_live', { sensitive: true });
  const flag = value(vault, secret(prod, 'FLAG'), 'on', { plain: true });
  const gone = value(vault, secret(prod, 'OLD', { archivedAt: new Date(0) }), 'gone');
  const link = secret(prod, 'LINK', { sourceId: token.id });
  const hollow = secret(prod, 'HOLLOW');
  const forked = value(vault, secret(staging, 'DATABASE_URL'), 'postgres://staging');
  const own = value(vault, secret(adas, 'DATABASE_URL'), 'postgres://ada');
  const root = value(vault, secret(guarded, 'ROOT'), 'root-key');

  const scope = (more: object = {}) => JSON.stringify([{ projectId: market.id, environmentId: null, role: 'viewer', ...more }]);
  await write(
    vault,
    ...rows('projects', market, billing),
    ...rows('environments', prod, staging, adas, guarded, billed),
    ...rows('secrets', token, first, stripe, flag, gone, link, hollow, forked, own, root),
    ...rows('dismissedKeys', dismissed(staging, 'FLAG')),
    ...rows('roles', role(true, 'owner', READS), role(true, 'member', []), role(false, 'viewer', READS, ['secret.use'])),
    ...rows('principals', principal(ada), principal(bo), principal(cy, { role: 'owner' }), principal(dee), principal(ci)),
    ...rows('grants', grant(ada, 'viewer', { project: market }), grant(bo, 'viewer', { environment: staging }), grant(ci, 'viewer', { project: market }), grant(ci, 'viewer', { project: billing })),
    ...rows('credentials', credential('ada', ada), credential('bo', bo), credential('cy', cy), credential('dee', dee), credential('ci', ci, { scope: scope() }), credential('ci-sensitive', ci, { scope: scope({ sensitive: true }) })),
  );
  const database = await rewrite(vault, first, 'postgres://prod');
  return { market, billing, prod, staging, adas, guarded, billed, token, database, stripe, flag, link, forked, own, root };
}

let w: Awaited<ReturnType<typeof world>>;
beforeEach(async () => {
  await emptyDatabase(vault.owner);
  vault.woken.length = 0;
  Object.assign(vault, { db, keks, memory: memoryOf(2), cap: { count: 1000, windowMs: 15 * 60_000 }, workloads: { noReads: false, useOnly: false } });
  w = await world();
  await vault.owner.execute(sql`DELETE FROM log_pending`);
  vault.woken.length = 0;
});

const given = (values: Value[]) => Object.fromEntries(values.map((each) => [each.key, 'refused' in each ? `refused: ${each.refused}` : each.value.toString()]));
async function got(asked: Ask): Promise<Record<string, string> | string> {
  const result = await use(vault, asked);
  return 'refused' in result ? result.refused : given(result.values);
}
const logged = async (): Promise<Entry[]> => (await rowsOf<{ kept: boolean; body: string; mac: Buffer }>(vault.owner, sql`SELECT kept, body, mac FROM log_pending ORDER BY id`)).map((row) => entryOf(vault.keys, row)!);
const exposed = () => rowsOf<{ principal: string; secret_id: string }>(vault.owner, sql`SELECT principal, secret_id FROM exposures ORDER BY principal, secret_id`);
async function untouched(): Promise<void> {
  assert.deepEqual([await logged(), await exposed(), vault.woken], [[], [], []]);
}

test('a use is dated as its entry is written, and its write gives up after two seconds behind a lock', async () => {
  let [last, step] = [vault.now(), 1000];
  const slow = { ...vault, now: () => (last += step) };
  assert.ok('values' in (await use(slow, ask('ada', 'market/prod', ['DATABASE_URL']))));
  assert.equal((await logged())[0]!.at, last);
  assert.deepEqual(await rowsOf(vault.owner, sql`SELECT (extract(epoch FROM seen_at) * 1000)::float8 AS at FROM exposures`), [{ at: last }]);
  [last, step] = [last + 59_999, 0];
  assert.ok('values' in (await use(slow, ask('ada', 'market/prod', ['DATABASE_URL']))));
  assert.equal((await logged()).length, 1);

  vault.tick(120_000);
  let release!: () => void;
  const held = vault.owner.transaction(async (tx) => {
    await tx.execute(sql`SELECT 1 FROM exposures FOR UPDATE`);
    await new Promise<void>((resolve) => (release = resolve));
  });
  try {
    await new Promise((resolve) => setTimeout(resolve, 100));
    const started = Date.now();
    await assert.rejects(use(vault, ask('ada', 'market/prod', ['DATABASE_URL'])), Busy);
    assert.ok(Date.now() - started < 4000);
  } finally {
    release();
    await held;
  }
  assert.deepEqual([(await logged()).length, vault.woken.length], [1, 1]);
  assert.ok('values' in (await use(vault, ask('ada', 'market/prod', ['DATABASE_URL']))));
  assert.equal((await logged()).length, 2);
});

test('a reader is handed a key, and the use is logged once: who, with what, where, which version', async () => {
  const result = await use(vault, ask('ada', 'market/prod', ['DATABASE_URL']));
  assert.ok('values' in result);
  assert.deepEqual(result, { principal: ada, credential: result.credential, expiresAt: '2027-01-01T00:00:00.000Z', workload: null, values: [{ key: 'DATABASE_URL', secret: w.database.id, version: 2, nature: 'secret', value: Buffer.from('postgres://prod') }] });
  const [entry, ...more] = await logged();
  assert.deepEqual(more, []);
  assert.deepEqual(
    { ...entry, id: null },
    {
      id: null, at: vault.now(), action: 'secret.read', actor: ada, credential: result.credential, request: 'req-1', ip: '192.0.2.7', rows: [],
      objects: [`project:${w.market.id}`, `environment:${w.prod.id}`, `principal:${ada}`, `credential:${result.credential}`, `secret:${w.database.id}`],
      detail: { purpose: 'reveal', keys: [{ key: 'DATABASE_URL', secret: w.database.id, version: 2 }] },
    },
  );
  assert.deepEqual(await exposed(), [{ principal: ada, secret_id: w.database.id }]);
  assert.equal(vault.woken.length, 1);
  assert.deepEqual(await rowsOf(vault.owner, sql`SELECT kept FROM log_pending`), [{ kept: false }]);
  assert.deepEqual(await rowsOf(vault.owner, sql`SELECT last_used_ip FROM credentials WHERE last_used_at IS NOT NULL`), [{ last_used_ip: '192.0.2.7' }]);
});

test('whoever the credential does not make a caller gets one answer, and nothing is written', async () => {
  const far = new Date(Date.UTC(2027, 0, 1));
  const linked = identity(ada, { revokedAt: new Date(0), revokedBy: cy });
  await write(
    vault,
    ...rows('principals', principal(user('eve'), { status: 'removed', generation: 1 }), principal(user('fay'), { generation: 1 })),
    ...rows('identities', linked),
    ...rows(
      'credentials',
      credential('expired', ada, { expiresAt: new Date(vault.now()) }),
      credential('revoked', ada, { revokedAt: new Date(0), revokedBy: cy }),
      credential('frozen', ada, { frozenAt: new Date(0) }),
      credential('removed', user('eve'), { generation: 1 }),
      credential('readmitted', user('fay')),
      credential('unlinked', ada, { identityId: linked.id }),
      credential('workload', ci, { kind: 'workload', jkt: 'thumb', notAfter: far }),
      credential('no-account', ada, { kind: 'browser' }),
      credential('exchanged', ci, { createdBy: 'binding:7' }),
    ),
  );
  await vault.owner.execute(sql`INSERT INTO credentials (id, kind, token_hash, generation, principal, created_at, created_by, expires_at) SELECT gen_random_uuid(), 'cli', sha256('forged'), 0, ${cy}, now(), ${cy}, now() + interval '1 day'`);
  await write(vault, ...rows('credentials', credential('edited', ada, { expiresAt: new Date(0) })));
  await vault.owner.execute(sql`UPDATE credentials SET expires_at = now() + interval '1 year' WHERE label = 'edited'`);
  await vault.owner.execute(sql`DELETE FROM log_pending`);
  vault.woken.length = 0;

  for (const label of ['nobody', 'expired', 'revoked', 'frozen', 'removed', 'readmitted', 'unlinked', 'workload', 'no-account', 'exchanged', 'forged', 'edited']) {
    assert.equal(await got(ask(label, 'market/prod', ['DATABASE_URL'])), 'unauthenticated', label);
  }
  await untouched();
});

test('a place that is not there, and one the caller holds nothing in, are told apart by nobody', async () => {
  const lapsed = environment(w.market, 'lapsed');
  await write(vault, ...rows('environments', lapsed, environment(w.market, 'archived', { archivedAt: new Date(0) }), environment(w.market, 'old~deleted-2026-10-05')), ...rows('grants', grant(dee, 'viewer', { environment: lapsed }, { expiresAt: new Date(vault.now()) })));
  await vault.owner.execute(sql`DELETE FROM log_pending`);
  vault.woken.length = 0;
  for (const [who, place] of [['dee', 'market/prod'], ['dee', 'market/lapsed'], ['ada', 'market/nowhere'], ['ada', 'nowhere/prod'], ['cy', 'market/archived'], ['cy', 'market/old~deleted-2026-10-05'], ['bo', 'market/prod'], ['ada', 'billing/prod']] as const) {
    assert.equal(await got(ask(who, place, ['DATABASE_URL'])), 'no_access', `${who} at ${place}`);
  }
  await untouched();
});

test('each key is its own answer: unknown, archived, empty, sensitive, a reference', async () => {
  assert.deepEqual(await got(ask('ada', 'market/prod', ['DATABASE_URL', 'NOPE', 'OLD', 'HOLLOW', 'STRIPE_KEY', 'FLAG'])), {
    DATABASE_URL: 'postgres://prod', NOPE: 'refused: unknown_key', OLD: 'refused: unknown_key', HOLLOW: 'refused: no_value', STRIPE_KEY: 'refused: sensitive', FLAG: 'on',
  });
  assert.deepEqual((await logged())[0]!.detail.keys, [w.database, w.flag].map((row) => ({ key: row.key, secret: row.id, version: row.currentVersion })));
  assert.deepEqual((await exposed()).map((row) => row.secret_id).sort(), [w.database.id, w.flag.id].sort());
});

test('each value says the nature it opened under: plain, secret, or sensitive', async () => {
  const natures = async (asked: Ask) => {
    const result = await use(vault, asked);
    assert.ok(!('refused' in result), JSON.stringify(result));
    return Object.fromEntries(result.values.map((each) => [each.key, 'refused' in each ? `refused: ${each.refused}` : each.nature]));
  };
  assert.deepEqual(await natures(ask('ada', 'market/prod', ['FLAG', 'DATABASE_URL'])), { FLAG: 'plain', DATABASE_URL: 'secret' });
  assert.deepEqual(await natures(ask('ada', 'market/prod', ['STRIPE_KEY'], { purpose: 'use' })), { STRIPE_KEY: 'sensitive' });
  assert.deepEqual(await natures(ask('ci-sensitive', 'market/prod', ['STRIPE_KEY', 'FLAG'])), { STRIPE_KEY: 'sensitive', FLAG: 'plain' });
});

test('a sensitive value is used for a person and never handed to them, and handed to a service only on a credential an Owner issued', async () => {
  assert.deepEqual(await got(ask('ada', 'market/prod', ['STRIPE_KEY'], { purpose: 'use' })), { STRIPE_KEY: 'sk_live' });
  assert.deepEqual(await got(ask('cy', 'market/prod', ['STRIPE_KEY'])), { STRIPE_KEY: 'refused: sensitive' });
  assert.deepEqual(await got(ask('ci', 'market/prod', ['STRIPE_KEY'])), { STRIPE_KEY: 'refused: not_owner_issued' });
  assert.deepEqual(await got(ask('ci-sensitive', 'market/prod', ['STRIPE_KEY'])), { STRIPE_KEY: 'sk_live' });
});

test('a cross-project reference to a sensitive secret uses the reference project permissions at read time, while remaining sensitive to humans', async () => {
  const shared = secret(w.billed, 'SHARED_STRIPE', { sourceId: w.stripe.id });
  const destSvc = 'token:billing-svc';
  const billingScope = (more: object = {}) => JSON.stringify([{ projectId: w.billing.id, environmentId: null, role: 'viewer', ...more }]);
  await write(
    vault,
    ...rows('secrets', shared),
    ...rows('principals', principal(destSvc)),
    ...rows('grants', grant(destSvc, 'viewer', { project: w.billing })),
    ...rows('credentials',
      credential('billing-owner-svc', destSvc, { scope: billingScope({ sensitive: true }) }),
      credential('billing-dev-svc', destSvc, { scope: billingScope() })),
  );
  assert.deepEqual(await got(ask('billing-owner-svc', 'billing/prod', ['SHARED_STRIPE'])), { SHARED_STRIPE: 'sk_live' });
  assert.deepEqual(await got(ask('billing-dev-svc', 'billing/prod', ['SHARED_STRIPE'])), { SHARED_STRIPE: 'refused: not_owner_issued' });
  assert.deepEqual(await got(ask('cy', 'billing/prod', ['SHARED_STRIPE'])), { SHARED_STRIPE: 'refused: sensitive' });
  assert.deepEqual(await got(ask('cy', 'billing/prod', ['SHARED_STRIPE'], { purpose: 'use' })), { SHARED_STRIPE: 'sk_live' });
});

test('a token reaches no further than its scope, and a person in a protected environment holds their role\'s other column', async () => {
  assert.equal(await got(ask('ci', 'billing/prod', ['API_TOKEN'])), 'no_access');
  assert.equal(await got(ask('ada', 'market/vault', ['ROOT'])), 'no_access');
  assert.deepEqual(await got(ask('ada', 'market/vault', ['ROOT'], { purpose: 'use' })), { ROOT: 'root-key' });
  assert.deepEqual(await got(ask('ci', 'market/vault', ['ROOT'])), { ROOT: 'root-key' });
  await vault.owner.execute(sql`DELETE FROM roles WHERE id = 'viewer'`);
  vault.tick(2000);
  assert.equal(await got(ask('ada', 'market/prod', ['DATABASE_URL'])), 'no_access');
});

test('a fork has its own keys, then its parent\'s, but for those it dismissed; its reader reads the parent too, or is not given them', async () => {
  assert.deepEqual(await got(ask('ada', 'market/staging', null)), { DATABASE_URL: 'postgres://staging', HOLLOW: 'refused: no_value', LINK: 'billing-token', STRIPE_KEY: 'refused: sensitive' });
  assert.deepEqual(await got(ask('ada', 'market/staging', ['FLAG', 'DATABASE_URL'])), { FLAG: 'refused: unknown_key', DATABASE_URL: 'postgres://staging' });
  assert.deepEqual(await got(ask('bo', 'market/staging', ['DATABASE_URL', 'LINK'])), { DATABASE_URL: 'postgres://staging', LINK: 'refused: parent_unreadable' });
  await vault.owner.execute(sql`INSERT INTO dismissed_keys (environment_id, key, dismissed_at, dismissed_by) VALUES (${w.staging.id}, 'LINK', now(), ${ada})`);
  vault.tick(2000);
  assert.deepEqual(await got(ask('ada', 'market/staging', ['LINK', 'FLAG'])), { LINK: 'billing-token', FLAG: 'refused: unknown_key' });
  const chain = [environment(w.market, 'fork-1', { parentId: w.staging.id })];
  for (const n of [2, 3]) chain.push(environment(w.market, `fork-${n}`, { parentId: chain.at(-1)!.id }));
  await write(vault, ...rows('environments', ...chain));
  assert.deepEqual(await got(ask('ada', 'market/fork-2', ['DATABASE_URL'])), { DATABASE_URL: 'postgres://staging' });
  assert.equal(await got(ask('ada', 'market/fork-3', ['DATABASE_URL'])), 'broken_chain');
  await vault.owner.execute(sql`UPDATE environments SET archived_at = now() WHERE slug = 'prod' AND project_id = ${w.market.id}`);
  vault.tick(2000);
  assert.equal(await got(ask('ada', 'market/staging', ['DATABASE_URL'])), 'broken_chain');
});

test('a personal config is its owner\'s alone, over the environment it is a config of', async () => {
  assert.deepEqual(await got(ask('ada', 'market/staging', ['DATABASE_URL', 'LINK'], { mine: true })), { DATABASE_URL: 'postgres://ada', LINK: 'billing-token' });
  assert.deepEqual(await got(ask('cy', 'market/staging', ['DATABASE_URL'], { mine: true })), { DATABASE_URL: 'postgres://staging' });
  assert.equal(await got(ask('cy', 'market/staging-ada', ['DATABASE_URL'])), 'no_access');
  assert.deepEqual(await got(ask('ada', 'market/staging-ada', ['DATABASE_URL'])), { DATABASE_URL: 'postgres://ada' });
});

test('one permission check per decision for 1, 100 or 1,000 aliases on one layer', async (t) => {
  const aliases = Array.from({ length: 1000 }, (_, i) => secret(w.prod, `LINK_${i}`, { sourceId: w.token.id }));
  await write(vault, ...rows('secrets', ...aliases));
  const asked = ask('ada', 'market/prod', aliases.map((row) => row.key), { purpose: 'run' });
  const found = await read(vault, asked);
  const viewer = found.seen.role.find((row) => row.id === 'viewer')!;
  const checks = t.mock.fn(viewer.permissions.includes);
  viewer.permissions.includes = checks;
  const counts = [];
  for (const count of [1, 100, 1000]) {
    vault.memory.logged.clear();
    const result = await answer(vault, { ...asked, keys: asked.keys!.slice(0, count) }, found);
    assert.ok('values' in result);
    assert.equal(result.values.length, count);
    assert.ok(result.values.every((item, i) => 'value' in item && item.key === aliases[i]!.key && item.value.toString() === 'billing-token'));
    counts.push(checks.mock.callCount());
    checks.mock.resetCalls();
  }
  assert.deepEqual(counts, [1, 1, 1]);
  const source = (await logged()).at(-1)!;
  assert.deepEqual(source.detail.keys, aliases.map(({ id }) => ({ key: 'API_TOKEN', secret: w.token.id, version: 1, through: id })));
});

test('only granted project roles cross the wire, with the same answers as the full catalogue', async () => {
  await amend(vault, 'environments', sql`id = ${w.prod.id}`, { protected: true });
  await write(vault,
    ...rows('roles', role(false, 'source-reader', READS), ...Array.from({ length: 300 }, (_, i) => role(false, `other-${i}`, READS))),
    ...rows('grants', grant(ada, 'source-reader', { environment: w.billed }), grant(bo, 'other-1', { project: w.billing })));
  const all = await vault.owner.select().from(roles);
  assert.equal(all.length, 304);
  for (const purpose of ['use', 'expose']) {
    const request = ask('ada', 'market/staging', ['DATABASE_URL', 'LINK'], { purpose });
    const found = await read(vault, request);
    assert.deepEqual(found.seen.role.map((row) => row.id).sort(), ['member', 'owner', 'source-reader', 'viewer']);
    assert.deepEqual(found.seen.grant.map((row) => row.role).sort(), ['source-reader', 'viewer']);
    const full = await answer({ ...vault, memory: memoryOf(0) }, request, { ...found, opened: new Map(), seen: { ...found.seen, role: all } });
    const result = await answer(vault, request, found);
    assert.deepEqual(result, full);
    assert.ok('values' in result);
    assert.deepEqual(given(result.values), { DATABASE_URL: 'postgres://staging', LINK: purpose === 'use' ? 'billing-token' : 'refused: use_only' });
  }
});

test('a scope uses its issued permissions or the historical builtin, even when its role is absent from the read', async () => {
  const scoped = (label: string, grant: object) => credential(label, cy, { kind: 'personal', scope: JSON.stringify([{ projectId: w.market.id, environmentId: null, ...grant }]) });
  await write(vault, ...rows('roles', role(false, 'developer', []), role(false, 'custom', READS)),
    ...rows('credentials', scoped('old', { role: 'developer' }), scoped('issued', { role: 'custom', permissions: { normal: ['secret.use'], protected: [] } })));
  const old = ask('old', 'market/prod', ['DATABASE_URL']);
  const issued = ask('issued', 'market/prod', ['DATABASE_URL']);
  for (const request of [old, issued]) assert.deepEqual((await read(vault, request)).seen.role.map((row) => row.id).sort(), ['member', 'owner']);
  assert.deepEqual(await got(old), { DATABASE_URL: 'postgres://prod' });
  assert.equal(await got(issued), 'no_access');
  assert.deepEqual(await got({ ...issued, purpose: 'use' }), { DATABASE_URL: 'postgres://prod' });
  await vault.owner.execute(sql`DELETE FROM roles WHERE instance AND id = 'owner'`);
  assert.equal(await got(old), 'no_access');
  await amend(vault, 'roles', sql`instance AND id = 'member'`, { permissions: READS as Permission[] });
  assert.deepEqual(await got(old), { DATABASE_URL: 'postgres://prod' });
});

test('a protected parent decides separately from its fork, even for repeated keys', async (t) => {
  await amend(vault, 'environments', sql`id = ${w.prod.id}`, { protected: true });
  const asked = ask('ada', 'market/staging', ['LINK', 'DATABASE_URL', 'LINK', 'DATABASE_URL'], { purpose: 'expose' });
  const found = await read(vault, asked);
  const viewer = found.seen.role.find((row) => row.id === 'viewer')!;
  const child = t.mock.fn(viewer.permissions.includes);
  viewer.permissions.includes = child;
  const parent = t.mock.fn(viewer.protected.includes);
  viewer.protected.includes = parent;
  const result = await answer(vault, asked, found);
  assert.ok('values' in result);
  assert.deepEqual(result.values.map((item) => 'refused' in item ? item.refused : item.value.toString()), ['use_only', 'postgres://staging', 'use_only', 'postgres://staging']);
  const entries = (await logged()).filter((row) => row.action === 'secret.read');
  assert.deepEqual(entries.map((row) => row.objects), [[`project:${w.market.id}`, `environment:${w.staging.id}`, `principal:${ada}`, `credential:${result.credential}`, `secret:${w.forked.id}`]]);
  for (const checks of [child, parent]) assert.deepEqual(checks.mock.calls.map((call) => call.arguments[0]), ['secret.use', 'secret.read']);
});

test('a personal read logs aliases and duplicate asks in encounter order in the holder and each source', async () => {
  const alias = secret(w.staging, 'ALIAS', { sourceId: w.token.id });
  const other = secret(w.staging, 'OTHER', { sourceId: w.database.id });
  await write(vault, ...rows('secrets', alias, other));
  const result = await use(vault, ask('ada', 'market/staging', ['LINK', 'OTHER', 'DATABASE_URL', 'ALIAS', 'LINK'], { mine: true }));
  assert.ok('values' in result);
  const values = result.values.map((item) => {
    assert.ok('value' in item);
    return item.value;
  });
  assert.deepEqual(values.map(String), ['billing-token', 'postgres://prod', 'postgres://ada', 'billing-token', 'billing-token']);
  values[0]!.fill(0);
  assert.deepEqual(values.slice(3).map(String), ['billing-token', 'billing-token']);
  const who = [`principal:${ada}`, `credential:${result.credential}`];
  const entries = (await logged()).filter((row) => row.action === 'secret.read');
  assert.deepEqual(entries.map((row) => row.objects), [
    [`project:${w.market.id}`, `environment:${w.adas.id}`, ...who, `secret:${w.token.id}`, `secret:${w.link.id}`, `secret:${w.database.id}`, `secret:${other.id}`, `secret:${w.own.id}`, `secret:${alias.id}`],
    [`project:${w.billing.id}`, `environment:${w.billed.id}`, ...who, `secret:${w.token.id}`],
    [`project:${w.market.id}`, `environment:${w.prod.id}`, ...who, `secret:${w.database.id}`],
  ]);
  assert.deepEqual(entries[1]!.detail.keys, [w.link, alias, w.link].map(({ id }) => ({ key: 'API_TOKEN', secret: w.token.id, version: 1, through: id })));
});

test('a reference is read where it lives and counted where its value is held; one whose source is gone is not read', async () => {
  assert.deepEqual(await got(ask('ada', 'market/prod', ['LINK'])), { LINK: 'billing-token' });
  assert.deepEqual(await exposed(), [{ principal: ada, secret_id: w.token.id }]);
  const [entry, source, ...more] = await logged();
  assert.deepEqual(entry!.detail.keys, [{ key: 'LINK', secret: w.token.id, version: 1, through: w.link.id }]);
  assert.ok(entry!.objects.includes(`secret:${w.link.id}`) && entry!.objects.includes(`secret:${w.token.id}`));
  assert.deepEqual([source!.objects.filter((object) => !object.startsWith('credential:')), source!.detail.keys, source!.request, more], [[`project:${w.billing.id}`, `environment:${w.billed.id}`, `principal:${ada}`, `secret:${w.token.id}`], [{ key: 'API_TOKEN', secret: w.token.id, version: 1, through: w.link.id }], entry!.request, []]);
  const upstream: Upstream = { credential: 'openai', host: 'api.openai.com', egress: true };
  assert.deepEqual(await got(ask('ada', 'market/prod', ['LINK'], { purpose: 'use', upstream })), { LINK: 'billing-token' });
  const [, , used, usedSource, ...after] = await logged();
  assert.deepEqual([used!.detail, usedSource!.detail, after], [
    { purpose: 'use', ...upstream, keys: [{ key: 'LINK', secret: w.token.id, version: 1, through: w.link.id }] },
    { purpose: 'use', keys: [{ key: 'API_TOKEN', secret: w.token.id, version: 1, through: w.link.id }] },
    [],
  ]);

  const archived = value(vault, secret(w.billed, 'RETIRED', { archivedAt: new Date(0) }), 'x');
  const chained = secret(w.billed, 'CHAINED', { sourceId: w.token.id });
  await write(vault, ...rows('secrets', archived, chained, secret(w.prod, 'TO_ARCHIVED', { sourceId: archived.id }), secret(w.prod, 'TO_REFERENCE', { sourceId: chained.id }), secret(w.prod, 'INTO_PERSONAL', { sourceId: w.own.id })));
  assert.deepEqual(await got(ask('ada', 'market/prod', ['TO_ARCHIVED', 'TO_REFERENCE', 'INTO_PERSONAL'])), { TO_ARCHIVED: 'refused: unreadable', TO_REFERENCE: 'refused: unreadable', INTO_PERSONAL: 'refused: unreadable' });
});

test('what a database writer does to a value or a place is not honoured', async () => {
  const columns = sql.raw(['ciphertext', 'iv', 'auth_tag', 'wrapped_dek'].map((column) => `${column} = old.${column}`).join(', '));
  await vault.owner.execute(sql`UPDATE secret_versions v SET ${columns} FROM secret_versions old WHERE v.secret_id = ${w.database.id} AND v.version = 2 AND old.secret_id = v.secret_id AND old.version = 1`);
  await vault.owner.execute(sql`UPDATE secret_versions SET sensitive = false WHERE secret_id = ${w.stripe.id}`);
  await vault.owner.execute(sql`UPDATE secret_versions SET envelope_version = 1 WHERE secret_id = ${w.flag.id}`);
  await vault.owner.execute(sql`UPDATE secret_versions SET plaintext = 'x' WHERE secret_id = ${w.root.id}`);
  assert.deepEqual(await got(ask('ada', 'market/prod', ['DATABASE_URL', 'STRIPE_KEY', 'FLAG'])), { DATABASE_URL: 'refused: unreadable', STRIPE_KEY: 'refused: unreadable', FLAG: 'refused: unreadable' });
  assert.deepEqual(await got(ask('ci', 'market/vault', ['ROOT'])), { ROOT: 'refused: unreadable' });
  await untouched();

  const rename = (from: string, to: string) => vault.owner.execute(sql`UPDATE projects SET slug = ${to} WHERE slug = ${from}`);
  await rename('market', 'swap');
  await rename('billing', 'market');
  await rename('swap', 'billing');
  vault.tick(2000);
  assert.equal(await got(ask('ci', 'market/prod', ['API_TOKEN'])), 'no_access');
  assert.equal(await got(ask('ada', 'billing/prod', ['FLAG'])), 'no_access');
  await rename('market', 'swap');
  await rename('billing', 'market');
  await rename('swap', 'billing');
  await vault.owner.execute(sql`INSERT INTO grants (id, principal, generation, project_id, role, granted_at, granted_by) VALUES (gen_random_uuid(), ${dee}, 0, ${w.market.id}, 'viewer', now(), ${dee})`);
  assert.equal(await got(ask('dee', 'market/prod', ['FLAG'])), 'no_access');
});

test('a version is given only as the nature its secret\'s row says: one that disagrees is no value of it, a reference\'s source included', async () => {
  for (const [of, nature] of [[w.database, 'sensitive'], [w.stripe, 'secret'], [w.token, 'plain']] as const) await amend(vault, 'secrets', sql`id = ${of.id}`, { nature });
  assert.deepEqual(await got(ask('ada', 'market/prod', ['DATABASE_URL', 'STRIPE_KEY', 'LINK', 'FLAG'])), { DATABASE_URL: 'refused: unreadable', STRIPE_KEY: 'refused: unreadable', LINK: 'refused: unreadable', FLAG: 'on' });
});

test('a proxied use is logged once a minute for each upstream credential and host, which its entry names, with whether it went through the egress', async () => {
  const use = (upstream: Upstream) => got(ask('ci', 'market/prod', ['FLAG'], { purpose: 'use', upstream }));
  const stripe: Upstream = { credential: 'stripe', host: 'api.stripe.com', egress: true };
  const direct: Upstream = { credential: 'stripe', host: 'api.stripe.com' };
  for (const upstream of [stripe, stripe, direct, direct, { credential: 'stripe', host: 'files.stripe.com' }, { credential: 'github' }, { credential: 'github' }]) assert.deepEqual(await use(upstream), { FLAG: 'on' });
  vault.tick(60_000);
  for (const upstream of [direct, stripe]) assert.deepEqual(await use(upstream), { FLAG: 'on' });
  assert.deepEqual((await logged()).map(({ detail }) => [detail.credential, detail.host, detail.egress]), [
    ['stripe', 'api.stripe.com', true],
    ['stripe', 'api.stripe.com', undefined],
    ['stripe', 'files.stripe.com', undefined],
    ['github', undefined, undefined],
    ['stripe', 'api.stripe.com', undefined],
    ['stripe', 'api.stripe.com', true],
  ]);
});

test('a use serializes its keys once on a miss, a hit and an outage', async (t) => {
  vault.memory = memoryOf(2, 60);
  const toJSON = t.mock.fn(() => ['FLAG']);
  const request = ask('ada', 'market/prod', Object.assign(['FLAG'], { toJSON }), { purpose: 'use' });
  const once = async () => {
    toJSON.mock.resetCalls();
    assert.deepEqual(await got(request), { FLAG: 'on' });
    assert.equal(toJSON.mock.callCount(), 1);
  };
  await once();
  await once();
  vault.tick(2000);
  const down = unreachable();
  await once();
  assert.equal(down.tried, 1);
  down.back();
});

test('within its memory a use reads nothing again, counted from the read; within a minute it logs nothing again, but for another purpose', async () => {
  const asked = ask('ci', 'market/prod', ['FLAG']);
  assert.deepEqual(await got(asked), { FLAG: 'on' });
  await vault.owner.execute(sql`DELETE FROM credentials WHERE label = 'ci'`);
  vault.tick(1999);
  assert.deepEqual(await got(asked), { FLAG: 'on' });
  assert.equal((await logged()).length, 1);
  vault.tick(1);
  assert.equal(await got(asked), 'unauthenticated');

  const slow = ask('ci-sensitive', 'market/prod', ['FLAG']);
  const found = await read(vault, slow);
  vault.tick(1500);
  assert.ok('values' in (await answer(vault, slow, found)));
  vault.tick(499);
  assert.ok(recall(vault, slow) !== undefined);
  vault.tick(1);
  assert.equal(recall(vault, slow), undefined);

  assert.deepEqual(await got(slow), { FLAG: 'on' });
  assert.equal((await logged()).length, 2);
  vault.tick(60_000 - 500 - 1);
  assert.deepEqual(await got(slow), { FLAG: 'on' });
  assert.equal((await logged()).length, 2);
  vault.tick(1);
  assert.deepEqual(await got(slow), { FLAG: 'on' });
  assert.equal((await logged()).length, 3);
  assert.deepEqual(await got({ ...slow, purpose: 'run' }), { FLAG: 'on' });
  assert.equal((await logged()).length, 4);

  Object.assign(vault, { memory: memoryOf(0) });
  assert.deepEqual(await got(slow), { FLAG: 'on' });
  await vault.owner.execute(sql`DELETE FROM credentials WHERE label = 'ci-sensitive'`);
  assert.equal(await got(slow), 'unauthenticated');
});

test("a person's own read is never remembered, on any credential of theirs: they read back what they just wrote; a service's and a proxied use's are", async () => {
  let statements = 0;
  const db = countStatements(vault.db, () => statements++);
  const counted = { ...vault, db };
  const place = { projectId: w.market.id, environmentId: w.prod.id, role: 'viewer' };
  const account = identity(ada);
  await write(vault, ...rows('identities', account), ...rows('credentials', credential('ada-browser', ada, { kind: 'browser', identityId: account.id }), credential('ada-pat', ada, { kind: 'personal', scope: scopeOf(place) }),
    credential('ada-handle', ada, { kind: 'handle', scope: scopeOf(place), places: JSON.stringify([{ environmentId: w.prod.id, personal: false }]) })));
  const twice = async (asked: Ask) => {
    const first = await use(counted, asked);
    assert.ok(!('refused' in first), JSON.stringify(first));
    await rewrite(vault, w.database, `postgres://${asked.token!.toString('hex').slice(0, 8)}`);
    statements = 0;
    const again = await use(counted, asked);
    assert.ok(!('refused' in again));
    return [statements > 0 ? 'read again' : 'from memory', again.values.find((item) => item.key === 'DATABASE_URL' && !('refused' in item)) !== undefined] as const;
  };
  const value = async (asked: Ask) => {
    const answer = await use(vault, asked);
    return 'refused' in answer ? answer.refused : (answer.values.find((item) => item.key === 'DATABASE_URL') as { value: Buffer }).value.toString();
  };
  for (const [label, purpose] of [['ada-browser', 'reveal'], ['ada', 'run'], ['ada-pat', 'compare'], ['ada', 'expose']] as const) {
    vault.tick(60_000);
    assert.deepEqual((await twice(ask(label, 'market/prod', ['DATABASE_URL'], { purpose })))[0], 'read again', `${label} ${purpose}`);
    assert.equal(await value(ask(label, 'market/prod', ['DATABASE_URL'], { purpose })), `postgres://${tokenOf(label).toString('hex').slice(0, 8)}`, 'the value just written');
  }
  vault.tick(60_000);
  const peeked = ask('ada', 'market/prod', null, { purpose: 'run' });
  await peek(counted, peeked);
  statements = 0;
  await peek(counted, peeked);
  assert.deepEqual([statements, recall(vault, peeked)], [1, undefined]);
  for (const [label, purpose] of [['ci', 'run'], ['ada-handle', 'use'], ['ada', 'use']] as const) {
    vault.tick(60_000);
    assert.deepEqual((await twice(ask(label, 'market/prod', ['DATABASE_URL'], { purpose })))[0], 'from memory', `${label} ${purpose}`);
  }
});

test("a person's proxied use answers only their next proxied use: their reveal or peek of the same keys within the memory reads again, as with an outage's length", async () => {
  for (const outage of [0, 300]) {
    Object.assign(vault, { memory: memoryOf(2, outage) });
    vault.tick(60_000);
    const proxied = ask('ada', 'market/prod', ['DATABASE_URL'], { purpose: 'use' });
    assert.equal(typeof (await got(proxied)), 'object');
    await rewrite(vault, w.database, `postgres://used-${outage}`);
    assert.deepEqual(await got({ ...proxied, purpose: 'reveal' }), { DATABASE_URL: `postgres://used-${outage}` }, `reveal, outage ${outage}`);
    await got(proxied);
    const written = await rewrite(vault, w.database, `postgres://peeked-${outage}`);
    const peeked = await peek(vault, { ...proxied, purpose: 'run' });
    assert.ok(!('refused' in peeked));
    assert.deepEqual(peeked.items.map((item) => ('refused' in item ? item.refused : item.version)), [written.currentVersion], `peek, outage ${outage}`);
  }
});

test('a memory decides again as of now: a credential that expires within it stops at once', async () => {
  await write(vault, ...rows('credentials', credential('brief', ada, { expiresAt: new Date(vault.now() + 1000) })));
  assert.deepEqual(await got(ask('brief', 'market/prod', ['FLAG'])), { FLAG: 'on' });
  vault.tick(1000);
  assert.equal(await got(ask('brief', 'market/prod', ['FLAG'])), 'unauthenticated');
});

function unreachable({ writes = false, failure = { code: 'ECONNREFUSED' }, during = () => {} }: { writes?: boolean; failure?: object; during?: () => void } = {}) {
  const state = { tried: 0, back: () => void Object.assign(vault, { db }) };
  const refuse = () => {
    state.tried += 1;
    during();
    return Promise.reject(Object.assign(new Error('the database is not there'), failure));
  };
  const gone = new Proxy(db, {
    get(target, name) {
      if (name === 'transaction' || (name === 'execute' && !writes)) return refuse;
      const value: unknown = target[name as keyof typeof target];
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
  Object.assign(vault, { db: gone });
  return state;
}
const REFUSED = { code: 'ECONNREFUSED' };
const unlogged = async () => (await logged()).filter((entry) => entry.detail.purpose === 'use').map((entry) => entry.detail.unlogged);

test('while the database cannot be reached, a proxied use is answered from the rows it was last answered from, for as long as the deployment says; nothing else is', async () => {
  Object.assign(vault, { memory: memoryOf(2, 300) });
  const start = vault.now();
  await write(vault, ...rows('credentials', credential('brief', ada, { expiresAt: new Date(start + 100_000) })));
  const proxied = ask('ada', 'market/prod', ['FLAG', 'DATABASE_URL'], { purpose: 'use' });
  const values = { FLAG: 'on', DATABASE_URL: 'postgres://prod' };
  const brief = ask('brief', 'market/prod', ['FLAG'], { purpose: 'use' });
  const revealed = ask('bo', 'market/staging', ['DATABASE_URL']);
  assert.deepEqual([await got(proxied), await got(brief), await got(revealed)], [values, { FLAG: 'on' }, { DATABASE_URL: 'postgres://staging' }]);
  assert.deepEqual(await unlogged(), [undefined, undefined]);

  const down = unreachable();
  vault.tick(1999);
  assert.deepEqual([await got(proxied), down.tried], [values, 0]);
  await assert.rejects(use(vault, { ...revealed, purpose: 'use' }), REFUSED);
  assert.equal(down.tried, 1);
  vault.tick(1);
  assert.deepEqual([await got(proxied), down.tried], [values, 1]);
  await assert.rejects(use(vault, { ...proxied, purpose: 'reveal' }), REFUSED);
  await assert.rejects(use(vault, revealed), REFUSED);
  await assert.rejects(use(vault, ask('cy', 'market/prod', ['FLAG'], { purpose: 'use' })), REFUSED);
  assert.equal(down.tried, 4);
  vault.tick(2000);
  assert.deepEqual([await got(proxied), down.tried], [values, 5]);

  vault.tick(95_999);
  assert.deepEqual(await got(brief), { FLAG: 'on' });
  vault.tick(1);
  assert.equal(await got(brief), 'unauthenticated');
  assert.deepEqual(await got(proxied), values);
  vault.tick(199_999);
  assert.deepEqual(await got(proxied), values);
  vault.tick(1);
  await assert.rejects(use(vault, proxied), REFUSED);
  assert.equal(recall(vault, proxied), undefined);
  assert.deepEqual([vault.memory.reads.size, vault.memory.retired.size], [0, 1]);

  down.back();
  assert.deepEqual(await got({ ...revealed, purpose: 'use' }), { DATABASE_URL: 'postgres://staging' });
  assert.deepEqual(await got({ ...proxied, purpose: 'reveal' }), values);
  assert.equal((await logged()).at(-1)!.detail.unlogged, undefined);
  const { wake } = vault;
  const adas = (await rowsOf<{ id: string }>(vault.owner, sql`SELECT id FROM credentials WHERE label = 'ada'`))[0]!.id;
  assert.deepEqual([...vault.memory.unlogged].map(([id, { uses }]) => [id === adas, uses]), [[false, 1], [true, 2]]);
  Object.assign(vault, { wake: (hash: Buffer) => (vault.memory.unlogged.set(adas, { at: start + 100_000, uses: 3 }), wake(hash)) });
  assert.deepEqual(await got(proxied), values);
  Object.assign(vault, { wake });
  assert.deepEqual(await unlogged(), [undefined, undefined, undefined, { since: new Date(start + 100_000).toISOString(), uses: 2 }]);
  vault.tick(60_000);
  assert.deepEqual(await got(proxied), values);
  assert.deepEqual((await unlogged()).slice(4), [{ since: new Date(start + 100_000).toISOString(), uses: 3 }]);
  vault.tick(60_000);
  assert.deepEqual(await got(proxied), values);
  assert.deepEqual([(await unlogged()).slice(5), vault.memory.unlogged.size], [[undefined], 1]);
});

test('an outage hides a change only while it lasts; a read that answers stands, whatever becomes of its use', async () => {
  Object.assign(vault, { memory: memoryOf(2, 300) });
  const proxied = ask('ada', 'market/prod', ['FLAG'], { purpose: 'use' });
  assert.deepEqual(await got(proxied), { FLAG: 'on' });
  let down = unreachable();
  await vault.owner.execute(sql`DELETE FROM credentials WHERE label = 'ada'`);
  vault.tick(2000);
  assert.deepEqual(await got(proxied), { FLAG: 'on' });
  down.back();
  assert.deepEqual([await got(proxied), down.tried], [{ FLAG: 'on' }, 1]);
  const every = ask('cy', 'market/prod', null, { purpose: 'use' });
  const all = { DATABASE_URL: 'postgres://prod', FLAG: 'on', HOLLOW: 'refused: no_value', LINK: 'billing-token', STRIPE_KEY: 'sk_live' };
  assert.deepEqual(await got(every), all);
  assert.equal(await got(proxied), 'unauthenticated');
  down = unreachable();
  vault.tick(2000);
  await assert.rejects(use(vault, proxied), REFUSED);
  assert.deepEqual(await got(every), all);
  down.back();

  await rewrite(vault, w.database, 'postgres://newer');
  vault.tick(60_000);
  down = unreachable({ writes: true });
  await assert.rejects(use(vault, every), REFUSED);
  assert.equal(down.tried, 1);
  down.back();
  down = unreachable();
  await assert.rejects(use(vault, every), REFUSED);
  vault.tick(2000);
  await assert.rejects(use(vault, every), REFUSED);
  down.back();
  assert.deepEqual(await got(every), { ...all, DATABASE_URL: 'postgres://newer' });
  assert.deepEqual((await unlogged()).at(-1), undefined);

  Object.assign(vault, { memory: memoryOf(120, 300) });
  const other = ask('cy', 'market/prod', ['FLAG'], { purpose: 'use' });
  assert.deepEqual(await got(other), { FLAG: 'on' });
  vault.tick(60_000);
  down = unreachable({ writes: true });
  assert.deepEqual([await got(other), down.tried], [{ FLAG: 'on' }, 1]);
  const cys = (await rowsOf<{ id: string }>(vault.owner, sql`SELECT id FROM credentials WHERE label = 'cy'`))[0]!.id;
  assert.deepEqual([...vault.memory.unlogged], [[cys, { at: vault.now(), uses: 1 }]]);
  down.back();
  vault.tick(120_000);
  assert.deepEqual(await got(other), { FLAG: 'on' });
  assert.deepEqual((await unlogged()).at(-1), { since: new Date(vault.now() - 120_000).toISOString(), uses: 1 });

  Object.assign(vault, { memory: memoryOf(0, 300) });
  assert.deepEqual(await got(other), { FLAG: 'on' });
  assert.deepEqual(await got(other), { FLAG: 'on' });
  down = unreachable();
  assert.deepEqual([await got(other), await got(other), down.tried], [{ FLAG: 'on' }, { FLAG: 'on' }, 1]);
  vault.tick(1999);
  assert.deepEqual([await got(other), down.tried], [{ FLAG: 'on' }, 1]);
  vault.tick(1);
  assert.deepEqual([await got(other), down.tried], [{ FLAG: 'on' }, 2]);
  down.back();
  vault.tick(60_000);
  down = unreachable({ writes: true });
  await assert.rejects(use(vault, other), REFUSED);
  down.back();
  down = unreachable();
  await assert.rejects(use(vault, other), REFUSED);
  down.back();
});

test('overlapping refreshes with only outage memory leave the newest successful read available', async (t) => {
  vault.memory = memoryOf(0, 300);
  const proxied = ask('ada', 'market/prod', ['DATABASE_URL'], { purpose: 'use' });
  assert.deepEqual(await got(proxied), { DATABASE_URL: 'postgres://prod' });

  const execute = db.execute.bind(db);
  const pausedRead = async () => {
    let ready!: () => void;
    let resume!: () => void;
    const started = new Promise<void>((resolve) => { ready = resolve; });
    const pause = new Promise<void>((resolve) => { resume = resolve; });
    t.mock.method(db, 'execute', async (...args: Parameters<typeof execute>) => {
      const rows = await execute(...args);
      ready();
      await pause;
      return rows;
    }, { times: 1 });
    const result = got(proxied);
    await started;
    return { resume, result };
  };

  let current = 'postgres://prod';
  for (const newestFirst of [false, true]) {
    const next = `postgres://new-${newestFirst}`;
    const first = await pausedRead();
    await rewrite(vault, w.database, next);
    const second = await pausedRead();
    const pending = [[first, current], [second, next]] as const;
    for (const [call, expected] of newestFirst ? [...pending].reverse() : pending) {
      call.resume();
      assert.deepEqual(await call.result, { DATABASE_URL: expected });
    }
    const down = unreachable();
    assert.deepEqual(await got(proxied), { DATABASE_URL: next });
    down.back();
    vault.tick(2000);
    current = next;
  }
});

test('a late read cannot restore an outage answer after a newer refresh hit the bulk cap', async () => {
  vault.memory = memoryOf(0, 300);
  const request = ask('ada', 'market/prod', ['LINK'], { purpose: 'use' });
  assert.deepEqual(await got(request), { LINK: 'billing-token' });
  vault.tick(60_000);
  const older = await read(vault, request);
  vault.cap.count = 0;
  assert.equal(await got(request), 'bulk_limit');
  vault.cap.count = 1000;
  assert.ok('values' in await answer(vault, request, older));
  const down = unreachable();
  await assert.rejects(use(vault, request), REFUSED);
  down.back();
});

test('an uncached personal read sweeps expired proxied values', async () => {
  await got(ask('ada', 'market/prod', ['DATABASE_URL'], { purpose: 'use' }));
  assert.equal(vault.memory.reads.size, 1);
  vault.tick(2000);
  assert.deepEqual(await got(ask('ada', 'market/prod', ['FLAG'])), { FLAG: 'on' });
  assert.equal(vault.memory.reads.size, 0);
});

test('an eviction during a refresh leaves neither the interrupted read nor its predecessor for an outage', async () => {
  vault.memory = memoryOf(2, 300);
  const proxied = ask('ada', 'market/prod', ['DATABASE_URL'], { purpose: 'use' });
  assert.deepEqual(await got(proxied), { DATABASE_URL: 'postgres://prod' });
  vault.tick(2000);
  await rewrite(vault, w.database, 'postgres://new');
  const fresh = await read(vault, proxied);
  assert.equal(await got(ask('dee', 'market/prod', ['FLAG'])), 'no_access');
  assert.ok('values' in await answer(vault, proxied, fresh));
  const down = unreachable();
  await assert.rejects(use(vault, proxied), REFUSED);
  down.back();
});

test('what answers an outage is looked for when the database fails: rows that aged out meanwhile, or that a refusal took the place of, answer nothing', async () => {
  Object.assign(vault, { memory: memoryOf(2, 300) });
  const proxied = ask('ada', 'market/prod', ['FLAG'], { purpose: 'use' });
  assert.deepEqual(await got(proxied), { FLAG: 'on' });
  vault.tick(299_990);
  let down = unreachable({ during: () => vault.tick(10) });
  await assert.rejects(use(vault, proxied), REFUSED);
  down.back();
  assert.deepEqual(await got(proxied), { FLAG: 'on' });
  vault.tick(2000);
  down = unreachable({ during: () => vault.memory.reads.clear() });
  await assert.rejects(use(vault, proxied), REFUSED);
  down.back();
  assert.deepEqual(await got(proxied), { FLAG: 'on' });
  vault.tick(299_999);
  down = unreachable();
  assert.deepEqual([await got(proxied), down.tried], [{ FLAG: 'on' }, 1]);
  vault.tick(1);
  await assert.rejects(use(vault, proxied), REFUSED);
  assert.equal(down.tried, 2);
  down.back();

  for (const seconds of [2, 0]) {
    Object.assign(vault, { memory: memoryOf(seconds, 300) });
    await write(vault, ...rows('credentials', credential(`late-${seconds}`, ada)));
    const late = ask(`late-${seconds}`, 'market/prod', ['FLAG'], { purpose: 'use' });
    assert.deepEqual(await got(late), { FLAG: 'on' });
    vault.tick(2000);
    const early = await read(vault, late);
    await vault.owner.execute(sql`DELETE FROM credentials WHERE label = ${`late-${seconds}`}`);
    vault.tick(500);
    assert.equal(await got(late), 'unauthenticated');
    assert.ok('values' in (await answer(vault, late, early)));
    down = unreachable();
    await assert.rejects(use(vault, late), REFUSED);
    vault.tick(2000);
    await assert.rejects(use(vault, late), REFUSED);
    down.back();
    assert.equal(await got(late), 'unauthenticated');
  }

  const dees = ask('dee', 'market/prod', ['FLAG'], { purpose: 'use' });
  assert.equal(await got(dees), 'no_access');
  await write(vault, ...rows('grants', grant(dee, 'viewer', { project: w.market })));
  assert.deepEqual(await got(dees), { FLAG: 'on' });
  down = unreachable();
  assert.deepEqual(await got(dees), { FLAG: 'on' });
  down.back();
});

test('an outage answers for its own length, whatever the memory\'s, and nothing the bulk cap has refused since', async () => {
  Object.assign(vault, { memory: memoryOf(600, 60) });
  const proxied = ask('ada', 'market/prod', ['FLAG'], { purpose: 'use' });
  assert.deepEqual(await got(proxied), { FLAG: 'on' });
  vault.tick(60_000);
  let down = unreachable({ writes: true });
  await assert.rejects(use(vault, proxied), REFUSED);
  down.back();

  Object.assign(vault, { memory: memoryOf(120, 300) });
  const other = ask('cy', 'market/prod', ['FLAG'], { purpose: 'use' });
  assert.deepEqual(await got(other), { FLAG: 'on' });
  vault.tick(60_000);
  Object.assign(vault, { cap: { count: 0, windowMs: 15 * 60_000 } });
  assert.equal(await got(other), 'bulk_limit');
  down = unreachable();
  await assert.rejects(use(vault, other), REFUSED);
  down.back();
});

test('with no outage length set, and for a failure that is no outage, a use fails with the database', async () => {
  const proxied = ask('ada', 'market/prod', ['FLAG'], { purpose: 'use' });
  assert.equal(await got(ask('dee', 'market/prod', ['FLAG'], { purpose: 'use' })), 'no_access');
  assert.equal(vault.memory.retired.size, 0);
  assert.deepEqual(await got(proxied), { FLAG: 'on' });
  let down = unreachable();
  vault.tick(1999);
  assert.deepEqual(await got(proxied), { FLAG: 'on' });
  vault.tick(1);
  await assert.rejects(use(vault, proxied), REFUSED);
  assert.equal(vault.memory.reads.size, 0);
  down.back();
  Object.assign(vault, { memory: memoryOf(120) });
  assert.deepEqual(await got(proxied), { FLAG: 'on' });
  vault.tick(60_000);
  down = unreachable({ writes: true });
  await assert.rejects(use(vault, proxied), REFUSED);
  down.back();

  Object.assign(vault, { memory: memoryOf(2) });
  vault.tick(60_000);
  down = unreachable({ writes: true, failure: { code: '55P03' } });
  await assert.rejects(use(vault, proxied), Busy);
  down.back();
  assert.equal(vault.memory.reads.size, 0);

  Object.assign(vault, { memory: memoryOf(2, 300) });
  for (const code of ['42601', '55P03', '57014']) {
    assert.deepEqual(await got(proxied), { FLAG: 'on' });
    vault.tick(2000);
    down = unreachable({ failure: { code } });
    await assert.rejects(use(vault, proxied), { code });
    assert.equal(vault.memory.downAt, -Infinity);
    down.back();
  }
  vault.tick(60_000);
  for (const code of ['55P03', '57014']) {
    down = unreachable({ writes: true, failure: { code } });
    await assert.rejects(use(vault, proxied), Busy);
    assert.equal(vault.memory.downAt, -Infinity);
    down.back();
  }

  const sealed = ask('ada', 'market/prod', ['DATABASE_URL'], { purpose: 'use' });
  assert.deepEqual(await got(sealed), { DATABASE_URL: 'postgres://prod' });
  vault.tick(2000);
  Object.assign(vault, { keks: { ...keks, unwrap: () => Promise.reject(new KekUnavailableError('KMS Decrypt failed 3 times: Network connection lost.')) } });
  await assert.rejects(use(vault, sealed), KekUnavailableError);
  assert.equal(vault.memory.downAt, -Infinity);
  Object.assign(vault, { keks });
  vault.tick(2000);
  down = unreachable();
  await assert.rejects(use(vault, sealed), REFUSED);
  down.back();
});

test('a pool with no connection to give is the database busy, no outage: the use fails, and the next asks again; a connection that could not be made is one', async () => {
  Object.assign(vault, { memory: memoryOf(2, 300) });
  const proxied = ask('ada', 'market/prod', ['FLAG'], { purpose: 'use' });
  assert.deepEqual(await got(proxied), { FLAG: 'on' });
  const full = [
    { message: 'Timed out while waiting for an open slot in the pool.', code: '58000' },
    { message: 'Failed to acquire a connection from the pool.' },
    { message: 'sorry, too many clients already', code: '53300' },
  ];
  for (const failure of full) {
    vault.tick(2000);
    const down = unreachable({ failure });
    await assert.rejects(use(vault, proxied), { message: failure.message });
    assert.equal(vault.memory.downAt, -Infinity);
    await assert.rejects(use(vault, proxied), { message: failure.message });
    assert.equal(down.tried, 2);
    down.back();
  }
  for (const message of ['connection attempt failed', 'Server connection attempt failed: destination_unavailable']) {
    vault.tick(2000);
    const down = unreachable({ failure: { message } });
    assert.deepEqual(await got(proxied), { FLAG: 'on' });
    assert.equal(down.tried, 1);
    assert.notEqual(vault.memory.downAt, -Infinity);
    down.back();
    vault.tick(2000);
    assert.deepEqual(await got(proxied), { FLAG: 'on' });
  }
});

test('the bulk cap refuses the read that would pass it, writes nothing for it, and lets the window slide', async () => {
  Object.assign(vault, { cap: { count: 3, windowMs: 60_000 } });
  assert.deepEqual(Object.keys(await got(ask('ci', 'market/prod', ['DATABASE_URL', 'FLAG'])) as object), ['DATABASE_URL', 'FLAG']);
  vault.tick(30_000);
  assert.deepEqual(await got(ask('ci', 'market/prod', ['FLAG', 'LINK'], { purpose: 'run' })), { FLAG: 'on', LINK: 'billing-token' });
  const before = [await logged(), await exposed()];
  assert.equal(await got(ask('ci', 'market/vault', ['ROOT'])), 'bulk_limit');
  assert.deepEqual([await logged(), await exposed()], before);
  assert.deepEqual(await got(ask('ada', 'market/prod', ['FLAG'])), { FLAG: 'on' });
  vault.tick(30_001);
  assert.deepEqual(await got(ask('ci', 'market/vault', ['ROOT'])), { ROOT: 'root-key' });
});

test('a credential\'s last use moves on every five minutes, under no MAC, and takes none off its row', async () => {
  const used = () => rowsOf<{ at: number | null }>(vault.owner, sql`SELECT (extract(epoch FROM last_used_at) * 1000)::float8 AS at FROM credentials WHERE label = 'ada'`);
  const first = vault.now();
  await got(ask('ada', 'market/prod', ['FLAG']));
  assert.deepEqual(await used(), [{ at: first }]);
  vault.tick(5 * 60_000 - 1);
  await got(ask('ada', 'market/prod', ['FLAG']));
  assert.deepEqual(await used(), [{ at: first }]);
  vault.tick(1);
  assert.deepEqual(await got(ask('ada', 'market/prod', ['FLAG'])), { FLAG: 'on' });
  assert.deepEqual(await used(), [{ at: first + 5 * 60_000 }]);
});

test("a use logged moves its credential's last use on in its write, a round trip less; one the cap refuses moves nothing; one with nothing to log, in a statement of its own", async () => {
  let statements = 0;
  const db = countStatements(vault.db, () => statements++, true);
  const counted = { ...vault, db };
  const counting = async (asked: Ask) => {
    statements = 0;
    const result = await use(counted, asked);
    return ['refused' in result ? result.refused : given(result.values), statements];
  };
  const used = () => rowsOf<{ label: string; at: number }>(vault.owner, sql`SELECT label, (extract(epoch FROM last_used_at) * 1000)::float8 AS at FROM credentials WHERE last_used_at IS NOT NULL ORDER BY label`);
  const first = vault.now();
  assert.deepEqual(await counting(ask('ci', 'market/prod', ['FLAG'])), [{ FLAG: 'on' }, 2]);
  assert.deepEqual([await used(), (await logged()).length], [[{ label: 'ci', at: first }], 1]);
  counted.cap = { count: 1, windowMs: 60_000 };
  assert.deepEqual(await counting(ask('ci-sensitive', 'market/prod', ['DATABASE_URL'])), ['bulk_limit', 2]);
  assert.deepEqual([await used(), (await logged()).length], [[{ label: 'ci', at: first }], 1]);
  vault.tick(3000);
  vault.memory.touched.clear();
  await vault.owner.execute(sql`UPDATE credentials SET last_used_at = NULL`);
  assert.deepEqual(await counting(ask('ci', 'market/prod', ['FLAG'])), [{ FLAG: 'on' }, 2]);
  assert.deepEqual([await used(), (await logged()).length], [[{ label: 'ci', at: first + 3000 }], 1]);
  vault.tick(3000);
  assert.deepEqual(await counting(ask('ci', 'market/prod', ['FLAG'])), [{ FLAG: 'on' }, 1]);
  counted.cap = { count: 1000, windowMs: 60_000 };
  assert.deepEqual(await counting(ask('ci-sensitive', 'market/prod', ['DATABASE_URL'])), [{ DATABASE_URL: 'postgres://prod' }, 2]);
  assert.deepEqual((await used()).map((row) => row.label), ['ci', 'ci-sensitive']);
});

async function settled(): Promise<void> {
  vault.memory = memoryOf(2);
  await vault.owner.execute(sql`DELETE FROM log_pending`);
  vault.woken.length = 0;
}
const scopeOf = (...grants: object[]) => JSON.stringify(grants);

test('what a trust binding issued reaches what its binding does, while the binding stands', async () => {
  const viewer = scopeOf({ projectId: w.market.id, environmentId: null, role: 'viewer' });
  const [github, moved, others, sessions] = [binding(ci, { scope: viewer }), binding(ci, { scope: viewer, generation: 1 }), binding('token:other', { scope: viewer }), binding(ci, { scope: viewer, policy: '{}' })];
  const run = (label: string, by: { id: string }) => credential(label, ci, { createdBy: `binding:${by.id}` });
  await write(vault, ...rows('principals', principal('token:other')), ...rows('bindings', github, moved, others, sessions), ...rows('credentials', run('run', github), run('moved', moved), run('others', others), run('sessions', sessions)));
  await settled();

  assert.deepEqual(await got(ask('run', 'market/prod', ['DATABASE_URL'])), { DATABASE_URL: 'postgres://prod' });
  assert.equal(await got(ask('run', 'billing/prod', ['API_TOKEN'])), 'no_access');
  for (const label of ['moved', 'others', 'sessions']) assert.equal(await got(ask(label, 'market/prod', ['DATABASE_URL'])), 'unauthenticated', label);
  await amend(vault, 'bindings', sql`id = ${github.id}`, { revokedAt: new Date(vault.now()), revokedBy: cy });
  assert.deepEqual(await got(ask('run', 'market/prod', ['DATABASE_URL'])), { DATABASE_URL: 'postgres://prod' });
  vault.tick(2000);
  assert.equal(await got(ask('run', 'market/prod', ['DATABASE_URL'])), 'unauthenticated');
  vault.workloads = { noReads: false, useOnly: true };
  assert.equal(await got(ask('ci', 'market/prod', ['DATABASE_URL'])), 'unauthenticated');
  vault.workloads = null;
  assert.deepEqual(await got(ask('ci', 'market/prod', ['DATABASE_URL'])), { DATABASE_URL: 'postgres://prod' });
});

async function workload(policy: object = {}, more: Parameters<typeof session>[2] = {}) {
  const api = 'token:api';
  const bound = binding(api, { profile: 'kubernetes', scope: scopeOf({ projectId: w.market.id, environmentId: null, role: 'viewer' }, { projectId: w.market.id, environmentId: w.prod.id, role: 'viewer' }), policy: JSON.stringify({ reads: { [w.prod.id]: { keys: [w.database.id] } }, ...policy }) });
  const pod = session('pod', bound, more);
  await write(vault, ...rows('principals', principal(api)), ...rows('grants', grant(api, 'viewer', { project: w.market })), ...rows('policy', instance()), ...rows('bindings', bound), ...rows('credentials', pod));
  await settled();
  return { api, bound, pod };
}
const keyed = { proof: 'pod' };

const USES = () => role(false, 'contributor', ['secret.use'], ['secret.use']);

test("for their own app (`expose`), whoever only uses a place is handed its plain values alone: every other is use_only, unopened and unlogged; every other purpose refuses them the place, as before", async () => {
  const region = value(vault, secret(w.guarded, 'REGION'), 'eu-west-3', { plain: true });
  await write(vault, ...rows('secrets', region));
  await vault.owner.execute(sql`DELETE FROM log_pending`);
  assert.deepEqual(await got(ask('ada', 'market/vault', ['ROOT', 'REGION'], { purpose: 'expose' })), { ROOT: 'refused: use_only', REGION: 'eu-west-3' });
  const entries = await logged();
  assert.deepEqual(entries.map((entry) => [entry.detail.purpose, entry.detail.keys]), [['expose', [{ key: 'REGION', secret: region.id, version: 1 }]]]);
  assert.equal(entries[0]!.objects.includes(`secret:${w.root.id}`), false);
  assert.deepEqual(await exposed(), [{ principal: ada, secret_id: region.id }]);
  assert.deepEqual(await got(ask('ada', 'market/vault', ['ROOT', 'REGION'], { purpose: 'use', upstream: { credential: 'root' } })), { ROOT: 'root-key', REGION: 'eu-west-3' });
  for (const purpose of ['reveal', 'run', 'compare'] as const) assert.equal(await got(ask('ada', 'market/vault', ['REGION'], { purpose })), 'no_access', purpose);
  assert.deepEqual(await peek(vault, ask('ada', 'market/vault', ['REGION'], { purpose: 'run' })), { refused: 'no_access' });
  assert.equal(await got(ask('dee', 'market/vault', ['REGION'], { purpose: 'expose' })), 'no_access');
});

test("for their own app, a key is read where it lives: a parent's plain value goes to whoever uses the parent, its secrets only to who reads there; a reference counts where it is, not where its source is", async () => {
  const eve = user('eve');
  const region = value(vault, secret(w.prod, 'REGION'), 'eu-west-3', { plain: true });
  const toProd = secret(w.staging, 'TO_PROD', { sourceId: w.database.id });
  await write(vault, ...rows('roles', USES()), ...rows('principals', principal(eve)), ...rows('grants', grant(eve, 'viewer', { environment: w.staging }), grant(eve, 'contributor', { environment: w.prod }), grant(eve, 'viewer', { environment: w.billed })), ...rows('secrets', region, toProd), ...rows('credentials', credential('eve', eve)));
  const expose = { purpose: 'expose' } as const;
  assert.deepEqual(await got(ask('eve', 'market/staging', ['DATABASE_URL', 'REGION', 'STRIPE_KEY', 'LINK', 'TO_PROD'], expose)), { DATABASE_URL: 'postgres://staging', REGION: 'eu-west-3', STRIPE_KEY: 'refused: use_only', LINK: 'refused: use_only', TO_PROD: 'postgres://prod' });
  assert.deepEqual(await got(ask('bo', 'market/staging', ['REGION', 'LINK'], expose)), { REGION: 'refused: parent_unreadable', LINK: 'refused: parent_unreadable' });
  assert.deepEqual(await got(ask('eve', 'market/prod', ['LINK', 'REGION', 'DATABASE_URL'], expose)), { LINK: 'refused: use_only', REGION: 'eu-west-3', DATABASE_URL: 'refused: use_only' });
});

test("a workload whose role only uses a place is handed its plain values for its app, and nothing else, a secret its binding lists included", async () => {
  const runner = 'token:runner';
  const bound = binding(runner, { profile: 'kubernetes', scope: scopeOf({ projectId: w.market.id, environmentId: null, role: 'contributor' }, { projectId: w.market.id, environmentId: w.prod.id, role: 'contributor' }), policy: JSON.stringify({ reads: { [w.prod.id]: { keys: [w.database.id] } } }) });
  await write(vault, ...rows('roles', USES()), ...rows('principals', principal(runner)), ...rows('grants', grant(runner, 'contributor', { project: w.market })), ...rows('policy', instance()), ...rows('bindings', bound), ...rows('credentials', session('runner', bound)));
  await settled();
  assert.deepEqual(await got(ask('runner', 'market/prod', ['DATABASE_URL', 'STRIPE_KEY', 'FLAG'], { proof: 'runner', purpose: 'expose' })), { DATABASE_URL: 'refused: use_only', STRIPE_KEY: 'refused: use_only', FLAG: 'on' });
  assert.equal(await got(ask('runner', 'market/prod', ['FLAG'], { proof: 'runner' })), 'no_access');
});

test('a workload\'s session is its key\'s: it uses what its service does, and is handed what its binding lists', async () => {
  const { api, bound, pod } = await workload();
  for (const proof of [null, 'another']) assert.equal(await got(ask('pod', 'market/prod', ['DATABASE_URL'], { proof })), 'unauthenticated');
  await untouched();
  const result = await use(vault, ask('pod', 'market/prod', ['DATABASE_URL', 'STRIPE_KEY', 'FLAG'], keyed));
  assert.ok('values' in result);
  assert.deepEqual(given(result.values), { DATABASE_URL: 'postgres://prod', STRIPE_KEY: 'refused: use_only', FLAG: 'on' });
  assert.deepEqual([result.principal, result.credential, result.workload], [api, pod.id, { binding: bound.id, profile: 'kubernetes', policy: parseJson(bound.policy!), constraints: null }]);
  assert.deepEqual(await got(ask('pod', 'market/prod', ['STRIPE_KEY'], { ...keyed, purpose: 'use', upstream: { credential: 'stripe' } })), { STRIPE_KEY: 'sk_live' });
  assert.equal((await logged()).at(-1)!.detail.credential, 'stripe');
  assert.deepEqual(await got(ask('pod', 'market/staging', ['DATABASE_URL', 'STRIPE_KEY'], keyed)), { DATABASE_URL: 'refused: use_only', STRIPE_KEY: 'refused: use_only' });
  vault.workloads = null;
  assert.equal(await got(ask('pod', 'market/prod', ['FLAG'], keyed)), 'unauthenticated');
  vault.workloads = { noReads: false, useOnly: false };
  assert.deepEqual(await got(ask('pod', 'market/prod', ['FLAG'], keyed)), { FLAG: 'on' });
  await amend(vault, 'credentials', sql`id = ${pod.id}`, { notAfter: new Date(vault.now() + 2000) });
  vault.tick(2000);
  assert.equal(await got(ask('pod', 'market/prod', ['FLAG'], keyed)), 'unauthenticated');
});

test('a binding that lists "*" where a reference lives is not handed its source\'s value: a reference is listed where its value is held', async () => {
  const { bound } = await workload({ reads: { [w.prod.id]: { keys: '*' } } });
  assert.deepEqual(await got(ask('pod', 'market/prod', ['LINK', 'DATABASE_URL', 'FLAG'], keyed)), { LINK: 'refused: use_only', DATABASE_URL: 'postgres://prod', FLAG: 'on' });
  await write(vault, ...rows('grants', grant(bound.principal, 'viewer', { environment: w.billed })));
  const scope = JSON.stringify([...(parseJson(bound.scope!) as { projectId: string; environmentId: string; role: string }[]), { projectId: w.billing.id, environmentId: w.billed.id, role: 'viewer' }]);
  const listing = binding(bound.principal, { profile: 'kubernetes', scope, policy: JSON.stringify({ reads: { [w.prod.id]: { keys: '*' }, [w.billed.id]: { keys: [w.token.id] } } }) });
  await write(vault, ...rows('bindings', listing), ...rows('credentials', session('pod-2', listing)));
  assert.deepEqual(await got(ask('pod-2', 'market/prod', ['LINK'], { proof: 'pod-2' })), { LINK: 'billing-token' });
});

test('a session that stands and is stopped is told why, writes nothing, and serves again once that is lifted', async () => {
  const { api, bound, pod } = await workload({ approve: true, sources: ['10.0.0.0/8'] });
  const inside = { ...keyed, ip: '10.1.2.3' };
  const asks = (more: Partial<Ask> = inside) => got(ask('pod', 'market/prod', ['FLAG'], more));
  const frozen = async (table: 'policy' | 'principals' | 'bindings' | 'credentials', where: ReturnType<typeof sql>, field: 'frozenAt' | 'workloadsFrozenAt') => {
    await amend(vault, table, where, { [field]: new Date(vault.now()) } as never);
    vault.tick(2000);
    assert.equal(await asks(), 'frozen', table);
    await amend(vault, table, where, { [field]: null } as never);
    vault.tick(2000);
    assert.deepEqual(await asks(), { FLAG: 'on' }, table);
  };

  assert.equal(await asks(), 'pending');
  await amend(vault, 'credentials', sql`id = ${pod.id}`, { approvedAt: new Date(vault.now()), approvedBy: cy });
  vault.tick(2000);
  for (const ip of ['192.0.2.7', null]) assert.equal(await asks({ ...keyed, ip }), 'source');
  vault.workloads = { noReads: true, useOnly: false };
  assert.equal(await asks(), 'no_reads');
  vault.workloads = { noReads: false, useOnly: false };
  await settled();
  await untouched();
  assert.deepEqual(await asks(), { FLAG: 'on' });

  await frozen('policy', sql`true`, 'workloadsFrozenAt');
  await frozen('principals', sql`id = ${api}`, 'frozenAt');
  await frozen('bindings', sql`id = ${bound.id}`, 'frozenAt');
  await frozen('credentials', sql`id = ${pod.id}`, 'frozenAt');
  await vault.owner.execute(sql`DELETE FROM policy`);
  vault.tick(2000);
  assert.equal(await asks(), 'frozen');
});

test('a narrowed session uses values within its limits, is handed none, and stands while every session above it does', async () => {
  const { bound, pod } = await workload();
  const narrowed = (label: string, above: string[], constraints: object | null = null) => session(label, bound, { ancestors: JSON.stringify(above), constraints: constraints && JSON.stringify(constraints) });
  const limits = { places: ['market/prod'], credentials: ['stripe'] };
  const agent = narrowed('agent', [pod.id], limits);
  const stray = credential('stray', ci, { kind: 'workload', jkt: 'stray', notAfter: new Date(Date.UTC(2027, 0, 1)) });
  await write(vault, ...rows('credentials', agent, narrowed('tool', [pod.id, agent.id], limits), narrowed('free', [pod.id]), session('limited', bound, { constraints: JSON.stringify(limits) }), stray, narrowed('adopted', [stray.id]), narrowed('deep', [pod.id, pod.id, pod.id, pod.id, pod.id])));
  await settled();
  const uses = (label: string, place: string, credential: string | null, purpose = 'use') => got(ask(label, place, ['STRIPE_KEY'], { proof: label, purpose, upstream: credential === null ? null : { credential } }));

  assert.deepEqual(await uses('agent', 'market/prod', 'stripe'), { STRIPE_KEY: 'sk_live' });
  assert.equal(await got(ask('agent', 'market/prod', ['FLAG'], { proof: 'agent', upstream: { credential: 'stripe' } })), 'narrowed');
  for (const [place, credential] of [['market/staging', 'stripe'], ['market/prod', 'openai'], ['market/prod', null]] as const) assert.equal(await uses('agent', place, credential), 'narrowed', `${place} ${credential}`);
  assert.deepEqual(await uses('free', 'market/staging', null), { STRIPE_KEY: 'sk_live' });
  assert.equal(await uses('limited', 'market/prod', 'openai'), 'narrowed');
  for (const label of ['adopted', 'deep']) assert.equal(await uses(label, 'market/prod', null), 'unauthenticated', label);
  await amend(vault, 'credentials', sql`id = ${agent.id}`, { frozenAt: new Date(vault.now()) });
  vault.tick(2000);
  assert.equal(await uses('tool', 'market/prod', 'stripe'), 'frozen');
  await amend(vault, 'credentials', sql`id = ${pod.id}`, { revokedAt: new Date(vault.now()), revokedBy: cy });
  vault.tick(2000);
  for (const label of ['agent', 'tool']) assert.equal(await uses(label, 'market/prod', 'stripe'), 'unauthenticated', label);
  for (const junk of ['not json', '{}', '["not-an-id"]']) {
    await vault.owner.execute(sql`UPDATE credentials SET ancestors = ${junk} WHERE label = 'free'`);
    vault.tick(2000);
    assert.equal(await uses('free', 'market/prod', null), 'unauthenticated', junk);
  }
});

test('a handle reaches what its scope does; an upstream credential frozen in an environment is used by nobody there', async () => {
  await write(vault, ...rows('credentials', credential('handle', ada, { kind: 'handle', scope: scopeOf({ projectId: w.market.id, environmentId: w.prod.id, role: 'viewer' }) })));
  await settled();
  assert.deepEqual(await got(ask('handle', 'market/prod', ['DATABASE_URL'], { purpose: 'expose' })), { DATABASE_URL: 'postgres://prod' });
  assert.equal(await got(ask('handle', 'market/staging', ['DATABASE_URL'], { purpose: 'expose' })), 'no_access');
  assert.deepEqual(await got(ask('handle', 'market/prod', ['DATABASE_URL'], { purpose: 'use', upstream: { credential: 'stripe' } })), { DATABASE_URL: 'postgres://prod' });

  await amend(vault, 'environments', sql`id = ${w.prod.id}`, { frozenCredentials: ['stripe'] });
  await settled();
  for (const label of ['handle', 'ada', 'cy']) assert.equal(await got(ask(label, 'market/prod', ['DATABASE_URL'], { purpose: 'use', upstream: { credential: 'stripe' } })), 'frozen', label);
  assert.deepEqual(await got(ask('ada', 'market/prod', ['DATABASE_URL'], { purpose: 'use', upstream: { credential: 'openai' } })), { DATABASE_URL: 'postgres://prod' });
  assert.deepEqual(await got(ask('ada', 'market/staging', ['DATABASE_URL'], { purpose: 'use', upstream: { credential: 'stripe' } })), { DATABASE_URL: 'postgres://staging' });
  assert.equal(await got(ask('dee', 'market/prod', ['DATABASE_URL'], { purpose: 'use', upstream: { credential: 'stripe' } })), 'no_access');
});

test('a handle stands while the session or personal token it was made on does, and ends when that one does', async () => {
  const scope = scopeOf({ projectId: w.market.id, environmentId: w.prod.id, role: 'viewer' });
  const [account, unlinked] = [identity(ada), identity(ada, { revokedAt: new Date(0), revokedBy: ada })];
  const makers = {
    cli: credential('m-cli', ada),
    browser: credential('m-browser', ada, { kind: 'browser', identityId: account.id }),
    personal: credential('m-personal', ada, { kind: 'personal', scope, expiresAt: new Date(vault.now() + 60_000) }),
    unlinked: credential('m-unlinked', ada, { kind: 'browser', identityId: unlinked.id }),
    revoked: credential('m-revoked', ada, { revokedAt: new Date(0), revokedBy: ada }),
    frozen: credential('m-frozen', ada, { frozenAt: new Date(0) }),
    expired: credential('m-expired', ada, { expiresAt: new Date(vault.now()) }),
    others: credential('m-others', bo),
    handle: credential('m-handle', ada, { kind: 'handle', scope }),
  };
  const on = (label: string, ancestors: string | null) => credential(label, ada, { kind: 'handle', scope, ancestors });
  await write(
    vault,
    ...rows('identities', account, unlinked),
    ...rows('credentials', ...Object.values(makers), ...Object.entries(makers).map(([name, maker]) => on(`on-${name}`, JSON.stringify([maker.id]))),
      on('on-nothing', JSON.stringify([randomUUID()])), on('on-two', JSON.stringify([makers.cli.id, makers.browser.id])), on('on-junk', 'not json'), on('on-none', null)),
  );
  await settled();
  const uses = (label: string) => got(ask(label, 'market/prod', ['DATABASE_URL'], { purpose: 'use', upstream: { credential: 'stripe' } }));
  for (const label of ['on-cli', 'on-browser', 'on-personal', 'on-none']) assert.deepEqual(await uses(label), { DATABASE_URL: 'postgres://prod' }, label);
  for (const label of ['on-unlinked', 'on-revoked', 'on-frozen', 'on-expired', 'on-others', 'on-handle', 'on-nothing', 'on-two', 'on-junk']) assert.equal(await uses(label), 'unauthenticated', label);
  const moved = await rowsOf<{ label: string }>(vault.owner, sql`SELECT label FROM credentials WHERE last_used_at IS NOT NULL ORDER BY label`);
  assert.deepEqual(moved.map((row) => row.label), ['on-browser', 'on-cli', 'on-none', 'on-personal']);

  const answered = await use(vault, ask('on-personal', 'market/prod', ['DATABASE_URL'], { purpose: 'use', upstream: { credential: 'stripe' } }));
  assert.ok(!('refused' in answered));
  assert.equal(answered.expiresAt, makers.personal.expiresAt.toISOString());
  vault.tick(60_000);
  assert.equal(await uses('on-personal'), 'unauthenticated');
  assert.deepEqual(await uses('on-cli'), { DATABASE_URL: 'postgres://prod' });
  await amend(vault, 'credentials', sql`id = ${makers.cli.id}`, { revokedAt: new Date(vault.now()), revokedBy: ada });
  await amend(vault, 'identities', sql`id = ${account.id}`, { revokedAt: new Date(vault.now()), revokedBy: ada });
  vault.tick(2000);
  for (const label of ['on-cli', 'on-browser']) assert.equal(await uses(label), 'unauthenticated', label);
});

test("a peek says what `coffre run` generates by: each key's version id, its recipe, whether it is the caller's own, and whether the read found their personal config", async () => {
  const sealed = { ...value(vault, secret(w.adas, 'SEAL_KEY'), 'own-seal'), recipe: 'bytes:32:hex' };
  const source = { ...value(vault, secret(w.billed, 'MADE'), 'made-in-billing'), recipe: 'bytes:16:hex' };
  await write(vault, ...rows('secrets', sealed, source, secret(w.staging, 'REF', { sourceId: source.id })));
  const versionIds = new Map((await rowsOf<{ secret_id: string; version: number; id: string }>(vault.owner, sql`SELECT secret_id, version, id FROM secret_versions`)).map((row) => [`${row.secret_id} ${row.version}`, row.id]));
  const items = async (asked: Ask) => {
    const peeked = await peek(vault, asked);
    assert.ok(!('refused' in peeked));
    return { personal: peeked.personal, items: Object.fromEntries(peeked.items.map((item) => ['refused' in item ? item.key : item.key, 'refused' in item ? item.refused : { versionId: item.versionId, recipe: item.recipe, own: item.own }])) };
  };
  const at = (row: { id: string }, version: number) => versionIds.get(`${row.id} ${version}`)!;
  assert.deepEqual(await items(ask('ada', 'market/staging', null, { purpose: 'use', mine: true })), {
    personal: true,
    items: {
      DATABASE_URL: { versionId: at(w.own, 1), recipe: null, own: true },
      HOLLOW: 'no_value',
      LINK: { versionId: at(w.token, 1), recipe: null, own: false },
      REF: { versionId: at(source, 1), recipe: null, own: false },
      SEAL_KEY: { versionId: at(sealed, 1), recipe: 'bytes:32:hex', own: true },
      STRIPE_KEY: { versionId: at(w.stripe, 1), recipe: null, own: false },
    },
  });
  for (const asked of [ask('ada', 'market/staging', null, { purpose: 'use' }), ask('ada', 'market/prod', null, { purpose: 'use', mine: true })]) {
    const { personal, items: said } = await items(asked);
    assert.deepEqual([personal, Object.values(said).some((item) => typeof item === 'object' && item.own)], [false, false]);
  }
  const bos = await peek(vault, ask('bo', 'market/staging', ['DATABASE_URL', 'LINK'], { purpose: 'use' }));
  assert.ok(!('refused' in bos));
  assert.deepEqual(bos.items.find((item) => item.key === 'LINK'), { key: 'LINK', refused: 'parent_unreadable' });
});

test('a fresh ask reads its rows now, never from the memory, and is remembered all the same: a peek and a use alike', async () => {
  let statements = 0;
  const db = countStatements(vault.db, () => statements++);
  const counted = { ...vault, db };
  const asked = ask('ci', 'market/prod', ['DATABASE_URL'], { purpose: 'run' });
  const fresh = { ...asked, fresh: true };
  const version = async (each: Ask, how: typeof peek | typeof use) => {
    const answer = await how(counted, each);
    assert.ok(!('refused' in answer));
    return 'items' in answer ? (answer.items[0] as { version: number }).version : (answer.values[0] as { version: number }).version;
  };
  for (const how of [peek, use] as const) {
    vault.memory.reads.clear();
    vault.tick(60_000);
    const before = await version(asked, how);
    await rewrite(vault, w.database, `postgres://${how.name}`);
    statements = 0;
    assert.equal(await version(asked, how), before, 'from the memory');
    const read = statements;
    assert.equal(await version(fresh, how), before + 1, 'read now');
    assert.ok(statements > read, 'a statement of its own');
    assert.equal(await version(asked, how), before + 1);
  }
});

test('a peek is what a use would give, key by key, and writes nothing: no entry, no exposure, no last use; one read, none within the memory', async () => {
  let statements = 0;
  const db = countStatements(vault.db, () => statements++);
  const counted = { ...vault, db };
  const run = { purpose: 'run' };
  const asks = [ask('ada', 'market/prod', null, run), ask('ada', 'market/staging', null, run), ask('ada', 'market/staging', null, { ...run, mine: true }), ask('ci-sensitive', 'market/prod', null, run), ask('bo', 'market/prod', null, run), ask('ada', 'market/prod', ['DATABASE_URL', 'STRIPE_KEY', 'LINK', 'NOPE'])];
  const peeked: Awaited<ReturnType<typeof peek>>[] = [];
  for (const asked of asks) {
    statements = 0;
    const first = await peek(counted, asked);
    const cold = statements;
    const again = await peek(counted, asked);
    const kept = !('refused' in first) && asked === asks[3];
    assert.deepEqual([cold, statements - cold, again, recall(vault, asked) !== undefined], [1, kept ? 0 : 1, first, kept], JSON.stringify(asked.keys));
    peeked.push(first);
  }
  await untouched();
  assert.deepEqual(await rowsOf(vault.owner, sql`SELECT label FROM credentials WHERE last_used_at IS NOT NULL`), []);

  for (const [i, asked] of asks.entries()) {
    const used = await use(vault, asked);
    const seen = 'refused' in used ? used : { principal: used.principal, credential: used.credential, items: used.values.map((item) => ('refused' in item ? item : { key: item.key, secret: item.secret, version: item.version, nature: item.nature })) };
    const said = peeked[i]!;
    const shown = 'refused' in said ? said : { principal: said.principal, credential: said.credential, items: said.items.map((item) => ('refused' in item ? item : { key: item.key, secret: item.secret, version: item.version, nature: item.nature })) };
    assert.deepEqual(shown, seen, JSON.stringify(asked.keys));
  }
  assert.equal((peeked[3] as { items: { key: string }[] }).items.some((item) => item.key === 'STRIPE_KEY' && !('refused' in item)), true);
  await write(vault, ...rows('credentials', credential('brief', ci, { scope: JSON.stringify([{ projectId: w.market.id, environmentId: null, role: 'viewer' }]), expiresAt: new Date(vault.now() + 1000) })));
  const brief = ask('brief', 'market/prod', null, run);
  assert.ok('items' in (await peek(vault, brief)) && recall(vault, brief) !== undefined);
  vault.tick(1000);
  assert.deepEqual([await peek(vault, brief), recall(vault, brief)], [{ refused: 'unauthenticated' }, undefined]);
});

test("a use says when its credential stops standing for age: the earliest of its row's end, a session's hard end and the sessions above it's, from memory and through an outage too", async () => {
  const start = vault.now();
  const later = (ms: number) => new Date(start + ms);
  await write(vault, ...rows('credentials', credential('brief', ada, { kind: 'handle', scope: scopeOf({ projectId: w.market.id, environmentId: null, role: 'viewer' }), expiresAt: later(10_000) })));
  const { bound, pod } = await workload({}, { expiresAt: later(30_000), notAfter: later(20_000) });
  await write(vault, ...rows('credentials', session('agent', bound, { ancestors: JSON.stringify([pod.id]), expiresAt: later(40_000), notAfter: later(50_000) })));
  Object.assign(vault, { memory: memoryOf(2, 300) });
  const cases = ([['brief', null, 10_000], ['pod', 'pod', 20_000], ['agent', 'agent', 20_000]] as const).map(([label, proof, ms]) => ({ label, asked: ask(label, 'market/prod', ['FLAG'], { proof, purpose: 'use' }), ms }));
  const ends = async (asked: Ask) => {
    const result = await use(vault, asked);
    return 'refused' in result ? result.refused : result.expiresAt;
  };
  const all = () => Promise.all(cases.map(({ asked }) => ends(asked)));
  const read = await all();
  assert.deepEqual(read, cases.map(({ ms }) => later(ms).toISOString()));
  assert.deepEqual(await all(), read);
  const down = unreachable();
  vault.tick(2000);
  assert.deepEqual(await all(), read);
  assert.ok(down.tried > 0);
  down.back();
  for (const { label, asked, ms } of cases) {
    vault.tick(start + ms - 1 - vault.now());
    assert.equal(await ends(asked), later(ms).toISOString(), label);
    vault.tick(1);
    assert.equal(await ends(asked), 'unauthenticated', label);
  }
});

test('stored routes confirm their own digest and isolate memory across code, names, revisions and outages', async () => {
  Object.assign(vault, { memory: memoryOf(2, 300) });
  const first = tokenOf('{}').toString('hex');
  const next = tokenOf('[]').toString('hex');
  const route = { name: asProxyRouteName('payments'), definition: '{}', digest: asSha256Hex(first), savedAt: new Date(vault.now()), savedBy: cy };
  const proxy = ask('ada', 'market/prod', ['FLAG'], { purpose: 'use', upstream: { credential: route.name } });
  assert.deepEqual(await got(proxy), { FLAG: 'on' });
  assert.equal(await got({ ...proxy, route: first }), 'route_changed');
  await write(vault, ...rows('proxyRoutes', route));
  const result = await use(vault, { ...proxy, route: first });
  assert.ok('route' in result && result.route === first);
  assert.equal(await got({ ...proxy, upstream: { credential: 'other' }, route: first }), 'route_changed');
  await amend(vault, 'proxyRoutes', sql`true`, { definition: '[]', digest: asSha256Hex(next) });
  assert.deepEqual(await got({ ...proxy, route: next }), { FLAG: 'on' });
  vault.tick(3000);
  unreachable();
  assert.deepEqual(await got({ ...proxy, route: next }), { FLAG: 'on' });
  await assert.rejects(use(vault, { ...proxy, route: first }), REFUSED);
});

test('plan digests cover every verified route and a bad MAC prevents opening any value', async () => {
  const definition = '{}';
  const route = { name: asProxyRouteName('payments'), definition, digest: asSha256Hex(tokenOf(definition).toString('hex')), savedAt: new Date(vault.now()), savedBy: cy };
  const plan = ask('ada', 'market/prod', ['FLAG'], { purpose: 'use', upstream: null, fresh: true });
  const expose = { ...plan, purpose: 'expose' };
  const held = await peek(vault, plan);
  assert.ok('routes' in held && held.routes === proxyRoutesDigest([]));
  await write(vault, ...rows('proxyRoutes', route));
  const result = await use(vault, expose);
  assert.ok('routes' in result && result.routes === proxyRoutesDigest([route]));
  await vault.owner.execute(sql`UPDATE proxy_routes SET saved_by = 'forged'`);
  const proxy = { ...plan, upstream: { credential: route.name }, route: route.digest };
  assert.deepEqual(await use(vault, { ...proxy, token: tokenOf('absent') }), { refused: 'unauthenticated' });
  const found = await read(vault, proxy);
  assert.deepEqual(await answer(vault, proxy, found), { refused: 'route_changed' });
  assert.equal(found.opened.size, 0);
  assert.deepEqual(await peek(vault, plan), { refused: 'route_changed' });
  assert.equal(await got(expose), 'route_changed');
  const { route: _route, ...withoutRoute } = proxy;
  assert.deepEqual(await got(withoutRoute), { FLAG: 'on' });
});

test('warm vault.use memoizes ReadIndex and Decided until the earliest expiry and single-row clock CTE returns ms databaseTime', async () => {
  Object.assign(vault, { memory: memoryOf(10) });
  const shortEnd = new Date(vault.now() + 3000);
  await write(vault, ...rows('credentials', credential('short-ci', ci, { kind: 'service', scope: JSON.stringify([{ projectId: w.market.id, environmentId: w.prod.id, role: 'viewer' }]), expiresAt: shortEnd })));
  const asked = ask('short-ci', 'market/prod', ['FLAG']);

  assert.deepEqual(await got(asked), { FLAG: 'on' });
  const firstRead = recall(vault, asked);
  assert.ok(firstRead !== undefined);
  assert.ok(firstRead.index !== undefined, 'ReadIndex populated once on settled Read');
  assert.ok(firstRead.decision !== undefined, 'CachedDecision populated once on settled Read');
  const firstIndex = firstRead.index;
  const firstDecision = firstRead.decision;

  vault.tick(1000);
  assert.deepEqual(await got(asked), { FLAG: 'on' });
  assert.equal(firstRead.index, firstIndex, 'warm hit reuses memoized ReadIndex');
  assert.equal(firstRead.decision, firstDecision, 'warm hit reuses memoized Decided');

  vault.tick(2000);
  assert.equal(await got(asked), 'unauthenticated', 'cached decision invalidates exactly at credential expiry');

  const enrollBinding = binding(ci, { profile: 'enrollment', policy: '{}' });
  const enrollCodeId = newEnrollmentId();
  const enrolled = session('enroll-tok', enrollBinding, { enrollmentId: enrollCodeId, scope: JSON.stringify([{ projectId: w.market.id, environmentId: w.prod.id, role: 'viewer' }]), jkt: 'proof-jkt', expiresAt: new Date(vault.now() + 60_000), notAfter: new Date(vault.now() + 60_000) });
  await write(
    vault,
    ...rows('bindings', enrollBinding),
    ...rows('enrollmentCodes', { id: enrollCodeId, bindingId: enrollBinding.id, codeHash: tokenOf('enroll-code'), codeHint: 'coffre_enr_ab', scope: '[]', createdAt: new Date(vault.now()), createdBy: cy, createdWith: null, expiresAt: new Date(vault.now() + 60_000), supersededAt: null }),
    ...rows('credentials', enrolled),
  );
  const before = Date.now();
  const enrolledRead = await read(vault, ask('enroll-tok', 'market/prod', ['FLAG'], { proof: 'proof-jkt' }));
  const after = Date.now();
  assert.ok(enrolledRead.databaseTime !== undefined, 'single-row clock_timestamp() CTE populates databaseTime');
  assert.ok(Number.isFinite(enrolledRead.databaseTime.timestamp));
  assert.ok(enrolledRead.databaseTime.timestamp >= before - 5000 && enrolledRead.databaseTime.timestamp <= after + 5000);
});

test('vault.use opens multiple distinct unopened secret versions in parallel with deterministic ordering and KekUnavailableError propagation', async () => {
  Object.assign(vault, { memory: memoryOf(0) });
  let inFlight = 0;
  let maxInFlight = 0;
  let releaseBarrier!: () => void;
  const barrier = new Promise<void>((resolve) => { releaseBarrier = resolve; });
  let failKeyId: string | null = null;
  const base = keks.primary;
  const parallelKek: KekProvider = {
    provider: base.provider,
    keyId: base.keyId,
    keyVersion: base.keyVersion,
    wrap: (dek, ctx) => base.wrap(dek, ctx),
    unwrap: async (wrapped, ctx) => {
      if (failKeyId !== null && ctx.secretId === failKeyId) throw new KekUnavailableError('kms down', true);
      inFlight += 1;
      if (inFlight > maxInFlight) maxInFlight = inFlight;
      if (inFlight >= 2) releaseBarrier();
      await barrier;
      try {
        return await base.unwrap(wrapped, ctx);
      } finally {
        inFlight -= 1;
      }
    },
  };
  const parallelVault = { ...vault, keks: new KekRegistry(parallelKek, []) };
  const extra = value(vault, secret(w.prod, 'PARALLEL_B'), 'beta-val');
  await write(vault, ...rows('secrets', extra));

  const res = await use(parallelVault, ask('ci', 'market/prod', ['FLAG', 'MISSING', 'PARALLEL_B']));
  assert.ok('values' in res);
  assert.equal(maxInFlight, 2, 'independent open() calls ran concurrently via Promise.all');
  assert.deepEqual(
    res.values.map((item) => ('refused' in item ? [item.key, item.refused] : [item.key, item.value.toString('utf8')])),
    [['FLAG', 'on'], ['MISSING', 'unknown_key'], ['PARALLEL_B', 'beta-val']],
  );

  failKeyId = extra.id;
  await assert.rejects(use(parallelVault, ask('ci', 'market/prod', ['FLAG', 'PARALLEL_B'])), KekUnavailableError);
});

function countStatements(db: typeof vault.db, count: () => void, transactions = false) {
  return new Proxy(db, {
    get(target, name) {
      const member: unknown = target[name as keyof typeof target];
      if ((name !== 'execute' && !(transactions && name === 'transaction')) || typeof member !== 'function') return member;
      return (...args: unknown[]) => {
        count();
        return member.apply(target, args);
      };
    },
  });
}
