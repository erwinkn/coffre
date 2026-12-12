import { randomUUID } from 'node:crypto';
import assert from 'node:assert/strict';
import { after, beforeEach, test } from 'node:test';

import { rowsOf } from '@coffre/db/dialect';
import { roles } from '@coffre/db/schema';
import { sql } from 'drizzle-orm';

import { entryOf, type Entry } from '../src/entry.ts';
import { Busy } from '../src/change.ts';
import { KekUnavailableError } from '@coffre/core/kek';
import { proxyRoutesDigest, type Upstream } from '@coffre/core/vault';

import { memoryOf, peek, recall, read, answer, use, type Ask, type Value } from '../src/use.ts';
import { emptyDatabase, openTestVault } from './database.ts';
import { amend, ask, binding, credential, dismissed, environment, grant, identity, instance, principal, project, rewrite, role, rows, secret, session, tokenOf, user, value, write } from './world.ts';

const vault = await openTestVault();
after(() => vault.close());
/** The vault's own database and key service, which a test may take away (`unreachable`). */
const { db, keks } = vault;

const [ada, bo, cy, dee, ci] = [user('ada'), user('bo'), user('cy'), user('dee'), 'token:ci'];
const READS = ['secret.read', 'secret.use'];

/**
 * market: prod, staging (a fork of prod), Ada's personal config of staging,
 * and vault, protected. billing: prod, which market/prod's LINK refers to.
 * Ada views market; Bo, staging alone; Cy owns the instance; Dee holds
 * nothing; ci, a service account, views market.
 */
async function world() {
  const [market, billing] = [project('market'), project('billing')];
  const prod = environment(market, 'prod');
  const staging = environment(market, 'staging', { parentId: prod.id });
  const adas = environment(market, 'staging-ada', { parentId: staging.id, owner: ada });
  const guarded = environment(market, 'vault', { protected: true });
  const billed = environment(billing, 'prod');

  const token = await value(vault, secret(billed, 'API_TOKEN'), 'billing-token');
  const first = await value(vault, secret(prod, 'DATABASE_URL'), 'postgres://old');
  const stripe = await value(vault, secret(prod, 'STRIPE_KEY'), 'sk_live', { sensitive: true });
  const flag = await value(vault, secret(prod, 'FLAG'), 'on', { plain: true });
  const gone = await value(vault, secret(prod, 'OLD', { archivedAt: new Date(0) }), 'gone');
  const link = secret(prod, 'LINK', { sourceId: token.id });
  const hollow = secret(prod, 'HOLLOW');
  const forked = await value(vault, secret(staging, 'DATABASE_URL'), 'postgres://staging');
  const own = await value(vault, secret(adas, 'DATABASE_URL'), 'postgres://ada');
  const root = await value(vault, secret(guarded, 'ROOT'), 'root-key');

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
/** A use's values by key, or the reason the whole of it is refused. */
async function got(asked: Ask): Promise<Record<string, string> | string> {
  const result = await use(vault, asked);
  return 'refused' in result ? result.refused : given(result.values);
}
const logged = async (): Promise<Entry[]> => (await rowsOf<{ kept: boolean; body: string; mac: Buffer }>(vault.owner, sql`SELECT kept, body, mac FROM log_pending ORDER BY id`)).map((row) => entryOf(vault.keys, row)!);
const exposed = () => rowsOf<{ principal: string; secret_id: string }>(vault.owner, sql`SELECT principal, secret_id FROM exposures ORDER BY principal, secret_id`);
/** Nothing written: no entry, no exposure, nobody woken. */
async function untouched(): Promise<void> {
  assert.deepEqual([await logged(), await exposed(), vault.woken], [[], [], []]);
}

test('a use is dated as its entry is written, and its write gives up after two seconds behind a lock', async () => {
  // Every look at the clock is a second later: the read, the decision, values opened through a slow key service, the write.
  let [last, step] = [vault.now(), 1000];
  const slow = { ...vault, now: () => (last += step) };
  assert.ok('values' in (await use(slow, ask('ada', 'market/prod', ['DATABASE_URL']))));
  assert.equal((await logged())[0]!.at, last);
  // What says Ada has seen the key is dated as the entry is.
  assert.deepEqual(await rowsOf(vault.owner, sql`SELECT (extract(epoch FROM seen_at) * 1000)::float8 AS at FROM exposures`), [{ at: last }]);
  // The minute it is logged once in starts at the entry's date: more than a minute after it was decided, it is not logged again.
  [last, step] = [last + 59_999, 0];
  assert.ok('values' in (await use(slow, ask('ada', 'market/prod', ['DATABASE_URL']))));
  assert.equal((await logged()).length, 1);

  // Past the minute a use is logged once in, behind someone who holds the row that says Ada has seen the key.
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
  // Nothing of it was written, nobody was told, and the next use is logged.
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
  // A use ages out of the log, and its credential says when it was last used.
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
  // Rows written around the vault: one with no MAC, and a real one whose expiry was moved.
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
  // Only what was handed over is logged and counted, in the order asked.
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
  // A sensitive value opens only where it is used or handed to a service an Owner issued for.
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
  // billing/prod holds SHARED_STRIPE -> market/prod/STRIPE_KEY (sensitive).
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
  // Service with Owner-of-dest-issued token scoped only to billing (zero grant on market) reads SHARED_STRIPE.
  assert.deepEqual(await got(ask('billing-owner-svc', 'billing/prod', ['SHARED_STRIPE'])), { SHARED_STRIPE: 'sk_live' });
  // Service with non-Owner-of-dest-issued token is refused `not_owner_issued`.
  assert.deepEqual(await got(ask('billing-dev-svc', 'billing/prod', ['SHARED_STRIPE'])), { SHARED_STRIPE: 'refused: not_owner_issued' });
  // Human (even instance Owner Cy) is still refused `sensitive` on reveal, while proxy `use` works.
  assert.deepEqual(await got(ask('cy', 'billing/prod', ['SHARED_STRIPE'])), { SHARED_STRIPE: 'refused: sensitive' });
  assert.deepEqual(await got(ask('cy', 'billing/prod', ['SHARED_STRIPE'], { purpose: 'use' })), { SHARED_STRIPE: 'sk_live' });
});

test('a token reaches no further than its scope, and a person in a protected environment holds their role\'s other column', async () => {
  // ci holds billing by a grant, and its tokens were issued for market alone.
  assert.equal(await got(ask('ci', 'billing/prod', ['API_TOKEN'])), 'no_access');
  // A Viewer uses a protected environment's values, and reads none; a service account's grant is not narrowed.
  assert.equal(await got(ask('ada', 'market/vault', ['ROOT'])), 'no_access');
  assert.deepEqual(await got(ask('ada', 'market/vault', ['ROOT'], { purpose: 'use' })), { ROOT: 'root-key' });
  assert.deepEqual(await got(ask('ci', 'market/vault', ['ROOT'])), { ROOT: 'root-key' });
  // A role with no row is no role.
  await vault.owner.execute(sql`DELETE FROM roles WHERE id = 'viewer'`);
  vault.tick(2000);
  assert.equal(await got(ask('ada', 'market/prod', ['DATABASE_URL'])), 'no_access');
});

test('a fork has its own keys, then its parent\'s, but for those it dismissed; its reader reads the parent too, or is not given them', async () => {
  assert.deepEqual(await got(ask('ada', 'market/staging', null)), { DATABASE_URL: 'postgres://staging', HOLLOW: 'refused: no_value', LINK: 'billing-token', STRIPE_KEY: 'refused: sensitive' });
  assert.deepEqual(await got(ask('ada', 'market/staging', ['FLAG', 'DATABASE_URL'])), { FLAG: 'refused: unknown_key', DATABASE_URL: 'postgres://staging' });
  assert.deepEqual(await got(ask('bo', 'market/staging', ['DATABASE_URL', 'LINK'])), { DATABASE_URL: 'postgres://staging', LINK: 'refused: parent_unreadable' });
  // A dismissal written around the vault hides nothing, and one deleted around it is caught by the signer, not here.
  await vault.owner.execute(sql`INSERT INTO dismissed_keys (environment_id, key, dismissed_at, dismissed_by) VALUES (${w.staging.id}, 'LINK', now(), ${ada})`);
  vault.tick(2000);
  assert.deepEqual(await got(ask('ada', 'market/staging', ['LINK', 'FLAG'])), { LINK: 'billing-token', FLAG: 'refused: unknown_key' });
  // Three parents at most.
  const chain = [environment(w.market, 'fork-1', { parentId: w.staging.id })];
  for (const n of [2, 3]) chain.push(environment(w.market, `fork-${n}`, { parentId: chain.at(-1)!.id }));
  await write(vault, ...rows('environments', ...chain));
  assert.deepEqual(await got(ask('ada', 'market/fork-2', ['DATABASE_URL'])), { DATABASE_URL: 'postgres://staging' });
  assert.equal(await got(ask('ada', 'market/fork-3', ['DATABASE_URL'])), 'broken_chain');
  // A parent that is gone stops the whole read: the fork's keys are not all there.
  await vault.owner.execute(sql`UPDATE environments SET archived_at = now() WHERE slug = 'prod' AND project_id = ${w.market.id}`);
  vault.tick(2000);
  // The edit was made around the vault, so the row is none: the same answer.
  assert.equal(await got(ask('ada', 'market/staging', ['DATABASE_URL'])), 'broken_chain');
});

test('a personal config is its owner\'s alone, over the environment it is a config of', async () => {
  assert.deepEqual(await got(ask('ada', 'market/staging', ['DATABASE_URL', 'LINK'], { mine: true })), { DATABASE_URL: 'postgres://ada', LINK: 'billing-token' });
  // Someone with none of their own reads the environment itself; and nobody else's, an Owner included.
  assert.deepEqual(await got(ask('cy', 'market/staging', ['DATABASE_URL'], { mine: true })), { DATABASE_URL: 'postgres://staging' });
  assert.equal(await got(ask('cy', 'market/staging-ada', ['DATABASE_URL'])), 'no_access');
  assert.deepEqual(await got(ask('ada', 'market/staging-ada', ['DATABASE_URL'])), { DATABASE_URL: 'postgres://ada' });
});

test('one permission check per decision for 1, 100 or 1,000 aliases on one layer', async (t) => {
  const aliases = Array.from({ length: 1000 }, (_, i) => secret(w.prod, `LINK_${i}`, { sourceId: w.token.id }));
  await write(vault, ...rows('secrets', ...aliases));
  const asked = ask('ada', 'market/prod', aliases.map((row) => row.key), { purpose: 'run' });
  const found = await read(vault, asked);
  // Ada's sole grant covers the whole project. Each allows() consults this column once.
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
  // Without the principal's own instance role its fallback is the instance's member row.
  await vault.owner.execute(sql`DELETE FROM roles WHERE instance AND id = 'owner'`);
  assert.equal(await got(old), 'no_access');
  await amend(vault, 'roles', sql`instance AND id = 'member'`, { permissions: READS });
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
  // And in the source's log, by the source's own places and key, with nothing of the holder's place: one statement still.
  assert.deepEqual([source!.objects.filter((object) => !object.startsWith('credential:')), source!.detail.keys, source!.request, more], [[`project:${w.billing.id}`, `environment:${w.billed.id}`, `principal:${ada}`, `secret:${w.token.id}`], [{ key: 'API_TOKEN', secret: w.token.id, version: 1, through: w.link.id }], entry!.request, []]);
  // Used through the credential proxy: the upstream is the holder's to know of, and its entry's alone.
  const upstream: Upstream = { credential: 'openai', host: 'api.openai.com', egress: true };
  assert.deepEqual(await got(ask('ada', 'market/prod', ['LINK'], { purpose: 'use', upstream })), { LINK: 'billing-token' });
  const [, , used, usedSource, ...after] = await logged();
  assert.deepEqual([used!.detail, usedSource!.detail, after], [
    { purpose: 'use', ...upstream, keys: [{ key: 'LINK', secret: w.token.id, version: 1, through: w.link.id }] },
    { purpose: 'use', keys: [{ key: 'API_TOKEN', secret: w.token.id, version: 1, through: w.link.id }] },
    [],
  ]);

  const archived = await value(vault, secret(w.billed, 'RETIRED', { archivedAt: new Date(0) }), 'x');
  const chained = secret(w.billed, 'CHAINED', { sourceId: w.token.id });
  await write(vault, ...rows('secrets', archived, chained, secret(w.prod, 'TO_ARCHIVED', { sourceId: archived.id }), secret(w.prod, 'TO_REFERENCE', { sourceId: chained.id }), secret(w.prod, 'INTO_PERSONAL', { sourceId: w.own.id })));
  assert.deepEqual(await got(ask('ada', 'market/prod', ['TO_ARCHIVED', 'TO_REFERENCE', 'INTO_PERSONAL'])), { TO_ARCHIVED: 'refused: unreadable', TO_REFERENCE: 'refused: unreadable', INTO_PERSONAL: 'refused: unreadable' });
});

test('what a database writer does to a value or a place is not honoured', async () => {
  // An old version's row copied over the current one's.
  const columns = sql.raw(['ciphertext', 'iv', 'auth_tag', 'wrapped_dek'].map((column) => `${column} = old.${column}`).join(', '));
  await vault.owner.execute(sql`UPDATE secret_versions v SET ${columns} FROM secret_versions old WHERE v.secret_id = ${w.database.id} AND v.version = 2 AND old.secret_id = v.secret_id AND old.version = 1`);
  // A sensitive value relabelled a secret, and a secret's version relabelled as 0.14's format.
  await vault.owner.execute(sql`UPDATE secret_versions SET sensitive = false WHERE secret_id = ${w.stripe.id}`);
  await vault.owner.execute(sql`UPDATE secret_versions SET envelope_version = 1 WHERE secret_id = ${w.flag.id}`);
  // A secret marked plain, with a copy of the writer's own choosing, for whoever is handed plain values.
  await vault.owner.execute(sql`UPDATE secret_versions SET plaintext = 'x' WHERE secret_id = ${w.root.id}`);
  assert.deepEqual(await got(ask('ada', 'market/prod', ['DATABASE_URL', 'STRIPE_KEY', 'FLAG'])), { DATABASE_URL: 'refused: unreadable', STRIPE_KEY: 'refused: unreadable', FLAG: 'refused: unreadable' });
  assert.deepEqual(await got(ask('ci', 'market/vault', ['ROOT'])), { ROOT: 'refused: unreadable' });
  await untouched();

  // Two projects' slugs swapped: market's values would be handed over as billing's.
  const rename = (from: string, to: string) => vault.owner.execute(sql`UPDATE projects SET slug = ${to} WHERE slug = ${from}`);
  await rename('market', 'swap');
  await rename('billing', 'market');
  await rename('swap', 'billing');
  vault.tick(2000);
  assert.equal(await got(ask('ci', 'market/prod', ['API_TOKEN'])), 'no_access');
  assert.equal(await got(ask('ada', 'billing/prod', ['FLAG'])), 'no_access');
  // A grant written around the vault gives nothing.
  await rename('market', 'swap');
  await rename('billing', 'market');
  await rename('swap', 'billing');
  await vault.owner.execute(sql`INSERT INTO grants (id, principal, generation, project_id, role, granted_at, granted_by) VALUES (gen_random_uuid(), ${dee}, 0, ${w.market.id}, 'viewer', now(), ${dee})`);
  assert.equal(await got(ask('dee', 'market/prod', ['FLAG'])), 'no_access');
});

test('a version is given only as the nature its secret\'s row says: one that disagrees is no value of it, a reference\'s source included', async () => {
  // Rows under the vault's MAC that no change writes so: a secret said sensitive, a sensitive value said a secret, a reference's source said plain.
  for (const [of, nature] of [[w.database, 'sensitive'], [w.stripe, 'secret'], [w.token, 'plain']] as const) await amend(vault, 'secrets', sql`id = ${of.id}`, { nature });
  assert.deepEqual(await got(ask('ada', 'market/prod', ['DATABASE_URL', 'STRIPE_KEY', 'LINK', 'FLAG'])), { DATABASE_URL: 'refused: unreadable', STRIPE_KEY: 'refused: unreadable', LINK: 'refused: unreadable', FLAG: 'on' });
});

test('a proxied use is logged once a minute for each upstream credential and host, which its entry names, with whether it went through the egress', async () => {
  const use = (upstream: Upstream) => got(ask('ci', 'market/prod', ['FLAG'], { purpose: 'use', upstream }));
  const stripe: Upstream = { credential: 'stripe', host: 'api.stripe.com', egress: true };
  // The same credential and host through the egress and not, in either order (a forwarded request and a presign): one entry each.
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
  // A service's: a person's own reads are never remembered (the test below).
  const asked = ask('ci', 'market/prod', ['FLAG']);
  assert.deepEqual(await got(asked), { FLAG: 'on' });
  // The credential's row deleted behind the vault: what was read still answers, for two seconds from the read.
  await vault.owner.execute(sql`DELETE FROM credentials WHERE label = 'ci'`);
  vault.tick(1999);
  assert.deepEqual(await got(asked), { FLAG: 'on' });
  assert.equal((await logged()).length, 1);
  vault.tick(1);
  assert.equal(await got(asked), 'unauthenticated');

  // A read that takes its time is no fresher for it: its memory is dated when it read.
  const slow = ask('ci-sensitive', 'market/prod', ['FLAG']);
  const found = await read(vault, slow);
  vault.tick(1500);
  assert.ok('values' in (await answer(vault, slow, found)));
  vault.tick(499);
  assert.ok(recall(vault, slow) !== undefined);
  vault.tick(1);
  assert.equal(recall(vault, slow), undefined);

  // A minute on, the same read is logged again; another purpose is another entry at once.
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

  // With no memory, every use reads.
  Object.assign(vault, { memory: memoryOf(0) });
  assert.deepEqual(await got(slow), { FLAG: 'on' });
  await vault.owner.execute(sql`DELETE FROM credentials WHERE label = 'ci-sensitive'`);
  assert.equal(await got(slow), 'unauthenticated');
});

test("a person's own read is never remembered, on any credential of theirs: they read back what they just wrote; a service's and a proxied use's are", async () => {
  let statements = 0;
  const db = new Proxy(vault.db, {
    get(target, name, receiver) {
      const member = Reflect.get(target, name, receiver) as unknown;
      if (name !== 'execute' || typeof member !== 'function') return member;
      return (...args: unknown[]) => ((statements += 1), (member as (...args: unknown[]) => unknown).apply(target, args));
    },
  });
  const counted = { ...vault, db };
  const place = { projectId: w.market.id, environmentId: w.prod.id, role: 'viewer' };
  const account = identity(ada);
  await write(vault, ...rows('identities', account), ...rows('credentials', credential('ada-browser', ada, { kind: 'browser', identityId: account.id }), credential('ada-pat', ada, { kind: 'personal', scope: scopeOf(place) }),
    credential('ada-handle', ada, { kind: 'handle', scope: scopeOf(place), places: JSON.stringify([{ environmentId: w.prod.id, personal: false }]) })));
  /** What the same ask, twice within the memory, costs the second time, in statements; and what it was given then. */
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
  // A person's session, browser or CLI, and their personal token: each reveal, run or compare reads anew.
  for (const [label, purpose] of [['ada-browser', 'reveal'], ['ada', 'run'], ['ada-pat', 'compare'], ['ada', 'expose']] as const) {
    vault.tick(60_000);
    assert.deepEqual((await twice(ask(label, 'market/prod', ['DATABASE_URL'], { purpose })))[0], 'read again', `${label} ${purpose}`);
    assert.equal(await value(ask(label, 'market/prod', ['DATABASE_URL'], { purpose })), `postgres://${tokenOf(label).toString('hex').slice(0, 8)}`, 'the value just written');
  }
  // A peek of theirs too.
  vault.tick(60_000);
  const peeked = ask('ada', 'market/prod', null, { purpose: 'run' });
  await peek(counted, peeked);
  statements = 0;
  await peek(counted, peeked);
  assert.deepEqual([statements, recall(vault, peeked)], [1, undefined]);
  // A service's, a handle's and a person's session through the credential proxy (`use`) are answered from the memory: 0 statements.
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
    // The same token, place and keys: the rows the use kept are not the person's to read back.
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

/**
 * The vault's database out of reach until `back()`: its statements fail as
 * `failure` says, a refused connection unless told, after `during` has run,
 * and `tried` counts them. With `writes`, only its transactions do: a use's
 * read still answers, and its one write does not.
 */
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
      const value: unknown = Reflect.get(target, name, target);
      return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(target) : value;
    },
  });
  Object.assign(vault, { db: gone });
  return state;
}
const REFUSED = { code: 'ECONNREFUSED' };
/** The entries written for a proxied use, each one's `unlogged`. */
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

  // Within the memory nothing is asked of the database, there or not.
  const down = unreachable();
  vault.tick(1999);
  assert.deepEqual([await got(proxied), down.tried], [values, 0]);
  // Rows a reveal read answer no proxied use, fresh as they are: it was never logged, nor counted, as one.
  await assert.rejects(use(vault, { ...revealed, purpose: 'use' }), REFUSED);
  assert.equal(down.tried, 1);
  // Past it, the use is answered all the same, and the failure is remembered for the memory's length, whoever's use
  // met it: this one asks nothing.
  vault.tick(1);
  assert.deepEqual([await got(proxied), down.tried], [values, 1]);
  // Nothing else is answered: a reveal, though the same person's and of the same keys; a use handed back to someone
  // else; a proxied use that was never answered before.
  await assert.rejects(use(vault, { ...proxied, purpose: 'reveal' }), REFUSED);
  await assert.rejects(use(vault, revealed), REFUSED);
  await assert.rejects(use(vault, ask('cy', 'market/prod', ['FLAG'], { purpose: 'use' })), REFUSED);
  assert.equal(down.tried, 4);
  // The memory's length after the last failure, the database is asked again.
  vault.tick(2000);
  assert.deepEqual([await got(proxied), down.tried], [values, 5]);

  // Decided again as of now: a credential that expires in the outage stops.
  vault.tick(95_999);
  assert.deepEqual(await got(brief), { FLAG: 'on' });
  vault.tick(1);
  assert.equal(await got(brief), 'unauthenticated');
  // For as long as the deployment says, from when the rows were read, and no longer: then they are gone.
  assert.deepEqual(await got(proxied), values);
  vault.tick(199_999);
  assert.deepEqual(await got(proxied), values);
  vault.tick(1);
  await assert.rejects(use(vault, proxied), REFUSED);
  assert.equal(recall(vault, proxied), undefined);
  // Nothing is left but when the expired credential was refused.
  assert.deepEqual([vault.memory.reads.size, vault.memory.retired.size], [0, 1]);

  // The database back, Ada's next proxied use reads and is logged: its entry says her two that were due one and had
  // none, and since when. The one after says nothing of them, nor does Bo's, who had none.
  // Nor does a reveal on her credential: the count is of proxied uses.
  down.back();
  assert.deepEqual(await got({ ...revealed, purpose: 'use' }), { DATABASE_URL: 'postgres://staging' });
  assert.deepEqual(await got({ ...proxied, purpose: 'reveal' }), values);
  assert.equal((await logged()).at(-1)!.detail.unlogged, undefined);
  // One more counted while that entry is being written, by a use that found no database: the count stays, and the next
  // entry says them all, the two again.
  const { wake } = vault;
  const adas = (await rowsOf<{ id: string }>(vault.owner, sql`SELECT id FROM credentials WHERE label = 'ada'`))[0]!.id;
  // The credential that expired in the outage has its count too, which nothing will say.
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
  // Revoked through somewhere that still reaches the database, while this vault does not: it answers on.
  let down = unreachable();
  await vault.owner.execute(sql`DELETE FROM credentials WHERE label = 'ada'`);
  vault.tick(2000);
  assert.deepEqual(await got(proxied), { FLAG: 'on' });
  // The database back, and not known to be: no use has asked it since the failure. The first read that answers,
  // anyone's, ends the outage, and the revocation stands: through the next outage too.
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

  // The read answers and the write does not: a value written since was never logged as given, so the use fails as the
  // database did. And what it read stands: the older rows answer nothing after, the database gone or not.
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

  // A write due within the memory, where nothing is read, is answered from the rows it would have been written for,
  // and counted: a longer memory, a minute into it.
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

  // With no memory at all, a failure is still remembered for two seconds, and a read that answers still takes the
  // place of the rows kept for an outage.
  Object.assign(vault, { memory: memoryOf(0, 300) });
  assert.deepEqual(await got(other), { FLAG: 'on' });
  // Replacing an outage-only entry must still leave the second successful read available.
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

  // Pause each query after Postgres has answered, so both reads start before either replaces the outage entry.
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

  // Both completion orders, with reads that even share a timestamp.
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
  // A connection that takes its time to fail: the rows were kept when the use began, and are not when it fails.
  vault.tick(299_990);
  let down = unreachable({ during: () => vault.tick(10) });
  await assert.rejects(use(vault, proxied), REFUSED);
  down.back();
  // Rows gone while this use waited answer nothing.
  assert.deepEqual(await got(proxied), { FLAG: 'on' });
  vault.tick(2000);
  down = unreachable({ during: () => vault.memory.reads.clear() });
  await assert.rejects(use(vault, proxied), REFUSED);
  down.back();
  // Remembered as failed, within the memory: asked again, the rows now too old answer nothing, and the database is asked.
  assert.deepEqual(await got(proxied), { FLAG: 'on' });
  vault.tick(299_999);
  down = unreachable();
  assert.deepEqual([await got(proxied), down.tried], [{ FLAG: 'on' }, 1]);
  vault.tick(1);
  await assert.rejects(use(vault, proxied), REFUSED);
  assert.equal(down.tried, 2);
  down.back();

  // A use reads, the credential is revoked, another use reads and is refused, and the first is answered, from its
  // rows, as it would be were it alone. Its rows are not put back over the refusal: no outage is answered from them.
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

  // The refusal itself is not remembered: what is given right after it, in the same millisecond, is used at once, and
  // its rows are kept, for an outage too.
  const dees = ask('dee', 'market/prod', ['FLAG'], { purpose: 'use' });
  assert.equal(await got(dees), 'no_access');
  await write(vault, ...rows('grants', grant(dee, 'viewer', { project: w.market })));
  assert.deepEqual(await got(dees), { FLAG: 'on' });
  down = unreachable();
  assert.deepEqual(await got(dees), { FLAG: 'on' });
  down.back();
});

test('an outage answers for its own length, whatever the memory\'s, and nothing the bulk cap has refused since', async () => {
  // A memory longer than the outage's length: a write that comes due past it fails, fresh as the rows are.
  Object.assign(vault, { memory: memoryOf(600, 60) });
  const proxied = ask('ada', 'market/prod', ['FLAG'], { purpose: 'use' });
  assert.deepEqual(await got(proxied), { FLAG: 'on' });
  vault.tick(60_000);
  let down = unreachable({ writes: true });
  await assert.rejects(use(vault, proxied), REFUSED);
  down.back();

  // A use the cap refuses, on rows it was answered from before: they answer no outage after.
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
  // The default: the memory's two seconds, then the failure. And no refusal's date is kept.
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
  // A write due within a longer memory fails too.
  Object.assign(vault, { memory: memoryOf(120) });
  assert.deepEqual(await got(proxied), { FLAG: 'on' });
  vault.tick(60_000);
  down = unreachable({ writes: true });
  await assert.rejects(use(vault, proxied), REFUSED);
  down.back();

  // With none set, a use whose write gave up is not remembered either, as ever: the next one reads again.
  Object.assign(vault, { memory: memoryOf(2) });
  vault.tick(60_000);
  down = unreachable({ writes: true, failure: { code: '55P03' } });
  await assert.rejects(use(vault, proxied), Busy);
  down.back();
  assert.equal(vault.memory.reads.size, 0);

  // An outage length set. A statement Postgres refuses as written is a bug; one that gave up behind a lock, or ran
  // past its bound, is the database busy, which whoever holds a credential can make it. Neither is an outage: the use
  // fails, and the next one asks the database, where a revocation stands.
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

  // Nor is a key service out of reach, whatever its error says of the network: the database answered, and what it
  // said stands.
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
  // Whoever holds a credential can fill the pool, and a credential revoked meanwhile must not be answered from older
  // rows for it (D238). Hyperdrive's two ways of saying so, the second with no code, and Postgres's out of connections.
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
  // The same use, the database out of reach: answered from the rows it was last answered from. Local workerd's
  // words for a connection it could not make, as Hyperdrive's.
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
  // A key given before counts once, here asked for another purpose so that it is written again, with a third.
  assert.deepEqual(await got(ask('ci', 'market/prod', ['FLAG', 'LINK'], { purpose: 'run' })), { FLAG: 'on', LINK: 'billing-token' });
  const before = [await logged(), await exposed()];
  assert.equal(await got(ask('ci', 'market/vault', ['ROOT'])), 'bulk_limit');
  assert.deepEqual([await logged(), await exposed()], before);
  // Another principal has its own count; and once the first two have left the window, there is room.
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
  // Each statement or transaction asked of the database, a round trip each.
  let statements = 0;
  const db = new Proxy(vault.db, {
    get(target, name, receiver) {
      const member = Reflect.get(target, name, receiver) as unknown;
      if ((name !== 'execute' && name !== 'transaction') || typeof member !== 'function') return member;
      return (...args: unknown[]) => ((statements += 1), (member as (...args: unknown[]) => unknown).apply(target, args));
    },
  });
  const counted = { ...vault, db };
  const counting = async (asked: Ask) => {
    statements = 0;
    const result = await use(counted, asked);
    return ['refused' in result ? result.refused : given(result.values), statements];
  };
  const used = () => rowsOf<{ label: string; at: number }>(vault.owner, sql`SELECT label, (extract(epoch FROM last_used_at) * 1000)::float8 AS at FROM credentials WHERE last_used_at IS NOT NULL ORDER BY label`);
  const first = vault.now();
  // Its read, then its write: the exposure, the entry and the last use.
  assert.deepEqual(await counting(ask('ci', 'market/prod', ['FLAG'])), [{ FLAG: 'on' }, 2]);
  assert.deepEqual([await used(), (await logged()).length], [[{ label: 'ci', at: first }], 1]);
  // Past the cap, nothing is written: no entry, and no last use of the other credential of the same account.
  counted.cap = { count: 1, windowMs: 60_000 };
  assert.deepEqual(await counting(ask('ci-sensitive', 'market/prod', ['DATABASE_URL'])), ['bulk_limit', 2]);
  assert.deepEqual([await used(), (await logged()).length], [[{ label: 'ci', at: first }], 1]);
  // Logged within the minute, its last use due all the same: the read, then the last use alone.
  vault.tick(3000);
  vault.memory.touched.clear();
  await vault.owner.execute(sql`UPDATE credentials SET last_used_at = NULL`);
  assert.deepEqual(await counting(ask('ci', 'market/prod', ['FLAG'])), [{ FLAG: 'on' }, 2]);
  assert.deepEqual([await used(), (await logged()).length], [[{ label: 'ci', at: first + 3000 }], 1]);
  // Neither due: the read alone.
  vault.tick(3000);
  assert.deepEqual(await counting(ask('ci', 'market/prod', ['FLAG'])), [{ FLAG: 'on' }, 1]);
  // Once the cap has room, the other credential's use moves its last use on, which the refusal did not.
  counted.cap = { count: 1000, windowMs: 60_000 };
  assert.deepEqual(await counting(ask('ci-sensitive', 'market/prod', ['DATABASE_URL'])), [{ DATABASE_URL: 'postgres://prod' }, 2]);
  assert.deepEqual((await used()).map((row) => row.label), ['ci', 'ci-sensitive']);
});

/** Whatever was remembered is forgotten, and nothing the setup wrote is counted. */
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

  // Its binding's scope, not its own row's, which holds none: market, and nothing of billing, which ci holds too.
  assert.deepEqual(await got(ask('run', 'market/prod', ['DATABASE_URL'])), { DATABASE_URL: 'postgres://prod' });
  assert.equal(await got(ask('run', 'billing/prod', ['API_TOKEN'])), 'no_access');
  // A binding of another generation, of another service, and one that makes sessions, issue no token.
  for (const label of ['moved', 'others', 'sessions']) assert.equal(await got(ask(label, 'market/prod', ['DATABASE_URL'])), 'unauthenticated', label);
  // Unbound: what it issued goes with it, once the vault reads again.
  await amend(vault, 'bindings', sql`id = ${github.id}`, { revokedAt: new Date(vault.now()), revokedBy: cy });
  assert.deepEqual(await got(ask('run', 'market/prod', ['DATABASE_URL'])), { DATABASE_URL: 'postgres://prod' });
  vault.tick(2000);
  assert.equal(await got(ask('run', 'market/prod', ['DATABASE_URL'])), 'unauthenticated');
  // An instance whose services are key-bound sessions or nothing takes no service token at all.
  vault.workloads = { noReads: false, useOnly: true };
  assert.equal(await got(ask('ci', 'market/prod', ['DATABASE_URL'])), 'unauthenticated');
  vault.workloads = null;
  assert.deepEqual(await got(ask('ci', 'market/prod', ['DATABASE_URL'])), { DATABASE_URL: 'postgres://prod' });
});

/** api, a workload bound with a policy: it uses market, and is handed prod's DATABASE_URL alone. `pod` is a session of it. */
async function workload(policy: object = {}, more: Parameters<typeof session>[2] = {}) {
  const api = 'token:api';
  const bound = binding(api, { profile: 'kubernetes', scope: scopeOf({ projectId: w.market.id, environmentId: null, role: 'viewer' }, { projectId: w.market.id, environmentId: w.prod.id, role: 'viewer' }), policy: JSON.stringify({ reads: { [w.prod.id]: { keys: [w.database.id] } }, ...policy }) });
  const pod = session('pod', bound, more);
  await write(vault, ...rows('principals', principal(api)), ...rows('grants', grant(api, 'viewer', { project: w.market })), ...rows('policy', instance()), ...rows('bindings', bound), ...rows('credentials', pod));
  await settled();
  return { api, bound, pod };
}
const keyed = { proof: 'pod' };

/** A role that uses and reads nothing, at a protected place too: a Contributor's. */
const USES = () => role(false, 'contributor', ['secret.use'], ['secret.use']);

test("for their own app (`expose`), whoever only uses a place is handed its plain values alone: every other is use_only, unopened and unlogged; every other purpose refuses them the place, as before", async () => {
  const region = await value(vault, secret(w.guarded, 'REGION'), 'eu-west-3', { plain: true });
  await write(vault, ...rows('secrets', region));
  await vault.owner.execute(sql`DELETE FROM log_pending`);
  // Ada views market, and only uses its protected vault.
  assert.deepEqual(await got(ask('ada', 'market/vault', ['ROOT', 'REGION'], { purpose: 'expose' })), { ROOT: 'refused: use_only', REGION: 'eu-west-3' });
  const entries = await logged();
  assert.deepEqual(entries.map((entry) => [entry.detail.purpose, entry.detail.keys]), [['expose', [{ key: 'REGION', secret: region.id, version: 1 }]]]);
  assert.equal(entries[0]!.objects.includes(`secret:${w.root.id}`), false);
  assert.deepEqual(await exposed(), [{ principal: ada, secret_id: region.id }]);
  // A use uses both. A reveal, a run, a dry run's compare and a run's peek are refused the place, as before.
  assert.deepEqual(await got(ask('ada', 'market/vault', ['ROOT', 'REGION'], { purpose: 'use', upstream: { credential: 'root' } })), { ROOT: 'root-key', REGION: 'eu-west-3' });
  for (const purpose of ['reveal', 'run', 'compare'] as const) assert.equal(await got(ask('ada', 'market/vault', ['REGION'], { purpose })), 'no_access', purpose);
  assert.deepEqual(await peek(vault, ask('ada', 'market/vault', ['REGION'], { purpose: 'run' })), { refused: 'no_access' });
  // Who holds nothing there is refused it, for their app too.
  assert.equal(await got(ask('dee', 'market/vault', ['REGION'], { purpose: 'expose' })), 'no_access');
});

test("for their own app, a key is read where it lives: a parent's plain value goes to whoever uses the parent, its secrets only to who reads there; a reference counts where it is, not where its source is", async () => {
  const eve = user('eve');
  const region = await value(vault, secret(w.prod, 'REGION'), 'eu-west-3', { plain: true });
  const toProd = secret(w.staging, 'TO_PROD', { sourceId: w.database.id });
  // Eve reads staging and billing's prod, and only uses market's prod, which staging inherits from.
  await write(vault, ...rows('roles', USES()), ...rows('principals', principal(eve)), ...rows('grants', grant(eve, 'viewer', { environment: w.staging }), grant(eve, 'contributor', { environment: w.prod }), grant(eve, 'viewer', { environment: w.billed })), ...rows('secrets', region, toProd), ...rows('credentials', credential('eve', eve)));
  const expose = { purpose: 'expose' } as const;
  assert.deepEqual(await got(ask('eve', 'market/staging', ['DATABASE_URL', 'REGION', 'STRIPE_KEY', 'LINK', 'TO_PROD'], expose)), { DATABASE_URL: 'postgres://staging', REGION: 'eu-west-3', STRIPE_KEY: 'refused: use_only', LINK: 'refused: use_only', TO_PROD: 'postgres://prod' });
  // Bo holds nothing in prod: its keys are not his, plain or not.
  assert.deepEqual(await got(ask('bo', 'market/staging', ['REGION', 'LINK'], expose)), { REGION: 'refused: parent_unreadable', LINK: 'refused: parent_unreadable' });
  // In prod itself, a reference to billing's value, which she reads, is use_only all the same.
  assert.deepEqual(await got(ask('eve', 'market/prod', ['LINK', 'REGION', 'DATABASE_URL'], expose)), { LINK: 'refused: use_only', REGION: 'eu-west-3', DATABASE_URL: 'refused: use_only' });
});

test("a workload whose role only uses a place is handed its plain values for its app, and nothing else, a secret its binding lists included", async () => {
  const runner = 'token:runner';
  const bound = binding(runner, { profile: 'kubernetes', scope: scopeOf({ projectId: w.market.id, environmentId: null, role: 'contributor' }, { projectId: w.market.id, environmentId: w.prod.id, role: 'contributor' }), policy: JSON.stringify({ reads: { [w.prod.id]: { keys: [w.database.id] } } }) });
  await write(vault, ...rows('roles', USES()), ...rows('principals', principal(runner)), ...rows('grants', grant(runner, 'contributor', { project: w.market })), ...rows('policy', instance()), ...rows('bindings', bound), ...rows('credentials', session('runner', bound)));
  await settled();
  assert.deepEqual(await got(ask('runner', 'market/prod', ['DATABASE_URL', 'STRIPE_KEY', 'FLAG'], { proof: 'runner', purpose: 'expose' })), { DATABASE_URL: 'refused: use_only', STRIPE_KEY: 'refused: use_only', FLAG: 'on' });
  // Its reveal is refused the place, as before.
  assert.equal(await got(ask('runner', 'market/prod', ['FLAG'], { proof: 'runner' })), 'no_access');
});

test('a workload\'s session is its key\'s: it uses what its service does, and is handed what its binding lists', async () => {
  const { api, bound, pod } = await workload();
  // The token alone, or with another key, is nobody's.
  for (const proof of [null, 'another']) assert.equal(await got(ask('pod', 'market/prod', ['DATABASE_URL'], { proof })), 'unauthenticated');
  await untouched();
  const result = await use(vault, ask('pod', 'market/prod', ['DATABASE_URL', 'STRIPE_KEY', 'FLAG'], keyed));
  assert.ok('values' in result);
  // Listed, handed; not listed, used only; plain, no secret.
  assert.deepEqual(given(result.values), { DATABASE_URL: 'postgres://prod', STRIPE_KEY: 'refused: use_only', FLAG: 'on' });
  // What only the app can hold the request to comes back with it.
  assert.deepEqual([result.principal, result.credential, result.workload], [api, pod.id, { binding: bound.id, profile: 'kubernetes', policy: JSON.parse(bound.policy!), constraints: null }]);
  assert.deepEqual(await got(ask('pod', 'market/prod', ['STRIPE_KEY'], { ...keyed, purpose: 'use', upstream: { credential: 'stripe' } })), { STRIPE_KEY: 'sk_live' });
  assert.equal((await logged()).at(-1)!.detail.credential, 'stripe');
  // Listed where the value is held, never where a request names it: staging inherits prod's, and its own is not listed.
  assert.deepEqual(await got(ask('pod', 'market/staging', ['DATABASE_URL', 'STRIPE_KEY'], keyed)), { DATABASE_URL: 'refused: use_only', STRIPE_KEY: 'refused: use_only' });
  // A deployment that takes no workloads takes none; and a session's hard end is its own, whatever its expiry says.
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
  // Listing the source where billing holds it, a session of the same service, which reads billing's prod, is handed it through the reference.
  await write(vault, ...rows('grants', grant(bound.principal, 'viewer', { environment: w.billed })));
  const scope = JSON.stringify([...JSON.parse(bound.scope!), { projectId: w.billing.id, environmentId: w.billed.id, role: 'viewer' }]);
  const listing = binding(bound.principal, { profile: 'kubernetes', scope, policy: JSON.stringify({ reads: { [w.prod.id]: { keys: '*' }, [w.billed.id]: { keys: [w.token.id] } } }) });
  await write(vault, ...rows('bindings', listing), ...rows('credentials', session('pod-2', listing)));
  assert.deepEqual(await got(ask('pod-2', 'market/prod', ['LINK'], { proof: 'pod-2' })), { LINK: 'billing-token' });
});

test('a session that stands and is stopped is told why, writes nothing, and serves again once that is lifted', async () => {
  const { api, bound, pod } = await workload({ approve: true, sources: ['10.0.0.0/8'] });
  const inside = { ...keyed, ip: '10.1.2.3' };
  const asks = (more: Partial<Ask> = inside) => got(ask('pod', 'market/prod', ['FLAG'], more));
  /** Each freeze is a field of the row it stops: set, the session is frozen; lifted, it serves. */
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
  // Outside the binding's sources, or from nowhere the app can tell.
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
  // An instance whose policy row is gone cannot say it is not frozen.
  await vault.owner.execute(sql`DELETE FROM policy`);
  vault.tick(2000);
  assert.equal(await asks(), 'frozen');
});

test('a narrowed session uses values within its limits, is handed none, and stands while every session above it does', async () => {
  const { bound, pod } = await workload();
  const narrowed = (label: string, above: string[], constraints: object | null = null) => session(label, bound, { ancestors: JSON.stringify(above), constraints: constraints && JSON.stringify(constraints) });
  // `narrow` stores a child's limits within its parent's: `tool`, made from `agent`, holds the same.
  const limits = { places: ['market/prod'], credentials: ['stripe'] };
  const agent = narrowed('agent', [pod.id], limits);
  const stray = credential('stray', ci, { kind: 'workload', jkt: 'stray', notAfter: new Date(Date.UTC(2027, 0, 1)) });
  await write(vault, ...rows('credentials', agent, narrowed('tool', [pod.id, agent.id], limits), narrowed('free', [pod.id]), session('limited', bound, { constraints: JSON.stringify(limits) }), stray, narrowed('adopted', [stray.id]), narrowed('deep', [pod.id, pod.id, pod.id, pod.id, pod.id])));
  await settled();
  const uses = (label: string, place: string, credential: string | null, purpose = 'use') => got(ask(label, place, ['STRIPE_KEY'], { proof: label, purpose, upstream: credential === null ? null : { credential } }));

  assert.deepEqual(await uses('agent', 'market/prod', 'stripe'), { STRIPE_KEY: 'sk_live' });
  // Handed nothing, a plain value included; and nothing past the places and credentials it was narrowed to.
  assert.equal(await got(ask('agent', 'market/prod', ['FLAG'], { proof: 'agent', upstream: { credential: 'stripe' } })), 'narrowed');
  for (const [place, credential] of [['market/staging', 'stripe'], ['market/prod', 'openai'], ['market/prod', null]] as const) assert.equal(await uses('agent', place, credential), 'narrowed', `${place} ${credential}`);
  // One narrowed with no limit uses what its service does; and limits bind whatever the row says of sessions above it.
  assert.deepEqual(await uses('free', 'market/staging', null), { STRIPE_KEY: 'sk_live' });
  assert.equal(await uses('limited', 'market/prod', 'openai'), 'narrowed');
  // Above it, only its own service's sessions, four at most.
  for (const label of ['adopted', 'deep']) assert.equal(await uses(label, 'market/prod', null), 'unauthenticated', label);
  // A session above it frozen stops it; one ended ends it.
  await amend(vault, 'credentials', sql`id = ${agent.id}`, { frozenAt: new Date(vault.now()) });
  vault.tick(2000);
  assert.equal(await uses('tool', 'market/prod', 'stripe'), 'frozen');
  await amend(vault, 'credentials', sql`id = ${pod.id}`, { revokedAt: new Date(vault.now()), revokedBy: cy });
  vault.tick(2000);
  for (const label of ['agent', 'tool']) assert.equal(await uses(label, 'market/prod', 'stripe'), 'unauthenticated', label);
  // Sessions above it written around the vault are no row's: nobody, and no error.
  for (const junk of ['not json', '{}', '["not-an-id"]']) {
    await vault.owner.execute(sql`UPDATE credentials SET ancestors = ${junk} WHERE label = 'free'`);
    vault.tick(2000);
    assert.equal(await uses('free', 'market/prod', null), 'unauthenticated', junk);
  }
});

test('a handle reaches what its scope does; an upstream credential frozen in an environment is used by nobody there', async () => {
  await write(vault, ...rows('credentials', credential('handle', ada, { kind: 'handle', scope: scopeOf({ projectId: w.market.id, environmentId: w.prod.id, role: 'viewer' }) })));
  await settled();
  // `coffre run` reads its plan through the handle: what its person reads where it was made, and nothing elsewhere.
  assert.deepEqual(await got(ask('handle', 'market/prod', ['DATABASE_URL'], { purpose: 'expose' })), { DATABASE_URL: 'postgres://prod' });
  assert.equal(await got(ask('handle', 'market/staging', ['DATABASE_URL'], { purpose: 'expose' })), 'no_access');
  assert.deepEqual(await got(ask('handle', 'market/prod', ['DATABASE_URL'], { purpose: 'use', upstream: { credential: 'stripe' } })), { DATABASE_URL: 'postgres://prod' });

  await amend(vault, 'environments', sql`id = ${w.prod.id}`, { frozenCredentials: ['stripe'] });
  await settled();
  for (const label of ['handle', 'ada', 'cy']) assert.equal(await got(ask(label, 'market/prod', ['DATABASE_URL'], { purpose: 'use', upstream: { credential: 'stripe' } })), 'frozen', label);
  // Another credential there, and the same one elsewhere, are not.
  assert.deepEqual(await got(ask('ada', 'market/prod', ['DATABASE_URL'], { purpose: 'use', upstream: { credential: 'openai' } })), { DATABASE_URL: 'postgres://prod' });
  assert.deepEqual(await got(ask('ada', 'market/staging', ['DATABASE_URL'], { purpose: 'use', upstream: { credential: 'stripe' } })), { DATABASE_URL: 'postgres://staging' });
  // Nobody is told a credential is frozen in a place they hold nothing in.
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
  // A refused use writes nothing: no last use moved on, on the handle or its maker.
  const moved = await rowsOf<{ label: string }>(vault.owner, sql`SELECT label FROM credentials WHERE last_used_at IS NOT NULL ORDER BY label`);
  assert.deepEqual(moved.map((row) => row.label), ['on-browser', 'on-cli', 'on-none', 'on-personal']);

  // It says it ends when its personal token does, and is refused from then.
  const answered = await use(vault, ask('on-personal', 'market/prod', ['DATABASE_URL'], { purpose: 'use', upstream: { credential: 'stripe' } }));
  assert.ok(!('refused' in answered));
  assert.equal(answered.expiresAt, makers.personal.expiresAt.toISOString());
  vault.tick(60_000);
  assert.equal(await uses('on-personal'), 'unauthenticated');
  assert.deepEqual(await uses('on-cli'), { DATABASE_URL: 'postgres://prod' });
  // The session revoked, or its account unlinked, ends the handle made on it.
  await amend(vault, 'credentials', sql`id = ${makers.cli.id}`, { revokedAt: new Date(vault.now()), revokedBy: ada });
  await amend(vault, 'identities', sql`id = ${account.id}`, { revokedAt: new Date(vault.now()), revokedBy: ada });
  vault.tick(2000);
  for (const label of ['on-cli', 'on-browser']) assert.equal(await uses(label), 'unauthenticated', label);
});

test("a peek says what `coffre run` generates by: each key's version id, its recipe, whether it is the caller's own, and whether the read found their personal config", async () => {
  // Made by a recipe, as `coffre run` writes one (the helper writes a typed value); and staging's reference to a value a
  // recipe made in billing, whose recipe is its source's, no value of its own that a write could replace.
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
  // Ada's personal config of staging: her own two keys, then what staging and prod pass down; LINK's own row has no recipe.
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
  // Staging itself, and `@me` of an environment its caller has no config of, is no personal config, and holds nothing of anyone's own.
  for (const asked of [ask('ada', 'market/staging', null, { purpose: 'use' }), ask('ada', 'market/prod', null, { purpose: 'use', mine: true })]) {
    const { personal, items: said } = await items(asked);
    assert.deepEqual([personal, Object.values(said).some((item) => typeof item === 'object' && item.own)], [false, false]);
  }
  // A key refused is its name and why, and nothing else: a parent Bo does not read tells him neither its version nor its recipe.
  const bos = await peek(vault, ask('bo', 'market/staging', ['DATABASE_URL', 'LINK'], { purpose: 'use' }));
  assert.ok(!('refused' in bos));
  assert.deepEqual(bos.items.find((item) => item.key === 'LINK'), { key: 'LINK', refused: 'parent_unreadable' });
});

test('a fresh ask reads its rows now, never from the memory, and is remembered all the same: a peek and a use alike', async () => {
  let statements = 0;
  const db = new Proxy(vault.db, {
    get(target, name, receiver) {
      const member = Reflect.get(target, name, receiver) as unknown;
      if (name !== 'execute' || typeof member !== 'function') return member;
      return (...args: unknown[]) => ((statements += 1), (member as (...args: unknown[]) => unknown).apply(target, args));
    },
  });
  const counted = { ...vault, db };
  // A service's: a person's are never remembered.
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
    // A change the memory has not seen: a new version of the key.
    await rewrite(vault, w.database, `postgres://${how.name}`);
    statements = 0;
    assert.equal(await version(asked, how), before, 'from the memory');
    const read = statements;
    assert.equal(await version(fresh, how), before + 1, 'read now');
    assert.ok(statements > read, 'a statement of its own');
    // Remembered: the next ask, fresh or not, is the new version.
    assert.equal(await version(asked, how), before + 1);
  }
});

test('a peek is what a use would give, key by key, and writes nothing: no entry, no exposure, no last use; one read, none within the memory', async () => {
  let statements = 0;
  const db = new Proxy(vault.db, {
    get(target, name, receiver) {
      const member = Reflect.get(target, name, receiver) as unknown;
      if (name !== 'execute' || typeof member !== 'function') return member;
      return (...args: unknown[]) => ((statements += 1), (member as (...args: unknown[]) => unknown).apply(target, args));
    },
  });
  const counted = { ...vault, db };
  const run = { purpose: 'run' };
  // A whole environment, a fork, a personal config, the sensitive one on an Owner's token, a place Bo holds nothing in, and keys named.
  const asks = [ask('ada', 'market/prod', null, run), ask('ada', 'market/staging', null, run), ask('ada', 'market/staging', null, { ...run, mine: true }), ask('ci-sensitive', 'market/prod', null, run), ask('bo', 'market/prod', null, run), ask('ada', 'market/prod', ['DATABASE_URL', 'STRIPE_KEY', 'LINK', 'NOPE'])];
  const peeked: Awaited<ReturnType<typeof peek>>[] = [];
  for (const asked of asks) {
    statements = 0;
    const first = await peek(counted, asked);
    const cold = statements;
    const again = await peek(counted, asked);
    // Remembered as a use's rows are, and forgotten on a refusal: a reveal within the memory reads nothing again. A
    // service's: a person's own are never remembered.
    const kept = !('refused' in first) && asked === asks[3];
    assert.deepEqual([cold, statements - cold, again, recall(vault, asked) !== undefined], [1, kept ? 0 : 1, first, kept], JSON.stringify(asked.keys));
    peeked.push(first);
  }
  await untouched();
  assert.deepEqual(await rowsOf(vault.owner, sql`SELECT label FROM credentials WHERE last_used_at IS NOT NULL`), []);

  // What a use of the same gives, the same key by key: the secret that holds the value, its version, or the same refusal.
  for (const [i, asked] of asks.entries()) {
    const used = await use(vault, asked);
    const seen = 'refused' in used ? used : { principal: used.principal, credential: used.credential, items: used.values.map((item) => ('refused' in item ? item : { key: item.key, secret: item.secret, version: item.version, nature: item.nature })) };
    // What only a peek says, for `coffre run`'s generating (the test below), set aside.
    const said = peeked[i]!;
    const shown = 'refused' in said ? said : { principal: said.principal, credential: said.credential, items: said.items.map((item) => ('refused' in item ? item : { key: item.key, secret: item.secret, version: item.version, nature: item.nature })) };
    assert.deepEqual(shown, seen, JSON.stringify(asked.keys));
  }
  assert.equal((peeked[3] as { items: { key: string }[] }).items.some((item) => item.key === 'STRIPE_KEY' && !('refused' in item)), true);
  // Refused as of now from what it remembers, it forgets it, as a use does: a credential that expires within the memory.
  await write(vault, ...rows('credentials', credential('brief', ci, { scope: JSON.stringify([{ projectId: w.market.id, environmentId: null, role: 'viewer' }]), expiresAt: new Date(vault.now() + 1000) })));
  const brief = ask('brief', 'market/prod', null, run);
  assert.ok('items' in (await peek(vault, brief)) && recall(vault, brief) !== undefined);
  vault.tick(1000);
  assert.deepEqual([await peek(vault, brief), recall(vault, brief)], [{ refused: 'unauthenticated' }, undefined]);
});

test("a use says when its credential stops standing for age: the earliest of its row's end, a session's hard end and the sessions above it's, from memory and through an outage too", async () => {
  const start = vault.now();
  const later = (ms: number) => new Date(start + ms);
  // A handle's end is its row's; a session's hard end comes before its expiry; a narrowed session's ends with the one above it.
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
  // The same from the vault's memory, and from the rows an outage is answered from.
  assert.deepEqual(await all(), read);
  const down = unreachable();
  vault.tick(2000);
  assert.deepEqual(await all(), read);
  assert.ok(down.tried > 0);
  down.back();
  // What it says is when the vault refuses: a millisecond before, the use answers; at it, it is refused.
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
  const route = { name: 'payments', definition: '{}', digest: first, savedAt: new Date(vault.now()), savedBy: cy };
  const proxy = ask('ada', 'market/prod', ['FLAG'], { purpose: 'use', upstream: { credential: route.name } });
  assert.deepEqual(await got(proxy), { FLAG: 'on' });
  assert.equal(await got({ ...proxy, route: first }), 'route_changed');
  await write(vault, ...rows('proxyRoutes', route));
  const result = await use(vault, { ...proxy, route: first });
  assert.ok('route' in result && result.route === first);
  assert.equal(await got({ ...proxy, upstream: { credential: 'other' }, route: first }), 'route_changed');
  await amend(vault, 'proxyRoutes', sql`true`, { definition: '[]', digest: next });
  assert.deepEqual(await got({ ...proxy, route: next }), { FLAG: 'on' });
  vault.tick(3000);
  unreachable();
  assert.deepEqual(await got({ ...proxy, route: next }), { FLAG: 'on' });
  await assert.rejects(use(vault, { ...proxy, route: first }), REFUSED);
});

test('plan digests cover every verified route and a bad MAC prevents opening any value', async () => {
  const definition = '{}';
  const route = { name: 'payments', definition, digest: tokenOf(definition).toString('hex'), savedAt: new Date(vault.now()), savedBy: cy };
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
  assert.deepEqual(await got({ ...proxy, route: undefined }), { FLAG: 'on' });
});
