import assert from 'node:assert/strict';
import { after, beforeEach, test } from 'node:test';
import { setTimeout as wait } from 'node:timers/promises';

import { enrollmentContended } from '@coffre/core/identity';
import { PERMISSIONS } from '@coffre/core/access';
import type { Asked } from '@coffre/core/vault';
import { rowsOf } from '@coffre/db/dialect';
import { credentials, enrollmentCodes, grants } from '@coffre/db/schema';
import { sql } from 'drizzle-orm';
import { PgDialect } from 'drizzle-orm/pg-core';

import { change, prepare, readParts, written, WRITE_MS } from '../src/change.ts';
import { openLocalVault } from '../src/local.ts';
import { OPERATIONS } from '../src/ops/index.ts';
import { Signer } from '../src/signer.ts';
import { memoryOf } from '../src/use.ts';
import { backupOf, emptyDatabase, memoryStore, openTestVault } from './database.ts';
import { amend, binding, credential, environment, grant, identity, instance, principal, project, role, rows, secret, session, tokenOf, user, value, write } from './world.ts';

const world = await openTestVault({ now: Date.now });
const vault = openLocalVault(world.db, world, world);
after(() => world.close());
const app = 'token:app';
const deploy = 'token:deploy';
const owner = user('owner');
const dev = user('dev');
const market = project('market');
const prod = environment(market, 'prod');
const scope = JSON.stringify([{ projectId: market.id, environmentId: prod.id, role: 'viewer', sensitive: true }]);
const bindingRow = binding(app, { profile: 'enrollment', issuer: 'urn:coffre:enrollment', policy: JSON.stringify({ replicas: 1, overlapMinutes: 1, mintedBy: deploy, sources: ['192.0.2.0/24'] }), scope });
const trace = { ip: '192.0.2.7', request: null };
const key = 'x'.repeat(43);
const hash = (label: string) => tokenOf(label).toString('hex');
const shown = (label: string, proof: string | null = null) => ({ token: hash(label), proof, ...trace });
const mint = (label: string, by = 'owner', proof: string | null = null): Asked<'enrollment.mint'> =>
  ({ ...shown(by, proof), op: 'enrollment.mint', member: app, binding: bindingRow.id, codeHash: hash(label), codeHint: 'coffre_enr_…abcd' });
const promote = (id: string, by = 'owner', proof: string | null = null): Asked<'enrollment.promote'> =>
  ({ ...shown(by, proof), op: 'enrollment.promote', member: app, binding: bindingRow.id, enrollment: id });
const signin = (code: string, label: string): Asked<'workload.signin'> =>
  ({ ...trace, op: 'workload.signin', service: app, key, publicUrl: 'https://coffre.example', credential: hash(label), proof: { kind: 'enrollment', codeHash: hash(code) } });
const renew = (label: string): Asked<'workload.renew'> => ({ ...shown(label, key), op: 'workload.renew' });
const trip = (enrollment: string): Asked<'enrollment.tripwire'> => ({ ...trace, op: 'enrollment.tripwire', enrollment });
function answer<T>(result: { answer: T } | { refused: string }) {
  assert.ok('answer' in result, JSON.stringify(result));
  return result.answer;
}
beforeEach(async () => {
  await emptyDatabase(world.owner);
  world.refused.clear();
  world.woken.length = 0;
  const expiresAt = new Date(Date.now() + 86_400_000);
  const ci = binding(deploy, { policy: '{}', scope });
  const ciRoot = session('ci-root', ci, { expiresAt, notAfter: expiresAt });
  await write(world, ...rows('policy', instance()), ...rows('projects', market), ...rows('environments', prod),
    ...rows('principals', principal(app), principal(deploy), principal('token:other'), principal(owner, { role: 'owner' }), principal(dev), principal(user('outsider'))),
    ...rows('roles', role(true, 'owner', [...PERMISSIONS]), role(true, 'member', []), role(false, 'viewer', ['secret.read', 'secret.use']), role(false, 'developer', ['secret.read', 'secret.use', 'secret.write'])),
    ...rows('grants', grant(app, 'viewer', { environment: prod }), grant(dev, 'developer', { project: market }), grant(deploy, 'viewer', { environment: prod })),
    ...rows('bindings', bindingRow, ci), ...rows('credentials', credential('owner', owner, { expiresAt }), credential('dev', dev, { expiresAt }), credential('outsider', user('outsider'), { expiresAt }),
      credential('wrong-service', 'token:other', { kind: 'service', scope, expiresAt }), ciRoot, session('child', ci, { expiresAt, notAfter: expiresAt, ancestors: JSON.stringify([ciRoot.id]) }), credential('ci', deploy, { kind: 'service', scope, expiresAt })));
});

test('mint fixes the scope at the minter’s holdings and reserves sensitive reads for a human project Owner', async () => {
  for (const [label, by, proof, sensitive] of [['one', 'owner', null, true], ['two', 'dev', null, false], ['three', 'ci', null, false], ['four', 'ci-root', 'ci-root', false]] as const) {
    const code = answer(await vault.change(mint(label, by, proof)));
    assert.deepEqual(code.scope.map(grant => grant.sensitive), [sensitive]);
    const root = answer(await vault.change(signin(label, label + '-root')));
    assert.equal(root.enrollmentId, code.id);
    const called = await vault.caller(shown(label + '-root', key));
    assert.ok('holds' in called);
    assert.deepEqual(called.holds.credentialScope, code.scope);
    assert.deepEqual(answer(await vault.change(promote(code.id, by, proof))).promoted, code.id);
  }
  const downstream = binding('token:other', { profile: 'enrollment', issuer: 'urn:coffre:enrollment', policy: JSON.stringify({ replicas: 1, mintedBy: app }), scope });
  await write(world, ...rows('bindings', downstream));
  const other = { member: downstream.principal, binding: downstream.id };
  const existing = answer(await vault.change({ ...mint('downstream'), ...other }));
  assert.deepEqual(await vault.change({ ...mint('forbidden', 'four-root', key), ...other }), { refused: 'no_access' });
  assert.deepEqual(await vault.change({ ...promote(existing.id, 'four-root', key), ...other }), { refused: 'no_access' });
  const code = answer(await vault.change(mint('five')));
  for (const [by, proof] of [['wrong-service', null], ['outsider', null], ['four-root', key], ['child', 'child']] as const) {
    for (const ask of [mint('forbidden', by, proof), promote(code.id, by, proof)]) assert.ok('refused' in await vault.change(ask));
  }
});

test('capacity admits two concurrent roots per replica, ignores children, and releases a slot only after expiry', async () => {
  const code = answer(await vault.change(mint('code')));
  const exchanges = await Promise.all(['a', 'b', 'c'].map(label => vault.change(signin('code', label))));
  assert.equal(exchanges.filter(r => 'answer' in r).length, 2);
  assert.deepEqual(exchanges.filter(r => 'refused' in r), [{ refused: 'full' }]);
  assert.deepEqual(answer(await vault.change(trip(code.id))), { contended: false, frozen: false });
  const first = exchanges.findIndex(r => 'answer' in r);
  const label = ['a', 'b', 'c'][first]!;
  const fast = openLocalVault(world.db, world, { wake: world.wake, now: () => Date.now() + 600_000 });
  const slow = openLocalVault(world.db, world, { wake: world.wake, now: () => Date.now() - 600_000 });
  assert.deepEqual(await fast.change(signin('code', 'skewed')), { refused: 'full' });
  await amend(world, 'credentials', sql`enrollment_id = ${code.id}`, { expiresAt: new Date(Date.now() + 4_000) });
  assert.deepEqual(await slow.change(renew(label)), { refused: 'expired' });
  assert.deepEqual(await vault.change(renew(label)), { refused: 'expired' });
  await amend(world, 'credentials', sql`enrollment_id = ${code.id}`, { expiresAt: new Date(Date.now() - 1) });
  const fresh = answer(await vault.change(signin('code', 'new')));
  assert.equal(fresh.enrollmentId, code.id);
  assert.deepEqual(await vault.change(renew(label)), { refused: 'expired' });
  await write(world, ...rows('credentials', ...[1, 2, 3].map(n => session('app-child-' + n, bindingRow, { enrollmentId: code.id, ancestors: JSON.stringify([fresh.credential]) }))));
  answer(await vault.change(signin('code', 'second')));
  assert.deepEqual(answer(await vault.change(trip(code.id))), { contended: false, frozen: false });
});

test('mint reserves the last outstanding code under the head and promotion frees the other slots', async () => {
  const oldest = answer(await vault.change(mint('code-0')));
  await amend(world, 'enrollmentCodes', sql`id = ${oldest.id}`, { expiresAt: new Date(Date.now() - 1) });
  for (let i = 1; i < 31; i++) answer(await vault.change(mint('code-' + i)));
  const last = await Promise.all(['canary', 'stable'].map(label => vault.change(mint(label))));
  assert.deepEqual(last.filter(result => 'refused' in result), [{ refused: 'too_many_codes' }]);
  const chosen = last.find(result => 'answer' in result)!.answer;
  const promoted = answer(await vault.change(promote(chosen.id)));
  assert.equal(promoted.superseded.length, 31);
  assert.ok(promoted.superseded.includes(oldest.id));
  answer(await vault.change(mint('next')));
});

test('promotion tombstones every other code and stops new exchanges and renewals; expiry caps renewal', async () => {
  const first = answer(await vault.change(mint('first')));
  const root = answer(await vault.change(signin('first', 'root')));
  assert.equal(root.notAfter, first.expiresAt);
  const created = await world.owner.select({ at: credentials.createdAt }).from(credentials).where(sql`id = ${root.credential}`);
  assert.equal(Date.parse(root.expiresAt), created[0]!.at.getTime() + 90_000);
  await amend(world, 'credentials', sql`id = ${root.credential}`, { expiresAt: new Date(Date.now() + 40_000) });
  const renewed = answer(await vault.change(renew('root')));
  assert.equal(renewed.enrollmentId, first.id);
  assert.ok(Date.parse(renewed.expiresAt) >= Date.parse(root.expiresAt));
  const end = new Date(world.now() + 75_000).toISOString();
  const second = answer(await vault.change({ ...mint('second'), expiresAt: end }));
  assert.deepEqual(answer(await vault.change(promote(second.id))).superseded, [first.id]);
  assert.deepEqual(await vault.change(signin('first', 'another')), { refused: 'superseded' });
  assert.deepEqual(await vault.change(renew('root')), { refused: 'superseded' });
  assert.deepEqual(await vault.change(promote(first.id)), { refused: 'superseded' });
  assert.equal(answer(await vault.change(signin('second', 'next'))).expiresAt, end);
  await amend(world, 'enrollmentCodes', sql`id = ${second.id}`, { expiresAt: new Date(Date.now() - 1) });
  assert.deepEqual(await vault.change(signin('second', 'late')), { refused: 'expired' });
});

test('code MACs are checked on exchange, promotion and renewal, and sources on exchange', async () => {
  const code = answer(await vault.change(mint('code')));
  assert.deepEqual(await vault.change({ ...signin('code', 'outside'), ip: '203.0.113.1' }), { refused: 'no_match' });
  answer(await vault.change(signin('code', 'inside')));
  await world.owner.execute(sql`UPDATE ${enrollmentCodes} SET scope = '[]' WHERE id = ${code.id}`);
  for (const ask of [signin('code', 'next'), renew('inside'), promote(code.id)]) assert.deepEqual(await vault.change(ask), { refused: 'tampered' });
});

test('a stale contention check cannot freeze again after the Owner lifts, even while the log is pending', async () => {
  const code = answer(await vault.change(mint('code')));
  answer(await vault.change(signin('code', 'a')));
  answer(await vault.change(signin('code', 'b')));
  await amend(world, 'credentials', sql`enrollment_id = ${code.id}`, { createdAt: new Date(Date.now() - 61_000) });
  const stale = OPERATIONS['enrollment.tripwire'](trip(code.id), world);
  const prepared = await prepare(world, stale);
  assert.ok(!('refused' in prepared));
  assert.deepEqual(answer(await vault.change(trip(code.id))), { contended: true, frozen: true });
  assert.deepEqual(await vault.change(signin('code', 'c')), { refused: 'frozen' });
  answer(await vault.change({ ...shown('owner'), op: 'workload.unfreeze', target: 'binding:' + bindingRow.id }));
  assert.equal(await written(world, prepared), 'moved');
  assert.deepEqual(answer(await change(world, stale)), { contended: false, frozen: false });
  assert.deepEqual(answer(await vault.change(trip(code.id))), { contended: false, frozen: false });
});

test('redeploy overlap and children do not freeze; five admitted roots in an hour do, including ended roots', async () => {
  const code = answer(await vault.change(mint('code')));
  const first = answer(await vault.change(signin('code', 'first')));
  await write(world, ...rows('credentials', ...[1, 2, 3, 4].map(n => session('child-' + n, bindingRow, { enrollmentId: code.id, ancestors: JSON.stringify([first.credential]) }))));
  let current = first.credential;
  for (let n = 2; n <= 5; n++) {
    const next = answer(await vault.change(signin('code', 'replica-' + n)));
    await amend(world, 'credentials', sql`${credentials.id} = ${current}`, { revokedAt: new Date(world.now()), revokedBy: app });
    current = next.credential;
    assert.deepEqual(answer(await vault.change(trip(code.id))), { contended: n === 5, frozen: n === 5 });
  }
});

test('alert-only churn keeps the binding usable and writes no freeze, even beyond the largest root window', async () => {
  await amend(world, 'bindings', sql`id = ${bindingRow.id}`, { policy: JSON.stringify({ replicas: 64, onContention: 'alert' }) });
  const code = answer(await vault.change(mint('code')));
  const now = Date.now();
  const recent = Array.from({ length: 400 }, (_, i) => {
    const start = now - (400 - i) * 100;
    return session('ended-' + i, bindingRow, { enrollmentId: code.id, createdAt: new Date(start), revokedAt: new Date(start + 50), expiresAt: new Date(start + 90_000) });
  });
  await write(world, ...rows('credentials', ...recent));
  const op = OPERATIONS['enrollment.tripwire'](trip(code.id), world);
  const snapshot = await readParts(world, op.read, op.beside);
  assert.equal(snapshot.seen.roots?.length, 385);
  assert.deepEqual(answer(await vault.change(trip(code.id))), { contended: true, frozen: false });
  answer(await vault.change(signin('code', 'new')));
  assert.deepEqual(await rowsOf(world.owner, sql`SELECT id FROM log_pending WHERE body::jsonb->>'action' = 'workload.freeze'`), []);
  const target = 'binding:' + bindingRow.id;
  answer(await vault.change({ ...shown('owner'), op: 'workload.freeze', target, reason: 'exercise' }));
  answer(await vault.change({ ...shown('owner'), op: 'workload.unfreeze', target }));
  assert.deepEqual(answer(await vault.change(trip(code.id))), { contended: false, frozen: false });
});

test('capacity and contention verify wide credentials and retain only their sealed timing fields', async () => {
  const code = answer(await vault.change(mint('code')));
  const keys = Array.from({ length: 256 }, () => crypto.randomUUID());
  const scope = JSON.stringify(Array.from({ length: 64 }, () => ({ projectId: market.id, environmentId: crypto.randomUUID(), role: 'viewer', reads: keys })));
  const now = Date.now();
  const recent = Array.from({ length: 8 }, (_, i) => session('wide-' + i, bindingRow, {
    scope, enrollmentId: code.id, createdAt: new Date(now - 1000), expiresAt: new Date(now + 89_000), revokedAt: i < 6 ? new Date(now) : null,
  }));
  for (const root of recent) await write(world, ...rows('credentials', root));
  const op = OPERATIONS['enrollment.tripwire'](trip(code.id), world);
  const snapshot = await readParts(world, op.read, op.beside);
  assert.equal(snapshot.seen.roots?.length, recent.length);
  for (const root of snapshot.seen.roots ?? []) assert.deepEqual(Object.keys(root).sort(), ['createdAt', 'expiresAt', 'id', 'mac', 'revokedAt']);
  assert.deepEqual(await vault.change(signin('code', 'full')), { refused: 'full' });
  await world.owner.execute(sql`UPDATE credentials SET scope = '[]' WHERE id = ${recent[7]!.id}`);
  assert.deepEqual(await vault.change(trip(code.id)), { refused: 'tampered' });
  assert.deepEqual(await vault.change(signin('code', 'another')), { refused: 'tampered' });
});

test('a change to the minter’s holdings fences a prepared mint', async () => {
  const operation = OPERATIONS['enrollment.mint'](mint('race', 'dev'), world);
  const ready = await prepare(world, operation);
  assert.ok(!('refused' in ready));
  await amend(world, 'grants', sql`principal = ${dev}`, { expiresAt: new Date(world.now()) });
  assert.equal(await written(world, ready), 'moved');
  assert.deepEqual(await vault.change(mint('race', 'dev')), { refused: 'no_access' });
});

test('restoring the rows preserves live roots, code MACs and supersession', async () => {
  const old = answer(await vault.change(mint('old')));
  const current = answer(await vault.change(mint('current')));
  answer(await vault.change(signin('old', 'old-root')));
  answer(await vault.change(signin('current', 'live-root')));
  answer(await vault.change(promote(current.id)));
  const restore = await backupOf(world.owner);
  await emptyDatabase(world.owner);
  await restore();
  assert.deepEqual(await vault.change(promote(old.id)), { refused: 'superseded' });
  assert.deepEqual(await vault.change(renew('old-root')), { refused: 'superseded' });
  answer(await vault.change(renew('live-root')));
  answer(await vault.change(signin('current', 'next')));
  assert.deepEqual(await vault.change(signin('current', 'extra')), { refused: 'full' });
});

test('mint reserves the write window before an authorizing grant expires', async () => {
  await amend(world, 'grants', sql`${grants.principal} = ${dev}`, { expiresAt: new Date(Date.now() + 4_000) });
  assert.deepEqual(await vault.change(mint('late-grant', 'dev')), { refused: 'expired' });
});

test('enrollment intersects project-wide permissions and per-key reads with the credential that mints it', async () => {
  const qa = environment(market, 'qa');
  const shared = value(world, secret(prod, 'SHARED'), 'shared');
  const hidden = value(world, secret(prod, 'HIDDEN'), 'hidden');
  const guarded = value(world, secret(prod, 'GUARDED'), 'guarded', { sensitive: true });
  const ciBinding = binding(deploy, { policy: JSON.stringify({ reads: { [prod.id]: { keys: [shared.id, guarded.id] } } }), scope });
  const wider = [{ projectId: market.id, environmentId: null, role: 'developer', sensitive: true }];
  await write(world, ...rows('environments', qa), ...rows('secrets', shared, hidden, guarded),
    ...rows('bindings', ciBinding), ...rows('credentials', session('listed-ci', ciBinding, { expiresAt: new Date(Date.now() + 60_000), notAfter: new Date(Date.now() + 86_400_000) })));
  await amend(world, 'environments', sql`id = ${prod.id}`, { protected: true });
  await amend(world, 'bindings', sql`id = ${bindingRow.id}`, { scope: JSON.stringify(wider), policy: JSON.stringify({ replicas: 1, mintedBy: deploy, reads: { [prod.id]: { keys: '*' } } }) });
  answer(await vault.change(mint('limited', 'listed-ci', 'listed-ci')));
  answer(await vault.change(signin('limited', 'limited-root')));
  await amend(world, 'roles', sql`id = 'viewer' AND NOT instance`, { permissions: ['secret.read', 'secret.write', 'secret.use'] });
  const reads = async (label: string) => {
    const result = await vault.use({ ...shown(label, key), project: 'market', environment: 'prod', mine: false, purpose: 'reveal', upstream: null, keys: ['SHARED', 'HIDDEN', 'GUARDED'] });
    assert.ok('values' in result, JSON.stringify(result));
    return Object.fromEntries(result.values.map(item => [item.key, 'refused' in item ? item.refused : item.value]));
  };
  assert.deepEqual(await reads('limited-root'), { SHARED: 'shared', HIDDEN: 'use_only', GUARDED: 'not_owner_issued' });
  for (const environment of ['prod', 'qa']) {
    assert.deepEqual(await vault.change({ ...shown('limited-root', key), op: 'secret.write', project: 'market', environment, keys: [{ key: 'NEW', value: 'value' }] }), { refused: 'no_access' });
  }
  answer(await vault.change(mint('owner-code')));
  answer(await vault.change(signin('owner-code', 'owner-root')));
  assert.deepEqual(await reads('owner-root'), { SHARED: 'shared', HIDDEN: 'hidden', GUARDED: 'guarded' });

  await amend(world, 'bindings', sql`id = ${bindingRow.id}`, { policy: JSON.stringify({ replicas: 1, mintedBy: deploy, reads: { [prod.id]: { keys: [hidden.id, shared.id] } } }) });
  answer(await vault.change(mint('intersection', 'listed-ci', 'listed-ci')));
  answer(await vault.change(signin('intersection', 'intersection-root')));
  assert.deepEqual(await reads('intersection-root'), { SHARED: 'shared', HIDDEN: 'use_only', GUARDED: 'use_only' });
});

test('a slow Worker refuses ordinary uses and changes after a cached root expires and its slot is reassigned', async () => {
  const memory = memoryOf(60);
  const slow = openLocalVault(world.db, { ...world, memory }, { wake: world.wake, now: () => Date.now() - 600_000 });
  await write(world, ...rows('secrets', value(world, secret(prod, 'PLAIN'), 'allowed', { plain: true })));
  answer(await vault.change(mint('code')));
  const root = answer(await vault.change(signin('code', 'old-root')));
  answer(await vault.change(signin('code', 'other-root')));
  const expiresAt = new Date(Date.now() + 2200);
  await amend(world, 'credentials', sql`id = ${root.credential}`, { expiresAt });
  const request = { ...shown('old-root', key), project: 'market', environment: 'prod', mine: false, purpose: 'reveal' as const, keys: ['PLAIN'], upstream: null };
  assert.ok('holds' in await slow.caller(request));
  const result = await slow.use(request);
  assert.ok('values' in result && result.values.some(v => 'value' in v && v.value === 'allowed'));
  assert.ok(memory.reads.size && memory.callers.size);
  await wait(Math.max(0, expiresAt.getTime() - Date.now()) + 10);
  answer(await vault.change(signin('code', 'replacement')));
  assert.deepEqual(await slow.caller(request), { refused: 'unauthenticated' });
  assert.deepEqual(await slow.use(request), { refused: 'unauthenticated' });
  assert.deepEqual(await slow.peek(request), { refused: 'unauthenticated' });
  assert.deepEqual(await slow.change({ ...shown('old-root', key), op: 'credential.end', credential: null, of: null }), { refused: 'unauthenticated' });
});

test('logout on a fast Worker counts only the real overlap', async () => {
  const fast = openLocalVault(world.db, world, { wake: world.wake, now: () => Date.now() + 600_000 });
  const code = answer(await vault.change(mint('code')));
  answer(await vault.change(signin('code', 'old-root')));
  answer(await vault.change(signin('code', 'new-root')));
  await amend(world, 'credentials', sql`enrollment_id = ${code.id}`, { createdAt: new Date(Date.now() - 5000) });
  answer(await fast.change({ ...shown('old-root', key), op: 'credential.end', credential: null, of: null }));
  const roots = await world.owner.select().from(credentials).where(sql`enrollment_id = ${code.id}`);
  const ended = roots.find(r => r.revokedAt !== null)!;
  assert.ok(ended.revokedAt!.getTime() - ended.createdAt.getTime() < 60_000);
  assert.equal(enrollmentContended(roots, 1, 1, 0, Date.now() + 70_000), false);
});

test('the signer keeps a slow Worker’s lift across drains on a fast signer', async () => {
  const slow = openLocalVault(world.db, world, { wake: world.wake, now: () => Date.now() - 600_000 });
  const store = memoryStore();
  const sign = async () => {
    const signer = await Signer.open({ db: world.db, keys: world.keys, now: () => Date.now() + 120_000, store, keepUsesDays: 90 });
    for (const hash of world.woken.splice(0)) await signer.wake(hash);
    await signer.run(true);
    assert.deepEqual(await signer.take(), []);
  };
  const code = answer(await vault.change(mint('code')));
  answer(await vault.change(signin('code', 'first')));
  answer(await vault.change(signin('code', 'second')));
  await amend(world, 'credentials', sql`enrollment_id = ${code.id}`, { createdAt: new Date(Date.now() - 61_000) });
  assert.deepEqual(answer(await vault.change(trip(code.id))), { contended: true, frozen: true });
  await sign();
  answer(await slow.change({ ...shown('owner'), op: 'workload.unfreeze', target: 'binding:' + bindingRow.id }));
  await sign();
  assert.deepEqual(answer(await vault.change(trip(code.id))), { contended: false, frozen: false });
});

test('an Owner can promote while a target grant is about to expire', async () => {
  const code = answer(await vault.change(mint('code')));
  await amend(world, 'grants', sql`${grants.principal} = ${app}`, { expiresAt: new Date(Date.now() + 4_000) });
  assert.equal(answer(await vault.change(promote(code.id))).promoted, code.id);
});

test('mint and promotion check the issuer and date the code on the single authoritative database clock', async () => {
  const fastNow = () => Date.now() + 120_000;
  const slowNow = () => Date.now() - 120_000;
  const fast = openLocalVault(world.db, { ...world, passkeys: 'required' }, { wake: world.wake, now: fastNow });
  const slow = openLocalVault(world.db, { ...world, memory: memoryOf(0) }, { wake: world.wake, now: slowNow });
  const account = identity(owner);
  await write(world, ...rows('identities', account));
  await amend(world, 'credentials', sql`label = 'owner'`, { kind: 'browser', identityId: account.id, confirmedAt: new Date(Date.now()) });
  const code = answer(await fast.change(mint('code')));
  assert.ok(Math.abs(Date.parse(code.createdAt) - Date.now()) < 5000);
  await amend(world, 'credentials', sql`label = 'ci'`, { expiresAt: new Date(Date.now() + 60_000) });
  assert.ok('holds' in await fast.caller(shown('ci')));
  const minted = answer(await fast.change(mint('live', 'ci')));
  assert.equal(answer(await fast.change(promote(minted.id, 'ci'))).promoted, minted.id);
  await amend(world, 'credentials', sql`label = 'ci'`, { expiresAt: new Date(Date.now() - 1000) });
  assert.deepEqual(await slow.caller(shown('ci')), { refused: 'unauthenticated' });
  assert.deepEqual(await slow.change(mint('late', 'ci')), { refused: 'unauthenticated' });
  assert.deepEqual(await slow.change(promote(code.id, 'ci')), { refused: 'unauthenticated' });
});

test('an enrolled caller revokes a live ordinary service token on the authoritative database clock and refuses an expired one despite Worker skew', async () => {
  const slowNow = () => Date.now() - 120_000;
  const slow = openLocalVault(world.db, { ...world, memory: memoryOf(0) }, { wake: world.wake, now: slowNow });
  const expired = credential('expired-ordinary', app, { scope, expiresAt: new Date(slowNow() + 60_000) });
  const ordinary = credential('ordinary', app, { scope, expiresAt: new Date(Date.now() + 60_000) });
  await write(world, ...rows('credentials', expired, ordinary));
  answer(await vault.change(mint('code')));
  answer(await slow.change(signin('code', 'enrolled')));
  assert.deepEqual(await slow.caller(shown('expired-ordinary')), { refused: 'unauthenticated' });
  assert.deepEqual(await slow.change({ ...shown('enrolled', key), op: 'credential.end', credential: expired.id, of: { member: app } }), { refused: 'unknown_credential' });
  assert.ok('holds' in await slow.caller(shown('ordinary')));
  assert.deepEqual(answer(await slow.change({ ...shown('enrolled', key), op: 'credential.end', credential: ordinary.id, of: { member: app } })), { credential: ordinary.id });
  assert.deepEqual(await slow.caller(shown('ordinary')), { refused: 'unauthenticated' });
});

test('a fast Worker freezes and lifts a live enrolled session by id', async () => {
  const fast = openLocalVault(world.db, world, { wake: world.wake, now: () => Date.now() + 120_000 });
  answer(await vault.change(mint('code')));
  const root = answer(await vault.change(signin('code', 'old-root')));
  const target = 'session:' + root.credential;
  answer(await fast.change({ ...shown('owner'), op: 'workload.freeze', target, reason: 'exercise' }));
  assert.deepEqual(await vault.change({ ...shown('old-root', key), op: 'secret.write', project: 'market', environment: 'prod', keys: [{ key: 'CHECK', value: 'value' }] }), { refused: 'frozen' });
  answer(await fast.change({ ...shown('owner'), op: 'workload.unfreeze', target }));
});

for (const expires of ['credential', 'grant']) test(`an enrolled write cannot commit after its ${expires} expires`, async () => {
  await amend(world, 'grants', sql`principal = ${app}`, { role: 'developer' });
  await amend(world, 'bindings', sql`id = ${bindingRow.id}`, { scope: JSON.stringify([{ projectId: market.id, environmentId: prod.id, role: 'developer' }]) });
  answer(await vault.change(mint('code')));
  const root = answer(await vault.change(signin('code', 'old-root')));
  answer(await vault.change(signin('code', 'other-root')));
  const expiry = Date.now() + 8000;
  if (expires === 'credential') await amend(world, 'credentials', sql`id = ${root.credential}`, { expiresAt: new Date(expiry) });
  else await amend(world, 'grants', sql`principal = ${app}`, { expiresAt: new Date(expiry) });
  const ask: Asked<'secret.write'> = { ...shown('old-root', key), op: 'secret.write', project: 'market', environment: 'prod', keys: [{ key: 'CHECK', value: 'value' }] };
  const write = await prepare(world, OPERATIONS['secret.write'](ask, world));
  assert.ok(!('refused' in write), JSON.stringify('refused' in write && write.refused));
  await wait(Math.max(0, expiry - Date.now()) + 5);
  if (expires === 'credential') answer(await vault.change(signin('code', 'replacement')));
  assert.equal(await written(world, write), 'moved');
  assert.deepEqual(await vault.change(ask), { refused: expires === 'credential' ? 'unauthenticated' : 'no_access' });
});

test('a redundant grant ending in the write window leaves an Owner free to mint', async () => {
  await write(world, ...rows('grants', grant(owner, 'viewer', { project: market }, { expiresAt: new Date(Date.now() + 4000) })));
  answer(await vault.change(mint('owner-code')));
});

test('a principal shares one exposure window across credentials, and its enrolled read reaches the signed log', async () => {
  const wall = Date.now() + 120_000;
  const fast = openLocalVault(world.db, { ...world, cap: { count: 1, windowMs: 60_000 } }, { wake: world.wake, now: () => wall });
  await write(world, ...rows('secrets', ...['A', 'B'].map(k => value(world, secret(prod, k), k, { plain: true }))),
    ...rows('credentials', credential('bearer', app, { scope, expiresAt: new Date(Date.now() + 86400_000) })));
  answer(await vault.change(mint('code')));
  const root = answer(await vault.change(signin('code', 'root')));
  const signer = await Signer.open({ db: world.db, keys: world.keys, now: () => Date.now() + 120_000, store: memoryStore(), keepUsesDays: 90 });
  await signer.run(true);
  const read = { project: 'market', environment: 'prod', mine: false, purpose: 'reveal' as const, upstream: null };
  assert.ok('values' in await fast.use({ ...shown('root', key), ...read, keys: ['A'] }));
  const [exposure] = await rowsOf<{ at: number }>(world.owner, sql`SELECT (extract(epoch FROM seen_at) * 1000)::float8 AS at FROM exposures`);
  assert.ok(exposure !== undefined && Math.abs(exposure.at - Date.now()) < 5000);
  assert.deepEqual(await fast.use({ ...shown('bearer'), ...read, keys: ['B'] }), { refused: 'bulk_limit' });
  await signer.run(true);
  assert.deepEqual(await signer.take(), []);
  assert.deepEqual(await rowsOf(world.owner, sql`SELECT body::jsonb->>'credential' AS id FROM log WHERE body::jsonb->>'action' = 'secret.read'`), [{ id: root.credential }]);
});

test('a lift uses its kept prepare-time cutoff and an overdue lift cannot commit', async () => {
  const code = answer(await vault.change(mint('code')));
  answer(await vault.change(signin('code', 'first')));
  answer(await vault.change(signin('code', 'second')));
  const target = 'binding:' + bindingRow.id;
  answer(await vault.change({ ...shown('owner'), op: 'workload.freeze', target, reason: 'exercise' }));
  const op = OPERATIONS['workload.unfreeze']({ ...shown('owner'), op: 'workload.unfreeze', target }, world);
  const old = await prepare(world, op);
  assert.ok('statement' in old && old.finishBy);
  await wait(Math.max(0, old.finishBy - Date.now() - 600));
  await world.owner.transaction(async (tx) => {
    await tx.execute(sql`SELECT id FROM bindings WHERE id = ${bindingRow.id} FOR UPDATE`);
    assert.equal(await written(world, old), 'moved');
  });
  assert.equal(await written(world, old), 'moved');
  const lift = await prepare(world, op);
  assert.ok('statement' in lift && lift.finishBy);
  assert.equal(await written(world, lift), 'made');
  const check = OPERATIONS['enrollment.tripwire'](trip(code.id), world);
  const read = await readParts(world, check.read, check.beside);
  assert.equal(read.beside.fence?.[0]?.at, lift.finishBy - WRITE_MS);
  assert.deepEqual(answer(await vault.change(trip(code.id))), { contended: false, frozen: false });
  answer(await vault.change(renew('first')));
  answer(await vault.change({ ...shown('first', key), op: 'credential.end', credential: null, of: null }));
  assert.deepEqual(await rowsOf(world.owner, sql`SELECT hash FROM spent_id_tokens`), []);
});

test('an exchange write is fenced by its 90-second root liveness, even with a multi-day code', async () => {
  answer(await vault.change(mint('code')));
  const prepared = await prepare(world, OPERATIONS['workload.signin'](signin('code', 'root'), world));
  assert.ok('statement' in prepared);
  const deadline = prepared.finishBy!;
  assert.ok(deadline <= Date.parse(prepared.answer.expiresAt) - WRITE_MS);
  assert.ok(new PgDialect().sqlToQuery(prepared.statement).params.includes(deadline));
  await amend(world, 'enrollmentCodes', sql`code_hash = decode(${hash('code')}, 'hex')`, { expiresAt: new Date(Date.now() + 8_000) });
  const short = await prepare(world, OPERATIONS['workload.signin'](signin('code', 'short'), world));
  assert.ok('statement' in short);
  assert.ok(new PgDialect().sqlToQuery(short.statement).params.includes(Date.parse(short.answer.expiresAt) - WRITE_MS));
});

test('an expiring CI grant leaves the scope conferred by its durable grant intact', async () => {
  await write(world, ...rows('grants', grant(deploy, 'viewer', { project: market }, { expiresAt: new Date(Date.now() + 4000) })));
  const code = answer(await vault.change(mint('ci-code', 'ci')));
  assert.equal(code.scope[0]?.permissions?.normal.includes('secret.read'), true);
});

test('losing the target’s last grant within the write window ends a developer’s management', async () => {
  const code = answer(await vault.change(mint('code', 'dev')));
  await amend(world, 'grants', sql`principal = ${app}`, { expiresAt: new Date(Date.now() + 4000) });
  assert.deepEqual(await vault.change(mint('late', 'dev')), { refused: 'expired' });
  assert.deepEqual(await vault.change(promote(code.id, 'dev')), { refused: 'expired' });
});

test('promotion preserves the alternatives when the selected code cannot outlast the write window', async () => {
  const old = answer(await vault.change(mint('old')));
  const current = answer(await vault.change(mint('current')));
  await amend(world, 'enrollmentCodes', sql`id = ${current.id}`, { expiresAt: new Date(Date.now() + 4000) });
  assert.deepEqual(await vault.change(promote(current.id)), { refused: 'expired' });
  assert.equal(answer(await vault.change(signin('old', 'old-root'))).enrollmentId, old.id);
});

test('the contention integral uses the sealed root creation time, bounded by the admission write window', async () => {
  const code = answer(await vault.change(mint('code')));
  answer(await vault.change(signin('code', 'first')));
  const prepared = await prepare(world, OPERATIONS['workload.signin'](signin('code', 'next'), world));
  assert.ok('statement' in prepared);
  assert.equal(await written(world, prepared), 'made');
  const op = OPERATIONS['enrollment.tripwire'](trip(code.id), world);
  const read = await readParts(world, op.read, op.beside);
  const root = read.seen.roots?.find(row => 'id' in row && row.id === prepared.answer.credential);
  assert.ok(root && 'createdAt' in root && root.createdAt instanceof Date);
  const admitted = root.createdAt.getTime();
  assert.equal(prepared.finishBy, admitted + WRITE_MS);
  for (const [elapsed, contended] of [[59_000, false], [61_000, true]] as const) {
    const plan = op.decide(read.seen, admitted + elapsed, read.unsealed, undefined, read.beside);
    assert.ok('answer' in plan);
    assert.deepEqual(plan.answer, { contended, frozen: contended });
  }
});

test('a live root can release its slot in the renewal margin', async () => {
  answer(await vault.change(mint('code')));
  const root = answer(await vault.change(signin('code', 'one')));
  answer(await vault.change(signin('code', 'two')));
  await amend(world, 'credentials', sql`id = ${root.credential}`, { expiresAt: new Date(Date.now() + 4000) });
  assert.deepEqual(await vault.change(renew('one')), { refused: 'expired' });
  answer(await vault.change({ ...shown('one', key), op: 'credential.end', credential: null, of: null }));
  answer(await vault.change(signin('code', 'replacement')));
});

test('a denied enrolled write reaches the signed audit log despite Worker and signer skew', async () => {
  answer(await vault.change(mint('code')));
  const root = answer(await vault.change(signin('code', 'root')));
  const signer = await Signer.open({ db: world.db, keys: world.keys, now: () => Date.now() + 120_000, store: memoryStore(), keepUsesDays: 90 });
  await signer.run(true);
  const slow = openLocalVault(world.db, world, { wake: world.wake, now: () => Date.now() - 120_000 });
  assert.deepEqual(await slow.change({ ...shown('root', key), op: 'secret.write', project: 'market', environment: 'prod', keys: [{ key: 'CHECK', value: 'value' }] }), { refused: 'no_access' });
  await signer.run(true);
  assert.deepEqual(await signer.take(), []);
  assert.deepEqual(await rowsOf(world.owner, sql`SELECT body::jsonb->'detail'->>'refused' AS reason FROM log WHERE body::jsonb->>'credential' = ${root.credential} AND body::jsonb->>'action' = 'secret.write'`), [{ reason: 'no_access' }]);
});

test('full upkeep on a signer two days ahead preserves enrollment capacity, churn history and unused codes', async () => {
  const code = answer(await vault.change(mint('code')));
  const unused = answer(await vault.change({ ...mint('unused'), expiresAt: new Date(Date.now() + 6 * 3600_000).toISOString() }));
  const root = answer(await vault.change(signin('code', 'live')));
  for (const label of ['r1', 'r2', 'r3']) {
    answer(await vault.change(signin('code', label)));
    answer(await vault.change({ ...shown(label, key), op: 'credential.end', credential: null, of: null }));
  }
  const child = session('child-of-live', bindingRow, { ancestors: JSON.stringify([root.credential]), expiresAt: new Date(root.expiresAt), notAfter: new Date(root.notAfter) });
  await write(world, ...rows('credentials', child));
  const signer = await Signer.open({ db: world.db, keys: world.keys, now: () => Date.now() + 2 * 86400_000, store: memoryStore(), keepUsesDays: 90 });
  while (await signer.run(true));
  assert.deepEqual(await signer.take(), []);
  assert.equal((await world.owner.select({ id: credentials.id }).from(credentials).where(sql`id = ${child.id}`)).length, 1);
  assert.equal(answer(await vault.change(renew('live'))).enrollmentId, code.id);
  assert.equal(answer(await vault.change(signin('unused', 'from-unused'))).enrollmentId, unused.id);
  answer(await vault.change(signin('code', 'fifth')));
  assert.deepEqual(await vault.change(signin('code', 'sixth')), { refused: 'full' });
  assert.deepEqual(answer(await vault.change(trip(code.id))), { contended: true, frozen: true });
});

test('mint reserves a write window for the first exchange as well as its own write', async () => {
  assert.deepEqual(await vault.change({ ...mint('short'), expiresAt: new Date(Date.now() + WRITE_MS - 1).toISOString() }), { refused: 'invalid' });
  const end = Date.now() + 60_000;
  const ask = { ...mint('usable'), expiresAt: new Date(end).toISOString() };
  const prepared = await prepare(world, OPERATIONS['enrollment.mint'](ask, world));
  assert.ok('statement' in prepared);
  assert.ok(new PgDialect().sqlToQuery(prepared.statement).params.includes(end - 2 * WRITE_MS));
});

test('an enrolled child inherits the root’s authority and clock when only its ancestors identify the enrollment', async () => {
  const qa = environment(market, 'qa');
  const wider = JSON.stringify([{ projectId: market.id, environmentId: null, role: 'viewer' }]);
  await write(world, ...rows('environments', qa), ...rows('grants', grant(app, 'viewer', { project: market })),
    ...rows('secrets', value(world, secret(prod, 'KEY'), 'prod'), value(world, secret(qa, 'KEY'), 'qa')));
  await amend(world, 'bindings', sql`id = ${bindingRow.id}`, { scope: wider });
  const code = answer(await vault.change(mint('limited', 'ci')));
  assert.deepEqual(code.scope.map(g => g.environmentId), [prod.id]);
  const root = answer(await vault.change(signin('limited', 'parent')));
  const child = session('descendant', bindingRow, { ancestors: JSON.stringify([root.credential]), expiresAt: new Date(root.expiresAt), notAfter: new Date(root.notAfter) });
  await write(world, ...rows('credentials', child));
  const uses = (env: string) => vault.use({ ...shown('descendant', 'descendant'), project: 'market', environment: env, mine: false, purpose: 'use', keys: ['KEY'], upstream: { credential: 'example' } });
  assert.deepEqual(await uses('qa'), { refused: 'no_access' });
  const allowed = await uses('prod');
  assert.ok('values' in allowed && allowed.values.some(v => 'value' in v && v.value === 'prod'));
  const fast = openLocalVault(world.db, world, { wake: world.wake, now: () => Date.now() + 120_000 });
  const target = 'session:' + child.id;
  answer(await fast.change({ ...shown('owner'), op: 'workload.freeze', target, reason: 'exercise' }));
  answer(await fast.change({ ...shown('owner'), op: 'workload.unfreeze', target }));
  answer(await fast.change({ ...shown('owner'), op: 'credential.end', credential: child.id, of: null }));
  assert.ok((await world.owner.select().from(credentials).where(sql`id = ${child.id}`))[0]?.revokedAt);
});

test('promotion rechecks the drain deadline after an intervening renewal or admission', async () => {
  const old = answer(await vault.change(mint('old')));
  const current = answer(await vault.change(mint('current')));
  const root = answer(await vault.change(signin('old', 'root')));
  await amend(world, 'credentials', sql`id = ${root.credential}`, { expiresAt: new Date(Date.now() + 30_000) });
  const op = OPERATIONS['enrollment.promote'](promote(current.id), world);
  const first = await prepare(world, op);
  assert.ok('statement' in first);
  await wait(20);
  const renewed = answer(await vault.change(renew('root')));
  assert.equal(await written(world, first), 'moved');
  const second = await prepare(world, op);
  assert.ok('statement' in second);
  await wait(20);
  const admitted = answer(await vault.change(signin('old', 'last')));
  assert.equal(await written(world, second), 'moved');
  const promoted = answer(await vault.change(promote(current.id)));
  assert.deepEqual(promoted.superseded, [old.id]);
  for (const root of [renewed, admitted]) assert.ok(Date.parse(root.expiresAt) <= Date.parse(promoted.promotedAt) + 90_000);
});

test('a project-wide mint stores an environment grant only when it adds authority', async () => {
  const wider = JSON.stringify([{ projectId: market.id, environmentId: null, role: 'viewer' }]);
  await amend(world, 'bindings', sql`id = ${bindingRow.id}`, { scope: wider });
  const code = answer(await vault.change(mint('project')));
  assert.deepEqual(code.scope.map(g => g.environmentId), [null]);
});
