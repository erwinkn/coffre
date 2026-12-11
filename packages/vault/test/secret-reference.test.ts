// A key made a reference, and a reference broken (src/ops/secrets.ts),
// through the contract as the app calls it: who may, what the source may
// be, one hop, what the entry names, and what a use then reads.
import assert from 'node:assert/strict';
import { after, beforeEach, test } from 'node:test';

import type { KeyWrite, Presented, ReferenceBreak, SecretPath, SecretWrite, UseInput } from '@coffre/core/vault';
import { rowsOf } from '@coffre/db/dialect';
import { sql } from 'drizzle-orm';

import { entryOf } from '../src/entry.ts';
import { openLocalVault } from '../src/local.ts';
import { emptyDatabase, openTestVault } from './database.ts';
import { binding, credential, environment, grant, instance, principal, project, role, rows, secret, session, tokenOf, user, value, write } from './world.ts';

const world = await openTestVault();
const vault = openLocalVault(world.db, world, { wake: world.wake, now: world.now });
after(() => world.close());

const [ada, bo, cy, dee, owen, root] = [user('ada'), user('bo'), user('cy'), user('dee'), user('owen'), user('root')];
const api = 'token:api';
let market: ReturnType<typeof project>;
let billing: ReturnType<typeof project>;
let prod: ReturnType<typeof environment>;
let staging: ReturnType<typeof environment>;
let there: ReturnType<typeof environment>;
let [stripe, signing, flag, url, localSensitive, link]: ReturnType<typeof secret>[] = [];
beforeEach(async () => {
  await emptyDatabase(world.owner);
  world.memory.reads.clear();
  world.memory.logged.clear();
  world.refused.clear();
  market = project('market');
  billing = project('billing');
  prod = environment(market, 'prod');
  staging = environment(market, 'staging');
  const old = environment(market, 'old', { archivedAt: new Date(Date.UTC(2026, 10, 1)) });
  const adas = environment(market, 'adas', { parentId: prod.id, owner: ada });
  there = environment(billing, 'prod');
  stripe = value(world, secret(there, 'STRIPE_KEY'), 'sk_live');
  signing = value(world, secret(there, 'SIGNING'), 'whsec', { sensitive: true });
  flag = value(world, secret(there, 'FLAG'), 'on', { plain: true });
  url = value(world, secret(prod, 'DATABASE_URL'), 'postgres://old');
  localSensitive = value(world, secret(staging, 'LOCAL_SENS'), 'local-s', { sensitive: true });
  link = secret(prod, 'LINK', { sourceId: stripe.id });
  await write(world, ...rows('projects', market, billing), ...rows('environments', prod, staging, old, adas, there),
    ...rows('secrets', stripe, signing, flag, url, localSensitive, link,
      value(world, secret(there, 'RETIRED', { archivedAt: new Date(Date.UTC(2026, 10, 1)) }), 'old'),
      value(world, secret(old, 'KEPT'), 'kept'), value(world, secret(adas, 'MINE'), 'mine'),
      secret(prod, 'GONE', { archivedAt: new Date(Date.UTC(2026, 10, 1)) })),
    // A developer reads and writes; an operator uses too, which a sensitive source asks; a manager manages access, and reads nothing.
    ...rows('roles',
      role(false, 'developer', ['secret.read', 'secret.write', 'secret.archive']),
      role(false, 'operator', ['secret.read', 'secret.use', 'secret.write', 'secret.archive']),
      role(false, 'owner', ['secret.read', 'secret.use', 'secret.write', 'secret.archive', 'environment.manage', 'grant.manage', 'project.manage']),
      role(false, 'viewer', ['secret.read']),
      role(false, 'manager', ['grant.manage']),
      role(true, 'owner', ['secret.read', 'secret.use', 'secret.write', 'secret.archive', 'environment.manage', 'grant.manage', 'project.manage']),
      role(true, 'member', [])),
    ...rows('principals', principal(ada), principal(bo), principal(cy), principal(dee), principal(owen), principal(root, { role: 'owner' }), principal(api)), ...rows('policy', instance()),
    ...rows('grants', grant(ada, 'developer', { project: market }), grant(ada, 'operator', { project: billing }), grant(bo, 'viewer', { project: market }),
      grant(cy, 'developer', { project: market }), grant(cy, 'developer', { project: billing }), grant(dee, 'manager', { project: billing }), grant(bo, 'viewer', { project: billing }),
      grant(owen, 'developer', { project: market }), grant(owen, 'owner', { project: billing })),
    ...rows('credentials', credential('ada-cli', ada), credential('bo-cli', bo), credential('cy-cli', cy), credential('dee-cli', dee), credential('owen-cli', owen), credential('root-cli', root)));
  world.woken.length = 0;
});

const shown = (label: string): Presented => ({ token: tokenOf(label).toString('hex'), proof: null, request: 'req-1', ip: '192.0.2.7' });
const to = (path: string): SecretPath => {
  const [projectSlug, environmentSlug, key] = path.split('/');
  return { project: projectSlug!, environment: environmentSlug!, key: key! };
};
/** A write in market/prod, or the place `more` names: each key a path is made a reference to it. */
const writing = (label: string, keys: Record<string, string | Omit<KeyWrite, 'key'>>, more: Partial<SecretWrite> = {}): Presented & SecretWrite =>
  ({ ...shown(label), op: 'secret.write', project: 'market', environment: 'prod', keys: Object.entries(keys).map(([key, item]) => (typeof item === 'string' ? { key, ref: to(item) } : { key, ...item }) as KeyWrite), ...more });
const breaking = (label: string, key: string, more: Partial<ReferenceBreak> = {}): Presented & ReferenceBreak => ({ ...shown(label), op: 'reference.break', project: 'market', environment: 'prod', key, ...more });
const reveal = (label: string, keys: string[], place = { project: 'market', environment: 'prod' }): UseInput => ({ ...shown(label), ...place, mine: false, keys, purpose: 'reveal', upstream: null });
const given = async (label: string, keys: string[], place?: { project: string; environment: string }) => {
  const answer = await vault.use(reveal(label, keys, place));
  assert.ok(!('refused' in answer), JSON.stringify(answer));
  return answer.values.map((item) => ('refused' in item ? item.refused : [item.version, item.value]));
};
const written = async () => {
  const [row] = await rowsOf<{ kept: boolean; body: string; mac: Buffer }>(world.owner, sql`SELECT kept, body, mac FROM log_pending WHERE kept ORDER BY id DESC LIMIT 1`);
  return entryOf(world.keys, row!)!;
};
const kept = async () => (await rowsOf<{ n: number }>(world.owner, sql`SELECT count(*)::int AS n FROM log_pending WHERE kept`))[0]!.n;
type Held = { key: string; source_id: string | null; versions: number; current_version: number | null; nature: string | null; archived: boolean };
const held = async (key: string, environmentId = prod.id) =>
  (await rowsOf<Held>(world.owner, sql`SELECT key, source_id, versions, current_version, nature, archived_at IS NOT NULL AS archived FROM secrets WHERE environment_id = ${environmentId} AND key = ${key}`))[0];
const lines = async () => ((await written()).detail as { keys: Record<string, unknown>[] }).keys.map(({ secret: _, ...line }) => line);

test('a key made a reference reads its source\'s value, as it changes, and its entry names both ends', async () => {
  assert.deepEqual(await vault.change(writing('ada-cli', { NEW: 'billing/prod/STRIPE_KEY' })), { answer: { keys: {}, outcomes: { NEW: 'added' } } });
  assert.deepEqual(await held('NEW'), { key: 'NEW', source_id: stripe.id, versions: 0, current_version: null, nature: null, archived: false });
  const entry = await written();
  assert.equal(entry.action, 'secret.write');
  assert.deepEqual(await lines(), [{ key: 'NEW', refers: stripe.id, made: true }]);
  // The source's pages find it too: its secret, environment and project.
  for (const object of [`secret:${stripe.id}`, `environment:${there.id}`, `project:${billing.id}`, `project:${market.id}`]) assert.ok(entry.objects.includes(object), entry.objects.join());
  // Whoever reads market/prod reads it, by their grants there.
  assert.deepEqual(await given('bo-cli', ['NEW']), [[1, 'sk_live']]);
});

test('a batch resolves identical source names by place and logs both ends in request order', async () => {
  const local = value(world, secret(prod, 'STRIPE_KEY'), 'local');
  const staged = value(world, secret(staging, 'STRIPE_KEY'), 'staged');
  await write(world, ...rows('secrets', local, staged));
  const refs = { EXTERNAL: 'billing/prod/STRIPE_KEY', STAGED: 'market/staging/STRIPE_KEY', LOCAL: 'market/prod/STRIPE_KEY', ALIAS: 'billing/prod/STRIPE_KEY' };
  assert.deepEqual(await vault.change(writing('ada-cli', refs)), { answer: { keys: {}, outcomes: { EXTERNAL: 'added', STAGED: 'added', LOCAL: 'added', ALIAS: 'added' } } });
  assert.deepEqual(await given('ada-cli', Object.keys(refs)), [[1, 'sk_live'], [1, 'staged'], [1, 'local'], [1, 'sk_live']]);
  const entry = await written();
  const keys = entry.detail.keys as { key: string; secret: string }[];
  assert.deepEqual(keys.map((row) => row.key), Object.keys(refs));
  assert.deepEqual(entry.objects, [
    `project:${market.id}`, `environment:${prod.id}`, `principal:${ada}`, `credential:${entry.credential}`, ...keys.map((row) => `secret:${row.secret}`),
    `project:${billing.id}`, `environment:${there.id}`, `secret:${stripe.id}`, `environment:${staging.id}`, `secret:${staged.id}`, `secret:${local.id}`,
  ]);
});

test('a key with a value made a reference keeps it as history; re-pointed, the entry says what it read; the same source writes nothing', async () => {
  // Owen owns billing (the sensitive source's project) and writes in market.
  assert.ok('answer' in await vault.change(writing('owen-cli', { DATABASE_URL: 'billing/prod/FLAG', LINK: 'billing/prod/SIGNING' })));
  assert.deepEqual(await held('DATABASE_URL'), { key: 'DATABASE_URL', source_id: flag.id, versions: 1, current_version: null, nature: null, archived: false });
  assert.deepEqual(await lines(), [{ key: 'DATABASE_URL', refers: flag.id }, { key: 'LINK', refers: signing.id, source: stripe.id }]);
  assert.deepEqual(await given('bo-cli', ['DATABASE_URL', 'LINK']), [[1, 'on'], 'sensitive']);
  // Its next value is numbered after its history, and is its own: a bare one over a plain source is a secret.
  assert.deepEqual(await vault.change(writing('ada-cli', { DATABASE_URL: { value: 'postgres://new' } })), { answer: { keys: { DATABASE_URL: { version: 2, nature: 'secret' } }, outcomes: { DATABASE_URL: 'changed' } } });
  assert.deepEqual(await lines(), [{ key: 'DATABASE_URL', version: 2, nature: 'secret', source: flag.id }]);
  assert.deepEqual(await given('bo-cli', ['DATABASE_URL']), [[2, 'postgres://new']]);

  // Pointing LINK at the same sensitive source it already reads writes nothing and needs no source Owner.
  const before = await rowsOf(world.owner, sql`SELECT * FROM secrets WHERE id = ${link.id}`);
  assert.ok('answer' in await vault.change(writing('ada-cli', { LINK: 'billing/prod/SIGNING' })));
  assert.deepEqual(await rowsOf(world.owner, sql`SELECT * FROM secrets WHERE id = ${link.id}`), before, 'a key that reads that source already is left as it is');
  assert.ok(!(await lines()).some((line) => line.key === 'LINK'), 'and no entry says it changed');
});

test('a reference is made only to a live key its maker reads where it is held, never in or to a personal config, and a refusal writes nothing', async () => {
  const before = await kept();
  const refused = async (label: string, keys: Record<string, string | Omit<KeyWrite, 'key'>>, more: Partial<SecretWrite> = {}) => vault.change(writing(label, keys, more));
  assert.deepEqual(await refused('bo-cli', { NEW: 'billing/prod/STRIPE_KEY' }), { refused: 'no_access' }, 'a viewer writes nothing');
  assert.deepEqual(await refused('dee-cli', { NEW: 'billing/prod/STRIPE_KEY' }), { refused: 'no_access' }, 'a manager of the source\'s project, who writes nothing here');
  assert.deepEqual(await refused('ada-cli', { NEW: 'billing/nowhere/STRIPE_KEY' }), { refused: 'no_access' }, 'no such environment');
  assert.deepEqual(await refused('ada-cli', { NEW: 'nowhere/prod/STRIPE_KEY' }), { refused: 'no_access' }, 'no such project');
  assert.deepEqual(await refused('ada-cli', { NEW: 'market/old/KEPT' }), { refused: 'no_access' }, 'an archived environment');
  assert.deepEqual(await refused('ada-cli', { NEW: 'market/adas/MINE' }), { refused: 'no_access' }, 'a personal config, its owner\'s alone');
  assert.deepEqual(await refused('ada-cli', { NEW: 'market/prod/DATABASE_URL' }, { environment: 'adas' }), { refused: 'no_access' }, 'held in a personal config');
  assert.deepEqual(await refused('ada-cli', { NEW: 'billing/prod/NOPE' }), { refused: 'unknown_key' });
  assert.deepEqual(await refused('ada-cli', { NEW: 'billing/prod/RETIRED' }), { refused: 'unknown_key' }, 'an archived key');
  // Reading the source is not enough for a sensitive one: its maker uses it there too.
  assert.deepEqual(await refused('cy-cli', { NEW: 'billing/prod/SIGNING' }), { refused: 'no_access' }, 'a sensitive source, read but not used');
  // Across projects, a sensitive source also takes an Owner of its source project.
  assert.deepEqual(await refused('ada-cli', { NEW: 'billing/prod/SIGNING' }), { refused: 'reference_not_owner' }, 'non-Owner of source project');
  assert.deepEqual(await refused('ada-cli', { DATABASE_URL: 'market/prod/DATABASE_URL' }), { refused: 'reference_to_itself' });
  assert.deepEqual(await refused('ada-cli', { NEW: 'market/prod/LINK' }), { refused: 'reference_to_reference' }, 'a reference reads a value, never another');
  assert.deepEqual(await refused('ada-cli', { GONE: 'billing/prod/STRIPE_KEY' }), { refused: 'archived' }, 'an archived key is brought back, not written over');
  // All or none: one refused key refuses the write.
  assert.deepEqual(await refused('ada-cli', { NEW: 'billing/prod/STRIPE_KEY', OTHER: 'billing/prod/NOPE' }), { refused: 'unknown_key' });
  assert.equal(await kept(), before);
  assert.equal(await held('NEW'), undefined);

  // What may be: a secret read there, a plain value, a cross-project sensitive one by an Owner of its source project, and an archived key brought back as a reference.
  assert.ok('answer' in await refused('cy-cli', { A: 'billing/prod/STRIPE_KEY', B: 'billing/prod/FLAG' }));
  assert.ok('answer' in await refused('owen-cli', { C: 'billing/prod/SIGNING', GONE: { ref: to('billing/prod/FLAG'), archived: false } }));
  assert.deepEqual(await held('GONE'), { key: 'GONE', source_id: flag.id, versions: 0, current_version: null, nature: null, archived: false });
});

test('cross-project sensitive reference takes an Owner of the source project on an unscoped person session; same-project sensitive does not', async () => {
  // Dest Owner who is only an operator on source, a non-Owner operator on market for same-project, a scoped personal token of source's Owner, an env-scoped instance Owner, and a service account.
  const [destOwner, sameOp, envOwner] = [user('dest-owner'), user('same-op'), user('env-owner')];
  const svc = 'token:svc';
  const opPerms = { normal: ['secret.read', 'secret.use', 'secret.write', 'secret.archive'], protected: ['secret.read', 'secret.use', 'secret.write', 'secret.archive'] };
  const owenScope = JSON.stringify([
    { projectId: market.id, environmentId: null, role: 'operator', permissions: opPerms },
    { projectId: billing.id, environmentId: null, role: 'operator', permissions: opPerms },
  ]);
  const svcScope = JSON.stringify([
    { projectId: market.id, environmentId: null, role: 'developer', permissions: opPerms },
    { projectId: billing.id, environmentId: null, role: 'owner', permissions: opPerms, sensitive: true },
  ]);
  await write(world,
    ...rows('principals', principal(destOwner), principal(sameOp), principal(envOwner, { role: 'owner', scope: JSON.stringify({ projects: 'all', environments: { only: ['prod'] } }) }), principal(svc)),
    ...rows('grants',
      grant(destOwner, 'owner', { project: market }), grant(destOwner, 'operator', { project: billing }),
      grant(sameOp, 'operator', { project: market }),
      grant(svc, 'developer', { project: market }), grant(svc, 'owner', { project: billing })),
    ...rows('credentials',
      credential('dest-owner-cli', destOwner),
      credential('same-op-cli', sameOp),
      credential('env-owner-cli', envOwner),
      credential('owen-pat', owen, { kind: 'personal', scope: owenScope }),
      credential('svc-token', svc, { kind: 'service', scope: svcScope })));

  // Non-Owners of source (including dest Owner, env-scoped instance Owner, scoped PAT of source Owner, and service account with owner grant on source) are refused.
  for (const label of ['ada-cli', 'dest-owner-cli', 'env-owner-cli', 'owen-pat', 'svc-token']) {
    assert.deepEqual(await vault.change(writing(label, { CROSS_SENS: 'billing/prod/SIGNING' })), { refused: 'reference_not_owner' }, label);
  }
  assert.equal(await held('CROSS_SENS'), undefined);

  // Same-project reference to a sensitive secret succeeds for a non-Owner with read + use + write (sameOp has operator on market).
  assert.ok('answer' in await vault.change(writing('same-op-cli', { SAME_SENS: 'market/staging/LOCAL_SENS' })));
  assert.equal((await held('SAME_SENS'))?.source_id, localSensitive.id);

  // Unscoped person sessions of source project Owner (grant) and instance Owner both succeed in creating and repointing cross-project sensitive refs.
  assert.ok('answer' in await vault.change(writing('owen-cli', { CROSS_SENS: 'billing/prod/SIGNING' })));
  assert.equal((await held('CROSS_SENS'))?.source_id, signing.id);
  const signing2 = value(world, secret(there, 'SIGNING_2'), 'whsec2', { sensitive: true });
  await write(world, ...rows('secrets', signing2));
  assert.deepEqual(await vault.change(writing('dest-owner-cli', { CROSS_SENS: 'billing/prod/SIGNING_2' })), { refused: 'reference_not_owner' }, 'repointing also needs source Owner');
  assert.ok('answer' in await vault.change(writing('root-cli', { CROSS_SENS: 'billing/prod/SIGNING_2' })));
  assert.equal((await held('CROSS_SENS'))?.source_id, signing2.id);
});

test('an archived key brought back in the same write is a source, in either order, and one left archived is none', async () => {
  assert.ok('answer' in await vault.change(writing('ada-cli', { DATABASE_URL: { archived: true } })));
  assert.deepEqual(await vault.change(writing('ada-cli', { NEW: 'market/prod/DATABASE_URL' })), { refused: 'unknown_key' });
  assert.deepEqual(await vault.change(writing('ada-cli', { NEW: 'market/prod/DATABASE_URL', DATABASE_URL: { folder: 'db' } })), { refused: 'unknown_key' }, 'filed, still archived');
  assert.equal(await held('NEW'), undefined);
  assert.ok('answer' in await vault.change(writing('ada-cli', { NEW: 'market/prod/DATABASE_URL', DATABASE_URL: { archived: false } })));
  assert.deepEqual(await held('NEW'), { key: 'NEW', source_id: url.id, versions: 0, current_version: null, nature: null, archived: false });
  assert.deepEqual(await given('ada-cli', ['NEW']), [[1, 'postgres://old']]);

  // The other way round: brought back first, then made the source.
  assert.ok('answer' in await vault.change(writing('ada-cli', { NEW: { value: 'x', nature: 'secret' } })));
  assert.ok('answer' in await vault.change(writing('ada-cli', { DATABASE_URL: { archived: true } })));
  assert.ok('answer' in await vault.change(writing('ada-cli', { DATABASE_URL: { archived: false }, OTHER: 'market/prod/DATABASE_URL' })));
  assert.deepEqual(await held('OTHER'), { key: 'OTHER', source_id: url.id, versions: 0, current_version: null, nature: null, archived: false });
});

test('one hop: a key others read is made no reference, and each is decided on what the write leaves', async () => {
  // billing/prod/STRIPE_KEY is read by market/prod/LINK.
  assert.deepEqual(await vault.change(writing('ada-cli', { STRIPE_KEY: 'billing/prod/FLAG' }, { project: 'billing' })), { refused: 'referenced' });
  // In one write: a source made a reference, archived, or given a sensitive value its maker does not use.
  assert.deepEqual(await vault.change(writing('ada-cli', { NEW: 'market/prod/DATABASE_URL', DATABASE_URL: 'billing/prod/FLAG' })), { refused: 'reference_to_reference' });
  // Taken the other way round, the key made a reference is read by the other: refused all the same.
  assert.deepEqual(await vault.change(writing('ada-cli', { DATABASE_URL: 'billing/prod/FLAG', NEW: 'market/prod/DATABASE_URL' })), { refused: 'referenced' });
  assert.deepEqual(await vault.change(writing('ada-cli', { NEW: 'market/prod/DATABASE_URL', DATABASE_URL: { archived: true } })), { refused: 'referenced' });
  assert.deepEqual(await vault.change(writing('ada-cli', { NEW: 'market/prod/DATABASE_URL', DATABASE_URL: { value: 'x', nature: 'sensitive' } })), { refused: 'no_access' });
  // A key the write itself refers away from is no reader: LINK given a value, STRIPE_KEY is read by none.
  assert.equal(await held('NEW'), undefined);
  assert.ok('answer' in await vault.change(writing('ada-cli', { NEW: 'market/prod/DATABASE_URL', DATABASE_URL: { value: 'y', nature: 'secret' } })));
  assert.deepEqual(await given('bo-cli', ['NEW']), [[2, 'y']]);

  // A reader held in an archived key reads nothing, and holds nothing back.
  assert.ok('answer' in await vault.change(writing('ada-cli', { LINK: { archived: true } })));
  assert.ok('answer' in await vault.change(writing('ada-cli', { STRIPE_KEY: 'billing/prod/FLAG' }, { project: 'billing' })));
  assert.deepEqual(await held('STRIPE_KEY', there.id), { key: 'STRIPE_KEY', source_id: flag.id, versions: 1, current_version: null, nature: null, archived: false });
});

test('a workload refers only to a value it is handed back where it is held', async () => {
  // A scope names a role as it ships, which uses too: what the service holds by its grants is the rest.
  const scope = JSON.stringify([{ projectId: market.id, environmentId: null, role: 'developer' }, { projectId: billing.id, environmentId: null, role: 'developer' }]);
  const bound = binding(api, { profile: 'kubernetes', scope, policy: '{}' });
  // A binding that lists an environment's keys holds a grant of its own there.
  const listing = binding(api, { profile: 'kubernetes', scope: JSON.stringify([...JSON.parse(scope) as object[], { projectId: billing.id, environmentId: there.id, role: 'developer' }]), policy: JSON.stringify({ reads: { [there.id]: { keys: [stripe.id] } } }) });
  await write(world, ...rows('grants', grant(api, 'developer', { project: market }), grant(api, 'operator', { project: billing })), ...rows('bindings', bound, listing), ...rows('credentials', session('pod', bound), session('lister', listing)));
  const by = (label: string, source: string) => vault.change({ ...writing(label, { NEW: source }), proof: label });
  assert.deepEqual(await by('pod', 'billing/prod/STRIPE_KEY'), { refused: 'use_only' });
  assert.deepEqual(await by('pod', 'billing/prod/SIGNING'), { refused: 'use_only' });
  assert.ok('answer' in await by('pod', 'billing/prod/FLAG'), 'a plain value, which is no secret');
  assert.ok('answer' in await by('lister', 'billing/prod/STRIPE_KEY'), 'one its binding lists');
  // A workload whose binding lists the sensitive source passes `useOnly` and then hits `reference_not_owner`.
  const sensLister = binding(api, { profile: 'kubernetes', scope: JSON.stringify([...JSON.parse(scope) as object[], { projectId: billing.id, environmentId: there.id, role: 'developer', sensitive: true }]), policy: JSON.stringify({ reads: { [there.id]: { keys: [signing.id] } } }) });
  await write(world, ...rows('bindings', sensLister), ...rows('credentials', session('sens-lister', sensLister)));
  assert.deepEqual(await by('sens-lister', 'billing/prod/SIGNING'), { refused: 'reference_not_owner' });
});

test('non-Owner cannot bypass cross-project sensitive gate via overwrite/break + restore or unarchiving an archived reference', async () => {
  // 1. Overwrite sensitive billing/prod/SIGNING with a non-sensitive secret, create cross-project ref, then try to restore v1 (sensitive).
  assert.ok('answer' in await vault.change(writing('ada-cli', { SIGNING: { value: 'tmp', nature: 'secret' } }, { project: 'billing' })));
  assert.ok('answer' in await vault.change(writing('ada-cli', { EXFIL: 'billing/prod/SIGNING' })));
  assert.deepEqual(await vault.change(writing('ada-cli', { SIGNING: { restore: 1 } }, { project: 'billing' })), { refused: 'reference_not_owner' });
  // Refusal is logged as `secret.write` with `detail.refused === 'reference_not_owner'`.
  const [denied] = await rowsOf<{ kept: boolean; body: string; mac: Buffer }>(world.owner, sql`SELECT kept, body, mac FROM log_pending WHERE NOT kept ORDER BY id DESC LIMIT 1`);
  const deniedEntry = entryOf(world.keys, denied!)!;
  assert.deepEqual([deniedEntry.action, (deniedEntry.detail as { refused: string }).refused], ['secret.write', 'reference_not_owner']);

  // Even if the cross-project reference is archived first, restoring v1 onto its source is still refused to a non-Owner.
  assert.ok('answer' in await vault.change(writing('ada-cli', { EXFIL: { archived: true } })));
  assert.deepEqual(await vault.change(writing('ada-cli', { SIGNING: { restore: 1 } }, { project: 'billing' })), { refused: 'reference_not_owner' });

  // Restoring a non-sensitive version (v2) while the cross-project ref exists still succeeds for a non-Owner.
  assert.ok('answer' in await vault.change(writing('ada-cli', { SIGNING: { restore: 2 } }, { project: 'billing' })));

  // Owner of billing CAN restore v1 (sensitive) onto billing/prod/SIGNING.
  assert.ok('answer' in await vault.change(writing('owen-cli', { SIGNING: { restore: 1 } }, { project: 'billing' })));
  assert.equal((await held('SIGNING', there.id))?.nature, 'sensitive');

  // Unarchiving the archived cross-project reference EXFIL now that SIGNING is sensitive again requires a billing Owner.
  assert.deepEqual(await vault.change(writing('ada-cli', { EXFIL: { archived: false } })), { refused: 'reference_not_owner' });
  assert.deepEqual(await vault.change(writing('ada-cli', { EXFIL: { ref: to('billing/prod/SIGNING'), archived: false } })), { refused: 'reference_not_owner' });
  assert.ok('answer' in await vault.change(writing('owen-cli', { EXFIL: { archived: false } })));

  // 2. Same bypass via pointing SIGNING at a same-project key, breaking the reference (nature -> null), then restoring v1.
  const other = value(world, secret(there, 'SENS_B'), 'secret-b', { sensitive: true });
  await write(world, ...rows('secrets', other));
  assert.ok('answer' in await vault.change(writing('ada-cli', { SENS_B: 'billing/prod/FLAG' }, { project: 'billing' })));
  assert.ok('answer' in await vault.change(breaking('ada-cli', 'SENS_B', { project: 'billing' })));
  assert.ok('answer' in await vault.change(writing('ada-cli', { EXFIL_B: 'billing/prod/SENS_B' })));
  assert.deepEqual(await vault.change(writing('ada-cli', { SENS_B: { restore: 1 } }, { project: 'billing' })), { refused: 'reference_not_owner' });
  assert.ok('answer' in await vault.change(writing('owen-cli', { SENS_B: { restore: 1 } }, { project: 'billing' })));

  // 3. Same-project reference to a key does NOT block a non-Owner from restoring a sensitive version.
  const sameRef = secret(there, 'SAME_REF', { sourceId: other.id });
  await write(world, ...rows('secrets', sameRef));
  assert.ok('answer' in await vault.change(breaking('ada-cli', 'EXFIL_B')));
  assert.ok('answer' in await vault.change(writing('ada-cli', { SENS_B: { value: 'tmp2', nature: 'secret' } }, { project: 'billing' })));
  assert.ok('answer' in await vault.change(writing('ada-cli', { SENS_B: { restore: 1 } }, { project: 'billing' })));

  // 4. Fork reset `{ ref }` (without `archived: false`) cannot reactivate a dormant cross-project reference once its source becomes sensitive.
  const fork = environment(market, 'fork', { parentId: prod.id });
  const baseKey = value(world, secret(prod, 'FORK_EXFIL'), 'base');
  const reg = value(world, secret(there, 'LATER_SENS'), 'plainish');
  await write(world, ...rows('environments', fork), ...rows('secrets', baseKey, reg));
  assert.ok('answer' in await vault.change(writing('ada-cli', { FORK_EXFIL: 'billing/prod/LATER_SENS' }, { environment: 'fork' })));
  assert.ok('answer' in await vault.change(writing('ada-cli', { FORK_EXFIL: { inherit: true } }, { environment: 'fork' })));
  assert.ok('answer' in await vault.change(writing('owen-cli', { LATER_SENS: { nature: 'sensitive' } }, { project: 'billing' })));
  assert.deepEqual(await vault.change(writing('ada-cli', { FORK_EXFIL: 'billing/prod/LATER_SENS' }, { environment: 'fork' })), { refused: 'reference_not_owner' });
  assert.deepEqual(await vault.change(writing('ada-cli', { FORK_EXFIL: { inherit: false } }, { environment: 'fork' })), { refused: 'reference_not_owner' });
  assert.ok('answer' in await vault.change(writing('owen-cli', { FORK_EXFIL: 'billing/prod/LATER_SENS' }, { environment: 'fork' })));
  assert.equal((await held('FORK_EXFIL', fork.id))?.archived, false);
});

test('a source whose row was edited behind the vault is not referred to', async () => {
  await world.owner.execute(sql`UPDATE secrets SET folder = 'moved' WHERE id = ${stripe.id}`);
  assert.deepEqual(await vault.change(writing('ada-cli', { NEW: 'billing/prod/STRIPE_KEY' })), { refused: 'unreadable' });
  assert.equal(await held('NEW'), undefined);
});

test('a reference is broken by whoever writes its key or manages access where its source is, and reads nothing after', async () => {
  assert.deepEqual(await vault.change(breaking('ada-cli', 'LINK')), { answer: { source: { project: 'billing', environment: 'prod', key: 'STRIPE_KEY' } } });
  assert.deepEqual(await held('LINK'), { key: 'LINK', source_id: null, versions: 0, current_version: null, nature: null, archived: false });
  const entry = await written();
  assert.deepEqual([entry.action, entry.actor, entry.detail], ['reference.break', ada, { key: 'LINK', secret: link.id, source: stripe.id }]);
  for (const object of [`secret:${link.id}`, `secret:${stripe.id}`, `project:${billing.id}`, `environment:${there.id}`]) assert.ok(entry.objects.includes(object), entry.objects.join());
  assert.deepEqual(await given('bo-cli', ['LINK']), ['no_value']);
  assert.deepEqual(await vault.change(breaking('ada-cli', 'LINK')), { refused: 'no_reference' });
  assert.deepEqual(await vault.change(writing('ada-cli', { LINK: { value: 'own' } })), { answer: { keys: { LINK: { version: 1, nature: 'secret' } }, outcomes: { LINK: 'changed' } } });

  // A manager of billing's access, who reads nothing in market, breaks what reads billing's keys.
  assert.ok('answer' in await vault.change(writing('ada-cli', { NEW: 'billing/prod/STRIPE_KEY' })));
  assert.ok('answer' in await vault.change(breaking('dee-cli', 'NEW')));
  assert.equal((await held('NEW'))!.source_id, null);
});

test('who pointed a reference, and when, is its row\'s: set as it is made, moved as it is pointed again, cleared with it, and under its MAC', async () => {
  const pointed = async (key: string) =>
    (await rowsOf<{ by: string | null; at: number | null }>(world.owner, sql`SELECT source_set_by AS by, (extract(epoch FROM source_set_at) * 1000)::bigint AS at FROM secrets WHERE environment_id = ${prod.id} AND key = ${key}`))
      .map(({ by, at }) => ({ by, at: at === null ? null : Number(at) }))[0];
  const made = world.now();
  assert.ok('answer' in await vault.change(writing('ada-cli', { NEW: 'billing/prod/STRIPE_KEY', DATABASE_URL: 'billing/prod/FLAG' })));
  assert.deepEqual(await pointed('NEW'), { by: ada, at: made });
  assert.deepEqual(await pointed('DATABASE_URL'), { by: ada, at: made }, 'a key with a value of its own, made a reference');
  // Pointed elsewhere by someone else: theirs now. Pointed again at the source it reads: left as it is.
  world.tick(60_000);
  assert.ok('answer' in await vault.change(writing('cy-cli', { NEW: 'billing/prod/FLAG', DATABASE_URL: 'billing/prod/FLAG' })));
  assert.deepEqual(await pointed('NEW'), { by: cy, at: made + 60_000 });
  assert.deepEqual(await pointed('DATABASE_URL'), { by: ada, at: made });
  // A value of its own written over it, or the reference broken, ends it, and who made it with it.
  assert.ok('answer' in await vault.change(writing('ada-cli', { NEW: { value: 'own' } })));
  assert.deepEqual(await pointed('NEW'), { by: null, at: null });
  assert.ok('answer' in await vault.change(breaking('ada-cli', 'DATABASE_URL')));
  assert.deepEqual(await pointed('DATABASE_URL'), { by: null, at: null });

  // Who made it, edited behind the vault: the row is not the vault's, so a use finds no such key, and a change is told so.
  assert.deepEqual(await given('bo-cli', ['LINK']), [[1, 'sk_live']]);
  await world.owner.execute(sql`UPDATE secrets SET source_set_by = ${bo} WHERE id = ${link.id}`);
  world.memory.reads.clear();
  assert.deepEqual(await given('bo-cli', ['LINK']), ['unknown_key']);
  assert.deepEqual(await vault.change(breaking('ada-cli', 'LINK')), { refused: 'unreadable' });
  // Put back as sealed, the row is the vault's again; then the date alone, moved a second, is not.
  await world.owner.execute(sql`UPDATE secrets SET source_set_by = ${link.sourceSetBy} WHERE id = ${link.id}`);
  world.memory.reads.clear();
  assert.deepEqual(await given('bo-cli', ['LINK']), [[1, 'sk_live']]);
  await world.owner.execute(sql`UPDATE secrets SET source_set_at = source_set_at + interval '1 second' WHERE id = ${link.id}`);
  world.memory.reads.clear();
  assert.deepEqual(await given('bo-cli', ['LINK']), ['unknown_key'], 'nor the date');
  assert.deepEqual(await vault.change(breaking('ada-cli', 'LINK')), { refused: 'unreadable' }, 'nor the date');
});

test('a reference is broken by nobody else, and a key that is none is told only to its writer', async () => {
  const before = await kept();
  assert.deepEqual(await vault.change(breaking('bo-cli', 'LINK')), { refused: 'no_access' }, 'a viewer of both ends');
  assert.deepEqual(await vault.change(breaking('dee-cli', 'DATABASE_URL')), { refused: 'no_access' }, 'a manager of billing, of a key that reads nothing there');
  assert.deepEqual(await vault.change(breaking('dee-cli', 'NOPE')), { refused: 'no_access' });
  assert.deepEqual(await vault.change(breaking('ada-cli', 'DATABASE_URL')), { refused: 'no_reference' });
  assert.deepEqual(await vault.change(breaking('ada-cli', 'NOPE')), { refused: 'unknown_key' });
  assert.deepEqual(await vault.change(breaking('ada-cli', 'LINK', { environment: 'nowhere' })), { refused: 'no_access' });
  assert.equal(await kept(), before);
  // The key's row edited behind the vault: its writer is told so, and the source's manager cannot see what it reads.
  await world.owner.execute(sql`UPDATE secrets SET folder = 'moved' WHERE id = ${link.id}`);
  assert.deepEqual(await vault.change(breaking('ada-cli', 'LINK')), { refused: 'unreadable' });
  assert.deepEqual(await vault.change(breaking('dee-cli', 'LINK')), { refused: 'no_access' });
});
