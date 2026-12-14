import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { after, beforeEach, test } from 'node:test';

import { INSTANCE_ROLES, ROLES } from '@coffre/core/access';
import { deriveLogKey, sealEntry, type LogFields } from '@coffre/core/audit';
import { asEnvironmentId, asOperationId, asProjectId, asSecretId, asSecretVersionId, newSecretVersionId } from '@coffre/core/brands';
import { encrypt, ownerKey, type SecretContext } from '@coffre/core/envelope';
import type { Transaction } from '@coffre/db';
import { rowsOf } from '@coffre/db/dialect';
import { auditArchive, credentials, environments, grants, principals, projects, secrets, secretVersions } from '@coffre/db/schema';
import { sql } from 'drizzle-orm';

import { adopt, adopted } from '../src/adopt.ts';
import { keyOf, sealedBy, shapeOf, type Fresh } from '../src/rows.ts';
import { MIRRORED, Signer, type Finding } from '../src/signer.ts';
import { ADOPT_AGAIN_MS, SignerHost } from '../src/signer-host.ts';
import { use, type Value } from '../src/use.ts';
import { emptyDatabase, memoryStore, objectStorage, openTestVault } from './database.ts';
import { amend, ask, credential, environment, grant, principal, project, rows, secret, user, value, write } from './world.ts';

const seed = randomBytes(32);
const vault = { ...(await openTestVault()), keys: [keyOf(seed)] };
after(() => vault.close());
const config = { keks: vault.keks, owners: ['root@acme.example'], signingKeys: [seed] };
const [ada, root] = [user('ada'), user('root')];

let store: ReturnType<typeof memoryStore>;
const signer = () => Signer.open({ db: vault.db, keys: vault.keys, now: vault.now, store, keepUsesDays: 90 });
const adopting = async (by?: Signer) => adopt(by ?? (await signer()), vault, config);
async function signed(on?: Signer, full = false): Promise<Finding[]> {
  const running = on ?? (await signer());
  for (const hash of vault.woken.splice(0)) await running.wake(hash);
  await running.run(full);
  return running.take();
}

beforeEach(async () => {
  await emptyDatabase(vault.owner);
  vault.woken.length = 0;
  store = memoryStore();
});

const count = async (table: string, where = sql`true`) => (await rowsOf<{ n: number }>(vault.owner, sql`SELECT count(*)::int AS n FROM ${sql.identifier(table)} WHERE ${where}`))[0]!.n;
const unsealed = async () => {
  let n = 0;
  for (const table of MIRRORED) n += await count(shapeOf(table).name, sql`octet_length(mac) = 0`);
  return n;
};

let seq = 0n;
async function archived(action: string, metadata: object, more: Partial<LogFields> & { forged?: boolean } = {}): Promise<void> {
  const { forged, ...given } = more;
  const key = deriveLogKey(given.author ?? 'vault', seed);
  const fields: LogFields = {
    seq: (seq += 1n), author: key.author, keyId: key.keyId, occurredAt: Date.UTC(2026, 9, 1), actor: ada, action, decision: 'allow', code: null, subjectPrincipal: null,
    projectId: null, environmentId: null, secretId: null, secretVersionId: null, operationId: null, requestId: null, sourceIp: null, relatedSeq: null, metadata: JSON.stringify(metadata), ...given,
  };
  const prevHash = randomBytes(32);
  const { mac, hash } = sealEntry(forged === true ? { ...key, key: randomBytes(32) } : key, prevHash, fields);
  await vault.owner.insert(auditArchive).values({
    ...fields,
    projectId: fields.projectId === null ? null : asProjectId(fields.projectId),
    environmentId: fields.environmentId === null ? null : asEnvironmentId(fields.environmentId),
    secretId: fields.secretId === null ? null : asSecretId(fields.secretId),
    secretVersionId: fields.secretVersionId === null ? null : asSecretVersionId(fields.secretVersionId),
    operationId: fields.operationId === null ? null : asOperationId(fields.operationId),
    prevHash,
    mac,
    hash,
  });
}

async function value14(of: Fresh<typeof secrets>, text: string, more: { sensitive?: boolean; plain?: boolean; owner?: string } = {}): Promise<Fresh<typeof secrets>> {
  const ids = { projectId: of.projectId, environmentId: of.environmentId, secretId: of.id };
  const named: SecretContext = { ...ids, ...(more.owner === undefined ? {} : { owner: ownerKey(more.owner) }), ...(more.sensitive ? { sensitive: true } : {}) };
  const dek = randomBytes(32);
  const wrapped = await vault.keks.wrap(dek, named);
  const version = of.versions + 1;
  const row = {
    id: newSecretVersionId(), secretId: of.id, version, envelopeVersion: 1, ...encrypt(Buffer.from(text), ids, dek), wrappedDek: wrapped.bytes, kekProvider: wrapped.kekProvider, kekId: wrapped.kekId, kekVersion: wrapped.kekVersion,
    createdAt: new Date(0), firstWrittenAt: new Date(0), createdBy: ada, plaintext: more.plain ? text : null, sensitive: more.sensitive === true,
  };
  versions.push(row);
  return { ...of, versions: version, currentVersion: version, nature: more.sensitive ? 'sensitive' : more.plain ? 'plain' : 'secret' };
}
const versions: (typeof secretVersions.$inferInsert)[] = [];

async function upgraded() {
  const market = project('market');
  const [prod, vaulted, gone] = [environment(market, 'prod'), environment(market, 'vault'), environment(market, 'old~deleted-2026-10-05')];
  const dropped = project('legacy~deleted-2026-10-05');
  const within = environment(dropped, 'prod');
  const mine = environment(market, 'prod-ada', { parentId: prod.id, owner: ada });
  const database = await value14(await value14(secret(prod, 'DATABASE_URL'), 'postgres://old'), 'postgres://prod');
  const flag = await value14(secret(prod, 'FLAG'), 'on', { plain: true });
  const stripe = await value14(secret(prod, 'STRIPE_KEY'), 'sk_live', { sensitive: true });
  const own = await value14(secret(mine, 'DATABASE_URL'), 'postgres://ada', { owner: ada });
  const erased = { ...secret(prod, 'ERASED'), versions: 1, currentVersion: 1, nature: 'secret' as const };
  versions.push({ ...versions.at(-1)!, id: newSecretVersionId(), secretId: erased.id, version: 1, ciphertext: Buffer.alloc(0), wrappedDek: Buffer.alloc(0), plaintext: null, sensitive: false });
  await vault.owner.insert(projects).values([market, dropped]);
  await vault.owner.insert(environments).values([prod, vaulted, mine, gone, within]);
  await vault.owner.insert(secrets).values([database, flag, stripe, own, erased]);
  await vault.owner.insert(secretVersions).values(versions.splice(0));
  await vault.owner.insert(principals).values([principal(ada)]);
  await vault.owner.insert(grants).values([grant(ada, 'viewer', { project: market })]);
  await vault.owner.insert(credentials).values([credential('ada', ada)]);
  await archived('policy.change', { policy: { roles: { viewer: { ...ROLES.viewer, name: 'Reader' } }, instanceRoles: {}, protected: [vaulted, gone, within].map((place) => ({ projectId: place.projectId, environmentId: place.id, at: 0 })) } });
  await archived('settings.change', { serviceAccounts: { projects: { only: [market.id] }, environments: 'all' } });
  await archived('workload.freeze', { target: 'instance' }, { author: 'app', occurredAt: Date.UTC(2026, 9, 2) });
  return { market, prod, vaulted, mine, database, flag, stripe, own, erased };
}

async function reveal(label: string, place: string, keys: string[], mine = false): Promise<Record<string, string>> {
  const answer = await use(vault, ask(label, place, keys, { mine }));
  assert.ok(!('refused' in answer), JSON.stringify(answer));
  return Object.fromEntries(answer.values.map((each: Value) => [each.key, 'value' in each ? each.value.toString() : `refused: ${each.refused}`]));
}

test('a database as the upgrade leaves it is adopted: policy from the archive, every key wrapped again, every row sealed, then served', async () => {
  const w = await upgraded();
  assert.equal(await adopting(), 20);

  assert.deepEqual(await rowsOf(vault.owner, sql`SELECT id, name FROM roles WHERE NOT instance AND id = 'viewer'`), [{ id: 'viewer', name: 'Reader' }]);
  assert.equal(await count('roles'), Object.keys(ROLES).length + Object.keys(INSTANCE_ROLES).length);
  assert.deepEqual(await rowsOf(vault.owner, sql`SELECT slug FROM environments WHERE protected`), [{ slug: 'vault' }]);
  assert.deepEqual(await rowsOf(vault.owner, sql`SELECT service_accounts, workloads_frozen_at IS NOT NULL AS frozen FROM policy`), [{ service_accounts: JSON.stringify({ projects: { only: [w.market.id] }, environments: 'all' }), frozen: true }]);
  assert.deepEqual(await rowsOf(vault.owner, sql`SELECT id, role, status FROM principals ORDER BY id`), [{ id: ada, role: 'member', status: 'active' }, { id: root, role: 'owner', status: 'active' }]);
  assert.deepEqual(await rowsOf(vault.owner, sql`SELECT envelope_version AS format, count(*)::int AS n FROM secret_versions GROUP BY 1 ORDER BY 1`), [{ format: 1, n: 1 }, { format: 2, n: 5 }]);
  assert.deepEqual(await natures(), { 'prod DATABASE_URL': 'secret', 'prod FLAG': 'plain', 'prod STRIPE_KEY': 'sensitive', 'prod ERASED': 'sensitive', 'prod-ada DATABASE_URL': 'secret' });
  assert.equal(await unsealed(), 0);
  const [first] = await rowsOf<{ body: { action: string; detail: { archive: { seq: number }; rows: Record<string, number> } } }>(vault.owner, sql`SELECT body::jsonb AS body FROM log_pending`);
  assert.equal(first!.body.action, 'vault.adopt');
  assert.equal(first!.body.detail.archive.seq, Number(seq));
  assert.deepEqual(first!.body.detail.rows, { passkeys: 0, proxy_routes: 0, secret_versions: 5, projects: 2, environments: 5, secrets: 5, dismissed_keys: 0, principals: 2, grants: 1, roles: 12, policy: 1, identities: 0, bindings: 0, credentials: 1, device_logins: 0, enrollment_codes: 0, oauth_clients: 0 });

  assert.equal(await adopted(vault.db, vault.keys), false);
  assert.deepEqual(await signed(), []);
  assert.equal(await adopted(vault.db, vault.keys), true);

  assert.deepEqual(await reveal('ada', 'market/prod', ['DATABASE_URL', 'FLAG', 'STRIPE_KEY', 'ERASED']), {
    DATABASE_URL: 'postgres://prod',
    FLAG: 'on',
    STRIPE_KEY: 'refused: sensitive',
    ERASED: 'refused: unreadable',
  });
  await amend(vault, 'principals', sql`id = ${ada}`, { role: 'owner' });
  assert.deepEqual(await reveal('ada', 'market/prod-ada', ['DATABASE_URL']), { DATABASE_URL: 'postgres://ada' });
  const running = await signer();
  assert.deepEqual(await signed(running), []);
  assert.deepEqual(await signed(running, true), []);
});

async function natures(): Promise<Record<string, string | null>> {
  const found = await rowsOf<{ name: string; nature: string | null }>(vault.owner, sql`SELECT e.slug || ' ' || s.key AS name, s.nature FROM secrets s JOIN environments e ON e.id = s.environment_id`);
  return Object.fromEntries(found.map(({ name, nature }) => [name, nature]));
}

test("a secret's row says what its current value opened as, whatever the rows said before the adoption", async () => {
  const w = await upgraded();
  await vault.owner.execute(sql`UPDATE secrets SET nature = 'plain' WHERE id IN (${w.stripe.id}, ${w.database.id}, ${w.erased.id})`);
  await vault.owner.execute(sql`UPDATE secret_versions SET envelope_version = 2 WHERE secret_id = ${w.own.id}`);
  await vault.owner.execute(sql`UPDATE secret_versions SET plaintext = 'postgres://old' WHERE secret_id = ${w.database.id} AND version = 1`);
  assert.notEqual(await adopting(), false);
  assert.deepEqual(await natures(), { 'prod DATABASE_URL': 'secret', 'prod FLAG': 'plain', 'prod STRIPE_KEY': 'sensitive', 'prod ERASED': 'sensitive', 'prod-ada DATABASE_URL': 'sensitive' });
  assert.equal(await unsealed(), 0);
});

async function racing<A, B>(hold: (tx: Transaction) => Promise<A>, then: (tx: Transaction) => Promise<B>): Promise<boolean> {
  const [running] = await vault.owner.transaction(async (tx) => {
    await hold(tx);
    const adoption = adopting().then((found) => found !== false);
    let settled = false;
    adoption.then(() => (settled = true), () => (settled = true));
    for (;;) {
      const waitRows = await rowsOf<{ waiting: number }>(tx, sql`SELECT count(*)::int AS waiting FROM pg_locks WHERE NOT granted AND pg_backend_pid() = ANY(pg_blocking_pids(pid))`);
      if ((waitRows[0]?.waiting ?? 0) > 0 || settled) break;
    }
    await then(tx);
    return [adoption];
  });
  return running!;
}

const sealedRow = async (id: string) => {
  const [row] = await vault.owner.select().from(secrets).where(sql`${secrets.id} = ${id}`);
  return sealedBy(vault.keys, secrets, row!) !== undefined;
};

test("a row a writer changes while the adoption runs is sealed with its current value's nature, or not at all", async () => {
  const w = await upgraded();
  await vault.owner.execute(sql`UPDATE secrets SET current_version = NULL, nature = NULL WHERE id = ${w.stripe.id}`);
  assert.equal(
    await racing(
      (tx) => tx.execute(sql`UPDATE projects SET name = name WHERE id = ${w.market.id}`),
      (tx) => tx.execute(sql`UPDATE secrets SET current_version = 1, nature = 'plain' WHERE id = ${w.stripe.id}`),
    ),
    true,
  );
  assert.equal((await natures())['prod STRIPE_KEY'], 'sensitive');
  assert.equal(await sealedRow(w.stripe.id), true);

  await emptyDatabase(vault.owner);
  store = memoryStore();
  const again = await upgraded();
  await vault.owner.execute(sql`UPDATE secret_versions SET plaintext = 'postgres://old' WHERE secret_id = ${again.database.id} AND version = 1`);
  await vault.owner.execute(sql`UPDATE secrets SET versions = 1, current_version = 1, nature = 'plain' WHERE id = ${again.database.id}`);
  assert.equal(
    await racing(
      (tx) => tx.execute(sql`UPDATE secrets SET versions = 2, current_version = 2 WHERE id = ${again.database.id}`),
      async () => {},
    ),
    true,
  );
  assert.deepEqual(await rowsOf(vault.owner, sql`SELECT current_version, nature FROM secrets WHERE id = ${again.database.id}`), [{ current_version: 2, nature: 'plain' }]);
  assert.equal(await sealedRow(again.database.id), false);
});

test('a fresh database is adopted with the roles as they ship and the Owners the configuration names, then served', async () => {
  assert.equal(await adopting(), 0);
  assert.deepEqual(await rowsOf(vault.owner, sql`SELECT id, role, status FROM principals`), [{ id: root, role: 'owner', status: 'active' }]);
  assert.deepEqual(await rowsOf(vault.owner, sql`SELECT service_accounts, workloads_frozen_at FROM policy`), [{ service_accounts: '{"projects":"all","environments":"all"}', workloads_frozen_at: null }]);
  assert.deepEqual(await rowsOf(vault.owner, sql`SELECT id, name FROM roles WHERE NOT instance AND id = 'viewer'`), [{ id: 'viewer', name: ROLES.viewer.name }]);
  assert.equal(await unsealed(), 0);
  const [first] = await rowsOf<{ detail: { archive: null } }>(vault.owner, sql`SELECT body::jsonb -> 'detail' AS detail FROM log_pending`);
  assert.equal(first!.detail.archive, null);
  const running = await signer();
  assert.deepEqual(await signed(running), []);

  const market = project('market');
  const prod = environment(market, 'prod');
  await write(vault, ...rows('projects', market), ...rows('environments', prod), ...rows('secrets', value(vault, secret(prod, 'API_KEY'), 'k')), ...rows('credentials', credential('root', root)));
  assert.deepEqual(await reveal('root', 'market/prod', ['API_KEY']), { API_KEY: 'k' });
  assert.deepEqual(await signed(running), []);
  assert.deepEqual(await signed(running, true), []);
});

async function untouched(): Promise<void> {
  assert.equal(await count('roles'), 0);
  assert.equal(await count('policy'), 0);
  assert.equal(await count('log_pending'), 0);
  assert.equal(await count('secret_versions', sql`envelope_version <> 1`), 0);
  assert.equal(await count('principals', sql`octet_length(mac) <> 0`), 0);
  assert.ok((await signer()).blank);
}

test("a policy.change in the vault's name it did not write stops the adoption, and so does a settings.change", async () => {
  await upgraded();
  await vault.owner.execute(sql`UPDATE audit_archive SET metadata = ${JSON.stringify({ policy: { roles: {}, instanceRoles: {}, protected: [] } })} WHERE action = 'policy.change'`);
  await assert.rejects(adopting(), /newest policy\.change, entry \d+ of audit_archive, does not carry its vault's MAC/);
  await untouched();

  await emptyDatabase(vault.owner);
  await upgraded();
  await archived('settings.change', { serviceAccounts: { projects: 'all', environments: 'all' } }, { forged: true });
  await assert.rejects(adopting(), /newest settings\.change, entry \d+ of audit_archive, does not carry its vault's MAC/);
  await untouched();
});

test('a value marked plain that is not its plaintext column stops the adoption, and so does a value that does not open as its row says', async () => {
  const w = await upgraded();
  await vault.owner.execute(sql`UPDATE secret_versions SET plaintext = 'postgres://prod' WHERE secret_id = ${w.database.id} AND version = 1`);
  await assert.rejects(adopting(), /version 1 of secret .* is marked plain, and its value is not its plaintext column/);
  await untouched();

  await vault.owner.execute(sql`UPDATE secret_versions SET plaintext = NULL, sensitive = false WHERE secret_id = ${w.stripe.id}`);
  await vault.owner.execute(sql`UPDATE secret_versions SET plaintext = NULL WHERE secret_id = ${w.database.id}`);
  await assert.rejects(adopting(), /version 1 of secret .* does not open/);
  await untouched();

  await vault.owner.execute(sql`UPDATE secret_versions SET sensitive = true WHERE secret_id = ${w.stripe.id}`);
  await vault.owner.execute(sql`UPDATE secret_versions v SET ciphertext = o.ciphertext, iv = o.iv, auth_tag = o.auth_tag FROM secret_versions o WHERE v.secret_id = ${w.database.id} AND o.secret_id = v.secret_id AND o.version <> v.version`);
  await assert.rejects(adopting(), /version \d of secret .* does not open: .*(authenticate|auth)/i);
  await untouched();
});

test("an adoption cut off by a reset of the signer's object is said by the next host, in the log and the status, has written nothing, and is done once it fits", async (t) => {
  await upgraded();
  const logged = t.mock.method(console, 'error', () => {});
  let slow = true;
  let stuck: ((error: Error) => void) | undefined;
  let wrapping!: () => void;
  const reached = new Promise<void>((resolve) => (wrapping = resolve));
  const keks = new Proxy(vault.keks, {
    get(keks, key) {
      const own = keks[key as keyof typeof keks] as unknown;
      if (typeof own !== 'function') return own;
      if (key !== 'wrap' || !slow) return own.bind(keks) as unknown;
      return () => {
        wrapping();
        return new Promise((_, reject) => (stuck ??= reject));
      };
    },
  });
  const host = (storage: ReturnType<typeof objectStorage>) => new SignerHost({ storage, alone: (run) => run(), keys: vault.keys, db: vault.db, now: vault.now, keepUsesDays: 90, adopting: { ...config, keks } });
  const started = new Date(vault.now()).toISOString();
  const storage = objectStorage();
  const cut = host(storage).adopt();
  await reached;
  const kept = objectStorage();
  for (const [key, value] of storage.kept) kept.kept.set(key, structuredClone(value));
  stuck!(new Error('reset'));
  await cut;
  await untouched();

  slow = false;
  vault.tick(1000);
  const next = host(kept);
  assert.equal(await next.adopt(), false);
  const said = `the adoption started at ${started} never returned: Cloudflare resets the signer's call past 30 s, and 0.16.0 adopts what fits in one call`;
  assert.deepEqual((await next.status()).adoption, { at: Date.parse(started), error: said });
  const lines = () => logged.mock.calls.filter((call) => String(call.arguments[0]).includes('never returned'));
  assert.deepEqual(lines().map((call) => call.arguments[0]), [`coffre: ${said}`]);
  assert.equal(await next.adopt(), false);
  assert.equal(lines().length, 1);
  await untouched();

  vault.tick(ADOPT_AGAIN_MS);
  assert.equal(await next.adopt(), true);
  assert.deepEqual(await rowsOf(vault.owner, sql`SELECT envelope_version AS format, count(*)::int AS n FROM secret_versions GROUP BY 1 ORDER BY 1`), [{ format: 1, n: 1 }, { format: 2, n: 5 }]);
  assert.equal(kept.kept.has('adopting since'), false);
});

test("an adoption cut off after its entry was signed is said once, by whichever call opens the signer first, an alarm included", async (t) => {
  await upgraded();
  const logged = t.mock.method(console, 'error', () => {});
  const host = (storage: ReturnType<typeof objectStorage>) => new SignerHost({ storage, alone: (run) => run(), keys: vault.keys, db: vault.db, now: vault.now, keepUsesDays: 90, adopting: config });
  const storage = objectStorage();
  assert.equal(await host(storage).adopt(), true);
  const started = vault.now() - 40_000;
  storage.kv.put('adopting since', started);
  const lines = () => logged.mock.calls.filter((call) => String(call.arguments[0]).includes('never returned'));

  const next = host(storage);
  await next.alarm();
  assert.deepEqual(
    lines().map((call) => call.arguments[0]),
    [`coffre: the adoption started at ${new Date(started).toISOString()} never returned: Cloudflare resets the signer's call past 30 s, and 0.16.0 adopts what fits in one call`],
  );
  assert.equal(storage.kept.has('adopting since'), false);
  assert.equal(await next.adopt(), true);
  assert.equal((await next.status()).adoption, null);
  assert.equal((await host(storage).adopt()), true);
  assert.equal(lines().length, 1);
});

test('a database is adopted once: again, it changes nothing, and two vaults at once adopt it once', async () => {
  await upgraded();
  assert.notEqual(await adopting(), false);
  const before = await rowsOf(vault.owner, sql`SELECT body FROM log_pending`);
  assert.equal(await adopting(), false);
  assert.deepEqual(await rowsOf(vault.owner, sql`SELECT body FROM log_pending`), before);
  assert.deepEqual(await signed(), []);
  assert.equal(await adopting(), false);

  await emptyDatabase(vault.owner);
  store = memoryStore();
  await upgraded();
  assert.deepEqual((await Promise.all([adopting(), adopting()])).map((found) => found !== false).sort(), [false, true]);
  assert.equal(await count('log_pending'), 1);
  assert.deepEqual(await signed(), []);
});

test('a signer that died before signing the adoption finds its entry, and only fills its mirror and signs it', async () => {
  await upgraded();
  assert.notEqual(await adopting(), false);
  const dying = await signer();
  store.down = true;
  await assert.rejects(dying.run(false), /storage is down/);
  store.down = false;
  assert.equal(await adopted(vault.db, vault.keys), false);
  const quick = await signer();
  await assert.rejects(quick.sign(await quick.read(false)), /signed by a run that reads the rows it sealed/);

  const next = await signer();
  assert.deepEqual(await signed(next), []);
  assert.equal(await adopted(vault.db, vault.keys), true);
  assert.deepEqual(await rowsOf(vault.owner, sql`SELECT body::jsonb ->> 'action' AS action FROM log`), [{ action: 'vault.adopt' }]);
  await amend(vault, 'principals', sql`id = ${ada}`, { role: 'auditor' });
  assert.deepEqual(await signed(next), []);
  assert.deepEqual(await signed(next, true), []);

  await vault.owner.execute(sql`UPDATE principals SET mac = (SELECT mac FROM principals WHERE id = ${root}) WHERE id = ${ada}`);
  assert.deepEqual((await signed(next, true)).map((each) => each.found), ['row']);
});

const emptied = () => vault.owner.execute(sql`TRUNCATE log, log_pending, log_head, log_tiles, log_index`);

test('a database whose log was emptied behind its signer is not adopted again, and what was planted in it stays unsealed', async () => {
  await upgraded();
  assert.notEqual(await adopting(), false);
  const running = await signer();
  assert.deepEqual(await signed(running), []);
  const mallory = user('mallory');
  await vault.owner.insert(principals).values(principal(mallory, { role: 'owner' }));
  await vault.owner.insert(credentials).values(credential('mallory', mallory));
  await emptied();
  await vault.owner.execute(sql`DELETE FROM roles; DELETE FROM policy`);
  await assert.rejects(adopting(running), /its signer has signed one or is told of one: someone emptied it/);
  await assert.rejects(adopting(), /someone emptied it/);
  assert.equal(await count('principals', sql`id = ${mallory} AND octet_length(mac) = 0`), 1);
  assert.equal(await count('roles'), 0);
  assert.equal(await adopted(vault.db, vault.keys), false);

  await emptyDatabase(vault.owner);
  store = memoryStore();
  await upgraded();
  assert.notEqual(await adopting(), false);
  await emptied();
  await assert.rejects(adopting(), /someone emptied it/);

  await emptyDatabase(vault.owner);
  store = memoryStore();
  await upgraded();
  const told = await signer();
  assert.notEqual(await adopting(told), false);
  await emptied();
  await vault.owner.execute(sql`DELETE FROM roles; DELETE FROM policy`);
  await vault.owner.insert(principals).values(principal(mallory, { role: 'owner' }));
  await vault.owner.insert(credentials).values(credential('mallory', mallory));
  assert.deepEqual((await signed(told)).map((each) => each.found), ['missing']);
  await assert.rejects(adopting(told), /someone emptied it/);
  await assert.rejects(adopting(), /someone emptied it/);
  assert.equal(await count('principals', sql`id = ${mallory} AND octet_length(mac) = 0`), 1);
  assert.equal(await adopted(vault.db, vault.keys), false);
});

test('an entry that waited before the adoption is refused, and the adoption follows', async () => {
  await upgraded();
  await vault.owner.execute(sql`INSERT INTO log_pending (kept, body, mac) VALUES (true, '{}', ${randomBytes(36)})`);
  assert.equal(await adopting(), false);
  const running = await signer();
  assert.deepEqual((await signed(running)).map((each) => each.found), ['forged']);
  assert.equal(await count('log_head'), 1);
  assert.equal(await adopted(vault.db, vault.keys), false);
  assert.notEqual(await adopting(running), false);
  assert.deepEqual(await signed(running), []);
  assert.equal(await adopted(vault.db, vault.keys), true);
});

test('a full read that fails with the adoption waiting fails the run with its own error, and the next run signs it', async () => {
  await upgraded();
  const running = await signer();
  assert.notEqual(await adopting(running), false);
  const read = running.read.bind(running);
  running.read = (full) => (full ? Promise.reject(new Error('a table flooded')) : read(full));
  await assert.rejects(running.run(true), /a table flooded/);
  assert.equal(running.dead, false);
  assert.equal(await adopted(vault.db, vault.keys), false);
  running.read = read;
  assert.deepEqual(await signed(running), []);
  assert.equal(await adopted(vault.db, vault.keys), true);
});

test('adoption cannot seal a proxy route in a database with no log', async () => {
  await vault.owner.execute(sql`INSERT INTO proxy_routes(name, definition, digest, saved_by, saved_at) VALUES ('route', '{}', repeat('a',64), 'user:root', now())`);
  await assert.rejects(adopting(), /already contains proxy routes/);
});

test('adoption refuses a passkey registered before the vault took ownership', async () => {
  await vault.owner.execute(sql`INSERT INTO principals (id, status, role, generation, created_at, created_by, status_changed_at, status_changed_by) VALUES ('user:holder', 'active', 'member', 0, now(), 'user:holder', now(), 'user:holder')`);
  await vault.owner.execute(sql`INSERT INTO passkeys (id, principal, generation, credential_id, public_key, algorithm, name, created_at, created_by)
      SELECT gen_random_uuid(), id, generation, decode(repeat('00',32),'hex'), decode('00','hex'), -7, 'stray', now(), id FROM principals LIMIT 1`);
  await assert.rejects(adopting(), /already contains passkeys/);
});
