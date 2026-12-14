import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { after, beforeEach, test } from 'node:test';

import { ROLES } from '@coffre/core/access';
import { newSecretVersionId } from '@coffre/core/brands';
import { rowsOf } from '@coffre/db/dialect';
import { credentials, environments, principals, projects, secrets, secretVersions } from '@coffre/db/schema';
import { sql } from 'drizzle-orm';

import { adopt, adopted } from '../src/adopt.ts';
import { keyOf, shapeOf } from '../src/rows.ts';
import { MIRRORED, Signer, type Finding } from '../src/signer.ts';
import { ADOPT_AGAIN_MS, SignerHost } from '../src/signer-host.ts';
import { use, type Value } from '../src/use.ts';
import { emptyDatabase, memoryStore, objectStorage, openTestVault } from './database.ts';
import { amend, ask, credential, environment, principal, project, rows, secret, user, value, write } from './world.ts';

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

async function existingMember() {
  await vault.owner.insert(principals).values(principal(ada));
}

async function reveal(label: string, place: string, keys: string[]): Promise<Record<string, string>> {
  const answer = await use(vault, ask(label, place, keys));
  assert.ok(!('refused' in answer), JSON.stringify(answer));
  return Object.fromEntries(answer.values.map((each: Value) => [each.key, 'value' in each ? each.value.toString() : `refused: ${each.refused}`]));
}

test('without an archive, an envelope from 0.14 still stops adoption before any row is sealed', async () => {
  const market = project('market');
  const prod = environment(market, 'prod');
  const key = secret(prod, 'API_KEY');
  await vault.owner.insert(projects).values(market);
  await vault.owner.insert(environments).values(prod);
  await vault.owner.insert(secrets).values(key);
  await vault.owner.insert(secretVersions).values({
    id: newSecretVersionId(), secretId: key.id, version: 1, envelopeVersion: 1, ciphertext: randomBytes(32),
    wrappedDek: randomBytes(32), iv: randomBytes(12), authTag: randomBytes(16), kekProvider: 'local', kekId: 'old', kekVersion: '1',
    createdAt: new Date(0), firstWrittenAt: new Date(0), createdBy: ada, sensitive: false, plaintext: null,
  });
  await assert.rejects(adopting(), /finish the upgrade from 0\.14 with a 0\.16 vault/);
  await untouched();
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

test("a reset before adoption commits is reported once, and the next host retries after the delay", async (t) => {
  const logged = t.mock.method(console, 'error', () => {});
  const kept = objectStorage();
  const started = new Date(vault.now()).toISOString();
  kept.kv.put('adopting since', vault.now());
  vault.tick(1000);
  const next = new SignerHost({ storage: kept, alone: (run) => run(), keys: vault.keys, db: vault.db, now: vault.now, keepUsesDays: 90, adopting: config });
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
  assert.equal(await adopted(vault.db, vault.keys), true);
  assert.equal(kept.kept.has('adopting since'), false);
});

test("an adoption cut off after its entry was signed is said once, by whichever call opens the signer first, an alarm included", async (t) => {
  await existingMember();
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
  await existingMember();
  assert.notEqual(await adopting(), false);
  const before = await rowsOf(vault.owner, sql`SELECT body FROM log_pending`);
  assert.equal(await adopting(), false);
  assert.deepEqual(await rowsOf(vault.owner, sql`SELECT body FROM log_pending`), before);
  assert.deepEqual(await signed(), []);
  assert.equal(await adopting(), false);

  await emptyDatabase(vault.owner);
  store = memoryStore();
  await existingMember();
  assert.deepEqual((await Promise.all([adopting(), adopting()])).map((found) => found !== false).sort(), [false, true]);
  assert.equal(await count('log_pending'), 1);
  assert.deepEqual(await signed(), []);
});

test('a signer that died before signing the adoption finds its entry, and only fills its mirror and signs it', async () => {
  await existingMember();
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
  await existingMember();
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
  await existingMember();
  assert.notEqual(await adopting(), false);
  await emptied();
  await assert.rejects(adopting(), /someone emptied it/);

  await emptyDatabase(vault.owner);
  store = memoryStore();
  await existingMember();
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
  await existingMember();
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
  await existingMember();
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
