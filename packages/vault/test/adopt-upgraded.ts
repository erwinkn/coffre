import assert from 'node:assert/strict';
import { after, test } from 'node:test';

import { KekRegistry, keyCheckOf, LocalKekProvider } from '@coffre/core/kek';
import { openDatabase } from '@coffre/db/connect';
import { rowsOf } from '@coffre/db/dialect';
import { sql } from 'drizzle-orm';

import { adopt, adopted } from '../src/adopt.ts';
import { keyOf, shapeOf } from '../src/rows.ts';
import { MIRRORED, Signer } from '../src/signer.ts';
import { memoryOf, use, type Value } from '../src/use.ts';
import { memoryStore, type TestVault } from './database.ts';
import { vaultWorker } from './workers/boot.ts';
import { ask, credential, environment, project, rows, secret, user, value, write } from './world.ts';

const cluster = new URL(process.env.DATABASE_URL ?? '');
const urlOf = (database: string, login?: string) => {
  const url = new URL(cluster);
  url.pathname = `/${database}`;
  if (login !== undefined) [url.username, url.password] = login.split(':') as [string, string];
  return url.toString();
};
const SEED = Buffer.alloc(32, 8);
const keks = new KekRegistry(new LocalKekProvider(Buffer.alloc(32, 7), 'k'));

const WORKERS = 'coffre_upgraded_workers';
{
  const cluster = await openDatabase(urlOf('postgres'));
  await cluster.db.execute(sql.raw(`DROP DATABASE IF EXISTS ${WORKERS}`));
  await cluster.db.execute(sql.raw(`CREATE DATABASE ${WORKERS} TEMPLATE coffre_upgraded`));
  await cluster.close();
}

async function vaultOn(database: string): Promise<TestVault> {
  const [owner, own] = await Promise.all([openDatabase(urlOf(database)), openDatabase(urlOf(database, 'coffre_vault_runtime:local-vault-only'))]);
  const woken: Buffer[] = [];
  let now = Date.now();
  const vault: TestVault = {
    db: own.db, owner: owner.db, keys: [keyOf(SEED)], keks, cap: { count: 1000, windowMs: 15 * 60_000 }, passkeys: 'off', workloads: { noReads: false, useOnly: false }, memory: memoryOf(2), refused: new Map(), owners: [],
    about: { kek: { provider: 'local', id: 'k' }, previous: [], checks: [keyCheckOf(SEED)] },
    now: () => now, tick: (ms) => void (now += ms), wake: (hash) => void woken.push(hash), woken,
    close: async () => void (await Promise.all([owner.close(), own.close()])),
  };
  after(() => vault.close());
  return vault;
}

async function adoptedOn(vault: TestVault): Promise<Signer> {
  const signer = await Signer.open({ db: vault.db, keys: vault.keys, now: vault.now, store: memoryStore(), keepUsesDays: 90 });
  assert.notEqual(await adopt(signer, vault, { keks, owners: ['root@acme.example'], signingKeys: [SEED] }), false);
  for (const table of MIRRORED) assert.deepEqual(await rowsOf(vault.owner, sql`SELECT count(*)::int AS n FROM ${table} WHERE octet_length(mac) = 0`), [{ n: 0 }], shapeOf(table).name);
  assert.deepEqual(await runOf(signer, vault), []);
  assert.equal(await adopted(vault.db, vault.keys), true);
  return signer;
}
async function runOf(signer: Signer, vault: TestVault, full = false) {
  for (const hash of vault.woken.splice(0)) await signer.wake(hash);
  await signer.run(full);
  return signer.take();
}
async function reveal(vault: TestVault, token: Buffer, place: string, keys: string[]) {
  const answer = await use(vault, { ...ask('', place, keys), token });
  assert.ok(!('refused' in answer), JSON.stringify(answer));
  return Object.fromEntries(answer.values.map((each: Value) => [each.key, 'value' in each ? each.value.toString() : `refused: ${each.refused}`]));
}

test('the schema upgrade alone does not let 0.17 adopt 0.14 data', async () => {
  const vault = await vaultOn('coffre_upgraded');
  await assert.rejects(adoptedOn(vault), /finish the upgrade from 0\.14 with a 0\.16 vault/);
  assert.equal(await adopted(vault.db, vault.keys), false);
  assert.deepEqual(await rowsOf(vault.owner, sql`SELECT * FROM log_pending`), []);
  assert.deepEqual(await rowsOf(vault.owner, sql`SELECT * FROM policy`), []);
});

test('a fresh database is adopted with its Owners, then served by the new engine and checked by the signer', async () => {
  const vault = await vaultOn('coffre_fresh');
  const signer = await adoptedOn(vault);
  const root = user('root');
  assert.deepEqual(await rowsOf(vault.owner, sql`SELECT id, role FROM principals`), [{ id: root, role: 'owner' }]);
  const market = project('market');
  const prod = environment(market, 'prod');
  await write(vault, ...rows('projects', market), ...rows('environments', prod), ...rows('secrets', value(vault, secret(prod, 'API_KEY'), 'k')), ...rows('credentials', credential('root', root)));
  assert.deepEqual(await reveal(vault, ask('root', 'market/prod', null).token!, 'market/prod', ['API_KEY']), { API_KEY: 'k' });
  assert.deepEqual(await runOf(signer, vault), []);
  assert.deepEqual(await runOf(signer, vault, true), []);
});

test('in workerd, the vault stays unavailable until 0.16 has completed adoption', { timeout: 120_000 }, async () => {
  const vault = await vaultOn(WORKERS);
  const worker = await vaultWorker(urlOf(WORKERS, 'coffre_vault_runtime:local-vault-only'), { id: 'k', key: Buffer.alloc(32, 7).toString('base64'), signingKey: SEED.toString('base64') });
  try {
    assert.equal((await worker.status()).adopted, false);
    const first = await worker.reveal(`sha256:${Buffer.alloc(32, 52).toString('hex')}`, 'market/dev', null);
    assert.deepEqual([first.status, first.body], [503, { refused: 'adopting' }]);
    const status = await worker.status();
    assert.equal(status.adopted, false);
    assert.match(status.adoption?.error ?? '', /finish the upgrade from 0\.14 with a 0\.16 vault/);
    assert.equal(await adopted(vault.db, vault.keys), false);
  } finally {
    await worker.stop();
  }
});
