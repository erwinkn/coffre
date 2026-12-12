import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { after, beforeEach, test } from 'node:test';

import { rowsOf } from '@coffre/db/dialect';
import { auditArchive, principals } from '@coffre/db/schema';
import { sql } from 'drizzle-orm';

import { change, drop, part, put } from '../src/change.ts';
import { pending, type Pending } from '../src/entry.ts';
import { keyOf } from '../src/rows.ts';
import { ADOPT_AGAIN_MS, ALERT_MS, CHECK_MS, KEEP, SignerHost, storeOf, STOPPED_MS, TICK_MS, type Hosting, type SignerAlert } from '../src/signer-host.ts';
import { adopt, adopted } from '../src/adopt.ts';
import { openLocalVault } from '../src/local.ts';
import { Signer } from '../src/signer.ts';
import { backupOf, emptyDatabase, memoryStore, objectStorage, openTestVault } from './database.ts';
import { principal, tokenOf, user } from './world.ts';

const seed = randomBytes(32);
const vault = await openTestVault({ keys: [keyOf(seed)] });
after(() => vault.close());
const adopting = { keks: vault.keks, owners: ['root@acme.example'], signingKeys: [seed] };

const [ada, bo, cy] = [user('ada'), user('bo'), user('cy')];
const named = (id: string) => JSON.stringify(['principals', id]);

let storage: ReturnType<typeof objectStorage>;
let host: SignerHost;
let alerts: SignerAlert[];
const down = { database: false, alert: false };
let sending: (() => void | Promise<void>) | null;

const start = (alone: Hosting['alone'] = (run) => run(), seeds = [seed]) =>
  new SignerHost({
    storage,
    alone,
    keys: seeds.map(keyOf),
    db: new Proxy(vault.db, {
      get(db, key) {
        if (down.database) throw new Error('the database is out of reach');
        return db[key as keyof typeof db] as unknown;
      },
    }),
    now: vault.now,
    keepUsesDays: 90,
    adopting: { ...adopting, signingKeys: seeds },
    alert: async (alert) => {
      if (down.alert) throw new Error('the alert could not be sent');
      await sending?.();
      alerts.push(alert);
    },
  });

beforeEach(async () => {
  await emptyDatabase(vault.owner);
  vault.woken.length = 0;
  storage = objectStorage();
  alerts = [];
  down.database = down.alert = false;
  sending = null;
  host = start();
});

async function told(): Promise<void> {
  for (const hash of vault.woken.splice(0)) await host.wake(hash);
}
async function fire(): Promise<number> {
  let fired = 0;
  while (storage.alarm !== null && storage.alarm <= vault.now()) {
    storage.alarm = null;
    await host.alarm();
    fired += 1;
  }
  return fired;
}
async function minute(): Promise<void> {
  await told();
  vault.tick(CHECK_MS);
  await fire();
}

async function member(id: string, role: string | null): Promise<void> {
  const result = await change(vault, {
    read: { found: part(principals, sql`id = ${id}`) },
    decide: ({ found: [was] }) => ({
      writes: [role === null ? drop(principals, was!) : put(principals, principal(id, { role }), was ?? null)],
      entry: { kept: true, action: 'member.role', actor: null, credential: null, request: null, ip: null, objects: [`principal:${id}`], detail: {} },
      answer: null,
    }),
  });
  assert.ok('answer' in result);
}
const reading = (key: string): Pending => pending(vault.keys[0]!, { kept: false, action: 'secret.read', actor: ada, credential: null, request: null, ip: null, objects: [`secret:${key}`], detail: {} }, vault.now(), []);
async function wait(...entries: Pending[]): Promise<void> {
  const rows = JSON.stringify(entries.map(({ kept, body, mac }) => ({ kept, body, mac: mac.toString('hex') })));
  await vault.db.execute(sql`INSERT INTO log_pending (kept, body, mac) SELECT kept, body, decode(mac, 'hex') FROM jsonb_to_recordset(${rows}::jsonb) AS t(kept boolean, body text, mac text)`);
  for (const { hash } of entries) vault.wake(hash);
}
const forge = (count: number) => vault.owner.execute(sql`INSERT INTO log_pending (kept, body, mac) SELECT false, '{}', decode(repeat('00', 36), 'hex') FROM generate_series(1, ${count})`);

const count = async (table: string) => (await rowsOf<{ n: number }>(vault.owner, sql`SELECT count(*)::int AS n FROM ${sql.identifier(table)}`))[0]!.n;

test('an entry is signed a second after the vault tells of it, and the check comes round each minute, told of anything or not', async () => {
  const opened = vault.now();
  await member(ada, 'owner');
  await member(bo, 'member');
  await told();
  assert.deepEqual([storage.alarm, storage.sets, storage.syncs], [opened + TICK_MS, 1, 3]);
  vault.tick(TICK_MS - 1);
  assert.equal(await fire(), 0);
  vault.tick(1);
  assert.equal(await fire(), 1);
  assert.deepEqual([await count('log'), await count('log_pending')], [2, 0]);

  assert.equal(storage.alarm, opened + CHECK_MS);
  vault.tick(CHECK_MS);
  assert.equal(await fire(), 1);
  assert.deepEqual(await host.status(), { checked: vault.now(), standing: [], adopted: true, adoption: null, took: null });
  assert.equal(storage.alarm, vault.now() + CHECK_MS);
  vault.tick(CHECK_MS);
  assert.equal(await fire(), 1);
  assert.equal(storage.alarm, vault.now() + CHECK_MS);
  assert.equal(alerts.length, 0);

  const checked = vault.now();
  vault.tick(10_000);
  await member(cy, 'member');
  await told();
  assert.equal(storage.alarm, vault.now() + TICK_MS);
  vault.tick(TICK_MS);
  assert.equal(await fire(), 1);
  assert.deepEqual([await count('log'), storage.alarm], [3, checked + CHECK_MS]);

  await member(cy, 'owner');
  await told();
  host = start();
  await host.status();
  assert.equal(storage.alarm, vault.now() + TICK_MS);
});

test('before the adoption, a signer asked how it stands checks nothing and says nothing, however long; adopted, it checks', async () => {
  assert.equal(storage.alarm, null);
  assert.deepEqual(await host.status(), { checked: vault.now(), standing: [], adopted: false, adoption: null, took: null });
  assert.equal(storage.alarm, vault.now() + CHECK_MS);
  await vault.owner.insert(principals).values({ ...principal(ada, { role: 'owner' }), mac: Buffer.alloc(0) });
  for (let minutes = 0; minutes < 10; minutes += 1) {
    vault.tick(CHECK_MS);
    assert.equal(await fire(), 1);
  }
  assert.deepEqual([alerts, await host.status()], [[], { checked: vault.now() - 10 * CHECK_MS, standing: [], adopted: false, adoption: null, took: null }]);
  assert.equal(storage.alarm, vault.now() + CHECK_MS);
  assert.equal(await host.adopt(), true);
  await vault.owner.insert(principals).values({ ...principal(bo), mac: Buffer.alloc(36) });
  vault.tick(CHECK_MS);
  await fire();
  assert.deepEqual(alerts.map((alert) => alert.findings), [[{ found: 'row', of: named(bo) }]]);
});

test('a host whose storage could not give its alarm as it started asks again: the alarm set for sooner stays', async () => {
  await member(ada, 'owner');
  await told();
  const set = storage.alarm;
  assert.equal(set, vault.now() + TICK_MS);
  host = start();
  const { getAlarm } = storage;
  storage.getAlarm = () => Promise.reject(new Error('the alarm cannot be read'));
  await assert.rejects(host.status(), /the alarm cannot be read/);
  storage.getAlarm = getAlarm;
  await host.status();
  assert.equal(storage.alarm, set);
});

test('a row that is wrong is said when a check first finds it, and again only once a check has found it right in between', async () => {
  await member(ada, 'owner');
  await member(bo, 'member');
  await minute();
  assert.equal(alerts.length, 0);

  const [row] = await vault.owner.select().from(principals).where(sql`id = ${bo}`);
  await vault.owner.execute(sql`DELETE FROM principals WHERE id = ${bo}`);
  await minute();
  const finding = { found: 'row', of: named(bo) };
  assert.deepEqual(alerts.map((alert) => alert.findings), [[finding]]);
  assert.match(alerts[0]!.text, /^coffre's signer reports \(1\):\n- row \["principals","user:bo@acme\.example"\]: this row is not what the log says/);
  await minute();
  host = start();
  await wait(reading('a'));
  await told();
  vault.tick(TICK_MS);
  await fire();
  await minute();
  assert.equal(alerts.length, 1);
  assert.deepEqual((await host.status()).standing, [finding]);

  await vault.owner.insert(principals).values(row!);
  await minute();
  assert.deepEqual([alerts.length, (await host.status()).standing], [1, []]);
  await vault.owner.execute(sql`DELETE FROM principals WHERE id = ${bo}`);
  await minute();
  assert.deepEqual(alerts.map((alert) => alert.findings), [[finding], [finding]]);
});

test('a row found wrong while the alert failed, and right by the next check, is said once and does not stand; wrong again, it is said again', async (t) => {
  t.mock.method(console, 'error', () => {});
  await member(ada, 'owner');
  await member(bo, 'member');
  await minute();
  const [row] = await vault.owner.select().from(principals).where(sql`id = ${bo}`);
  const finding = { found: 'row', of: named(bo) };

  await vault.owner.execute(sql`DELETE FROM principals WHERE id = ${bo}`);
  down.alert = true;
  await minute();
  assert.deepEqual([alerts.length, (await host.status()).standing], [0, [finding]]);
  await vault.owner.insert(principals).values(row!);
  down.alert = false;
  await minute();
  assert.deepEqual([alerts.map((alert) => alert.findings), (await host.status()).standing], [[[finding]], []]);
  await vault.owner.execute(sql`DELETE FROM principals WHERE id = ${bo}`);
  await minute();
  assert.deepEqual([alerts.map((alert) => alert.findings), (await host.status()).standing], [[[finding], [finding]], [finding]]);

  down.alert = true;
  for (let times = 0; times < 2; times += 1) {
    await vault.owner.insert(principals).values(row!);
    await minute();
    await vault.owner.execute(sql`DELETE FROM principals WHERE id = ${bo}`);
    await minute();
  }
  down.alert = false;
  await minute();
  assert.deepEqual(alerts.map((alert) => alert.findings), [[finding], [finding], [finding]]);
});

test('a row said, then found right by a check whose alert failed, is said again when it is wrong again', async (t) => {
  t.mock.method(console, 'error', () => {});
  await member(ada, 'owner');
  await member(bo, 'member');
  await minute();
  const [row] = await vault.owner.select().from(principals).where(sql`id = ${bo}`);
  const finding = { found: 'row', of: named(bo) };
  await vault.owner.execute(sql`DELETE FROM principals WHERE id = ${bo}`);
  await minute();
  assert.deepEqual(alerts.map((alert) => alert.findings), [[finding]]);

  await vault.owner.insert(principals).values(row!);
  await forge(1);
  down.alert = true;
  await minute();
  assert.deepEqual([alerts.length, (await host.status()).standing], [1, []]);
  await vault.owner.execute(sql`DELETE FROM principals WHERE id = ${bo}`);
  down.alert = false;
  await minute();
  assert.deepEqual(alerts.at(-1)!.findings.map((each) => each.found), ['forged', 'row']);
});

test('rows that stay wrong while alerts fail wait once each, however long: they are sent, and not let go to the log', async (t) => {
  const logged = t.mock.method(console, 'error', () => {});
  await member(ada, 'owner');
  await minute();
  const planted = ['p', 'q', 'r', 's', 't'].map(user);
  await vault.owner.insert(principals).values(planted.map((id) => ({ ...principal(id, { role: 'member' }), mac: Buffer.alloc(36) })));
  down.alert = true;
  for (let checks = 0; checks < KEEP / planted.length + 2; checks += 1) await minute();
  assert.equal((storage.kv.get('found') as unknown[]).length, planted.length);
  assert.equal(logged.mock.calls.filter(({ arguments: [text] }) => /They are let go/.test(String(text))).length, 0);
  down.alert = false;
  await minute();
  assert.deepEqual(alerts.map((alert) => alert.findings.map((each) => each.of).sort()), [planted.map(named).sort()]);
});

test('the alarm for the next run is set before an alert is sent, and an alert that does not return has failed', { timeout: 30_000 }, async (t) => {
  t.mock.method(console, 'error', () => {});
  await wait(reading('a'));
  await forge(1);
  await told();
  vault.tick(TICK_MS);
  const seen: (number | null)[] = [];
  sending = async () => {
    seen.push(storage.alarm);
    await wait(reading('b'));
    await told();
    seen.push(storage.alarm);
  };
  const opened = vault.now() - TICK_MS;
  await fire();
  assert.deepEqual(seen, [opened + CHECK_MS, vault.now() + TICK_MS]);
  assert.equal(alerts.length, 1);

  await forge(1);
  sending = () => new Promise(() => {});
  vault.tick(TICK_MS);
  const from = Date.now();
  await fire();
  assert.ok(Date.now() - from >= ALERT_MS - 100 && Date.now() - from < ALERT_MS + 2000);
  assert.deepEqual([await count('log'), await count('log_pending'), alerts.length], [2, 0, 1]);
  sending = null;
  await minute();
  assert.deepEqual(alerts.map((alert) => alert.findings), [[{ found: 'forged', of: 'pending:2' }], [{ found: 'forged', of: 'pending:4' }]]);
});

test('with no alert configured, what is found goes to the log, once', async (t) => {
  const logged = t.mock.method(console, 'error', () => {});
  host = new SignerHost({ storage, alone: (run) => run(), keys: vault.keys, db: vault.db, now: vault.now, keepUsesDays: 90, adopting });
  await host.status();
  await forge(1);
  vault.tick(CHECK_MS);
  await fire();
  vault.tick(CHECK_MS);
  await fire();
  assert.deepEqual(logged.mock.calls.map(({ arguments: [text] }) => text), ["coffre's signer reports (1):\n- forged pending:1: an entry that waited to be signed was not the vault's. Removed\n(no alert is configured: the vault's `alert`)"]);
});

test('an alarm that cannot be set is thrown, for the runtime to fire this one again', async () => {
  await member(ada, 'owner');
  await told();
  vault.tick(TICK_MS);
  storage.alarm = null;
  storage.noAlarm = true;
  await assert.rejects(host.alarm(), /cannot be set/);
  assert.equal(await count('log'), 1);
  storage.noAlarm = false;
  await host.alarm();
  assert.equal(storage.alarm, vault.now() - TICK_MS + CHECK_MS);
});

test('an alert that could not be sent is sent again after the next run, and what it says is let go only then', async (t) => {
  t.mock.method(console, 'error', () => {});
  await wait(reading('a'));
  await forge(1);
  down.alert = true;
  await told();
  vault.tick(TICK_MS);
  await fire();
  assert.deepEqual([await count('log'), await count('log_pending'), alerts.length], [1, 0, 0]);
  host = start();
  down.alert = false;
  await minute();
  assert.deepEqual(alerts.map((alert) => alert.findings), [[{ found: 'forged', of: 'pending:2' }]]);
  host = start();
  await minute();
  assert.equal(alerts.length, 1);
});

test('findings that pile up behind an alert that cannot be sent go to the log, and the signer keeps signing; what stands is said once alerts go again', async (t) => {
  const logged = t.mock.method(console, 'error', () => {});
  assert.equal(await host.adopt(), true);
  await vault.owner.insert(principals).values({ ...principal(ada, { role: 'owner' }), mac: Buffer.alloc(36) });
  await forge(4 * 256 + 76);
  down.alert = true;
  vault.tick(CHECK_MS);
  assert.equal(await fire(), 6);
  assert.ok(4 * 256 > KEEP && 3 * 256 <= KEEP);
  const letGo = logged.mock.calls.filter(({ arguments: [text] }) => /They are let go/.test(String(text)));
  assert.equal(letGo.length, 1);
  assert.equal((letGo[0]!.arguments[1] as unknown[]).length, 4 * 256);
  assert.equal(await count('log_pending'), 0);

  const finding = { found: 'row', of: named(ada) };
  assert.deepEqual((await host.status()).standing, [finding]);
  down.alert = false;
  await minute();
  assert.deepEqual(alerts.map((alert) => [alert.findings.length, alert.findings.at(-1)]), [[77, finding]]);
  assert.match(alerts[0]!.text, /\(77\):\n(- forged pending:\d+: .*\n){10}and 67 more$/);
  assert.deepEqual((await host.status()).standing, [finding]);
});

test('a row that went to the log with the findings piled up before it is not marked as said: the next check says it, once alerts go again', async (t) => {
  const logged = t.mock.method(console, 'error', () => {});
  assert.equal(await host.adopt(), true);
  await vault.owner.insert(principals).values({ ...principal(ada, { role: 'owner' }), mac: Buffer.alloc(36) });
  await forge(KEEP);
  down.alert = true;
  vault.tick(CHECK_MS);
  await fire();
  const finding = { found: 'row', of: named(ada) };
  const letGo = logged.mock.calls.filter(({ arguments: [text] }) => /They are let go/.test(String(text)));
  assert.equal(letGo.length, 1);
  const inLog = letGo[0]!.arguments[1] as unknown[];
  assert.deepEqual([inLog.length, inLog.at(-1)], [KEEP + 1, finding]);

  down.alert = false;
  await minute();
  assert.deepEqual(alerts.map((alert) => alert.findings), [[finding]]);
  assert.deepEqual((await host.status()).standing, [finding]);
  await minute();
  assert.equal(alerts.length, 1);
});

test('a signer whose runs fail is said to be stopped, once, and again if it stops again', async (t) => {
  t.mock.method(console, 'error', () => {});
  await member(ada, 'owner');
  await minute();
  const checked = vault.now();
  assert.equal((await host.status()).checked, checked);

  const seconds = async (count: number) => {
    for (let second = 0; second < count; second += 1) {
      vault.tick(TICK_MS);
      assert.equal(await fire(), 1);
    }
  };
  down.database = true;
  vault.tick(CHECK_MS - TICK_MS);
  await seconds(1 + (STOPPED_MS - CHECK_MS) / TICK_MS);
  assert.equal(alerts.length, 0);
  await seconds(1);
  const stopped = { found: 'stopped', of: new Date(checked).toISOString() };
  assert.deepEqual(alerts.map((alert) => alert.findings), [[stopped]]);
  await seconds(60);
  host = start();
  await seconds(60);
  assert.equal(alerts.length, 1);
  assert.deepEqual((await host.status()).standing, [stopped]);
  assert.match(alerts[0]!.text, /^coffre's signer reports \(1\):\n- stopped \d{4}-.*Z: the signer has completed no check/);

  down.database = false;
  await minute();
  assert.deepEqual([alerts.length, (await host.status()).standing], [1, []]);
  down.database = true;
  vault.tick(CHECK_MS - TICK_MS);
  await seconds(2 + (STOPPED_MS - CHECK_MS) / TICK_MS);
  assert.deepEqual(alerts.map((alert) => alert.findings.map((each) => each.found)), [['stopped'], ['stopped']]);

  down.database = false;
  down.alert = true;
  await forge(1);
  await minute();
  down.database = true;
  vault.tick(CHECK_MS - TICK_MS);
  await seconds(2 + (STOPPED_MS - CHECK_MS) / TICK_MS);
  down.alert = false;
  await seconds(1);
  assert.deepEqual(alerts.map((alert) => alert.findings.map((each) => each.found)), [['stopped'], ['stopped'], ['forged', 'stopped']]);
  await seconds(60);
  assert.equal(alerts.length, 3);
});

test('that it is stopped, gone to the log with findings piled up behind an alert that cannot be sent, is not marked as said: it is said once alerts go again', async (t) => {
  const logged = t.mock.method(console, 'error', () => {});
  await member(ada, 'owner');
  await minute();
  down.alert = true;
  await forge(KEEP);
  vault.tick(CHECK_MS);
  await fire();
  const checked = vault.now();
  assert.equal((await host.status()).checked, checked);

  let release!: () => void;
  const locked = vault.owner.transaction(async (tx) => {
    await tx.execute(sql`LOCK TABLE principals IN ACCESS EXCLUSIVE MODE`);
    await new Promise<void>((resolve) => (release = resolve));
  });
  try {
    await new Promise((resolve) => setTimeout(resolve, 100));
    vault.tick(STOPPED_MS);
    assert.equal(await fire(), 1);
    await forge(1);
    vault.tick(TICK_MS);
    assert.equal(await fire(), 1);
    const stopped = { found: 'stopped', of: new Date(checked).toISOString() };
    const letGo = logged.mock.calls.filter(({ arguments: [text] }) => /They are let go/.test(String(text)));
    assert.equal(letGo.length, 1);
    const inLog = letGo[0]!.arguments[1] as unknown[];
    assert.deepEqual([inLog.length, inLog.at(-1)], [KEEP + 2, stopped]);

    down.alert = false;
    for (const key of ['a', 'b']) {
      await wait(reading(key));
      await told();
      vault.tick(TICK_MS);
      assert.equal(await fire(), 1);
      assert.deepEqual(alerts.map((alert) => alert.findings), [[stopped]]);
    }
  } finally {
    release();
    await locked;
  }
});

test('a check that fails is tried again a minute on, and what waits is signed meanwhile', async (t) => {
  const logged = t.mock.method(console, 'error', () => {});
  await member(ada, 'owner');
  await minute();
  const checked = vault.now();
  let release!: () => void;
  const locked = vault.owner.transaction(async (tx) => {
    await tx.execute(sql`LOCK TABLE principals IN ACCESS EXCLUSIVE MODE`);
    await new Promise<void>((resolve) => (release = resolve));
  });
  try {
    await new Promise((resolve) => setTimeout(resolve, 100));
    await wait(reading('a'));
    await told();
    vault.tick(CHECK_MS);
    await fire();
    assert.equal(logged.mock.calls.length, 1);
    assert.deepEqual([await count('log'), (await host.status()).checked, storage.alarm], [2, checked, vault.now() + TICK_MS]);
    await wait(reading('b'));
    await told();
    vault.tick(TICK_MS);
    const from = Date.now();
    await fire();
    assert.ok(Date.now() - from < 1500, 'a run that checks nothing');
    assert.deepEqual([await count('log'), logged.mock.calls.length, storage.alarm], [3, 1, vault.now() - TICK_MS + CHECK_MS]);
  } finally {
    release();
    await locked;
  }
  vault.tick(CHECK_MS);
  await fire();
  assert.equal((await host.status()).checked, vault.now());
  assert.equal(alerts.length, 0);
});

test('a signer whose storage failed a step is opened again from its storage, and signs each entry once', async (t) => {
  const logged = t.mock.method(console, 'error', () => {});
  await member(ada, 'owner');
  await told();
  storage.down = true;
  await member(bo, 'member');
  await assert.rejects(told(), /storage is down/);
  vault.tick(TICK_MS);
  assert.equal(await fire(), 1);
  assert.deepEqual([await count('log'), storage.alarm], [0, vault.now() + TICK_MS]);
  assert.deepEqual(logged.mock.calls.map(({ arguments: [text] }) => text), ['coffre: a run of the signer failed, and the next tries again']);

  storage.down = false;
  await member(cy, 'member');
  await told();
  vault.tick(TICK_MS);
  await fire();
  assert.deepEqual([await count('log'), await count('log_pending')], [3, 0]);

  await member(cy, 'owner');
  await told();
  storage.refuses = 'moving';
  vault.tick(TICK_MS);
  await fire();
  assert.deepEqual([await count('log'), await count('log_pending')], [3, 1]);
  storage.refuses = null;
  vault.tick(TICK_MS);
  await fire();
  assert.deepEqual([await count('log'), await count('log_pending')], [4, 0]);
  await minute();
  assert.equal(alerts.length, 0);
});

test('more entries than a run takes are signed by runs one after the other, at once', async () => {
  await wait(...Array.from({ length: 300 }, (_, index) => reading(`key-${index}`)));
  await told();
  vault.tick(TICK_MS);
  storage.alarm = null;
  await host.alarm();
  assert.deepEqual([await count('log'), storage.alarm], [256, vault.now()]);
  assert.equal(await fire(), 1);
  assert.deepEqual([await count('log'), await count('log_pending')], [300, 0]);
  assert.equal(alerts.length, 0);
});

const served = () => openLocalVault(vault.db, { ...vault, owners: adopting.owners }, { wake: vault.wake, now: vault.now });
const signin = (email: string) =>
  served().change({ op: 'signin', request: null, ip: null, account: { provider: 'github', issuer: 'github', subject: email, emails: [email] }, session: { token: tokenOf(email).toString('hex'), minutes: 60, label: null }, replaces: null });
const actions = async (table: 'log' | 'log_pending') => (await rowsOf<{ action: string }>(vault.owner, sql`SELECT body::jsonb ->> 'action' AS action FROM ${sql.identifier(table)} ORDER BY 1`)).map(({ action }) => action);
function serially(): <T>(run: () => Promise<T>) => Promise<T> {
  let last: Promise<unknown> = Promise.resolve();
  return (run) => {
    const next = last.then(run);
    last = Promise.allSettled([next]);
    return next;
  };
}

test('the first call adopts an empty database for the signer, which has signed its entry when it answers; after, it answers from memory', async () => {
  assert.deepEqual(await signin('root@acme.example'), { refused: 'adopting' });
  assert.equal(await host.adopt(), true);
  assert.deepEqual(await rowsOf(vault.owner, sql`SELECT id, role FROM principals`), [{ id: user('root'), role: 'owner' }]);
  assert.deepEqual([await actions('log'), await actions('log_pending'), await adopted(vault.db, vault.keys)], [['vault.adopt'], [], true]);
  assert.deepEqual(await host.status(), { checked: vault.now(), standing: [], adopted: true, adoption: null, took: null });
  assert.ok('answer' in (await signin('root@acme.example')));
  down.database = true;
  assert.equal(await host.adopt(), true);
  down.database = false;
  await member(ada, 'member');
  await minute();
  await minute();
  assert.deepEqual(alerts, []);
});

test('first calls at once adopt once, one after the other: each after the first finds the database adopted', async (t) => {
  const logged = t.mock.method(console, 'error', () => {});
  host = start(serially());
  assert.deepEqual(await Promise.all([host.adopt(), host.adopt(), host.adopt()]), [true, true, true]);
  assert.deepEqual([await actions('log'), await actions('log_pending'), (await host.status()).adoption, logged.mock.callCount()], [['vault.adopt'], [], null, 0]);
  await member(ada, 'member');
  await minute();
  await minute();
  assert.deepEqual(alerts, []);
});

test('a database whose adoption fails is left as it was, answered `adopting`, said in the log and the status, and tried again a while on', async (t) => {
  const logged = t.mock.method(console, 'error', () => {});
  const fields = { seq: 1n, author: 'vault', keyId: 'vault:0000000000000000', occurredAt: Date.UTC(2026, 9, 1), actor: ada, action: 'policy.change', decision: 'allow', code: null, subjectPrincipal: null, projectId: null, environmentId: null, secretId: null, secretVersionId: null, operationId: null, requestId: null, sourceIp: null, relatedSeq: null, metadata: '{"policy":{"roles":{},"instanceRoles":{},"protected":[]}}' };
  await vault.owner.insert(auditArchive).values({ ...fields, prevHash: Buffer.alloc(32), mac: Buffer.alloc(32), hash: Buffer.alloc(32) });
  assert.equal(await host.adopt(), false);
  assert.deepEqual([await count('log'), await count('log_pending'), await rowsOf(vault.owner, sql`SELECT count(*)::int AS n FROM policy UNION ALL SELECT count(*)::int FROM principals`)], [0, 0, [{ n: 0 }, { n: 0 }]]);
  const { adoption } = await host.status();
  assert.match(adoption!.error, /policy\.change, entry 1 of audit_archive, does not carry its vault's MAC/);
  assert.equal(adoption!.at, vault.now());
  assert.match(String(logged.mock.calls[0]!.arguments[0]), /did not adopt its database/);
  assert.deepEqual(await signin('root@acme.example'), { refused: 'adopting' });
  const again = start();
  assert.equal(await again.adopt(), false);
  assert.match((await again.status()).adoption!.error, /does not carry its vault's MAC/);
  assert.equal(logged.mock.callCount(), 2);

  await vault.owner.execute(sql`DELETE FROM audit_archive`);
  vault.tick(ADOPT_AGAIN_MS - 1);
  assert.equal(await host.adopt(), false);
  assert.equal(logged.mock.callCount(), 2);
  vault.tick(1);
  assert.equal(await host.adopt(), true);
  assert.deepEqual([await actions('log'), (await host.status()).adoption], [['vault.adopt'], null]);
});

test('a log emptied under a signer that has signed is not adopted again: the planted Owner is no member, nobody signs in, and the check finds the log cut', async () => {
  assert.equal(await host.adopt(), true);
  await member(ada, 'member');
  await minute();
  await vault.owner.execute(sql`TRUNCATE log, log_index, log_tiles, log_head, log_pending, policy, roles`);
  await vault.owner.insert(principals).values({ ...principal(user('mallory'), { role: 'owner' }), mac: Buffer.alloc(0) });
  host = start();
  assert.equal(await host.adopt(), true);
  assert.deepEqual([await actions('log_pending'), await count('policy')], [[], 0]);
  assert.deepEqual(await signin('mallory@acme.example'), { refused: 'adopting' });
  vault.tick(CHECK_MS);
  await fire();
  assert.deepEqual(new Set(alerts.flatMap((alert) => alert.findings.map(({ found }) => found))), new Set(['row', 'cut']));
});

test('a log emptied under a signer told of the adoption, before it signed: refused, loudly, at every try', async (t) => {
  const logged = t.mock.method(console, 'error', () => {});
  assert.notEqual(await adopt(await Signer.open({ db: vault.db, keys: vault.keys, now: vault.now, store: storeOf(storage), keepUsesDays: 90 }), vault, adopting), false);
  await vault.owner.execute(sql`TRUNCATE log_pending, policy, roles, principals CASCADE`);
  await vault.owner.insert(principals).values({ ...principal(user('mallory'), { role: 'owner' }), mac: Buffer.alloc(0) });
  host = start();
  assert.equal(await host.adopt(), false);
  assert.match((await host.status()).adoption!.error, /the database shows no log, and its signer has signed one or is told of one: someone emptied it/);
  await vault.owner.execute(sql`INSERT INTO log_head (only_row, size, kept_size, kept_root, aging_size, aging_root, aging_from, signed_at, mac) VALUES (true, 1, 1, decode(repeat('00', 32), 'hex'), 0, decode(repeat('00', 32), 'hex'), 0, now(), decode(repeat('00', 36), 'hex'))`);
  vault.tick(ADOPT_AGAIN_MS);
  assert.equal(await host.adopt(), false);
  assert.match((await host.status()).adoption!.error, /the database's log is begun, and its signer has signed none of it/);
  assert.equal(logged.mock.calls.filter(({ arguments: [text] }) => String(text).includes('did not adopt')).length, 2);
  vault.tick(CHECK_MS);
  await fire();
  assert.deepEqual(alerts.flatMap((alert) => alert.findings.map(({ found }) => found)), ['missing']);
  assert.deepEqual([await count('log_pending'), await count('policy'), await rowsOf(vault.owner, sql`SELECT octet_length(mac) AS n FROM principals`)], [0, 0, [{ n: 0 }]]);
  assert.deepEqual(await signin('mallory@acme.example'), { refused: 'adopting' });
});

test('an object that stopped between the adoption\'s commit and its first signature has it signed by the next call, with no finding', async () => {
  assert.notEqual(await adopt(await Signer.open({ db: vault.db, keys: vault.keys, now: vault.now, store: storeOf(storage), keepUsesDays: 90 }), vault, adopting), false);
  assert.equal(await adopted(vault.db, vault.keys), false);
  host = start();
  assert.equal(await host.adopt(), true);
  assert.deepEqual([await actions('log'), await actions('log_pending')], [['vault.adopt'], []]);
  await member(ada, 'member');
  await minute();
  await minute();
  assert.deepEqual(alerts, []);
});

test('or by its alarm, though its word of the entry was lost; and an adoption whose signature fails answers no until the alarm signs it', async (t) => {
  t.mock.method(console, 'error', () => {});
  assert.notEqual(await adopt(await Signer.open({ db: vault.db, keys: vault.keys, now: vault.now, store: memoryStore(), keepUsesDays: 90 }), vault, adopting), false);
  storage.alarm = vault.now();
  await fire();
  assert.deepEqual([await actions('log'), (await host.status()).adopted], [['vault.adopt'], true]);
  await member(ada, 'member');
  await minute();
  await minute();
  assert.deepEqual(alerts, []);

  await emptyDatabase(vault.owner);
  storage = objectStorage();
  host = start();
  storage.refuses = 'moving';
  assert.equal(await host.adopt(), false);
  assert.deepEqual([await actions('log'), await actions('log_pending'), (await host.status()).adopted], [[], ['vault.adopt'], false]);
  storage.refuses = null;
  vault.tick(TICK_MS);
  await fire();
  assert.deepEqual([await actions('log'), await host.adopt()], [['vault.adopt'], true]);
  await minute();
  assert.deepEqual(alerts, []);
});

test("a head the database's writer planted is no word of the vault's: a signer whose storage is empty does not take it for adopted", async (t) => {
  const logged = t.mock.method(console, 'error', () => {});
  await vault.owner.execute(sql`INSERT INTO log_head (only_row, size, kept_size, kept_root, aging_size, aging_root, aging_from, signed_at, mac) VALUES (true, 1, 1, decode(repeat('00', 32), 'hex'), 0, decode(repeat('00', 32), 'hex'), 0, now(), decode(repeat('00', 36), 'hex'))`);
  assert.equal(await host.adopt(), false);
  const { adopted: yes, adoption, took } = await host.status();
  assert.deepEqual([yes, took, await adopted(vault.db, vault.keys)], [false, null, false]);
  assert.match(adoption!.error, /the database's log is begun, and its signer has signed none of it/);
  assert.match(String(logged.mock.calls[0]!.arguments[0]), /did not adopt its database/);
  assert.deepEqual(await signin('root@acme.example'), { refused: 'adopting' });
});

const seqs = async () => (await rowsOf<{ seq: number }>(vault.owner, sql`SELECT seq::int FROM log ORDER BY seq`)).map(({ seq }) => seq);
const head = async () => (await rowsOf<{ size: number; keptSize: number; agingFrom: number }>(vault.owner, sql`SELECT size::int, kept_size::int AS "keptSize", aging_from::int AS "agingFrom" FROM log_head`))[0]!;
const upTo = (n: number) => Array.from({ length: n }, (_, i) => i);

test("a database restored before a signer whose storage is new: it goes on from the database's head, signs what waited at the backup, and finds nothing", async (t) => {
  assert.equal(await host.adopt(), true);
  await member(ada, 'member');
  await minute();
  await member(bo, 'member');
  const restore = await backupOf(vault.owner);
  await told();
  await member(cy, 'member');
  await minute();
  await restore();
  storage = objectStorage();
  host = start();
  const logged = t.mock.method(console, 'error', () => {});
  assert.equal(await host.adopt(), true);
  const said = "coffre: the signer's storage was empty: it took the database as it stands, a log begun that it did not sign, from its head";
  assert.deepEqual(logged.mock.calls.map(({ arguments: args }) => args), [[said]]);
  const { took } = await host.status();
  assert.equal(took!.at, vault.now());
  assert.deepEqual([await seqs(), await actions('log_pending')], [upTo(3), []]);
  await member(cy, 'owner');
  await minute();
  await minute();
  assert.deepEqual([await seqs(), await head(), alerts, (await host.status()).standing], [upTo(4), { size: 4, keptSize: 4, agingFrom: 0 }, [], []]);
  host = start();
  assert.equal(await host.adopt(), true);
  assert.deepEqual([(await host.status()).took, logged.mock.callCount()], [took, 1]);
  assert.ok('answer' in (await signin('root@acme.example')));
});

test('a backup restored under the signer that went on past it: what it finds stands; deployed under a new name, the new signer goes on with none', async (t) => {
  t.mock.method(console, 'error', () => {});
  assert.equal(await host.adopt(), true);
  await member(ada, 'member');
  await minute();
  const restore = await backupOf(vault.owner);
  await member(bo, 'member');
  await member(cy, 'member');
  await minute();
  await restore();
  await minute();
  assert.deepEqual(new Set(alerts.flatMap((alert) => alert.findings.map(({ found, of }) => `${found} ${of}`))), new Set([`row ${named(bo)}`, `row ${named(cy)}`, 'cut kept', `row ${JSON.stringify(['log_head'])}`]));
  await member(ada, 'owner');
  await minute();
  assert.ok((await host.status()).standing.some(({ of }) => of === named(bo)), 'the rows put back stand for good');
  await restore();
  storage = objectStorage();
  host = start();
  alerts = [];
  assert.equal(await host.adopt(), true);
  await member(ada, 'owner');
  await minute();
  await minute();
  assert.deepEqual([await seqs(), alerts, (await host.status()).standing], [upTo(3), [], []]);
});

test('going back to 0.14 and upgrading again: the database shows no log, which the signer that signed one never adopts, and one of a new name does', async (t) => {
  t.mock.method(console, 'error', () => {});
  assert.equal(await host.adopt(), true);
  await member(ada, 'member');
  await minute();
  await emptyDatabase(vault.owner);
  host = start();
  await host.adopt();
  assert.deepEqual([await actions('log_pending'), await count('policy'), await signin('root@acme.example')], [[], 0, { refused: 'adopting' }]);
  storage = objectStorage();
  host = start();
  alerts = [];
  assert.equal(await host.adopt(), true);
  await minute();
  assert.deepEqual([await actions('log'), alerts], [['vault.adopt'], []]);
  assert.ok('answer' in (await signin('root@acme.example')));
});

test('a log whose oldest uses were pruned is gone on from, from the tiles above them', async (t) => {
  t.mock.method(console, 'error', () => {});
  assert.equal(await host.adopt(), true);
  await wait(...Array.from({ length: 600 }, (_, i) => reading(`KEY_${i}`)));
  await told();
  vault.tick(TICK_MS);
  await fire();
  vault.tick(91 * 24 * 60 * 60_000);
  await minute();
  assert.deepEqual(await head(), { size: 601, keptSize: 1, agingFrom: 512 });
  storage = objectStorage();
  host = start();
  alerts = [];
  assert.equal(await host.adopt(), true);
  await wait(reading('KEY_NEW'));
  await minute();
  await minute();
  assert.deepEqual([await head(), alerts], [{ size: 602, keptSize: 1, agingFrom: 512 }, []]);
});

test('a restored log goes on from its tiles and its last block of entries alone, however long: the walk, not the resume, finds what is lost below', async (t) => {
  t.mock.method(console, 'error', () => {});
  assert.equal(await host.adopt(), true);
  await wait(...Array.from({ length: 600 }, (_, i) => reading(`KEY_${i}`)));
  await told();
  vault.tick(TICK_MS);
  await fire();
  await vault.owner.execute(sql`DELETE FROM log WHERE NOT kept AND leaf < 512`);
  storage = objectStorage();
  host = start();
  alerts = [];
  assert.equal(await host.adopt(), true);
  await minute();
  await minute();
  assert.ok(alerts.some((alert) => JSON.stringify(alert).includes('lost')), JSON.stringify(alerts));
});

test('a signer deployed with a wrong vault key over a restored log touches nothing, its alarm neither: the right key, under the same storage, goes on', async (t) => {
  t.mock.method(console, 'error', () => {});
  assert.equal(await host.adopt(), true);
  await member(ada, 'member');
  await minute();
  await member(bo, 'member');
  vault.woken.length = 0;
  const before = [await seqs(), await head(), await actions('log_pending')];
  storage = objectStorage();
  host = start(undefined, [randomBytes(32)]);
  assert.equal(await host.adopt(), false);
  assert.match((await host.status()).adoption!.error, /its head is not the vault's$/);
  vault.tick(TICK_MS);
  await fire();
  vault.tick(CHECK_MS);
  await fire();
  assert.deepEqual([await seqs(), await head(), await actions('log_pending'), alerts], [...before, []]);
  assert.equal(storage.alarm, vault.now() + ADOPT_AGAIN_MS);
  host = start();
  vault.tick(ADOPT_AGAIN_MS);
  assert.equal(await host.adopt(), true);
  await minute();
  assert.deepEqual([await seqs(), await actions('log_pending'), alerts, (await host.status()).standing], [upTo(3), [], [], []]);
});

test('a restored log with more entries waiting than a run signs: the mirror is put back past every one of them, and the signer finds nothing', async (t) => {
  t.mock.method(console, 'error', () => {});
  assert.equal(await host.adopt(), true);
  await minute();
  await wait(...Array.from({ length: 300 }, (_, i) => reading(`KEY_${i}`)));
  await member(bo, 'member');
  vault.woken.length = 0;
  storage = objectStorage();
  host = start();
  assert.equal(await host.adopt(), true);
  await minute();
  await minute();
  assert.deepEqual([await count('log'), await count('log_pending'), alerts, (await host.status()).standing], [302, 0, [], []]);
});

test('a restored log that does not reach its head, or a head that is not the vault\'s, is not gone on from: the signer says no, and why', async (t) => {
  t.mock.method(console, 'error', () => {});
  assert.equal(await host.adopt(), true);
  await member(ada, 'member');
  await member(bo, 'member');
  await minute();
  await vault.owner.execute(sql`DELETE FROM log WHERE seq = 1`);
  storage = objectStorage();
  host = start();
  assert.equal(await host.adopt(), false);
  assert.match((await host.status()).adoption!.error, /^the database's log is begun, and its signer has signed none of it: its log does not reach its head$/);
  await vault.owner.execute(sql`UPDATE log_head SET mac = decode(repeat('00', 36), 'hex')`);
  vault.tick(ADOPT_AGAIN_MS);
  assert.equal(await host.adopt(), false);
  const { adopted: yes, adoption } = await host.status();
  assert.equal(yes, false);
  assert.match(adoption!.error, /its head is not the vault's$/);
});

test("a log emptied, the policy and roles with it, before a signer whose storage was lost: adopted again with the Owner planted, and said", async (t) => {
  assert.equal(await host.adopt(), true);
  await member(ada, 'member');
  await minute();
  await vault.owner.execute(sql`TRUNCATE log, log_index, log_tiles, log_head, log_pending, policy, roles`);
  await vault.owner.insert(principals).values({ ...principal(user('mallory'), { role: 'owner' }), mac: Buffer.alloc(0) });
  storage = objectStorage();
  host = start();
  const logged = t.mock.method(console, 'error', () => {});
  assert.equal(await host.adopt(), true);
  const { took } = await host.status();
  assert.equal(took!.said, "the signer's storage was empty: it took the database as it stands, adopting 2 rows it found there");
  assert.equal(logged.mock.callCount(), 1);
  assert.ok('answer' in (await signin('mallory@acme.example')));
});
