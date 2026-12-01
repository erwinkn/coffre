import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import { type ChildProcess, spawn, spawnSync } from 'node:child_process';
import { createHash, createHmac, randomBytes, randomUUID } from 'node:crypto';
import { appendFileSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { postgresClient, type PostgresClient } from '@coffre/db/connect';
import { KNOWN_MIGRATIONS } from '@coffre/db/schema-version';
import { deriveLogKey, sealEntry, type LogFields } from '@coffre/core/audit';
import { encrypt } from '@coffre/core/envelope';
import { LocalKekProvider } from '@coffre/core/kek';
import { ADOPTION, SEALED, vaultKeys } from '@coffre/vault/offline';
import { adoptFresh, environment, grant, openConfiguredVault, principal, project, rewrite, rows, secret, signerOf, user, value, write } from '@coffre/vault/testing';

import { manifestPath, type Manifest } from '../src/backup.ts';
import { urlSecrets } from '../src/database-url.ts';
import { givenKeys, leftToDo, rowsVerdict } from '../src/restore.ts';
import { Failure } from '../src/verify/checks.ts';

const main = fileURLToPath(new URL('../src/main.ts', import.meta.url));
const port = process.env.COFFRE_POSTGRES_PORT ?? '55432';
const clone = process.env.COFFRE_TEST_DATABASE ?? 'coffre_test';
const url = (login: string, database: string) => `postgresql://${login}@127.0.0.1:${port}/${database}`;
const owner = (database: string) => url('coffre_owner:local-dev-only', database);
/** This file's own database, which the suite cloned for it, migrated: the instance the cases back up. */
const source = clone;
const backupLogin = (database: string) => url('coffre_backup_login:local-backup-only', database);

// PostgreSQL's own tools, which the commands run: of the server's major version, as a deployment's pipeline has them.
const tools = spawnSync('pg_restore', ['--version'], { encoding: 'utf8' });
const postgres = { skip: tools.status !== 0 ? 'needs pg_dump and pg_restore on PATH' : false };

// --- without a database --------------------------------------------------------------

test('a dump names its manifest beside it', () => {
  assert.equal(manifestPath('backups/coffre-20261026T0800Z.dump'), 'backups/coffre-20261026T0800Z.manifest.json');
  assert.equal(manifestPath('nightly'), 'nightly.manifest.json');
});

test("a connection string's password is a secret wherever it is, the query included", () => {
  const text = 'postgresql://coffre_backup_login:p%40ss@db.example/coffre?sslmode=require&password=other&sslpassword=key-pass';
  assert.deepEqual(urlSecrets(text, new URL(text)), [text, 'p%40ss', 'p@ss', 'other', 'key-pass']);
  const bare = 'postgresql://coffre_backup_login@db.example/coffre';
  assert.deepEqual(urlSecrets(bare, new URL(bare)), [bare]);
});

test('rows hold when every table has the rows backed up, and each difference is named', () => {
  const tables = { 'public.projects': { rows: 2, digest: '7' }, 'public.secrets': { rows: 5, digest: '9' } };
  assert.equal(rowsVerdict({ tables }, { tables }), "every table's, as backed up: 7 rows in 2 tables");
  assert.throws(
    () => rowsVerdict({ tables }, { tables: { 'public.projects': { rows: 2, digest: '8' }, 'public.extra': { rows: 0, digest: '0' } } }),
    (error: unknown) =>
      error instanceof Failure &&
      error.message === "3 tables differ: public.extra, which the backup does not hold; public.projects's 2 rows are not those backed up; public.secrets is missing",
  );
  assert.throws(() => rowsVerdict({ tables }, { tables: { ...tables, 'public.secrets': { rows: 4, digest: '9' } } }), /one table differs: public.secrets has 4 rows, and the backup 5/);
});

test('what a restore leaves to do names a signer no deployment has used, two restores in one minute included', () => {
  const at = new Date(Date.UTC(2026, 10, 30, 18, 42, 7));
  const named = () => leftToDo(at).map((step) => /`signerName: '(signer-20261130T1842Z-[0-9a-f]{6})'`/.exec(step)?.[1]).find((name) => name !== undefined);
  const [one, two] = [named(), named()];
  assert.ok(one !== undefined && two !== undefined, leftToDo(at).join('\n'));
  assert.notEqual(one, two);
});

// --- against Postgres -----------------------------------------------------------------

/** The vault key the instance began under, and the one it moved to. */
const earlier = randomBytes(32);
const current = randomBytes(32);
const work = mkdtempSync(join(tmpdir(), 'coffre-backup-test-'));
const made: string[] = [];

async function asOwner<T>(database: string, run: (client: PostgresClient) => Promise<T>): Promise<T> {
  const client = postgresClient(owner(database), { max: 1 });
  try {
    return await run(client);
  } finally {
    await client.end();
  }
}

/** A new, empty database. */
async function database(): Promise<string> {
  const name = `${clone}_${randomBytes(4).toString('hex')}`;
  await asOwner('postgres', (client) => client.unsafe(`CREATE DATABASE ${name}`));
  made.push(name);
  return name;
}

/**
 * An instance as a vault writes it, adopted and signed: a project with an
 * environment and a personal config, values plain, secret, sensitive and
 * personal, a member and a grant. It begins under `earlier`, which wraps
 * one value and seals the first rows, then moves to `current`, keeping
 * `earlier` in previousKeks, as a rotation does, with a signer that goes on
 * from the first one's head, which signs 300 uses and 20 more entries,
 * then 91 days on, keeping uses 90, prunes their first block of 256. One version is erased, as a
 * deletion leaves it. What it holds, for the cases to count.
 */
async function seed(): Promise<{ versions: number; entries: number }> {
  const config = (key: Buffer, id: string, previous: { id: string; key: string }[] = []) =>
    ({ kek: { id, key: key.toString('base64') }, previousKeks: previous, owners: ['admin@acme.example'], workloads: null });
  const market = project('market');
  const prod = environment(market, 'prod');
  const mine = environment(market, 'prod-p-0a0b0c0d', { parentId: prod.id, owner: user('ada') });
  {
    const { world } = await openConfiguredVault(config(earlier, 'old-vault'));
    try {
      await adoptFresh(world, ['admin@acme.example']);
      const signer = await signerOf(world);
      const old = value(world, secret(prod, 'OLD_TOKEN'), 'wrapped before the rotation');
      await write(world, ...rows('projects', market), ...rows('environments', prod, mine), ...rows('secrets', old));
      await rewrite(world, old, 'its second value');
      await signer.sign(true);
    } finally {
      await world.close();
    }
  }
  const { world } = await openConfiguredVault(config(current, 'test-vault', [{ id: 'old-vault', key: earlier.toString('base64') }]));
  try {
    let later = 0;
    const signer = await signerOf(world, { resume: true, keepUsesDays: 90, now: () => Date.now() + later });
    // 300 uses, and 20 entries kept for good among them: a tree of more leaves than one digit counts.
    const entries = Array.from({ length: 320 }, (_, i) => waiting(i % 16 === 15));
    await asOwner(source, (client) => client.unsafe(`INSERT INTO log_pending (kept, body, mac) SELECT kept, body, decode(mac, 'hex') FROM jsonb_to_recordset($1::jsonb) AS t(kept boolean, body text, mac text)`, [JSON.stringify(entries)]));
    await signer.sign();
    later = 91 * 86_400_000;
    await write(
      world,
      ...rows('secrets',
        value(world, secret(prod, 'API_URL'), 'https://api.acme.example', { plain: true }),
        value(world, secret(prod, 'DATABASE_URL'), 'postgresql://app:hunter2@db/app'),
        value(world, secret(prod, 'STRIPE_KEY'), 'sk_live_123', { sensitive: true }),
        value(world, secret(mine, 'DATABASE_URL'), 'postgresql://ada@localhost/app')),
      ...rows('proxyRoutes', { name: 'payments', definition: '{}', digest: createHash('sha256').update('{}').digest('hex'), savedBy: user('admin'), savedAt: new Date() }),
      ...rows('principals', principal(user('ada'))),
      ...rows('grants', grant(user('ada'), 'developer', { project: market })),
    );
    await signer.sign(true);
  } finally {
    await world.close();
  }
  return asOwner(source, async (client) => {
    // OLD_TOKEN's first version deleted for good, as a deletion erases one: the row stays, its value gone.
    await client.unsafe("UPDATE secret_versions v SET ciphertext = '', wrapped_dek = '', plaintext = NULL FROM secrets s WHERE s.id = v.secret_id AND s.key = 'OLD_TOKEN' AND v.version = 1");
    const [{ versions, entries }] = await client.unsafe<[{ versions: number; entries: number }]>('SELECT (SELECT count(*)::int FROM secret_versions) AS versions, (SELECT size::int FROM log_head) AS entries');
    return { versions, entries };
  });
}

/** An entry as the vault writes one to wait, a use's under the aging tree unless `kept`: MACed with the signing key `current` derives, which signs. */
function waiting(kept: boolean, action = kept ? 'test.write' : 'secret.read'): { kept: boolean; body: string; mac: string } {
  const key = vaultKeys({ keks: [{ id: 'test-vault', key: current.toString('base64') }] }).macs[0]!.key;
  const body = JSON.stringify({ id: randomUUID(), at: Date.now(), action, actor: user('ada'), credential: null, request: null, ip: null, objects: [], rows: [], detail: {} });
  return { kept, body, mac: Buffer.concat([key.id, createHmac('sha256', key.entries).update(`${kept ? 'kept' : 'aging'}\n${body}`).digest()]).toString('hex') };
}

/** The CLI, with `stdin` piped in: no terminal, as in a pipeline. `started` is given the process once it runs. */
function coffre(
  args: string[],
  stdin: string,
  { env, started }: { env?: NodeJS.ProcessEnv; started?: (child: ChildProcess) => void } = {},
): Promise<{ code: number | null; signal: NodeJS.Signals | null; stderr: string; stdout: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--conditions=coffre:source', main, ...args], { cwd: work, stdio: ['pipe', 'pipe', 'pipe'], env: env ?? process.env });
    started?.(child);
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8').on('data', (chunk: string) => (stdout += chunk));
    child.stderr.setEncoding('utf8').on('data', (chunk: string) => (stderr += chunk));
    child.on('error', reject);
    child.on('close', (code, signal) => resolve({ code, signal, stdout, stderr }));
    child.stdin.end(stdin);
  });
}

/** stdin for --keys: the connection string, then the vault's keys on one line, each as `<ID>=<key>` or `signingKey:<key>`. */
const withKeys = (database: string, keys: string[]) => `${owner(database)}\n${keys.join(' ')}\n`;
const as = (name: string, key: Buffer) => `${name}=${key.toString('base64')}`;
/** The keys as the instance's vault holds them: `current` its kek, `earlier` in previousKeks. */
const both = () => [as('test-vault', current), as('old-vault', earlier)];

/** The one seeded instance, backed up once, which the cases below restore. */
let seeded: { versions: number; entries: number };
const dump = join(work, 'coffre.dump');

/** The backup, restored for a deployment, changed as `edit` says behind the vault, then backed up again: the dump. */
async function tampered(file: string, edit: string): Promise<string> {
  const name = await database();
  const restored = await coffre(['restore', dump], owner(name));
  assert.equal(restored.code, 0, restored.stderr);
  await asOwner(name, (client) => client.unsafe(edit));
  const again = join(work, file);
  const backedUp = await coffre(['backup', again], backupLogin(name));
  assert.equal(backedUp.code, 0, backedUp.stderr);
  return again;
}

before(async () => {
  if (postgres.skip) return;
  seeded = await seed();
  const { code, stderr } = await coffre(['backup', dump], backupLogin(source));
  assert.equal(code, 0, stderr);
});

after(async () => {
  rmSync(work, { recursive: true, force: true });
  if (postgres.skip) return;
  await asOwner('postgres', async (client) => {
    for (const name of made) await client.unsafe(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
  });
});

test('backup dumps as the backup login, and its manifest says what the snapshot held, the signed head whole', postgres, async () => {
  const manifest = JSON.parse(readFileSync(manifestPath(dump), 'utf8')) as Manifest;
  assert.equal(manifest.format, 'coffre.backup.v2');
  assert.equal(manifest.login, 'coffre_backup_login');
  assert.equal(manifest.database, `127.0.0.1/${source}`);
  assert.equal(manifest.dump.bytes, statSync(dump).size);
  assert.equal(statSync(dump).mode & 0o777, 0o600);
  assert.equal(statSync(manifestPath(dump)).mode & 0o777, 0o600);
  assert.equal(manifest.tables['public.secret_versions']!.rows, seeded.versions);
  assert.equal(manifest.tables['public.proxy_routes']!.rows, 1);
  assert.equal(manifest.tables['public.log']!.rows, seeded.entries - 256);
  assert.equal(manifest.log!.size, seeded.entries);
  assert.equal(manifest.log!.agingFrom, 256);
  assert.match(manifest.log!.mac, /^[0-9a-f]{72}$/);
  assert.equal(manifest.migrations.applied, KNOWN_MIGRATIONS.length);

  const again = await coffre(['backup', dump], backupLogin(source));
  assert.equal(again.code, 1);
  assert.match(again.stderr, /coffre\.dump already exists: coffre backup writes only a new file/);
});

test('restore brings the backup back into an empty database with its grants, and proves it whole under the vault keys', postgres, async () => {
  const target = await database();
  const { code, stderr } = await coffre(['restore', dump, '--keys'], withKeys(target, both()));
  assert.equal(code, 0, stderr);
  assert.match(stderr, /✓ dump {16}the one its manifest describes/);
  assert.match(stderr, /✓ rows {16}every table's, as backed up/);
  assert.match(stderr, new RegExp(`✓ log {17}${seeded.entries} entries, ${seeded.entries - 300} kept and 44 uses \\(the 256 before them pruned\\), each in its tree, which reaches the head's root\n`));
  assert.match(stderr, /✓ head {16}the vault's, under the key derived from vault key test-vault: every entry in the log is one it signed/);
  assert.match(stderr, /✓ sealed rows {9}every one of \d+ rows in \d+ tables carries the vault's MAC\n/);
  assert.match(stderr, /✓ waiting entries {5}none waited to be signed\n/);
  assert.match(stderr, /✓ values {14}every one of 5 versions opens, under vault keys old-vault and test-vault, each plain one as its text; not opened: 1 erased, deleted for good\n/);
  assert.match(stderr, /Left to do before traffic/);
  assert.match(stderr, /`signerName: 'signer-\d{8}T\d{4}Z-[0-9a-f]{6}'`/);
  for (const key of [current, earlier]) assert.ok(!stderr.includes(key.toString('base64')));
  // The grants came back with it: the vault's login writes, as before.
  const [{ granted }] = await asOwner(target, (client) => client.unsafe<[{ granted: boolean }]>("SELECT has_table_privilege('coffre_vault', 'public.secrets', 'INSERT') AS granted"));
  assert.equal(granted, true);

  const again = await coffre(['restore', dump], owner(target));
  assert.equal(again.code, 1);
  assert.match(again.stderr, new RegExp(`${target} is not empty: it holds drizzle\\.__drizzle_migrations`));
});

test('verify backup checks without a key, and needs no role: no grant comes back', postgres, async () => {
  const target = await database();
  const { code, stderr } = await coffre(['verify', 'backup', dump], owner(target));
  assert.equal(code, 0, stderr);
  assert.match(stderr, /✓ log {17}\d+ entries/);
  assert.doesNotMatch(stderr, /[✓✗–] (head|sealed rows|waiting entries|values) /);
  assert.match(stderr, /Without keys: the head's MAC, the sealed rows and the values are not checked/);
  assert.match(stderr, new RegExp(`The copy stays in 127\\.0\\.0\\.1/${target}`));
  const [{ granted }] = await asOwner(target, (client) => client.unsafe<[{ granted: boolean }]>("SELECT has_table_privilege('coffre_vault', 'public.secrets', 'INSERT') AS granted"));
  assert.equal(granted, false);
});

test('with the current vault key alone, what the earlier one sealed and wrapped is named; with another, nothing is the vault’s', postgres, async () => {
  const alone = await coffre(['verify', 'backup', dump, '--keys'], withKeys(await database(), [as('test-vault', current)]));
  assert.equal(alone.code, 1);
  assert.match(alone.stderr, /✓ head {16}the vault's, under the key derived from vault key test-vault/);
  assert.match(alone.stderr, /✗ sealed rows {9}\d+ of \d+ sealed rows are not the vault's: \["environments",.*; no decision sees such a row: it was written behind the vault, or under a key not given/);
  assert.match(alone.stderr, /✗ values {14}1 version is under vault key old-vault, not given: give each as <ID>=<key>, as the vault's kek or previousKeks names it\n/);

  // Which is current does not change what verifies: both sign, and each opens what its ID wrapped.
  const swapped = await coffre(['verify', 'backup', dump, '--keys'], withKeys(await database(), [as('old-vault', earlier), as('test-vault', current)]));
  assert.equal(swapped.code, 0, swapped.stderr);
  assert.match(swapped.stderr, /✓ head {16}the vault's, under the key derived from vault key test-vault/);

  // Each key under the other's ID, as a deployment that swapped them would hold them: its MACs verify, and no value opens.
  const crossed = await coffre(['verify', 'backup', dump, '--keys'], withKeys(await database(), [as('test-vault', earlier), as('old-vault', current)]));
  assert.equal(crossed.code, 1);
  assert.match(crossed.stderr, /✓ head {16}the vault's, under the key derived from vault key old-vault/);
  assert.match(crossed.stderr, /✗ values {14}5 of 5 versions do not open: the keys given are not the ones their IDs name: /);

  // The vault key given as the signing key, which the vault would take only as one: its head is under the key it derives, not under it.
  const role = await coffre(['verify', 'backup', dump, '--keys'], withKeys(await database(), [`signingKey:${current.toString('base64')}`]));
  assert.equal(role.code, 1);
  assert.match(role.stderr, /✗ head {16}its MAC is not the vault's under any key given/);
  assert.match(role.stderr, /✗ values {14}5 versions are under vault keys old-vault and test-vault, not given/);

  const wrong = await coffre(['verify', 'backup', dump, '--keys'], withKeys(await database(), [as('test-vault', randomBytes(32)), as('old-vault', randomBytes(32))]));
  assert.equal(wrong.code, 1);
  assert.match(wrong.stderr, /✓ log {17}/);
  assert.match(wrong.stderr, /✗ head {16}its MAC is not the vault's under any key given: a vault deployed with them takes nothing from this database, and answers every call 503 adopting/);
  assert.match(wrong.stderr, /✗ sealed rows {9}\d+ of \d+ sealed rows are not the vault's: .*; none carries the vault's MAC under the keys given/);
  assert.match(wrong.stderr, /✗ values {14}5 of 5 versions do not open: the keys given are not the ones their IDs name: /);
  assert.match(wrong.stderr, /The backup does not hold up: head, sealed rows and values failed\./);

  const none = await coffre(['verify', 'backup', dump, '--keys'], `${owner(await database())}\n\n`);
  assert.equal(none.code, 1);
  assert.match(none.stderr, /--keys, and no key given/);
  const bare = await coffre(['verify', 'backup', dump, '--keys'], withKeys(await database(), [current.toString('base64')]));
  assert.equal(bare.code, 1);
  assert.match(bare.stderr, /the first key given names no role: give each as the vault's configuration names it, <vault key ID>=<key>, or signingKey:<key>/);
  const short = await coffre(['verify', 'backup', dump, '--keys'], withKeys(await database(), [as('test-vault', current), 'old-vault=abcd']));
  assert.equal(short.code, 1);
  assert.match(short.stderr, /the vault key old-vault must be 32 bytes, base64; got 3 bytes/);
  for (const run of [alone, crossed, role, short]) assert.ok(!run.stderr.includes(current.toString('base64')));
});

test('a log changed behind the vault does not reach its head, wherever the change is', postgres, async () => {
  const cases: [string, string, RegExp][] = [
    ['edited', "UPDATE log SET body = replace(body, 'test.write', 'test.wrote') WHERE seq = 2", /the kept tree's entries do not reach the head's root/],
    ['deleted', 'DELETE FROM log WHERE seq = 1', /the kept tree has no entry at leaf 1: the log is missing one/],
    ['tiles', "UPDATE log_tiles SET hashes = overlay(hashes PLACING '\\x00'::bytea FROM 1) WHERE kept AND level = 0 AND number = 0", /the kept tree's tile 0\/0 is not what its entries make/],
    ['use', 'DELETE FROM log WHERE NOT kept AND leaf = 260', /the aging tree has no entry at leaf 260: the log is missing one/],
    ['pruned', 'DELETE FROM log_tiles WHERE NOT kept AND level = 1', /the aging tree's tiles above its first use kept, 256, are not there \(1\/0\): its pruned entries cannot be counted/],
    // A use a pruning did not delete, its body not the one its tile proved: the head has moved past it.
    ['left', "INSERT INTO log (seq, kept, leaf, body) VALUES (1000000, false, 5, '{}')", /1 use is left below the first one kept, 256: pruning deletes each use its tiles hold, so this one is not those/],
  ];
  for (const [name, edit, broken] of cases) {
    const file = await tampered(`${name}.dump`, edit);
    const run = await coffre(['verify', 'backup', file], owner(await database()));
    assert.equal(run.code, 1, name);
    assert.match(run.stderr, new RegExp(`✗ log {17}${broken.source}`), name);
  }
});

test('with the keys, a row or an entry waiting that the vault did not write is named, and so is a head not its own', postgres, async () => {
  const row = await tampered('row.dump', "UPDATE grants SET role = 'admin'");
  const changed = await coffre(['verify', 'backup', row, '--keys'], withKeys(await database(), both()));
  assert.equal(changed.code, 1);
  assert.match(changed.stderr, /✓ head {16}/);
  assert.match(changed.stderr, /✗ sealed rows {9}1 of \d+ sealed rows are not the vault's: \["grants","[0-9a-f-]{36}"\]; no decision sees such a row/);

  const route = await tampered('route.dump', "UPDATE proxy_routes SET definition = '[]'");
  const checked = await coffre(['verify', 'backup', route, '--keys'], withKeys(await database(), both()));
  assert.equal(checked.code, 1);
  assert.match(checked.stderr, /sealed rows +1 of \d+ sealed rows are not the vault's: \["proxy_routes","payments"\]/);

  const forged = await tampered('forged.dump', `INSERT INTO log_pending (kept, body, mac) VALUES (true, '{"action":"member.role"}', '\\x${randomBytes(36).toString('hex')}')`);
  const waiting = await coffre(['verify', 'backup', forged, '--keys'], withKeys(await database(), both()));
  assert.equal(waiting.code, 1);
  assert.match(waiting.stderr, /✗ waiting entries {5}1 of 1 are not the vault's: a vault deployed on it refuses them as forged, and alerts/);

  // A head moved on by someone who holds no key: its trees still reach it, its MAC does not.
  const head = await tampered('head.dump', "UPDATE log_head SET signed_at = signed_at + interval '1 day'");
  const unsigned = await coffre(['verify', 'backup', head, '--keys'], withKeys(await database(), both()));
  assert.equal(unsigned.code, 1);
  assert.match(unsigned.stderr, /✓ log {17}/);
  assert.match(unsigned.stderr, /✗ head {16}its MAC is not the vault's under any key given/);
});

test('a dump that is not the one described, or a manifest that disagrees or is not 0.16’s, fails before or at its check', postgres, async () => {
  const copy = join(work, 'changed.dump');
  writeFileSync(copy, readFileSync(dump));
  appendFileSync(copy, 'x');
  writeFileSync(manifestPath(copy), readFileSync(manifestPath(dump)));
  const longer = await coffre(['verify', 'backup', copy], owner(await database()));
  assert.equal(longer.code, 1);
  assert.match(longer.stderr, /✗ dump {16}.*changed\.dump is \d[\d,]* bytes, and the backup made/);

  const partial = join(work, 'partial.dump');
  writeFileSync(partial, readFileSync(dump));
  writeFileSync(manifestPath(partial), JSON.stringify({ format: 'coffre.backup.v2', dump: { bytes: 1 }, log: { size: 1 } }));
  const lacking = await coffre(['verify', 'backup', partial], owner(await database()));
  assert.equal(lacking.code, 1);
  assert.match(lacking.stderr, /partial\.manifest\.json is not a whole manifest: it lacks dump, tables, migrations and log/);

  const old = join(work, 'old.dump');
  writeFileSync(old, readFileSync(dump));
  writeFileSync(manifestPath(old), JSON.stringify({ format: 'coffre.backup.v1' }));
  const of014 = await coffre(['verify', 'backup', old], owner(await database()));
  assert.equal(of014.code, 1);
  assert.match(of014.stderr, /old\.manifest\.json is 0\.14's \(coffre\.backup\.v1\).*@coffre\/cli@0\.14\.7 restores and checks it/);

  const manifest = JSON.parse(readFileSync(manifestPath(dump), 'utf8')) as Manifest;
  const newer = join(work, 'newer.dump');
  writeFileSync(newer, readFileSync(dump));
  writeFileSync(manifestPath(newer), JSON.stringify({ ...manifest, coffre: '9.0.0', migrations: { ...manifest.migrations, applied: KNOWN_MIGRATIONS.length + 1 } }));
  const ahead = await coffre(['verify', 'backup', newer], owner(await database()));
  assert.equal(ahead.code, 1);
  assert.match(ahead.stderr, /the backup is at migration \d+, past this CLI's newest, .*: check it with a coffre as new as the one that took it, coffre@9\.0\.0/);

  const counted = join(work, 'counted.dump');
  writeFileSync(counted, readFileSync(dump));
  manifest.tables['public.projects']!.rows += 1;
  manifest.log!.keptRoot = '00'.repeat(32);
  writeFileSync(manifestPath(counted), JSON.stringify(manifest));
  const differs = await coffre(['verify', 'backup', counted], owner(await database()));
  assert.equal(differs.code, 1);
  assert.match(differs.stderr, /✗ rows {16}one table differs: public\.projects has 1 row, and the backup 2/);
  assert.match(differs.stderr, /✗ log {17}the head is the log through entry \d+, roots [0-9a-f]{12}…/);
});

test('without its manifest a dump is refused, unless --no-manifest asks for what the database proves alone', postgres, async () => {
  const bare = join(work, 'bare.dump');
  writeFileSync(bare, readFileSync(dump));
  const refused = await coffre(['verify', 'backup', bare], owner(await database()));
  assert.equal(refused.code, 1);
  assert.match(refused.stderr, /no .*bare\.manifest\.json beside the dump: .* --no-manifest checks one it did not take/);

  const alone = await coffre(['verify', 'backup', bare, '--keys', '--no-manifest'], withKeys(await database(), both()));
  assert.equal(alone.code, 0, alone.stderr);
  assert.match(alone.stderr, /with no manifest: not held to what was taken/);
  assert.doesNotMatch(alone.stderr, / dump {16}/);
  assert.match(alone.stderr, /– rows {16}no manifest: each table's rows not held to the backup's/);
  assert.match(alone.stderr, /✓ head {16}/);
  assert.match(alone.stderr, /✓ values {14}every one of 5 versions opens/);
});

test('backup refuses a table under row-level security, as pg_dump does, and leaves no file', postgres, async () => {
  const name = await database();
  const restored = await coffre(['restore', dump], owner(name));
  assert.equal(restored.code, 0, restored.stderr);
  await asOwner(name, (client) => client.unsafe('ALTER TABLE projects ENABLE ROW LEVEL SECURITY'));
  const file = join(work, 'secured.dump');
  const { code, stderr } = await coffre(['backup', file], backupLogin(name));
  assert.equal(code, 1);
  assert.match(stderr, /projects has row-level security, which no table of coffre's has, so pg_dump stopped rather than dump only the rows coffre_backup_login sees/);
  assert.throws(() => statSync(file), { code: 'ENOENT' });
  assert.throws(() => statSync(manifestPath(file)), { code: 'ENOENT' });
});

test('restore and the checks after it connect to one database, whatever else the URL names', postgres, async () => {
  const [target, other] = [await database(), await database()];
  // libpq would read `dbname` in the query as the database; coffre's connections read the URL's path.
  const { code, stderr } = await coffre(['restore', dump], `${owner(target)}?dbname=${other}`);
  assert.equal(code, 0, stderr);
  const tables = (name: string) => asOwner(name, (client) => client.unsafe<[{ n: number }]>("SELECT count(*)::int AS n FROM pg_tables WHERE schemaname = 'public'"));
  assert.ok((await tables(target))[0].n > 0);
  assert.equal((await tables(other))[0].n, 0);
});

test('before the vault adopts a database, its values in 0.14\'s envelope open as the adoption opens them, or the keys are not its', postgres, async () => {
  // A version as 0.14 wrapped it, beside the others, and the log as it is before any adoption: none.
  const [ids] = await asOwner(source, (client) => client.unsafe<[{ secretId: string; projectId: string; environmentId: string }]>(`SELECT id AS "secretId", project_id AS "projectId", environment_id AS "environmentId" FROM secrets WHERE key = 'API_URL'`));
  const dek = randomBytes(32);
  const wrapped = await new LocalKekProvider(current, 'test-vault').wrap(dek, ids);
  const sealed = encrypt(Buffer.from('from 0.14'), ids, dek);
  const hex = (bytes: Buffer) => `\\x${bytes.toString('hex')}`;
  const changes = JSON.stringify({ id: randomUUID(), version: 99, envelope_version: 1, ciphertext: hex(sealed.ciphertext), iv: hex(sealed.iv), auth_tag: hex(sealed.authTag), wrapped_dek: hex(wrapped.bytes), kek_id: 'test-vault', plaintext: null, sensitive: false });
  // What the adoption writes gone too: its roles, its policy and every row's MAC. And 0.14's policy, which its vault MACed under a
  // signing key of its own, which the adoption holds it to.
  const signing = randomBytes(32);
  const file = await tampered(
    'unadopted.dump',
    `${UNADOPTED};
     INSERT INTO secret_versions SELECT (jsonb_populate_record(v, to_jsonb(v) || '${changes}'::jsonb)).* FROM secret_versions v JOIN secrets s ON s.id = v.secret_id WHERE s.key = 'API_URL' AND v.version = s.current_version;
     ${policy014(signing)}`,
  );
  const right = await coffre(['verify', 'backup', file, '--keys'], withKeys(await database(), [...both(), `signingKey:${signing.toString('base64')}`]));
  assert.equal(right.code, 0, right.stderr);
  assert.match(right.stderr, /– head {16}no head yet/);
  assert.match(right.stderr, /✓ values {14}every one of 6 versions opens, under vault keys old-vault and test-vault, 1 of them in 0\.14's envelope, as the vault's adoption opens them/);
  assert.match(right.stderr, /✓ 0\.14's policy {7}0\.14's newest policy\.change carries its vault's MAC under the keys given: the vault adopts them/);
  assert.match(right.stderr, /Under the keys given, values: every one of 6 versions opens, .*\. The vault seals its rows and signs its first head as it adopts the database/);
  // The values open under the vault keys alone; the policy's MAC is under the signing key, which the adoption needs too.
  const unsigned = await coffre(['verify', 'backup', file, '--keys'], withKeys(await database(), both()));
  assert.equal(unsigned.code, 1);
  assert.match(unsigned.stderr, /✓ values {14}every one of 6 versions opens/);
  assert.match(unsigned.stderr, /✗ 0\.14's policy {7}0\.14's newest policy\.change, entry 1 of audit_archive, does not carry its vault's MAC: .*: a vault deployed with these keys would not adopt it/);
  const wrong = await coffre(['verify', 'backup', file, '--keys'], withKeys(await database(), [as('test-vault', randomBytes(32)), as('old-vault', earlier)]));
  assert.equal(wrong.code, 1);
  assert.match(wrong.stderr, /✗ values {14}5 of 6 versions do not open: .*market\/prod\/API_URL v99 \(vault key test-vault\)/);
});

/** 0.14's newest policy.change, as its vault MACed it under `signing`, its signing key: an INSERT into the archive. */
function policy014(signing: Buffer): string {
  const key = deriveLogKey('vault', signing);
  const fields: LogFields = {
    seq: 1n, author: key.author, keyId: key.keyId, occurredAt: Date.UTC(2026, 9, 1), actor: user('admin'), action: 'policy.change', decision: 'allow', code: null, subjectPrincipal: null,
    projectId: null, environmentId: null, secretId: null, secretVersionId: null, operationId: null, requestId: null, sourceIp: null, relatedSeq: null,
    metadata: JSON.stringify({ policy: { roles: {}, instanceRoles: {}, protected: [] } }),
  };
  const prevHash = randomBytes(32);
  const { mac, hash } = sealEntry(key, prevHash, fields);
  const bytes = (buffer: Buffer) => `'\\x${buffer.toString('hex')}'`;
  return `INSERT INTO audit_archive (seq, author, key_id, occurred_at, actor, action, decision, metadata, prev_hash, mac, hash)
    VALUES (1, 'vault', '${key.keyId}', ${fields.occurredAt}, '${fields.actor}', 'policy.change', 'allow', '${fields.metadata}', ${bytes(prevHash)}, ${bytes(mac)}, ${bytes(hash)})`;
}

/** A database as the vault finds it before adopting it: no log, and none of what the adoption writes, roles, policy and MACs. */
const UNADOPTED = [
  'TRUNCATE log, log_pending, log_head, log_tiles, log_index, roles, policy, proxy_routes',
  ...[...SEALED.keys()].map((name) => `UPDATE public."${name}" SET mac = ''`),
].join(';\n');

test('a database the vault adopted, its log gone, is not one awaiting adoption; one whose first entry waits is adopted', postgres, async () => {
  const strayRoute = await tampered('unadopted-route.dump', `${UNADOPTED}; INSERT INTO proxy_routes(name, definition, digest, saved_by, saved_at) VALUES ('stray', '{}', repeat('a',64), 'user:admin', now())`);
  const invalid = await coffre(['verify', 'backup', strayRoute], owner(await database()));
  assert.equal(invalid.code, 1);
  assert.match(invalid.stderr, /a database awaiting adoption already contains proxy routes/);

  const strayKey = await tampered('unadopted-key.dump', `${UNADOPTED}; INSERT INTO passkeys (id, principal, generation, credential_id, public_key, algorithm, name, created_at, created_by)
      SELECT gen_random_uuid(), id, generation, decode(repeat('00',32),'hex'), decode('00','hex'), -7, 'stray', now(), id FROM principals LIMIT 1`);
  const unexpected = await coffre(['verify', 'backup', strayKey], owner(await database()));
  assert.equal(unexpected.code, 1);
  assert.match(unexpected.stderr, /already contains passkeys/);

  const older = await tampered('older-unadopted.dump', `${UNADOPTED}; DROP TABLE passkeys; ALTER TABLE principals DROP COLUMN passkeys, DROP COLUMN passkeys_reset_at; ALTER TABLE credentials DROP COLUMN confirmed_at; DELETE FROM drizzle.__drizzle_migrations WHERE id = (SELECT max(id) FROM drizzle.__drizzle_migrations)`);
  const valid = await coffre(['verify', 'backup', older], owner(await database()));
  assert.equal(valid.code, 0, valid.stderr);
  assert.match(valid.stderr, /the vault has signed no entry/);

  const lost = await tampered('lost.dump', 'TRUNCATE log, log_pending, log_head, log_tiles, log_index');
  const refused = await coffre(['verify', 'backup', lost], owner(await database()));
  assert.equal(refused.code, 1);
  assert.match(refused.stderr, /✗ log {17}no entry signed or waiting, and \d+ roles, its policy and \d+ sealed rows, which the vault writes as it adopts the database: it was adopted, and its log is gone/);
  // A head of no entry kept begins no log, for the signer and the adoption: the same.
  const empty = await tampered('empty-head.dump', 'TRUNCATE log, log_pending, log_tiles, log_index; UPDATE log_head SET size = 0, kept_size = 0, aging_size = 0, aging_from = 0');
  const alike = await coffre(['verify', 'backup', empty], owner(await database()));
  assert.equal(alike.code, 1);
  assert.match(alike.stderr, /✗ log {17}no entry signed or waiting, and \d+ roles, .*it was adopted, and its log is gone/);
  // The signer begins its log, and its mirror, from the adoption's entry: another first is no adoption.
  const other = waiting(true);
  const stray = await tampered('stray.dump', `TRUNCATE log, log_pending, log_head, log_tiles, log_index; INSERT INTO log_pending (kept, body, mac) VALUES (true, '${other.body}', decode('${other.mac}', 'hex'))`);
  const notAdopted = await coffre(['verify', 'backup', stray], owner(await database()));
  assert.equal(notAdopted.code, 1);
  assert.match(notAdopted.stderr, /✗ log {17}no head, and the first entry waiting is a kept test\.write, not the adoption's \(vault\.adopt\)/);

  const entry = waiting(true, ADOPTION);
  const pending = await tampered('pending.dump', `TRUNCATE log, log_pending, log_head, log_tiles, log_index; INSERT INTO log_pending (kept, body, mac) VALUES (true, '${entry.body}', decode('${entry.mac}', 'hex'))`);
  const goesOn = await coffre(['verify', 'backup', pending, '--keys'], withKeys(await database(), both()));
  assert.equal(goesOn.code, 0, goesOn.stderr);
  assert.match(goesOn.stderr, /✓ log {17}none yet: the vault adopted the database, and 1 entry waits, its first, to be signed/);
  assert.match(goesOn.stderr, /– head {16}no head yet: the vault's first entry waits to be signed/);
  assert.match(goesOn.stderr, /✓ sealed rows {9}every one of/);
  assert.match(goesOn.stderr, /its rows and the entry that waits are the vault’s/);
});

test('a dump that leaves out a table its migrations make does not restore whole, its ledger notwithstanding', postgres, async () => {
  const name = await database();
  assert.equal((await coffre(['restore', dump], owner(name))).code, 0);
  await asOwner(name, (client) => client.unsafe('DROP TABLE grants; ALTER TABLE secrets DROP COLUMN folder'));
  const partial = join(work, 'no-grants.dump');
  const { code, stderr } = await coffre(['backup', partial], backupLogin(name));
  assert.equal(code, 0, stderr);
  const checked = await coffre(['verify', 'backup', partial, '--no-manifest'], owner(await database()));
  assert.equal(checked.code, 1);
  assert.match(checked.stderr, /✗ migrations {10}\d+ applied, and public\.grants and public\.secrets's folder and check secrets_folder_check are not there, which they make/);

  // A ledger left empty, or not the migrations this CLI ships, says no schema to hold the dump to: refused, not taken as an older one.
  for (const [file, edit, said] of [
    ['no-ledger.dump', 'DROP TABLE grants; DELETE FROM drizzle.__drizzle_migrations', /✗ migrations {10}none applied: the ledger is empty/],
    ['other-ledger.dump', "UPDATE drizzle.__drizzle_migrations SET hash = repeat('0', 64) WHERE id = (SELECT max(id) FROM drizzle.__drizzle_migrations)", new RegExp(`✗ migrations {10}its ledger is not of the migrations this CLI ships: migration history diverged at ${KNOWN_MIGRATIONS.at(-1)}`)],
  ] as const) {
    const changed = await tampered(file, edit);
    const verdict = await coffre(['verify', 'backup', changed, '--no-manifest'], owner(await database()));
    assert.equal(verdict.code, 1, verdict.stderr);
    assert.match(verdict.stderr, said);
  }
});

test('restore reports a missing migration ledger and tells the operator how to retry', postgres, async () => {
  const file = join(work, 'missing-ledger.dump');
  const dumped = spawnSync('pg_dump', ['--format=custom', '--exclude-table=drizzle.__drizzle_migrations', `--file=${file}`, `--dbname=${owner(source)}`], { encoding: 'utf8' });
  assert.equal(dumped.status, 0, dumped.stderr);
  const target = await database();
  const result = await coffre(['restore', file, '--no-manifest'], owner(target));
  assert.equal(result.code, 1, result.stderr);
  assert.match(result.stderr, /✗ migrations +the dump is missing the migration ledger/);
  assert.match(result.stderr, /What was restored stays in .*drop it, and create it again/);
});

test('a dump that holds large objects is refused before anything is restored: pg_restore would commit them apart', postgres, async () => {
  const name = await database();
  assert.equal((await coffre(['restore', dump], owner(name))).code, 0);
  await asOwner(name, (client) => client.unsafe("SELECT lo_from_bytea(0, 'not coffre''s')"));
  const file = join(work, 'large-objects.dump');
  const dumped = spawnSync('pg_dump', ['--format=custom', `--file=${file}`, `--dbname=${owner(name)}`], { encoding: 'utf8' });
  assert.equal(dumped.status, 0, dumped.stderr);
  const target = await database();
  const { code, stderr } = await coffre(['restore', file, '--no-manifest'], owner(target));
  assert.equal(code, 1);
  assert.match(stderr, /the dump holds large objects, which no table of coffre's makes, and which pg_restore would commit apart from the rest: nothing was restored/);
});

/** Tables in `public` and `drizzle`: none in a database a failed restore left as it was. */
const restoredTables = async (name: string) =>
  (await asOwner(name, (client) => client.unsafe<[{ n: number }]>("SELECT count(*)::int AS n FROM pg_class c JOIN pg_namespace s ON s.oid = c.relnamespace WHERE s.nspname IN ('public', 'drizzle')")))[0].n;

/** PATH with a pg_restore first that writes the start of the dump's SQL, then does `then`: psql is in the restore's transaction by then. */
function halfway(then: string): NodeJS.ProcessEnv {
  const bin = mkdtempSync(join(work, 'bin-'));
  const real = spawnSync('sh', ['-c', 'command -v pg_restore'], { encoding: 'utf8' }).stdout.trim();
  writeFileSync(
    join(bin, 'pg_restore'),
    `#!/bin/sh\ncase " $* " in *" --list "*|*" --version "*) exec "${real}" "$@";; esac\n"${real}" "$@" > "${bin}/sql" && head -c 40000 "${bin}/sql"\n${then}\n`,
    { mode: 0o755 },
  );
  return { ...process.env, PATH: `${bin}:${process.env.PATH}` };
}

test('a dump cut short restores nothing: COMMIT follows only a dump pg_restore wrote whole', postgres, async () => {
  const cut = join(work, 'cut.dump');
  const whole = readFileSync(dump);
  writeFileSync(cut, whole.subarray(0, Math.floor(whole.length * 0.6)));
  const target = await database();
  const read = await coffre(['restore', cut, '--no-manifest'], owner(target));
  assert.equal(read.code, 1);
  assert.match(read.stderr, /pg_restore failed: .*\nNothing was restored: it could not read the dump's contents/s);
  assert.equal(await restoredTables(target), 0);
  // One that pg_restore fails half-way through, the transaction begun: psql's input ends without COMMIT, and the server rolls back.
  const failed = await coffre(['restore', dump], owner(target), { env: halfway('exit 1') });
  assert.equal(failed.code, 1);
  assert.match(failed.stderr, /pg_restore failed: exit 1\nNothing was restored: the restore runs in one transaction/);
  assert.equal(await restoredTables(target), 0);
});

test('a restore stopped half-way, by a signal, leaves the database empty: COMMIT follows only a dump written whole', postgres, async () => {
  const target = await database();
  const writing = async () =>
    (await asOwner(target, (client) => client.unsafe<[{ n: number }]>('SELECT count(*)::int AS n FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() AND backend_xid IS NOT NULL')))[0].n > 0;
  // Not exec'd: a wrapper's child, in the tool's process group, which goes with it.
  const env = halfway('sleep 30 & echo $! > "$(dirname "$0")/sleeping"; wait');
  let signalled = 0;
  const stopped = await coffre(['restore', dump], owner(target), {
    env,
    started: (child) =>
      void (async () => {
        for (let i = 0; i < 300 && !(await writing()); i += 1) await new Promise((resolve) => setTimeout(resolve, 100));
        child.kill('SIGTERM');
        signalled = Date.now();
      })(),
  });
  assert.equal(stopped.code, 143, stopped.stderr);
  assert.ok(Date.now() - signalled < 10_000, 'the command waited on a tool it should have stopped');
  assert.ok(await gone(Number(readFileSync(join(env.PATH!.split(':')[0]!, 'sleeping'), 'utf8'))), "pg_restore's wrapper's child outlived the command");
  // psql went with its connection, and the server rolled the transaction back.
  for (let i = 0; i < 100 && (await writing()); i += 1) await new Promise((resolve) => setTimeout(resolve, 100));
  assert.equal(await restoredTables(target), 0);
});

/** PATH with `tool` first, a script of `body`, in a folder of its own: the folder, and the environment. */
function stubbed(tool: string, body: (bin: string) => string): { bin: string; env: NodeJS.ProcessEnv } {
  const bin = mkdtempSync(join(work, 'bin-'));
  writeFileSync(join(bin, tool), `#!/bin/sh\n${body(bin)}\n`, { mode: 0o755 });
  return { bin, env: { ...process.env, PATH: `${bin}:${process.env.PATH}` } };
}
const real = (tool: string) => spawnSync('sh', ['-c', `command -v ${tool}`], { encoding: 'utf8' }).stdout.trim();

/** Whether process `pid` is gone, within a few seconds: one whose parent went is reaped a moment after. */
async function gone(pid: number): Promise<boolean> {
  for (let i = 0; i < 50; i += 1) {
    try {
      process.kill(pid, 0);
    } catch {
      return true;
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  return false;
}

test('psql ended by a signal is named the cause, not pg_restore, whose pipe it closed', postgres, async () => {
  const target = await database();
  const { env } = stubbed('psql', () => `case " $* " in *" --version "*) exec "${real('psql')}" "$@";; esac\nkill -TERM $$`);
  const { code, stderr } = await coffre(['restore', dump], owner(target), { env });
  assert.equal(code, 1);
  assert.match(stderr, /✗ psql failed: ended by SIGTERM\nNothing was restored: the restore runs in one transaction/);
  assert.equal(await restoredTables(target), 0);
});

test('a pg_restore without support for restricted SQL leaves the database empty', postgres, async () => {
  const target = await database();
  const { env } = stubbed('pg_restore', () => `case " $* " in *" --restrict-key="*) echo "unrecognized option --restrict-key" >&2; exit 1;; esac\nexec "${real('pg_restore')}" "$@"`);
  const result = await coffre(['restore', dump], owner(target), { env });
  assert.equal(result.code, 1);
  assert.match(result.stderr, /pg_restore lacks --restrict-key/);
  assert.equal(await restoredTables(target), 0);
});

test('a psql or pg_restore without the fixes for CVE-2025-8714 and CVE-2026-18408 is refused before either reads the dump', postgres, async () => {
  const target = await database();
  for (const [tool, said] of [
    ['psql', 'psql (PostgreSQL) 16.14'],
    ['pg_restore', 'pg_restore (PostgreSQL) 17.10 (Debian 17.10-1)'],
    ['psql', 'psql (PostgreSQL) 13.22'],
  ] as const) {
    const { bin, env } = stubbed(tool, (folder) => `case " $* " in *" --version "*) echo '${said}'; exit 0;; esac\ntouch "${folder}/ran"\nexec "${real(tool)}" "$@"`);
    const { code, stderr } = await coffre(['restore', dump], owner(target), { env });
    assert.equal(code, 1, said);
    assert.match(stderr, new RegExp(`${tool} ${said.split(' ')[2]!.replace('.', '\\.')} runs commands a tampered dump would hold, on this machine \\(CVE-2025-8714, CVE-2026-18408\\), so nothing was restored: run PostgreSQL's client tools 14\\.24, 15\\.19, 16\\.15, 17\\.11, 18\\.6 or later`));
    assert.equal(existsSync(join(bin, 'ran')), false, `${tool} ran`);
  }
  assert.equal(await restoredTables(target), 0);
});

test('a missing pg_restore after listing the archive reports the missing tool', postgres, async () => {
  const target = await database();
  const { bin } = stubbed('pg_restore', (folder) => `case "$1" in --version) echo 'pg_restore (PostgreSQL) 16.16';; --list) /bin/rm "${folder}/pg_restore";; esac`);
  writeFileSync(join(bin, 'psql'), "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'psql (PostgreSQL) 16.16'; else /bin/cat >/dev/null; fi\n", { mode: 0o755 });
  const result = await coffre(['restore', dump], owner(target), { env: { ...process.env, PATH: bin } });
  assert.equal(result.code, 1, result.stderr);
  assert.match(result.stderr, /pg_restore is not on PATH/);
  assert.doesNotMatch(result.stderr, /\n\s+at /);
  assert.equal(await restoredTables(target), 0);
});

test('restore reads the dump once: a file the path names anew half-way is not the one restored', postgres, async () => {
  const moving = join(work, 'latest.dump');
  writeFileSync(moving, readFileSync(dump));
  writeFileSync(manifestPath(moving), readFileSync(manifestPath(dump)));
  // A nightly job's rotation, as pg_restore lists the dump: what it lists and restores is the copy hashed, not this.
  const { env } = stubbed('pg_restore', () => `case " $* " in *" --list "*) printf 'not a dump' > "${moving}";; esac\nexec "${real('pg_restore')}" "$@"`);
  const restored = await coffre(['verify', 'backup', moving], owner(await database()), { env });
  assert.equal(restored.code, 0, restored.stderr);
  assert.equal(readFileSync(moving, 'utf8'), 'not a dump');
});

test('a dump without its constraints and indexes, which pg_dump writes after the data, does not restore whole', postgres, async () => {
  const name = await database();
  assert.equal((await coffre(['restore', dump], owner(name))).code, 0);
  const file = join(work, 'no-post-data.dump');
  const dumped = spawnSync('pg_dump', ['--format=custom', '--section=pre-data', '--section=data', `--file=${file}`, `--dbname=${owner(name)}`], { encoding: 'utf8' });
  assert.equal(dumped.status, 0, dumped.stderr);
  const checked = await coffre(['verify', 'backup', file, '--no-manifest', '--keys'], withKeys(await database(), both()));
  assert.equal(checked.code, 1);
  assert.match(checked.stderr, /✗ migrations {10}\d+ applied, and public\.\w+'s .* \d+ more are not there, which they make: the dump did not bring the schema back/);
  // One the signer's upsert names, alone: log_head's key, an index of its name in its place, which ON CONFLICT cannot name.
  const keyless = await tampered('keyless.dump', 'DO $$ BEGIN ALTER TABLE log_head DROP CONSTRAINT log_head_pkey; CREATE INDEX log_head_pkey ON log_head (only_row); END $$');
  const verdict = await coffre(['verify', 'backup', keyless], owner(await database()));
  assert.equal(verdict.code, 1);
  assert.match(verdict.stderr, /✗ migrations {10}\d+ applied, and public\.log_head's primary key log_head_pkey is not there, which they make/);
  // Nor is a unique constraint an index: the one Postgres makes for it, of its name, is the constraint's, which a
  // migration's DROP INDEX cannot drop.
  const constrained = await tampered('constrained.dump', 'DO $$ BEGIN DROP INDEX identities_active_subject; ALTER TABLE identities ADD CONSTRAINT identities_active_subject UNIQUE (provider, issuer_hash, active_subject); END $$');
  const indexless = await coffre(['verify', 'backup', constrained], owner(await database()));
  assert.equal(indexless.code, 1);
  assert.match(indexless.stderr, /✗ migrations {10}\d+ applied, and public\.identities's unique index identities_active_subject is not there, which they make/);
});

test('a backup stopped by a signal leaves neither file, nor its pg_dump running, and a retry under its name goes on', postgres, async () => {
  const name = await database();
  assert.equal((await coffre(['restore', dump], owner(name))).code, 0);
  const file = join(work, 'stopped.dump');
  const { bin, env } = stubbed('pg_dump', (folder) => `sleep 30 & echo $! > "${folder}/sleeping"\nwait`);
  let signalled = 0;
  const stopped = await coffre(['backup', file], backupLogin(name), {
    env,
    started: (child) =>
      void (async () => {
        for (let i = 0; i < 300 && !existsSync(join(bin, 'sleeping')); i += 1) await new Promise((resolve) => setTimeout(resolve, 100));
        child.kill('SIGTERM');
        signalled = Date.now();
      })(),
  });
  assert.equal(stopped.code, 143, stopped.stderr);
  assert.ok(Date.now() - signalled < 10_000, 'the command waited on a tool it should have stopped');
  assert.ok(await gone(Number(readFileSync(join(bin, 'sleeping'), 'utf8'))), "pg_dump's child outlived the command");
  assert.equal(existsSync(file), false);
  assert.equal(existsSync(manifestPath(file)), false);
  const again = await coffre(['backup', file], backupLogin(name));
  assert.equal(again.code, 0, again.stderr);
});

test('signingKey:<key> is the signing key, and signingKey=<key> a vault key whose ID is signingKey, as a vault may name one', () => {
  assert.deepEqual(givenKeys(['signingKey=abc']), { keks: [{ id: 'signingKey', key: 'abc' }] });
  assert.deepEqual(givenKeys(['signingKey:abc', 'v1=def']), { keks: [{ id: 'v1', key: 'def' }], signingKey: 'abc' });
  assert.throws(() => givenKeys(['signingKey:a', 'signingKey:b']), /the signing key is given twice/);
});
