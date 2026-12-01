// `coffre restore` and `coffre verify backup`: a dump `coffre backup` made,
// restored into an empty database with PostgreSQL's own pg_restore, then
// checked (docs/restore.md, "What a backup holds, and what the checks prove"). Restore brings the database back for
// a deployment to run on, its grants with it, and says what is left to do;
// verify restores a copy only to check it, without owners or grants, so it
// needs none of coffre's roles on the server it uses.
//
// Without a key, the checks are what a backup holds and anyone may check:
// the dump is the one described, every table has its rows (counted and
// hashed), the migrations are the same, and the log reaches its head. With
// `--keys`, the vault's keys, from a hidden prompt or stdin, never the
// command line, prove the rest as the vault would: the head is the vault's,
// so is every sealed row and every entry that waits, and every value opens.
import type { ChildProcess } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { createReadStream, createWriteStream, existsSync, readFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { parseArgs } from 'node:util';

import { ENVELOPE_VERSION, open, type Envelope } from '@coffre/core/envelope';
import { Edge, edgeOf, HASH_SIZE, tileKey, WIDTH, type Tile, type TileKey } from '@coffre/core/log';
import { postgresSession, type PostgresClient } from '@coffre/db/connect';
import { appliedOf, type AppliedMigration } from '@coffre/db/migrate';
import { KNOWN_MIGRATIONS, schemaTables } from '@coffre/db/schema-version';
import {
  ADOPTION,
  type Archived,
  contextOf,
  entrySigned,
  headSignedBy,
  leafSql,
  LEGACY_ACTIONS,
  legacyPolicyHolds,
  NEWEST_014_SQL,
  openedFrom014,
  SEALED,
  sealedRow,
  vaultKeys,
  type Given,
  type Head,
  type VaultKeys,
} from '@coffre/vault/offline';

import {
  BackupError,
  counted,
  type Facts,
  logInWords,
  type Manifest,
  MANIFEST_014,
  MANIFEST_FORMAT,
  manifestPath,
  migrationName,
  readFacts,
  size,
} from './backup.ts';
import { databaseUrl, DatabaseUrlError, readDatabaseUrl, urlSecrets } from './database-url.ts';
import { failure, guard, type Libpq, libpqOf, type Outcome, pgTool, privateDir, stopTool, unixOnly } from './libpq.ts';
import { Cancelled, hiddenLine, listed, type Output, style } from './tty.ts';
import { Checks, Failure, Skip } from './verify/checks.ts';

/** The roles coffre's migrations make, which a dump's grants name. */
const COFFRE_ROLES = ['coffre_app', 'coffre_vault', 'coffre_backup'];

/** How a dump comes back: for a deployment, or as a copy to check. */
type Mode = 'restore' | 'verify';

export async function restore(args: string[]): Promise<void> {
  return run('restore', args);
}

export async function verifyBackup(args: string[]): Promise<void> {
  return run('verify', args);
}

async function run(mode: Mode, args: string[]): Promise<void> {
  const out = process.stderr;
  const s = style(out);
  const command = mode === 'restore' ? 'coffre restore' : 'coffre verify backup';
  const secrets: string[] = [];
  let keys: VaultKeys | null = null;
  let libpq: Libpq | undefined;
  let copy: Copy | undefined;
  // A signal at a prompt leaves the terminal as it found it.
  guard();
  try {
    unixOnly(command);
    const { values, positionals } = parseArgs({ args, allowPositionals: true, options: { keys: { type: 'boolean', default: false }, 'no-manifest': { type: 'boolean', default: false } } });
    if (positionals.length !== 1) throw new BackupError(`usage: ${command} <dump> [--keys] [--no-manifest]`);
    const dump = positionals[0]!;
    if (!existsSync(dump)) throw new BackupError(`no such dump: ${dump}`);
    const manifest = values['no-manifest'] ? null : readManifest(dump);
    if (manifest !== null) knownSchema(manifest.migrations.applied, manifest.coffre);

    const inputs = await readInputs(out, values.keys, command);
    secrets.push(...inputs.secrets);
    const { url } = inputs;
    keys = inputs.keys === null ? null : vaultKeys(inputs.keys);
    libpq = libpqOf(url);
    const { database } = libpq;
    const taken = manifest === null ? 'with no manifest: not held to what was taken' : `taken ${manifest.takenAt} from ${manifest.database}`;
    out.write(`${s.bold(`${mode === 'restore' ? 'Restoring' : 'Checking'} ${dump}`)}, ${s.dim(`${taken}, into ${database}`)}\n`);
    copy = await copied(dump);

    const report = new Checks(out);
    if (manifest !== null) {
      const whole = await report.check('dump', {}, async () => {
        checkDump(dump, copy!, manifest);
        return { detail: `the one its manifest describes, ${size(manifest.dump.bytes)}, sha256 ${manifest.dump.sha256.slice(0, 12)}…`, value: true };
      });
      if (whole === undefined) {
        keys?.wipe();
        process.exit(1);
      }
    }
    await restoreInto(copy.path, libpq, mode);
    out.write(`  ${s.green('✓')} ${'restored'.padEnd(19)} into ${database}, ${mode === 'restore' ? 'as its owner, with its grants' : 'without owners or grants'}\n`);
    const log = await checkRestored(report, url, manifest, keys);

    if (report.failed.length > 0) {
      const stays = mode === 'restore' ? ` What was restored stays in ${database}: drop it, and create it again, to restore once more.` : '';
      out.write(`\n${s.red('✗')} ${s.bold(`The backup does not hold up: ${listed(report.failed, 'and')} failed.`)}${stays}\n`);
      process.exitCode = 1;
      return;
    }
    const proven =
      keys === null
        ? " Without keys: the head's MAC, the sealed rows and the values are not checked."
        : log === 'none'
          ? // Before adoption, the values are all the keys prove, and the values' check says which it opened, if any.
            ` Under the keys given, values: ${report.results.find(({ name }) => name === 'values')?.line ?? 'not checked'}. ` +
            'The vault seals its rows and signs its first head as it adopts the database.'
          : log === 'adopted'
            ? ' Under the keys given, its rows and the entry that waits are the vault’s: a vault deployed with them signs that entry, its first, and goes on.'
            : ' Under the keys given, it is the vault’s: a vault deployed with them goes on from its head.';
    if (mode === 'verify') {
      out.write(`\n${s.green('✓')} ${s.bold('The backup restores whole.')}${proven} ${s.dim(`The copy stays in ${database}: drop it when done.`)}\n`);
      return;
    }
    out.write(`\n${s.green('✓')} ${s.bold(`${database} holds what the backup does.`)}${proven} Left to do before traffic, in the deployment's folder:\n`);
    for (const [i, step] of leftToDo(new Date()).entries()) out.write(`  ${i + 1}. ${step}\n`);
  } catch (error) {
    keys?.wipe();
    if (error instanceof Cancelled) {
      out.write(`${s.red('✗')} cancelled\n`);
      process.exit(130);
    }
    const message = error instanceof Error ? error.message : String(error);
    const shown = secrets.filter((secret) => secret.length > 0).reduce((text, secret) => text.split(secret).join('…'), message);
    out.write(`${s.red('✗')} ${shown}\n`);
    process.exit(1);
  } finally {
    keys?.wipe();
    libpq?.close();
    copy?.remove();
  }
}

/**
 * What a restore leaves to do, which neither a dump nor this command can
 * (docs/restore.md): the signer's name among them, new, since the object
 * named before remembers the log past the backup.
 */
export function leftToDo(now: Date): string[] {
  // Random past the minute: two restores in one minute name two signers, and following the second's never reuses the first's storage.
  const name = `signer-${now.toISOString().replace(/[-:]/g, '').slice(0, 13)}Z-${randomBytes(3).toString('hex')}`;
  return [
    "`pnpm exec coffre setup --reset-passwords` where the runtime logins' passwords changed (a new server; PlanetScale resets them), " +
      "or else `pnpm exec coffre migrate`: either migrates, and reasserts the database's own privileges, which a dump of one database leaves out; " +
      'add --backup-login <login> to grant the backup login its group on this server',
    'Point both Hyperdrive configs, coffre and coffre-vault, at it, each with its own login, as setup shows',
    `Give the vault a signer of a new name, \`signerName: '${name}'\` in its configuration: the one named before remembers the log past this backup, and would report every row changed since`,
    'Redeploy both Workers, with the same keys and settings',
    "Before reopening traffic: the vault's log says its signer went on from the head, a canary reveals, and `coffre verify keys` passes",
  ];
}

/** The manifest beside `dump`, as `coffre backup` wrote it. */
export function readManifest(dump: string): Manifest {
  const path = manifestPath(dump);
  let manifest: Manifest;
  try {
    manifest = JSON.parse(readFileSync(path, 'utf8')) as Manifest;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
      throw new BackupError(
        `no ${path} beside the dump: coffre holds a dump to the manifest \`coffre backup\` wrote with it. --no-manifest checks one it did not take, such as a pg_dump of your own, ` +
          'for what the database proves of itself alone',
      );
    }
    throw new BackupError(`${path} is not a manifest: ${(error as Error).message}`);
  }
  if ((manifest as { format?: unknown } | null)?.format === MANIFEST_014) {
    throw new BackupError(`${path} is 0.14's (${MANIFEST_014}): its dump holds 0.14's audit chain, which 0.16 has no more. @coffre/cli@0.14.7 restores and checks it (docs/restore.md)`);
  }
  if (manifest?.format !== MANIFEST_FORMAT) throw new BackupError(`${path} is not a manifest this CLI reads: its format is ${String(manifest?.format)}, not ${MANIFEST_FORMAT}`);
  const { dump: file, tables, migrations, log } = manifest;
  const isHead = (head: unknown) =>
    typeof head === 'object' &&
    head !== null &&
    HEAD_FIELDS.every((field) => (field === 'signedAt' ? (head as Head).signedAt === null || typeof (head as Head).signedAt === 'number' : typeof (head as Head)[field] === (TEXT.has(field) ? 'string' : 'number')));
  const missing = [
    typeof file?.bytes === 'number' && typeof file.sha256 === 'string' ? null : 'dump',
    typeof tables === 'object' && tables !== null && Object.values(tables).every((table) => typeof table?.rows === 'number' && typeof table.digest === 'string') ? null : 'tables',
    typeof migrations?.applied === 'number' && (migrations.last === null || typeof migrations.last === 'string') ? null : 'migrations',
    log === null || isHead(log) ? null : 'log',
  ].filter((field) => field !== null);
  if (missing.length > 0) throw new BackupError(`${path} is not a whole manifest: it lacks ${listed(missing, 'and')}`);
  return manifest;
}

const HEAD_FIELDS = ['size', 'keptSize', 'keptRoot', 'agingSize', 'agingRoot', 'agingFrom', 'signedAt', 'mac'] as const satisfies readonly (keyof Head)[];
const TEXT: ReadonlySet<keyof Head> = new Set(['keptRoot', 'agingRoot', 'mac']);

/** A backup of a schema newer than this CLI's is one it would hold to tables it does not know: refused, naming the CLI that knows them. */
function knownSchema(applied: number, takenBy: string | null): void {
  if (applied <= KNOWN_MIGRATIONS.length) return;
  throw new BackupError(
    `the backup is at migration ${applied}, past this CLI's newest, ${KNOWN_MIGRATIONS.at(-1)}: check it with a coffre as new as the one that took it${takenBy === null ? '' : `, coffre@${takenBy}`}`,
  );
}

/** A dump, copied as read once: its size and SHA-256, and the copy, which no one else can change. */
type Copy = { path: string; bytes: number; sha256: string; remove(): void };

/**
 * `dump`, read once, into a directory of this user's alone (`privateDir`):
 * hashed, listed and restored from that copy, so a dump the path names
 * anew half-way, as a nightly job's `latest.dump`, is never restored in
 * place of the one hashed and listed. It is removed as the command ends.
 */
async function copied(dump: string): Promise<Copy> {
  const dir = privateDir();
  const path = join(dir.path, basename(dump));
  const hash = createHash('sha256');
  let bytes = 0;
  const hashing = new Transform({
    transform(chunk: Buffer, _encoding, next) {
      hash.update(chunk);
      bytes += chunk.length;
      next(null, chunk);
    },
  });
  try {
    await pipeline(createReadStream(dump), hashing, createWriteStream(path, { flags: 'wx', mode: 0o600 }));
  } catch (error) {
    dir.remove();
    throw new BackupError(`could not copy ${dump} to restore it from a copy no one else can change, in ${dir.path}: ${(error as Error).message}`);
  }
  return { path, bytes, sha256: hash.digest('hex'), remove: dir.remove };
}

/** The dump is the one its manifest describes, byte for byte: the copy restored, as read. */
function checkDump(dump: string, copy: Copy, manifest: Manifest): void {
  if (copy.bytes !== manifest.dump.bytes) throw new Failure(`${dump} is ${counted(copy.bytes)} bytes, and the backup made ${counted(manifest.dump.bytes)}: not the dump its manifest describes`);
  if (copy.sha256 !== manifest.dump.sha256) throw new Failure(`${dump} is not the dump its manifest describes: its SHA-256 differs`);
}

const NO_KEYS = '--keys, and no key given: give the vault key, or leave --keys out to check without it';

/**
 * The connection string, and with `--keys` the vault's keys: hidden prompts
 * on a terminal, or stdin's lines in order. Every form of each, for the
 * caller to keep out of what it shows.
 */
async function readInputs(out: Output, withKeys: boolean, command: string): Promise<{ url: URL; secrets: string[]; keys: Given | null }> {
  const s = style(out);
  const asking = {
    question: "The empty database's owner connection string",
    hint: 'Hidden as you type. The login that will own its tables, direct: not a runtime login, not Hyperdrive.',
    command,
  };
  if (!withKeys) return { ...(await readDatabaseUrl(out, s, asking)), keys: null };
  let url: URL;
  let secrets: string[];
  let line: string;
  if (process.stdin.isTTY) {
    ({ url, secrets } = await readDatabaseUrl(out, s, asking));
    line = await hiddenLine(
      process.stdin,
      out,
      s,
      'Vault keys?',
      "As the vault's configuration names them, separated by spaces: <ID>=<key> for its vault key, then each in previousKeks, and signingKey:<key> if it has one. Hidden, kept on this machine.",
    );
  } else {
    const lines = readFileSync(0, 'utf8').split(/\r?\n/).map((text) => text.trim());
    if (!lines[0]) throw new DatabaseUrlError(`no connection string: pipe it in on the first line, and the vault's keys on the next, or run ${command} on a terminal`);
    url = databaseUrl(lines[0], command);
    secrets = urlSecrets(lines[0], url);
    line = lines[1] ?? '';
  }
  const typed = words(line);
  secrets.push(...typed, ...typed.map((word) => word.slice(word.search(/[=:]/) + 1)).filter((key) => key.length >= 8));
  return { url, secrets, keys: givenKeys(typed) };
}

/** How the signing key is given: `:` is in no vault key's ID (`KEK_ID` in @coffre/vault) and in no base64, so it never reads as one. */
const SIGNING_KEY = 'signingKey:';

/**
 * The keys typed, as the vault's configuration names them: `<ID>=<key>`
 * for each vault key, its `kek` first and then each in `previousKeks`, and
 * `signingKey:<key>` for its own signing key, if it has one. Each is taken
 * in the role it is given, as the vault takes it: a vault key opens what
 * its ID wrapped, and MACs under the key it derives; a signing key only MACs.
 */
export function givenKeys(typed: readonly string[]): Given {
  if (typed.length === 0) throw new BackupError(NO_KEYS);
  const keks: { id: string; key: string }[] = [];
  let signingKey: string | undefined;
  for (const [i, word] of typed.entries()) {
    if (word.startsWith(SIGNING_KEY)) {
      if (signingKey !== undefined) throw new BackupError('the signing key is given twice: a vault has one');
      signingKey = word.slice(SIGNING_KEY.length);
      if (signingKey === '') throw new BackupError(`the ${ordinal(i)} key given, ${SIGNING_KEY}, holds no key`);
      continue;
    }
    // An ID has no `=`, and base64 has one only at its end: the first splits them.
    const at = word.indexOf('=');
    const [id, key] = at <= 0 ? ['', ''] : [word.slice(0, at), word.slice(at + 1)];
    if (key === '') {
      throw new BackupError(`the ${ordinal(i)} key given names no role: give each as the vault's configuration names it, <vault key ID>=<key>, or ${SIGNING_KEY}<key>`);
    }
    keks.push({ id, key });
  }
  return { keks, ...(signingKey === undefined ? {} : { signingKey }) };
}

/**
 * Fails the restore's transaction, before it writes anything, on a database
 * that holds any of coffre's tables already: the one psql restores into,
 * on its own connection, so no other is ever found empty in its place.
 */
const EMPTY = `DO $coffre$
DECLARE found text[];
BEGIN
  SELECT array_agg(name ORDER BY name) INTO found FROM (
    SELECT format('%I.%I', n.nspname, c.relname) AS name FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname IN ('public', 'drizzle') AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
    UNION ALL SELECT 'the schema drizzle' FROM pg_namespace WHERE nspname = 'drizzle'
  ) objects;
  IF found IS NOT NULL THEN RAISE EXCEPTION 'coffre: not empty: %', to_json(found); END IF;
END $coffre$;
`;

/** One tool not found (`ToolError`) stops the other, which would wait on it. */
const stop = (other: ChildProcess) => (error: unknown) => {
  stopTool(other);
  throw error;
};

const ok = (outcome: Outcome) => outcome.code === 0;

/**
 * Restore `dump` into the empty database `libpq` names, in one transaction
 * on one connection: pg_restore writes the dump as SQL, and psql runs it,
 * after BEGIN and the check that the database is empty, so that the
 * database found empty is the one restored into. COMMIT follows only once
 * pg_restore has written the whole dump and ended well: psql's input ending
 * before it, whatever stops this command, a signal included, leaves the
 * transaction open as psql goes, and the server rolls it back. A
 * deployment's restore keeps the grants, which name coffre's roles; a
 * check's leaves them out, and every owner, so that it needs no role at
 * all. Every object belongs to whoever restores, either way: the owner the
 * deployment migrates as.
 */
async function restoreInto(dump: string, libpq: Libpq, mode: Mode): Promise<void> {
  await patchedTools();
  await noLargeObjects(dump);
  const options = ['--no-owner', '--exit-on-error', '--file=-'];
  if (mode === 'verify') options.push('--no-acl');
  // pg_restore connects nowhere: it only writes the SQL, which psql runs.
  const writer = pgTool('pg_restore', [...options, dump], null, { stdout: 'pipe' });
  const { head, rest } = await restricted(writer);
  const runner = pgTool('psql', ['--no-psqlrc', '--quiet', '--set=ON_ERROR_STOP=1', '--file=-'], libpq, { stdin: 'pipe' });
  const into = runner.child.stdin!;
  // psql gone, as when the database is not empty, closes its stdin under the SQL still coming: what it said says why.
  into.on('error', () => {});
  into.write(head);
  into.write(`BEGIN;\n${EMPTY}`);
  into.write(rest);
  writer.child.stdout!.pipe(into, { end: false });
  let stopped = false;
  const [written, ran] = await Promise.all([
    writer.done.then((outcome) => {
      // Without COMMIT, psql ends its input with the transaction open, which the server rolls back as it goes.
      into.end(ok(outcome) ? 'COMMIT;\n' : undefined);
      return outcome;
    }, stop(runner.child)),
    runner.done.then((outcome) => {
      if (!ok(outcome) && writer.child.exitCode === null && writer.child.signalCode === null) {
        stopped = true;
        stopTool(writer.child);
      }
      return outcome;
    }, stop(writer.child)),
  ]);
  if (ok(written) && ok(ran)) return;
  // The cause: psql's failure, which said why, if pg_restore failed only of it, stopped or its pipe closed under it, as psql went;
  // pg_restore's otherwise, which cut psql's input short.
  const brokenPipe = written.signal === 'SIGPIPE' || written.code === 128 + 13 || /broken pipe/i.test(written.stderr);
  const failed = !ok(ran) && (ok(written) || stopped || brokenPipe) ? ran.stderr || failure('psql', ran) : failure('pg_restore', written);
  const found = /coffre: not empty: (\[.*\])/.exec(failed)?.[1];
  if (found !== undefined) {
    const names = (JSON.parse(found) as string[]).slice(0, 3);
    const more = (JSON.parse(found) as string[]).length - names.length;
    throw new BackupError(`${libpq.database} is not empty: it holds ${listed(more > 0 ? [...names, `${more} more`] : names, 'and')}. Restore into a new database: createdb, as the owner`);
  }
  if (/unrecognized configuration parameter/.test(failed)) {
    throw new BackupError(`${failed}\nThis pg_restore is newer than the server, and writes a setting it lacks, so nothing was restored: restore with the pg_restore of the server's major version`);
  }
  const role = /role "([^"]+)" does not exist/.exec(failed)?.[1];
  if (role === undefined) throw new BackupError(`${failed}\nNothing was restored: the restore runs in one transaction`);
  if (!COFFRE_ROLES.includes(role)) {
    throw new BackupError(
      `this server has no role ${role}, so nothing was restored. It owned the database backed up, and its default privileges name it ` +
        `(ALTER DEFAULT PRIVILEGES FOR ROLE ${role}), which no restore by another owner leaves out: restore as ${role}, or create that role first, ` +
        'and make it a member of the login restoring',
    );
  }
  throw new BackupError(
    `this server has no role ${role}, which the backup's grants name, so nothing was restored. Make coffre's roles first: ` +
      '`coffre migrate` once against another, empty database on this server makes the group roles, and the logins are made as in docs/restore.md. ' +
      '`coffre verify backup` checks a dump with no role at all',
  );
}

/**
 * The first release of each major whose pg_restore and psql keep a dump's
 * SQL from running commands on this machine. pg_restore before 13.22,
 * 14.19, 15.14, 16.10, 17.6 copies a dump's definitions as they are, so a
 * tampered dump's `\! <command>` would run here, as this user, the vault's
 * keys in reach (CVE-2025-8714); from them on, pg_restore writes
 * `\restrict <key>` first, and psql refuses every backslash command after
 * it, but a psql before these releases still runs one under it
 * (CVE-2026-18408). 13 and earlier have no fix. Later majors have both.
 */
const PATCHED: Readonly<Record<number, number>> = { 14: 24, 15: 19, 16: 15, 17: 11, 18: 6 };
const PATCHED_LIST = `${Object.entries(PATCHED)
  .map(([major, minor]) => `${major}.${minor}`)
  .join(', ')} or later`;

/** Refuses a pg_restore or psql older than PATCHED, before either reads the dump. */
async function patchedTools(): Promise<void> {
  for (const tool of ['pg_restore', 'psql'] as const) {
    const run = pgTool(tool, ['--version'], null, { stdout: 'pipe' });
    let said = '';
    run.child.stdout!.setEncoding('utf8').on('data', (chunk: string) => (said += chunk));
    const outcome = await run.done;
    if (!ok(outcome)) throw new BackupError(`${failure(tool, outcome)}\nNothing was restored: coffre could not tell its version`);
    const version = /\(PostgreSQL\) (\d+)(?:\.(\d+))?/.exec(said);
    if (version === null) throw new BackupError(`${tool} --version said ${JSON.stringify(said.trim())}, no PostgreSQL release, so nothing was restored`);
    const [major, minor] = [Number(version[1]), Number(version[2] ?? 0)];
    const least = PATCHED[major];
    if (major > 18 || (least !== undefined && minor >= least)) continue;
    throw new BackupError(
      `${tool} ${major}.${minor} runs commands a tampered dump would hold, on this machine (CVE-2025-8714, CVE-2026-18408), so nothing was restored: ` +
        `run PostgreSQL's client tools ${PATCHED_LIST}`,
    );
  }
}

/**
 * pg_restore's SQL up to and including its `\restrict <key>`, and what came
 * with it, before psql starts. A patched pg_restore writes that line right
 * after its fixed banner, before anything of the dump's own: a `\restrict`
 * anywhere else could be the dump's, its key known to whoever tampered with
 * it, who could then `\unrestrict`. So any other start is refused, its SQL
 * never reaching psql.
 */
async function restricted(writer: { child: ChildProcess; done: Promise<Outcome> }): Promise<{ head: Buffer; rest: Buffer }> {
  const out = writer.child.stdout!;
  const read = await new Promise<{ head: Buffer; rest: Buffer } | null>((resolve, reject) => {
    let sql = Buffer.alloc(0);
    const settle = (value: { head: Buffer; rest: Buffer } | null) => {
      out.off('data', more).off('end', none).off('close', none).off('error', reject);
      out.pause();
      resolve(value);
    };
    const more = (chunk: Buffer) => {
      sql = Buffer.concat([sql, chunk]);
      const end = restrictEnd(sql);
      if (end === null) settle(null);
      else if (end !== undefined) settle({ head: sql.subarray(0, end), rest: sql.subarray(end) });
    };
    const none = () => settle(null);
    out.on('data', more).once('end', none).once('close', none).once('error', reject);
    // A pg_restore that never started, or failed before its first line, says why here, not in an unhandled rejection.
    writer.done.catch(reject);
  }).catch((error: unknown) => {
    out.destroy();
    stopTool(writer.child);
    throw error;
  });
  if (read !== null) return read;
  // Its output unread would hold its close, which `done` waits on.
  out.destroy();
  stopTool(writer.child);
  const outcome = await writer.done;
  if (!ok(outcome) && outcome.signal !== 'SIGKILL') throw new BackupError(`${failure('pg_restore', outcome)}\nNothing was restored`);
  throw new BackupError(
    "this pg_restore's SQL does not start with \\restrict, which keeps psql from running commands a tampered dump would hold, so nothing was restored: " +
      `run PostgreSQL's client tools ${PATCHED_LIST}`,
  );
}

/** pg_restore's banner, exactly, then the `\restrict` it writes before anything of the dump's. */
const RESTRICTED = Buffer.from('--\n-- PostgreSQL database dump\n--\n\n\\restrict ');

/** Where `sql`'s `\restrict <key>` line ends, if it starts as RESTRICTED and the key is pg_restore's; null if it starts otherwise; undefined before it can tell. */
function restrictEnd(sql: Buffer): number | null | undefined {
  const start = sql.subarray(0, RESTRICTED.length);
  if (!start.equals(RESTRICTED.subarray(0, start.length))) return null;
  const end = sql.indexOf(10, RESTRICTED.length);
  // pg_restore's key is letters and digits, and short.
  if (end === -1) return sql.length > RESTRICTED.length + 256 ? null : undefined;
  return /^[A-Za-z0-9]+$/.test(sql.subarray(RESTRICTED.length, end).toString('latin1')) ? end + 1 : null;
}

/**
 * pg_restore writes a dump's large objects in a transaction of their own,
 * BEGIN to COMMIT, which would commit the restore half-way: coffre's
 * databases hold none, and a dump that holds some is refused, read from its
 * table of contents before anything is restored.
 */
async function noLargeObjects(dump: string): Promise<void> {
  const listing = pgTool('pg_restore', ['--list', dump], null, { stdout: 'pipe' });
  let contents = '';
  listing.child.stdout!.setEncoding('utf8').on('data', (chunk: string) => (contents += chunk));
  const outcome = await listing.done;
  if (!ok(outcome)) throw new BackupError(`${failure('pg_restore', outcome)}\nNothing was restored: it could not read the dump's contents`);
  if (/^\d+; \d+ \d+ (BLOB|BLOBS|BLOB METADATA|LARGE OBJECT|LARGE OBJECTS) /m.test(contents)) {
    throw new BackupError("the dump holds large objects, which no table of coffre's makes, and which pg_restore would commit apart from the rest: nothing was restored");
  }
}

/**
 * Hold the restored database to the manifest, if there is one, and to
 * itself, each check a line of `report`, in one snapshot. With keys, to the
 * vault's keys too. On a connection of its own, to the server the URL names:
 * one that the network sends elsewhere than the restore's is out of scope
 * (docs/restore.md, "What the checks assume"); the manifest's rows, table by
 * table, would tell another database from the one backed up.
 */
async function checkRestored(report: Checks, url: URL, manifest: Manifest | null, keys: VaultKeys | null): Promise<Log | undefined> {
  const client = postgresSession(url.href, { application_name: 'coffre restore' });
  try {
    await client.unsafe('BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY');
    const facts = await readFacts(client);
    await report.check('rows', {}, async () => {
      if (manifest === null) throw new Skip("no manifest: each table's rows not held to the backup's");
      return rowsVerdict(manifest, facts);
    });
    // Each table's columns, and its constraints and indexes, which pg_dump writes after the data: a dump without that part
    // brings back tables whose writes fail, log_head without the key the signer's upsert names.
    // Each by its kind, read where Postgres keeps it: an index named as the primary key is no key ON CONFLICT can name,
    // and a unique constraint named as an index is no index a migration can drop.
    const found = await client.unsafe<{ name: string; columns: string[]; objects: string[] }[]>(`
      SELECT c.relname AS name,
        ARRAY(SELECT attname::text FROM pg_attribute WHERE attrelid = c.oid AND attnum > 0 AND NOT attisdropped) AS columns,
        ARRAY(SELECT CASE contype WHEN 'p' THEN 'primary key' WHEN 'u' THEN 'unique' WHEN 'f' THEN 'foreign key' WHEN 'c' THEN 'check' ELSE contype::text END
                       || ' ' || conname::text
              FROM pg_constraint WHERE conrelid = c.oid
              UNION ALL SELECT CASE WHEN x.indisunique THEN 'unique index ' ELSE 'index ' END || i.relname::text
              FROM pg_index x JOIN pg_class i ON i.oid = x.indexrelid WHERE x.indrelid = c.oid
                -- An index of its own: one a key or a unique constraint made, of the same name, is that constraint's.
                AND NOT EXISTS (SELECT FROM pg_constraint k WHERE k.conindid = x.indexrelid AND k.conrelid = c.oid AND k.contype IN ('p', 'u', 'x'))) AS objects
      FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')`);
    const ledger = await client.unsafe<AppliedMigration[]>('SELECT hash, created_at::text FROM drizzle.__drizzle_migrations ORDER BY created_at, id');
    const schema = await report.check('migrations', {}, async () => migrationsVerdict(manifest, facts, [...ledger], new Map(found.map(({ name, ...table }) => [name, table]))));
    const log = await report.check('log', { schema }, async () => walkLog(client, manifest, facts));
    if (keys !== null) await checkKeyed(report, client, keys, facts, schema === undefined ? 'schema' : log);
    await client.unsafe('COMMIT');
    return log;
  } finally {
    await client.end().catch(() => {});
  }
}

/**
 * The checks only the vault's keys make: its head, its sealed rows, the
 * entries waiting and the values. `log` is what the log's check found (`Log`),
 * or nothing to go on (`undefined`: it failed; `schema`: the schema is not
 * one this CLI checks).
 */
async function checkKeyed(report: Checks, client: PostgresClient, keys: VaultKeys, facts: Facts, log: Log | 'schema' | undefined): Promise<void> {
  const schemaKnown = () => {
    if (log === 'schema') throw new Skip('the schema is not one this CLI checks: an earlier check failed');
  };
  const signed = (what: string): Head => {
    schemaKnown();
    if (log === undefined) throw new Skip(`the log does not reach its head: ${what} not checked`);
    if (log === 'none') throw new Skip('no head yet: the vault has signed no entry, and seals the rows when it adopts the database');
    if (log === 'adopted') throw new Skip("no head yet: the vault's first entry waits to be signed");
    return log as Head;
  };
  await report.check('head', {}, async () => headVerdict(keys, signed('its MAC')));
  await report.check('sealed rows', {}, async () => {
    // Sealed as the vault adopted the database, in the transaction that wrote the entry that waits.
    if (log !== 'adopted') signed('the rows');
    return sealedVerdict(client, keys, facts);
  });
  await report.check('waiting entries', {}, async () => {
    schemaKnown();
    return waitingVerdict(client, keys);
  });
  await report.check('values', {}, async () => {
    schemaKnown();
    return openValues(client, keys, log !== 'none');
  });
  if (log === 'none') await report.check("0.14's policy", {}, async () => legacyVerdict(client, keys));
}

/**
 * Before the vault adopts the database, the policy it adopts from 0.14's
 * newest `policy.change` and `settings.change` carries 0.14's vault MAC under
 * the signing keys given, as the adoption requires (`legacyPolicy` in
 * @coffre/vault): values that open under the right vault key do not prove
 * the signing key, which the adoption would stop on.
 */
async function legacyVerdict(client: PostgresClient, keys: VaultKeys): Promise<string> {
  const [policy, settings] = await Promise.all(LEGACY_ACTIONS.map(async (action) => (await client.unsafe<Archived[]>(NEWEST_014_SQL, [action]))[0] ?? null));
  try {
    legacyPolicyHolds(keys, { policy: policy ?? null, settings: settings ?? null });
  } catch (error) {
    throw new Failure(`${(error as Error).message}: a vault deployed with these keys would not adopt it`);
  }
  const found = [policy === null ? null : 'policy.change', settings === null ? null : 'settings.change'].filter((action) => action !== null);
  return found.length === 0 ? "0.14 left none changed: the vault adopts its roles as they ship" : `0.14's newest ${listed(found, 'and')} ${found.length === 1 ? 'carries' : 'carry'} its vault's MAC under the keys given: the vault adopts them`;
}

/** Every table's rows, as the backup counted and hashed them; what differs, by table. */
export function rowsVerdict(manifest: Pick<Manifest, 'tables'>, facts: Pick<Facts, 'tables'>): string {
  const names = [...new Set([...Object.keys(manifest.tables), ...Object.keys(facts.tables)])].sort();
  const differ = names.flatMap((name) => {
    const was = manifest.tables[name];
    const now = facts.tables[name];
    if (was === undefined) return [`${name}, which the backup does not hold`];
    if (now === undefined) return [`${name} is missing`];
    if (now.rows !== was.rows) return [`${name} has ${counted(now.rows)} ${now.rows === 1 ? 'row' : 'rows'}, and the backup ${counted(was.rows)}`];
    if (now.digest !== was.digest) return [`${name}'s ${counted(now.rows)} rows are not those backed up`];
    return [];
  });
  if (differ.length > 0) throw new Failure(`${differ.length === 1 ? 'one table differs' : `${differ.length} tables differ`}: ${differ.join('; ')}`);
  const rows = Object.values(facts.tables).reduce((sum, table) => sum + table.rows, 0);
  return `every table's, as backed up: ${counted(rows)} rows in ${names.length} tables`;
}

/** The first migration of 0.16's schema, whose log this CLI checks: one before it is 0.14's. */
const FIRST_016 = KNOWN_MIGRATIONS.indexOf('0022_smaller_vault') + 1;

/**
 * The migrations as backed up, and a schema this CLI holds the rows to:
 * a ledger of the migrations this CLI ships, each the one at its place
 * (`appliedOf` in @coffre/db), of 0.16's and no newer than it knows, whose
 * tables are all there, each with its columns, constraints and indexes. The ledger alone says what
 * ran where the backup was taken, not what the dump brought back.
 */
async function migrationsVerdict(
  manifest: Manifest | null,
  facts: Facts,
  ledger: readonly AppliedMigration[],
  tables: ReadonlyMap<string, { columns: readonly string[]; objects: readonly string[] }>,
): Promise<{ detail: string; value: true }> {
  const { applied, last } = facts.migrations;
  if (manifest !== null && (applied !== manifest.migrations.applied || last !== manifest.migrations.last)) {
    throw new Failure(`${applied} applied, the last ${last ?? 'none'}; the backup had ${manifest.migrations.applied}, the last ${manifest.migrations.last ?? 'none'}`);
  }
  if (applied === 0) throw new Failure("none applied: the ledger is empty, so nothing says which schema the dump holds. A database coffre migrated has every migration's row there");
  try {
    knownSchema(applied, manifest?.coffre ?? null);
  } catch (error) {
    throw new Failure((error as Error).message);
  }
  await appliedOf(ledger).catch((error: Error) => {
    throw new Failure(`its ledger is not of the migrations this CLI ships: ${error.message}`);
  });
  if (applied < FIRST_016) throw new Failure(`${applied} applied, the last ${migrationName(applied)}: a database of 0.14's, whose audit chain @coffre/cli@0.14.7 checks (docs/restore.md)`);
  // A backup at an earlier migration of 0.16's than this CLI's has the tables that one left, which this CLI does not know: its ledger is all there is.
  const newest = applied === KNOWN_MIGRATIONS.length;
  if (newest) {
    const lacking = [...schemaTables()].flatMap(([table, wanted]) => {
      const found = tables.get(table);
      if (found === undefined) return [`public.${table}`];
      const gone = [...wanted.columns.filter((column) => !found.columns.includes(column)), ...wanted.objects.filter(({ kind, name }) => !found.objects.includes(`${kind} ${name}`)).map(({ kind, name }) => `${kind} ${name}`)];
      return gone.length === 0 ? [] : [`public.${table}'s ${listed(gone, 'and')}`];
    });
    if (lacking.length > 0) {
      const shown = lacking.length > 3 ? [...lacking.slice(0, 3), `${lacking.length - 3} more`] : lacking;
      throw new Failure(`${applied} applied, and ${listed(shown, 'and')} ${lacking.length === 1 ? 'is' : 'are'} not there, which they make: the dump did not bring the schema back`);
    }
  }
  const held = newest ? ', every table they make there, with its columns, constraints and indexes' : `; its tables not held to them, older than this CLI's`;
  return { detail: `${applied}, the last ${migrationName(applied)}${manifest === null ? '' : ', as backed up'}${held}`, value: true };
}

/** The keys typed on a line, separated by spaces. */
function words(line: string): string[] {
  return line.split(/\s+/).filter((word) => word !== '');
}

function ordinal(i: number): string {
  return ['first', 'second', 'third', 'fourth', 'fifth'][i] ?? `${i + 1}th`;
}

const BATCH = 1000;
let cursors = 0;

/**
 * A query's rows, a batch at a time, through a cursor of the transaction
 * open on `client`: a table of any size in bounded memory, in the one
 * snapshot every check reads.
 */
async function* batches<Row>(client: PostgresClient, query: string): AsyncGenerator<Row[]> {
  const cursor = `coffre_check_${(cursors += 1)}`;
  await client.unsafe(`DECLARE ${cursor} NO SCROLL CURSOR FOR ${query}`);
  try {
    for (;;) {
      const rows = await client.unsafe<Row[]>(`FETCH ${BATCH} FROM ${cursor}`);
      if (rows.length === 0) return;
      yield rows;
    }
  } finally {
    await client.unsafe(`CLOSE ${cursor}`).catch(() => {});
  }
}

/**
 * What the log's check found: its head; or none yet, the database `adopted`
 * and its first entry waiting to be signed, or not adopted (`none`).
 */
type Log = Head | 'none' | 'adopted';

const TREES = ['kept', 'aging'] as const;
type Tree = (typeof TREES)[number];

/**
 * The log reaches its head (docs/restore.md, check 4): the head
 * is the manifest's, and each tree, rebuilt from its entries as stored, ends
 * at the head's size and root. The kept tree from its first entry; the aging
 * tree from its first use kept, on the tiles pruning left above it. Every
 * tile the rebuild makes must be stored as made: a new signer goes on from
 * the last ones (`resume` in @coffre/vault). Without a key this is integrity:
 * whoever writes the log can write a head to match, but not its MAC.
 */
async function walkLog(client: PostgresClient, manifest: Manifest | null, facts: Facts): Promise<{ detail: string; value: Log }> {
  const head = facts.log;
  if (manifest !== null && !sameHead(head, manifest.log)) throw new Failure(`the head is ${headInWords(head)}; the backup's was ${headInWords(manifest.log)}`);
  // A head of no entry kept is the signer's refusal of what waited before anything was adopted: no log begun, as the signer and
  // the adoption read one (`resume` and `adopt` in @coffre/vault).
  if (head === null || head.keptSize === 0) {
    const [{ n }] = await client.unsafe<[{ n: number }]>('SELECT count(*)::int AS n FROM log');
    if (n > 0) throw new Failure(`${counted(n)} entries and ${head === null ? 'no head' : 'a head of no entry kept'}: the signer writes the two in one statement`);
    return awaitingAdoption(client);
  }
  const sizes: Record<Tree, { first: number; size: number; root: string }> = {
    kept: { first: 0, size: head.keptSize, root: head.keptRoot },
    aging: { first: head.agingFrom, size: head.agingSize, root: head.agingRoot },
  };
  for (const tree of TREES) await rebuilt(client, tree, sizes[tree], head.size);
  // Pruning deletes a use only as the tile it proved holds it (`move` in @coffre/vault's signer.ts), and moves the head's first use kept
  // past it: one still below is not the one the tile holds, which the audit page could not prove.
  const [{ n: below }] = await client.unsafe<[{ n: number }]>(`SELECT count(*)::int AS n FROM log WHERE NOT kept AND leaf < ${head.agingFrom}`);
  if (below > 0) {
    throw new Failure(`${counted(below)} ${below === 1 ? 'use is' : 'uses are'} left below the first one kept, ${counted(head.agingFrom)}: pruning deletes each use its tiles hold, so ${below === 1 ? 'this one is' : 'these are'} not those`);
  }
  const pruned = head.agingFrom === 0 ? '' : ` (the ${counted(head.agingFrom)} before them pruned)`;
  return {
    detail: `${counted(head.size)} entries, ${counted(head.keptSize)} kept and ${counted(head.agingSize - head.agingFrom)} uses${pruned}, each in its tree, which reaches the head's root`,
    value: head,
  };
}

/**
 * What a database with no log begun is (`adopt` in @coffre/vault): one the
 * vault adopted, whose first entry, the adoption's, waits to be signed, and
 * which the signer begins its log and its mirror from; or one it has not
 * adopted, which holds nothing the adoption writes: no role, no policy, no
 * row sealed. One that holds some was adopted, and lost its log: the vault
 * would adopt it again, and fail on the roles and the policy it finds there.
 */
async function awaitingAdoption(client: PostgresClient): Promise<{ detail: string; value: Log }> {
  const [{ waiting }] = await client.unsafe<[{ waiting: number }]>('SELECT count(*)::int AS waiting FROM log_pending');
  if (waiting > 0) {
    const [first] = await client.unsafe<[{ kept: boolean; body: string }]>('SELECT kept, body FROM log_pending ORDER BY id LIMIT 1');
    const action = (() => {
      try {
        return (JSON.parse(first.body) as { action?: unknown }).action;
      } catch {
        return undefined;
      }
    })();
    if (!first.kept || action !== ADOPTION) {
      const what = typeof action === 'string' ? `${first.kept ? 'a kept' : 'a use’s'} ${action}` : 'no entry the vault reads';
      throw new Failure(`no head, and the first entry waiting is ${what}, not the adoption's (${ADOPTION}), which the signer begins the log and its mirror from: a vault deployed on it would not go on`);
    }
    return { detail: `none yet: the vault adopted the database, and ${counted(waiting)} ${waiting === 1 ? 'entry waits' : 'entries wait'}, its first, to be signed`, value: 'adopted' };
  }
  const sealed = [...SEALED.keys()].map((name) => `(SELECT count(*) FROM public."${name}" WHERE octet_length(mac) > 0)`).join(' + ');
  const [found] = await client.unsafe<[{ roles: number; policy: number; sealed: number }]>(
    `SELECT (SELECT count(*)::int FROM roles) AS roles, (SELECT count(*)::int FROM policy) AS policy, (${sealed})::int AS sealed`,
  );
  const adopted = [
    found.roles > 0 ? `${counted(found.roles)} ${found.roles === 1 ? 'role' : 'roles'}` : null,
    found.policy > 0 ? 'its policy' : null,
    found.sealed > 0 ? `${counted(found.sealed)} sealed ${found.sealed === 1 ? 'row' : 'rows'}` : null,
  ].filter((part) => part !== null);
  if (adopted.length > 0) {
    throw new Failure(`no entry signed or waiting, and ${listed(adopted, 'and')}, which the vault writes as it adopts the database: it was adopted, and its log is gone. A vault deployed on it would adopt it again, and fail`);
  }
  return { detail: 'none yet: the vault has signed no entry, and adopts the database once deployed on it', value: 'none' };
}

/**
 * One tree rebuilt from its entries, in bounded memory: the tiles its first
 * leaf's edge needs, then its entries a batch at a time, each tile the
 * rebuild finishes held to the one stored and let go, and those it leaves
 * partial at the end. Each entry's place in the log comes after the one
 * before and before the head's size; no two entries share one, as `seq` is
 * the log's primary key.
 */
async function rebuilt(client: PostgresClient, tree: Tree, { first, size, root }: { first: number; size: number; root: string }, logSize: number): Promise<void> {
  const kept = tree === 'kept';
  const storedAt = async (keys: readonly TileKey[]): Promise<Map<string, Buffer>> => {
    if (keys.length === 0) return new Map();
    const rows = await client.unsafe<{ level: number; number: string; hashes: Buffer }[]>(
      `SELECT level, number::text, hashes FROM log_tiles WHERE kept = ${kept} AND (level, number) IN (VALUES ${keys.map(({ level, index }) => `(${level}, ${index})`).join(', ')})`,
    );
    return new Map(rows.map((row) => [tileKey(row.level, Number(row.number)), Buffer.from(row.hashes)]));
  };
  const needed = edgeOf(first).filter(({ width }) => width > 0);
  const stored = await storedAt(needed);
  let edge: Edge;
  try {
    edge = Edge.load(first, stored);
  } catch {
    const missing = needed.filter(({ level, index }) => !stored.has(tileKey(level, index)));
    throw new Failure(`the ${tree} tree's tiles above its first use kept, ${counted(first)}, are not there (${missing.map(({ level, index }) => `${level}/${index}`).join(', ')}): its pruned entries cannot be counted`);
  }
  // The tiles made and not yet held to those stored: the partial ones, which the next entries grow.
  const open = new Map<string, Tile>();
  const wrong: string[] = [];
  let wrongCount = 0;
  const compare = async (tiles: readonly Tile[]) => {
    const found = await storedAt(tiles);
    for (const { level, index, hashes } of tiles) {
      const key = tileKey(level, index);
      if (found.get(key)?.equals(hashes)) continue;
      wrongCount += 1;
      if (wrong.length < 3) wrong.push(key);
    }
  };
  let leaf = first;
  let previous = -1;
  for await (const rows of batches<{ leaf: string; seq: string; hash: Buffer }>(
    client,
    // By the column, not the text it is read as: `ORDER BY leaf` would sort the output's text, 10 before 2.
    `SELECT l.leaf::text AS leaf, l.seq::text AS seq, ${leafSql('l.body')} AS hash FROM log l WHERE l.kept = ${kept} AND l.leaf >= ${first} ORDER BY l.leaf`,
  )) {
    for (const row of rows) {
      const [at, seq] = [Number(row.leaf), Number(row.seq)];
      if (at !== leaf) throw new Failure(`the ${tree} tree has no entry at leaf ${counted(leaf)}: the log is missing one`);
      if (seq <= previous || seq >= logSize) throw new Failure(`the ${tree} tree's entry at leaf ${counted(leaf)} is at place ${counted(seq)} of the log, out of its order`);
      leaf += 1;
      previous = seq;
    }
    for (const tile of edge.append(rows.map((row) => Buffer.from(row.hash)))) open.set(tileKey(tile.level, tile.index), tile);
    const full = [...open].filter(([, tile]) => tile.hashes.length === WIDTH * HASH_SIZE);
    for (const [key] of full) open.delete(key);
    await compare(full.map(([, tile]) => tile));
  }
  if (edge.size !== size) throw new Failure(`the ${tree} tree holds ${counted(edge.size - first)} entries from leaf ${counted(first)}, and its head counts ${counted(size - first)}`);
  if (edge.root().toString('hex') !== root) throw new Failure(`the ${tree} tree's entries do not reach the head's root: one is changed, or another put in its place`);
  await compare([...open.values()]);
  if (wrongCount > 0) {
    const shown = wrongCount > 3 ? [...wrong, `${counted(wrongCount - 3)} more`] : wrong;
    throw new Failure(`the ${tree} tree's ${wrongCount === 1 ? 'tile' : 'tiles'} ${listed(shown, 'and')} ${wrongCount === 1 ? 'is' : 'are'} not what its entries make: a vault deployed on it would not go on from its head`);
  }
}

function sameHead(a: Head | null, b: Head | null): boolean {
  return a === null || b === null ? a === b : HEAD_FIELDS.every((field) => a[field] === b[field]);
}

function headInWords(head: Head | null): string {
  return head === null ? 'missing' : `${logInWords(head)}, roots ${head.keptRoot.slice(0, 12)}… and ${head.agingRoot.slice(0, 12)}…, MAC ${head.mac.slice(8, 20)}…`;
}

/** The head's MAC is the vault's, under one of the keys typed: then, with the log reaching it, every entry is one the vault signed. */
function headVerdict(keys: VaultKeys, head: Head): string {
  const by = headSignedBy(keys, head);
  if (by === null) {
    throw new Failure("its MAC is not the vault's under any key given: a vault deployed with them takes nothing from this database, and answers every call 503 adopting");
  }
  return `the vault's, under ${by}: every entry in the log is one it signed, and a vault deployed with these keys goes on from it`;
}

/** Every row of every sealed table carries the vault's MAC under one of the keys typed; those that do not, by name. */
async function sealedVerdict(client: PostgresClient, keys: VaultKeys, facts: Facts): Promise<string> {
  let rows = 0;
  const unsealed: string[] = [];
  let tables = 0;
  for (const [name, table] of SEALED) {
    // A table a later release adds, which an older backup does not have.
    if (facts.tables[`public.${name}`] === undefined) continue;
    tables += 1;
    for await (const batch of batches<{ row: Record<string, unknown> }>(client, `SELECT to_jsonb(t) AS row FROM public."${name}" t`)) {
      for (const { row } of batch) {
        rows += 1;
        const found = sealedRow(keys, table, row);
        if (!found.sealed) unsealed.push(found.name);
      }
    }
  }
  if (unsealed.length > 0) {
    unsealed.sort();
    const shown = unsealed.length > 3 ? [...unsealed.slice(0, 3), `${counted(unsealed.length - 3)} more`] : unsealed;
    const why = unsealed.length === rows ? "none carries the vault's MAC under the keys given" : 'no decision sees such a row: it was written behind the vault, or under a key not given';
    throw new Failure(`${counted(unsealed.length)} of ${counted(rows)} sealed rows are not the vault's: ${listed(shown, 'and')}; ${why}`);
  }
  return `every one of ${counted(rows)} rows in ${tables} tables carries the vault's MAC`;
}

/** Each entry that waits in `log_pending` carries the vault's MAC: the new signer signs those at its first run, and refuses any other. */
async function waitingVerdict(client: PostgresClient, keys: VaultKeys): Promise<string> {
  let waiting = 0;
  let forged = 0;
  for await (const batch of batches<{ kept: boolean; body: string; mac: Buffer }>(client, 'SELECT kept, body, mac FROM log_pending ORDER BY id')) {
    for (const row of batch) {
      waiting += 1;
      if (!entrySigned(keys, row)) forged += 1;
    }
  }
  if (forged > 0) throw new Failure(`${counted(forged)} of ${counted(waiting)} are not the vault's: a vault deployed on it refuses them as forged, and alerts`);
  return waiting === 0 ? 'none waited to be signed' : `${counted(waiting)}, each the vault's: the new signer signs them at its first run`;
}

type VersionRow = {
  path: string;
  version: number;
  project_id: string;
  environment_id: string;
  secret_id: string;
  owner: string | null;
  sensitive: boolean;
  envelope_version: number;
  ciphertext: Buffer;
  iv: Buffer;
  auth_tag: Buffer;
  wrapped_dek: Buffer;
  kek_provider: string;
  kek_id: string;
  kek_version: string;
  plaintext: string | null;
};

/**
 * Every version of every value, opened as the vault opens it (`open` in
 * @coffre/core/envelope): its data key unwrapped by the vault key its row
 * names, bound to its secret, number, nature and a personal config's owner
 * (`contextOf` in @coffre/vault), then the value decrypted. A plain value
 * must read as the text kept beside it, and every secret's current version
 * must be there. What opens is never shown or kept.
 *
 * `adopted`: the vault has signed the log, and so wrapped every value again
 * in envelope 2. Before, a value in 0.14's envelope is opened as the
 * adoption opens it (`openedFrom014`), which it must to adopt; after, it is
 * one nobody wrote.
 */
async function openValues(client: PostgresClient, keys: VaultKeys, adopted: boolean): Promise<string> {
  const failed: string[] = [];
  const notGiven = new Map<string, number>();
  const elsewhere = new Map<string, number>();
  const under = new Set<string>();
  let opened = 0;
  let older = 0;
  let erased = 0;
  const query = `
    SELECT p.slug || '/' || e.slug || '/' || s.key AS path, v.version, s.project_id, s.environment_id, s.id AS secret_id, e.owner,
      v.sensitive, v.envelope_version, v.ciphertext, v.iv, v.auth_tag, v.wrapped_dek, v.kek_provider, v.kek_id, v.kek_version, v.plaintext
    FROM secret_versions v JOIN secrets s ON s.id = v.secret_id JOIN environments e ON e.id = s.environment_id JOIN projects p ON p.id = s.project_id
    ORDER BY v.id`;
  for await (const rows of batches<VersionRow>(client, query)) {
    for (const row of rows) {
      // Deleted for good: the version stays, as the log names it, with its value gone (`erased` in @coffre/vault's change.ts).
      if (row.ciphertext.length === 0 && row.wrapped_dek.length === 0 && row.plaintext === null) {
        erased += 1;
        continue;
      }
      if (row.kek_provider !== 'local') {
        elsewhere.set(row.kek_provider, (elsewhere.get(row.kek_provider) ?? 0) + 1);
        continue;
      }
      const keks = keys.keks;
      if (keks === null || keks.providerOf({ kekProvider: row.kek_provider, kekId: row.kek_id }) === undefined) {
        notGiven.set(row.kek_id, (notGiven.get(row.kek_id) ?? 0) + 1);
        continue;
      }
      const shown = `${row.path} v${row.version}`;
      let outcome: 'opened' | 'mismatch' | 'closed';
      if (row.envelope_version === ENVELOPE_VERSION) {
        const envelope: Envelope = {
          envelopeVersion: row.envelope_version,
          kekProvider: row.kek_provider,
          kekId: row.kek_id,
          kekVersion: row.kek_version,
          wrappedDek: row.wrapped_dek,
          iv: row.iv,
          authTag: row.auth_tag,
          ciphertext: row.ciphertext,
        };
        const context = contextOf({ id: row.secret_id, projectId: row.project_id, environmentId: row.environment_id }, row, row.owner);
        outcome = await open(envelope, context, keks).then(
          (value) => {
            const same = row.plaintext === null || value.toString('utf8') === row.plaintext;
            value.fill(0);
            return same ? 'opened' : 'mismatch';
          },
          () => 'closed',
        );
      } else if (adopted) {
        failed.push(`${shown}, in envelope ${row.envelope_version}, which no vault opens once it has adopted the database`);
        continue;
      } else {
        const version = {
          secretId: row.secret_id,
          version: row.version,
          sensitive: row.sensitive,
          kekProvider: row.kek_provider,
          kekId: row.kek_id,
          kekVersion: row.kek_version,
          wrappedDek: row.wrapped_dek,
          iv: row.iv,
          authTag: row.auth_tag,
          ciphertext: row.ciphertext,
          plaintext: row.plaintext,
        };
        outcome = await openedFrom014(keks, version, { projectId: row.project_id, environmentId: row.environment_id, owner: row.owner }).then(
          ({ dek }) => (dek.fill(0), 'opened'),
          (error: Error) => (/is marked plain/.test(error.message) ? 'mismatch' : 'closed'),
        );
        if (outcome === 'opened') older += 1;
      }
      if (outcome === 'opened') {
        opened += 1;
        under.add(row.kek_id);
      } else failed.push(outcome === 'mismatch' ? `${shown}, whose plain text is not its value` : `${shown} (vault key ${row.kek_id})`);
    }
  }
  const gone = await client.unsafe<{ path: string }[]>(`
    SELECT p.slug || '/' || e.slug || '/' || s.key || ' v' || s.current_version AS path
    FROM secrets s JOIN environments e ON e.id = s.environment_id JOIN projects p ON p.id = s.project_id
    WHERE s.current_version IS NOT NULL AND NOT EXISTS (SELECT 1 FROM secret_versions v WHERE v.secret_id = s.id AND v.version = s.current_version)
    ORDER BY 1`);
  const problems: string[] = [];
  if (notGiven.size > 0) {
    const n = [...notGiven.values()].reduce((sum, count) => sum + count, 0);
    const named = [...notGiven.keys()].sort();
    problems.push(
      `${counted(n)} ${n === 1 ? 'version is' : 'versions are'} under vault ${named.length === 1 ? 'key' : 'keys'} ${listed(named, 'and')}, not given: ` +
        "give each as <ID>=<key>, as the vault's kek or previousKeks names it",
    );
  }
  if (failed.length > 0) {
    failed.sort();
    const shown = failed.length > 3 ? [...failed.slice(0, 3), `${counted(failed.length - 3)} more`] : failed;
    // None opening is the wrong key under the right ID.
    const why = opened === 0 ? ': the keys given are not the ones their IDs name' : '';
    problems.push(`${counted(failed.length)} of ${counted(failed.length + opened)} versions do not open${why}: ${listed(shown, 'and')}`);
  }
  if (gone.length > 0) problems.push(`${counted(gone.length)} current ${gone.length === 1 ? 'version is' : 'versions are'} missing: ${listed(gone.slice(0, 3).map((row) => row.path), 'and')}`);
  if (problems.length > 0) throw new Failure(problems.join('; '));
  const notHere = [...elsewhere].map(([provider, n]) => `${counted(n)} in ${provider}, which a key service keeps`);
  if (erased > 0) notHere.push(`${counted(erased)} erased, deleted for good`);
  if (opened === 0) {
    if (elsewhere.size > 0) throw new Skip(`not opened: every version is wrapped in a key service or erased (${notHere.join(', ')})`);
    return notHere.length > 0 ? `no value to open: ${notHere.join(', ')}` : 'no value to open';
  }
  const ids = [...under].sort();
  const as014 = older === 0 ? '' : `, ${counted(older)} of them in 0.14's envelope, as the vault's adoption opens them`;
  return `every one of ${counted(opened)} versions opens, under vault ${ids.length === 1 ? 'key' : 'keys'} ${listed(ids, 'and')}${as014}, each plain one as its text${notHere.length > 0 ? `; not opened: ${notHere.join(', ')}` : ''}`;
}
