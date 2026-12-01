// `coffre backup`: a deployment's database, dumped with PostgreSQL's own
// pg_dump as a backup login, a member of coffre_backup, and a manifest
// beside the dump that says what it holds: each table's rows, counted and
// hashed, the newest migration and the log's signed head, all read in the
// one snapshot pg_dump reads, and the dump's own size and SHA-256. `coffre
// restore` and `coffre verify backup` hold a restored copy to it
// (restore.ts; docs/restore.md).
//
// It asks for the backup login's connection string, at a hidden prompt or
// on stdin, never the command line. pg_dump connects as libpq reads the
// URL (libpq.ts), its password in PGPASSWORD, never an argument.
import { createHash } from 'node:crypto';
import { chmodSync, closeSync, createReadStream, openSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { basename } from 'node:path';
import { parseArgs } from 'node:util';

import { postgresSession, type PostgresClient } from '@coffre/db/connect';
import { KNOWN_MIGRATIONS } from '@coffre/db/schema-version';
import { HEAD_SIGNED_SQL, headOf, type Head } from '@coffre/vault/offline';

import { readDatabaseUrl } from './database-url.ts';
import { failure, libpqOf, pgTool, unfinished, unixOnly } from './libpq.ts';
import { Cancelled, type Output, style } from './tty.ts';
import { cliVersion } from './version.ts';

/** 0.16's manifest. 0.14's, `coffre.backup.v1`, held its audit chain's head, which 0.16 has no more. */
export const MANIFEST_FORMAT = 'coffre.backup.v2';
export const MANIFEST_014 = 'coffre.backup.v1';

/** What a database holds, as one transaction reads it: what a dump must bring back. */
export type Facts = {
  /** Every table in `public` and `drizzle`, by its quoted name: its rows, and a hash of them in any order. */
  tables: Record<string, { rows: number; digest: string }>;
  /** The migration ledger: how many ran, and the hash of the newest, null with none. */
  migrations: { applied: number; last: string | null };
  /** The log's head, `log_head` whole, as the signer wrote it: null before the vault's first entry is signed. */
  log: Head | null;
};

/** What `coffre backup` writes beside a dump, as `<name>.manifest.json`. */
export type Manifest = Facts & {
  format: typeof MANIFEST_FORMAT;
  /** The CLI that took it. */
  coffre: string;
  takenAt: string;
  /** Where it was taken from, `host/database`, and as whom: no password. */
  database: string;
  login: string;
  dump: { file: string; bytes: number; sha256: string };
};

/** The manifest's path for a dump's: `coffre.dump` → `coffre.manifest.json`. */
export function manifestPath(dump: string): string {
  return `${dump.replace(/\.dump$/, '')}.manifest.json`;
}

/**
 * Text that is the same in any session: a row's text form depends on these,
 * and its digest on its text. Set in each transaction that reads the facts.
 */
const STABLE_TEXT = [
  "SET LOCAL TimeZone = 'UTC'",
  "SET LOCAL DateStyle = 'ISO, YMD'",
  "SET LOCAL IntervalStyle = 'postgres'",
  'SET LOCAL extra_float_digits = 1',
  "SET LOCAL bytea_output = 'hex'",
];

/**
 * Each table's rows, counted, and the sum of the first 64 bits of each row's
 * SHA-256: a hash of the table that no order of its rows changes, so a
 * restored copy makes the same one only with the same rows. Integrity, not a
 * seal: whoever writes rows can make it agree. One statement for every table.
 */
const TABLES = `
  SELECT name, (xpath('/row/n/text()', counted))[1]::text AS rows, (xpath('/row/d/text()', counted))[1]::text AS digest
  FROM (
    SELECT name, query_to_xml(
      format('SELECT count(*) AS n, coalesce(sum((''x'' || left(encode(sha256(convert_to(t::text, ''UTF8'')), ''hex''), 16))::bit(64)::bigint::numeric), 0) AS d FROM %s t', name),
      false, true, '') AS counted
    FROM (
      SELECT format('%I.%I', n.nspname, c.relname) AS name
      FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE c.relkind = 'r' AND n.nspname IN ('public', 'drizzle')
    ) tables
  ) each
  ORDER BY name`;

/** What `client` reads of its database, in the transaction it has open. */
export async function readFacts(client: PostgresClient): Promise<Facts> {
  for (const statement of STABLE_TEXT) await client.unsafe(statement);
  const tables = await client.unsafe<{ name: string; rows: string; digest: string }[]>(TABLES);
  const hasLedger = tables.some(({ name }) => name === 'drizzle.__drizzle_migrations');
  const [ledger] = hasLedger ? await client.unsafe<{ applied: number; last: string | null }[]>(
    "SELECT count(*)::int AS applied, (array_agg(hash ORDER BY id DESC))[1] AS last FROM drizzle.__drizzle_migrations",
  ) : [];
  return {
    tables: Object.fromEntries(tables.map((row) => [row.name, { rows: Number(row.rows), digest: row.digest }])),
    migrations: ledger ?? { applied: 0, last: null },
    log: await readHead(client),
  };
}

/** `log_head`, as the signer reads it (`HEAD_SIGNED_SQL` in @coffre/vault): what its MAC covers, and the MAC. */
async function readHead(client: PostgresClient): Promise<Head | null> {
  // None in a 0.14 database, restored with no manifest: the migrations' check says so, rather than this read.
  const [{ table }] = await client.unsafe<[{ table: boolean }]>("SELECT to_regclass('public.log_head') IS NOT NULL AS table");
  if (!table) return null;
  const [head] = await client.unsafe<{ signed: unknown[]; mac: string }[]>(`SELECT ${HEAD_SIGNED_SQL} AS signed, encode(mac, 'hex') AS mac FROM log_head`);
  return head === undefined ? null : headOf(head.signed, head.mac);
}

/** What a head says, as people read it: how many entries the log has had. */
export function logInWords(head: Head | null): string {
  return head === null ? 'no log yet' : head.size === 0 ? 'an empty log' : `the log through entry ${counted(head.size - 1)}`;
}

/** The migrations a ledger of `applied` ran, as this CLI names them: the newest's name. */
export function migrationName(applied: number): string {
  return applied === 0 ? 'no migration' : (KNOWN_MIGRATIONS[applied - 1] ?? `${applied} migrations, more than this CLI knows`);
}

export class BackupError extends Error {}

/** A file's SHA-256, hex, read as a stream: a dump may be larger than memory. */
export async function sha256(path: string): Promise<string> {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(path)) hash.update(chunk as Buffer);
  return hash.digest('hex');
}

/** `12,345`: a count as people read it. */
export function counted(n: number | bigint | string): string {
  return BigInt(n).toLocaleString('en-US');
}

/** `11.5 MB`. */
export function size(bytes: number): string {
  return bytes < 1e6 ? `${(bytes / 1e3).toFixed(1)} kB` : `${(bytes / 1e6).toFixed(1)} MB`;
}

export async function backup(args: string[]): Promise<void> {
  const out = process.stderr;
  const s = style(out);
  const secrets: string[] = [];
  const made: string[] = [];
  try {
    unixOnly('coffre backup');
    const { positionals } = parseArgs({ args, allowPositionals: true, options: {} });
    if (positionals.length > 1) throw new BackupError('usage: coffre backup [<file>]');
    const file = positionals[0] ?? `coffre-${new Date().toISOString().replace(/[-:]/g, '').slice(0, 13)}Z.dump`;
    const manifestFile = manifestPath(file);
    // Made first, for this user alone and only if new: a dump holds plain values in the clear, and an older one is never overwritten.
    for (const path of [file, manifestFile]) {
      try {
        closeSync(openSync(path, 'wx', 0o600));
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
        throw new BackupError(`${path} already exists: coffre backup writes only a new file`);
      }
      made.push(path);
    }
    // Removed however the command ends before they are whole, a signal's end included: a retry under the same name finds neither.
    const outputs = unfinished(made);

    const { url, secrets: typed } = await readDatabaseUrl(out, s, {
      question: "The backup login's connection string",
      hint: 'Hidden as you type. A login in coffre_backup, direct: it reads every row and writes none.',
      command: 'coffre backup',
    });
    secrets.push(...typed);
    const libpq = libpqOf(url);
    const { database, login } = libpq;

    // One session, whose snapshot pg_dump reads: lost, every statement after fails rather than reading outside it. pg_dump reads in
    // it or not at all: a server other than this session's, which a name may lead to the second time, has no such snapshot.
    const client = postgresSession(url.href, { application_name: 'coffre backup' });
    let facts: Facts;
    let takenAt: string;
    try {
      // The snapshot stays open while pg_dump reads in it. A migration queued for an exclusive lock between the
      // two would wait on this session while pg_dump waited on it, and the app's writes behind both: so this
      // session waits 30 seconds at most for a lock, and pg_dump as long, and the server ends this one if it
      // sits idle past 10 minutes, as it does once this process is gone.
      await client.unsafe("SET lock_timeout = '30s'");
      await client.unsafe("SET idle_in_transaction_session_timeout = '10min'");
      await client.unsafe('BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY');
      // The transaction's start is the snapshot's moment: what the backup holds is the database as it was then.
      const [{ id: snapshot, at }] = await client.unsafe<[{ id: string; at: Date }]>('SELECT pg_export_snapshot() AS id, now() AS at');
      takenAt = at.toISOString();
      facts = await readFacts(client).catch((error: unknown) => {
        // The one table this login may not read is one coffre's migrations did not make; pg_dump would stop at it too.
        if ((error as { code?: string }).code !== '42501') throw error;
        throw new BackupError(
          `${(error as Error).message}, as ${login}: coffre_backup reads coffre's own tables, and pg_dump would stop at this one too. ` +
            'Grant it SELECT to coffre_backup, or move it out of this database',
        );
      });
      if (!facts.tables['drizzle.__drizzle_migrations']) throw new BackupError('the database has no migration ledger (drizzle.__drizzle_migrations)');
      // A statement a minute while pg_dump reads: the session is never idle that long, however long the dump takes.
      const awake = setInterval(() => client.unsafe('SELECT 1').catch(() => {}), 60_000);
      try {
        // No --enable-row-security: no table of 0.16's has row-level security, and on one that has some, pg_dump stops
        // rather than dump only the rows this login sees, which the counts above, read as the same login, would agree with.
        const dumped = await pgTool('pg_dump', [`--snapshot=${snapshot}`, '--lock-wait-timeout=30s', '--format=custom', `--file=${file}`], libpq).done;
        if (dumped.code !== 0) {
          const table = /query would be affected by row-level security policy for table "([^"]+)"/.exec(dumped.stderr)?.[1];
          if (table === undefined) throw new BackupError(failure('pg_dump', dumped));
          throw new BackupError(
            `${table} has row-level security, which no table of coffre's has, so pg_dump stopped rather than dump only the rows ${login} sees. ` +
              'Turn it off, or move the table out of this database',
          );
        }
      } finally {
        clearInterval(awake);
      }
      await client.unsafe('COMMIT');
    } finally {
      await client.end().catch(() => {});
      libpq.close();
    }
    // pg_dump wrote into the file made above, keeping its mode; chmod again in case it made its own.
    chmodSync(file, 0o600);
    const bytes = statSync(file).size;
    const manifest: Manifest = {
      format: MANIFEST_FORMAT,
      coffre: cliVersion(),
      takenAt,
      database,
      login,
      dump: { file: basename(file), bytes, sha256: await sha256(file) },
      ...facts,
    };
    writeFileSync(manifestFile, `${JSON.stringify(manifest, null, 2)}\n`, { mode: 0o600 });
    outputs.keep();
    made.length = 0;
    const rows = Object.values(facts.tables).reduce((sum, table) => sum + table.rows, 0);
    out.write(
      `${s.green('✓')} Backed up ${database} to ${file}, ${size(bytes)}: ${counted(rows)} rows in ${Object.keys(facts.tables).length} tables, ` +
        `${logInWords(facts.log)}, at ${migrationName(facts.migrations.applied)}\n`,
    );
    out.write(`  ${s.dim(`What it holds is in ${manifestFile}; \`coffre verify backup ${file}\` restores a copy and checks it.`)}\n`);
  } catch (error) {
    for (const path of made) rmSync(path, { force: true });
    if (error instanceof Cancelled) return fail(out, 'cancelled; nothing was written', 130);
    const message = error instanceof Error ? error.message : String(error);
    return fail(out, secrets.filter((secret) => secret.length > 0).reduce((shown, secret) => shown.split(secret).join('…'), message));
  }
}

function fail(out: Output, message: string, code = 1): never {
  out.write(`${style(out).red('✗')} ${message}\n`);
  process.exit(code);
}
