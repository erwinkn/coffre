import { createHash } from 'node:crypto';
import { chmodSync, closeSync, createReadStream, openSync, rmSync, readFileSync, createWriteStream, writeFileSync } from 'node:fs';
import { basename } from 'node:path';
import { finished, pipeline } from 'node:stream/promises';
import { parseArgs } from 'node:util';

import { parseJson, isJsonObject, type JsonObject, type JsonValue } from '@coffre/client';
import { postgresSession, type PostgresClient } from '@coffre/db/connect';
import { KNOWN_MIGRATIONS } from '@coffre/db/schema-version';
import { HEAD_SIGNED_SQL, headOf, type Head } from '@coffre/vault/offline';

import { errorCode, messageOf } from './boundary.ts';
import { readDatabaseUrl, fail, redact } from './database-url.ts';
import { failure, libpqOf, pgTool, unfinished, unixOnly } from './libpq.ts';
import { Cancelled, listed, style } from './tty.ts';
import { cliVersion } from './version.ts';

export const MANIFEST_FORMAT = 'coffre.backup.v2';
export const MANIFEST_014 = 'coffre.backup.v1';

export type Facts = {
  tables: Record<string, { rows: number; digest: string }>;
  migrations: { applied: number; last: string | null };
  log: Head | null;
};

export type Manifest = Facts & {
  format: typeof MANIFEST_FORMAT;
  coffre: string;
  takenAt: string;
  database: string;
  login: string;
  dump: { file: string; bytes: number; sha256: string };
};

export function manifestPath(dump: string): string {
  return `${dump.replace(/\.dump$/, '')}.manifest.json`;
}

const STABLE_TEXT = [
  "SET LOCAL TimeZone = 'UTC'",
  "SET LOCAL DateStyle = 'ISO, YMD'",
  "SET LOCAL IntervalStyle = 'postgres'",
  'SET LOCAL extra_float_digits = 1',
  "SET LOCAL bytea_output = 'hex'",
];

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

export async function withReadOnlySession<T>(url: string, applicationName: string, work: (client: PostgresClient) => Promise<T>, beforeBegin: readonly string[] = []): Promise<T> {
  const client = postgresSession(url, { application_name: applicationName });
  try {
    for (const statement of beforeBegin) await client.unsafe(statement);
    await client.unsafe('BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY');
    const result = await work(client);
    await client.unsafe('COMMIT');
    return result;
  } finally {
    await Promise.allSettled([client.end()]);
  }
}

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

async function readHead(client: PostgresClient): Promise<Head | null> {
  const [{ table }] = await client.unsafe<[{ table: boolean }]>("SELECT to_regclass('public.log_head') IS NOT NULL AS table");
  if (!table) return null;
  const [head] = await client.unsafe<{ signed: unknown[]; mac: string }[]>(`SELECT ${HEAD_SIGNED_SQL} AS signed, encode(mac, 'hex') AS mac FROM log_head`);
  return head === undefined ? null : headOf(head.signed, head.mac);
}

export function logInWords(head: Head | null): string {
  return head === null ? 'no log yet' : head.size === 0 ? 'an empty log' : `the log through entry ${counted(head.size - 1)}`;
}

export function migrationName(applied: number): string {
  return applied === 0 ? 'no migration' : (KNOWN_MIGRATIONS[applied - 1] ?? `${applied} migrations, more than this CLI knows`);
}

export class BackupError extends Error {}

export function readManifest(dump: string): Manifest {
  const path = manifestPath(dump);
  let raw: JsonValue;
  try {
    raw = parseJson(readFileSync(path, 'utf8'));
  } catch (error) {
    if (errorCode(error) === 'ENOENT') {
      throw new BackupError(
        `no ${path} beside the dump: coffre holds a dump to the manifest \`coffre backup\` wrote with it. --no-manifest checks one it did not take, such as a pg_dump of your own, ` +
          'for what the database proves of itself alone',
      );
    }
    throw new BackupError(`${path} is not a manifest: ${messageOf(error)}`);
  }
  const manifest = isJsonObject(raw) ? raw : {};
  if (manifest.format === MANIFEST_014) {
    throw new BackupError(`${path} is 0.14's (${MANIFEST_014}): its dump holds 0.14's audit chain, which 0.16 has no more. @coffre/cli@0.14.7 restores and checks it (docs/restore.md)`);
  }
  validateManifest(manifest, path);
  return manifest;
}

function validateManifest(manifest: JsonObject, path: string): asserts manifest is Manifest {
  if (manifest.format !== MANIFEST_FORMAT) throw new BackupError(`${path} is not a manifest this CLI reads: its format is ${typeof manifest.format === 'object' ? JSON.stringify(manifest.format) : String(manifest.format)}, not ${MANIFEST_FORMAT}`);
  const { dump: file, tables, migrations, log } = manifest;
  const validDump = isJsonObject(file) && typeof file.bytes === 'number' && typeof file.sha256 === 'string';
  const validTables = isJsonObject(tables) && Object.values(tables).every((table) => isJsonObject(table) && typeof table.rows === 'number' && typeof table.digest === 'string');
  const validMigrations = isJsonObject(migrations) && typeof migrations.applied === 'number' && (migrations.last === null || typeof migrations.last === 'string');
  const validLog = log === null || (isJsonObject(log) && HEAD_FIELDS.every((field) =>
    (field === 'signedAt' && log.signedAt === null) || typeof log[field] === (TEXT.has(field) ? 'string' : 'number')));
  const missing = [validDump ? null : 'dump', validTables ? null : 'tables', validMigrations ? null : 'migrations', validLog ? null : 'log'].filter((field) => field !== null);
  if (missing.length > 0) throw new BackupError(`${path} is not a whole manifest: it lacks ${listed(missing, 'and')}`);
  if (!isJsonObject(file) || typeof file.file !== 'string' || typeof manifest.coffre !== 'string' || typeof manifest.takenAt !== 'string'
      || typeof manifest.database !== 'string' || typeof manifest.login !== 'string') throw new BackupError(`${path} is not a whole manifest: it lacks backup details`);
}

export const HEAD_FIELDS = ['size', 'keptSize', 'keptRoot', 'agingSize', 'agingRoot', 'agingFrom', 'signedAt', 'mac'] as const satisfies readonly (keyof Head)[];
const TEXT: ReadonlySet<keyof Head> = new Set(['keptRoot', 'agingRoot', 'mac']);

export async function measureDump(path: string, copy?: string): Promise<{ bytes: number; sha256: string }> {
  const hash = createHash('sha256');
  const input = createReadStream(path);
  input.on('data', (chunk) => hash.update(chunk));
  if (copy === undefined) await finished(input);
  else await pipeline(input, createWriteStream(copy, { flags: 'wx', mode: 0o600 }));
  return { bytes: input.bytesRead, sha256: hash.digest('hex') };
}

export function counted(n: number | bigint | string): string {
  return BigInt(n).toLocaleString('en-US');
}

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
    for (const path of [file, manifestFile]) {
      try {
        closeSync(openSync(path, 'wx', 0o600));
      } catch (error) {
        if (errorCode(error) !== 'EEXIST') throw error;
        throw new BackupError(`${path} already exists: coffre backup writes only a new file`);
      }
      made.push(path);
    }
    const outputs = unfinished(made);

    const { url, secrets: typed } = await readDatabaseUrl(out, s, {
      question: "The backup login's connection string",
      hint: 'Hidden as you type. A login in coffre_backup, direct: it reads every row and writes none.',
      command: 'coffre backup',
    });
    secrets.push(...typed);
    const libpq = libpqOf(url);
    const { database, login } = libpq;

    const { facts, takenAt } = await withReadOnlySession(url.href, 'coffre backup', async (client) => {
      const [{ id: snapshot, at }] = await client.unsafe<[{ id: string; at: Date }]>('SELECT pg_export_snapshot() AS id, now() AS at');
      const facts = await readFacts(client).catch((error: unknown) => {
        if (errorCode(error) !== '42501') throw error;
        throw new BackupError(
          `${messageOf(error)}, as ${login}: coffre_backup reads coffre's own tables, and pg_dump would stop at this one too. ` +
            'Grant it SELECT to coffre_backup, or move it out of this database',
        );
      });
      if (!facts.tables['drizzle.__drizzle_migrations']) throw new BackupError('the database has no migration ledger (drizzle.__drizzle_migrations)');
      const awake = setInterval(() => {
        void Promise.allSettled([client.unsafe('SELECT 1')]);
      }, 60_000);
      try {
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
      return { facts, takenAt: at.toISOString() };
    }, ["SET lock_timeout = '30s'", "SET idle_in_transaction_session_timeout = '10min'"]).finally(() => libpq.close());
    chmodSync(file, 0o600);
    const { bytes, sha256 } = await measureDump(file);
    const manifest: Manifest = {
      format: MANIFEST_FORMAT,
      coffre: cliVersion(),
      takenAt,
      database,
      login,
      dump: { file: basename(file), bytes, sha256 },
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
    return fail(out, redact(error, secrets));
  }
}
