import { TOMBSTONE } from '@coffre/core/schemas';
import { sql, type SQL, type SQLWrapper } from 'drizzle-orm';

import { sentPrepared, type Queryable } from './database.ts';

export async function rowsOf<Row>(db: Queryable, query: SQL, { prepare = false }: { prepare?: boolean } = {}): Promise<Row[]> {
  // Safety: The caller supplies the row shape for its SQL. Both database and transaction return an iterable row list.
  const rows = async () => [...(await (db as { execute(query: SQL): Promise<Row[]> }).execute(query))];
  return prepare ? sentPrepared(rows) : rows();
}

export function tombstone(slug: SQLWrapper): SQL {
  return sql`${slug} LIKE ${`%${TOMBSTONE}%`}`;
}

const UNREACHABLE = new Set([
  'ECONNREFUSED', 'ECONNRESET', 'ETIMEDOUT', 'ENOTFOUND', 'EAI_AGAIN', 'EHOSTUNREACH', 'ENETUNREACH', 'EPIPE',
  'CONNECTION_CLOSED', 'CONNECTION_DESTROYED', 'CONNECTION_ENDED', 'CONNECT_TIMEOUT',
  '57P01', '57P02', '57P03',
]);

const UNREACHABLE_WORDS = /connection terminated|network connection lost|connect(ion)? timeout|connection attempt failed|code had hung/i;

const POOL_FULL_WORDS = /open slot in the pool|acquire a connection from the pool/i;

function says(error: unknown, words: RegExp): boolean {
  for (let cause = error; typeof cause === 'object' && cause !== null; cause = (cause as { cause?: unknown }).cause) {
    const { code, message } = cause as { code?: unknown; message?: unknown };
    if (typeof message === 'string' && (typeof code !== 'string' || code === '58000') && !message.includes('Failed query: ') && words.test(message)) return true;
  }
  return false;
}

export function isUnreachable(error: unknown): boolean {
  for (let cause = error; typeof cause === 'object' && cause !== null; cause = (cause as { cause?: unknown }).cause) {
    const { code } = cause as { code?: unknown };
    if (typeof code === 'string' && (UNREACHABLE.has(code) || (/^08[0-9A-Z]{3}$/.test(code) && code !== '08P01'))) return true;
  }
  return says(error, UNREACHABLE_WORDS);
}

export const POOL_FULL = '53000';

const POOL_FULL_CODES = new Set([POOL_FULL, '53300']);

export function poolFull(error: unknown): boolean {
  for (let cause = error; typeof cause === 'object' && cause !== null; cause = (cause as { cause?: unknown }).cause) {
    const { code } = cause as { code?: unknown };
    if (typeof code === 'string' && POOL_FULL_CODES.has(code)) return true;
  }
  return says(error, POOL_FULL_WORDS);
}

const GAVE_UP = new Set(['55P03', '57014']);

export function gaveUpCode(error: unknown): string | undefined {
  for (let cause = error; typeof cause === 'object' && cause !== null; cause = (cause as { cause?: unknown }).cause) {
    const { code } = cause as { code?: unknown };
    if (typeof code === 'string' && GAVE_UP.has(code)) return code;
  }
  return undefined;
}

export function gaveUp(error: unknown): boolean {
  return gaveUpCode(error) !== undefined;
}

export function isUnavailable(error: unknown): boolean {
  return isUnreachable(error) || poolFull(error) || gaveUp(error);
}

export const SNAPSHOT = { isolationLevel: 'repeatable read', accessMode: 'read only' } as const;

export function clock(_db: Queryable): SQL<string> {
  return sql<string>`CURRENT_TIMESTAMP`;
}

export function ahead(_db: Queryable, column: SQLWrapper): SQL {
  return sql`${column} > clock_timestamp()`;
}

export function migrationLedger(_db: Queryable): SQL {
  return sql`${sql.identifier('drizzle')}.${sql.identifier('__drizzle_migrations')}`;
}

const TIMESTAMP =
  /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?(Z|[+-]\d{2}(?::?\d{2})?)?$/;

export function canonicalTimestamp(raw: string): string {
  const match = TIMESTAMP.exec(raw);
  if (match === null) throw new Error(`unexpected timestamp from the database: ${raw}`);
  const [, year, month, day, hour, minute, second, fraction = '', zone = 'Z'] = match;
  let offsetMinutes = 0;
  if (zone !== 'Z') {
    const sign = zone.startsWith('-') ? -1 : 1;
    const digits = zone.slice(1).replace(':', '');
    offsetMinutes = sign * (Number(digits.slice(0, 2)) * 60 + Number(digits.slice(2) || '0'));
  }
  const utc = new Date(
    Date.UTC(+year, +month - 1, +day, +hour, +minute, +second) - offsetMinutes * 60_000,
  );
  return `${utc.toISOString().slice(0, 19)}.${fraction.padEnd(6, '0')}Z`;
}

const POSTGRES_NAMES = [
  ['severity', 'severity'],
  ['code', 'code'],
  ['position', 'position'],
  ['schema_name', 'schema'],
  ['table_name', 'table'],
  ['column_name', 'column'],
  ['data type_name', 'dataType'],
  ['constraint_name', 'constraint'],
  ['routine', 'routine'],
] as const;

const SQLSTATE = /^(?:[0-5][0-9A-Z]|F0|HV|P0|XX)[0-9A-Z]{3}$/;

const DEPTH = 4;

type Logged = { name: string; message: string; stack?: string; cause?: unknown; failure?: string } & Partial<Record<(typeof POSTGRES_NAMES)[number][1], string>>;

export function logged<T>(error: T, depth = 0): T | Logged {
  if (!(error instanceof Error)) return error;
  const fields = error as Error & Partial<Record<(typeof POSTGRES_NAMES)[number][0], string>>;
  const postgres = typeof fields.severity === 'string' || (typeof fields.code === 'string' && SQLSTATE.test(fields.code));
  const message = postgres ? "Postgres's words are left out: they may quote a value" : error.message.split('\nparams: ')[0]!;
  const out: Logged = { name: error.name, message };
  for (const [field, name] of POSTGRES_NAMES) {
    if (fields[field] !== undefined) out[name] = fields[field];
  }
  if (error.cause !== undefined && depth < DEPTH) out.cause = logged(error.cause, depth + 1);
  if (depth === 0) {
    const failure = poolFull(error) ? 'pool full' : gaveUp(error) ? 'gave up waiting' : isUnreachable(error) ? 'unreachable' : undefined;
    if (failure !== undefined) out.failure = failure;
    const frames = framesOf(error);
    if (frames !== undefined) out.stack = frames;
  }
  return out;
}

function framesOf(error: Error): string | undefined {
  const at = error.stack?.indexOf(error.message) ?? -1;
  if (at < 0) return undefined;
  return error.stack!.slice(at + error.message.length).split('\n').filter((line) => /^\s+at /.test(line)).join('\n');
}
