import { TOMBSTONE } from '@coffre/core/schemas';
import { sql, type SQL, type SQLWrapper } from 'drizzle-orm';

import { sentPrepared, type Queryable } from './database.ts';
import { causes } from './postgres.ts';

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

type Failure = { code?: unknown; message?: unknown };

function matching(error: unknown, matches: (code: string) => boolean, words?: RegExp): Failure | undefined {
  for (const cause of causes(error)) {
    const { code, message } = cause;
    if (typeof code === 'string' && matches(code)) return cause;
    if (words && typeof message === 'string' && (typeof code !== 'string' || code === '58000') && !message.includes('Failed query: ') && words.test(message)) return cause;
  }
  return undefined;
}

const unreachable = (code: string) => UNREACHABLE.has(code) || (/^08[0-9A-Z]{3}$/.test(code) && code !== '08P01');

export function isUnreachable(error: unknown): boolean {
  return matching(error, unreachable, UNREACHABLE_WORDS) !== undefined;
}

export const POOL_FULL = '53000';

export function poolFull(error: unknown): boolean {
  return matching(error, code => code === POOL_FULL || code === '53300', POOL_FULL_WORDS) !== undefined;
}

export function gaveUpCode(error: unknown): string | undefined {
  const code = matching(error, code => code === '55P03' || code === '57014')?.code;
  return typeof code === 'string' ? code : undefined;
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
  if (year === undefined || month === undefined || day === undefined || hour === undefined || minute === undefined || second === undefined) {
    throw new Error(`unexpected timestamp from the database: ${raw}`);
  }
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
