import { open, seal as sealValue, type Envelope } from '@coffre/core/envelope';
import { KekUnavailableError, type KekRegistry } from '@coffre/core/kek';
import type { RefusalCode } from '@coffre/core/vault';
import type { Database } from '@coffre/db';
import { gaveUpCode, logged } from '@coffre/db/dialect';
import { later, laterRows } from '@coffre/db/later';
import { bindings, credentials, environments, grants, type mcpApprovals, type projects, secrets, secretVersions } from '@coffre/db/schema';
import { sql, type SQL } from 'drizzle-orm';
import type { PgTable } from 'drizzle-orm/pg-core';

import { WRITE_MS, endOf, databaseNow, hasEnrollment, type DatabaseTime } from './credential-time.ts';
import { pending, type Entry, type Said } from './entry.ts';
import { resolveEnv, type RuntimeEnv } from './env.ts';
import { fromWire, nameOf, seal, sealedBy, shapeOf, toWire, type Fresh, type Key, type Row, type Sealed, type Wire } from './rows.ts';
import { contextOf, natureOf } from './value.ts';

export type Running = {
  db: Database;
  keys: readonly Key[];
  keks: KekRegistry;
  now(): number;
  env?: RuntimeEnv;
  wake(hash: Buffer): void;
  refused: Map<string, { at: number }>;
};

export type Loose = typeof mcpApprovals;

export type Readable = Sealed | typeof secretVersions | Loose;

export type Part<T extends Readable = Readable> = { table: T; where: SQL; rootTimes?: true };

export function part<T extends Readable>(table: T, where: SQL | undefined): Part<T> {
  if (where === undefined) throw new Error('a part reads the rows a condition holds for, never a whole table by default');
  return { table, where };
}

export function rootTimes(where: SQL) {
  return { table: credentials, where, rootTimes: true as const };
}
type RootTime = Pick<Row<typeof credentials>, 'id' | 'mac' | 'createdAt' | 'expiresAt' | 'revokedAt'>;

export type Parts = Readonly<Record<string, Part>>;

export type Seen<P extends Parts> = { [K in keyof P]: (P[K] extends { rootTimes: true } ? RootTime : RowOf<P[K]['table']>)[] };
type RowOf<T extends Readable> = T extends PgTable ? Row<T> : never;

export type Unsealed<P extends Parts> = { readonly [K in keyof P]: number };

export type Write = { table: Sealed | Loose; row: object | null; was: object | null; first?: boolean };

export function put<T extends Sealed | Loose>(table: T, row: Fresh<T>, was: Row<T> | null = null): Write {
  return { table, row, was };
}

export function amended<T extends Sealed | Loose>(table: T, was: Row<T>, changes: Partial<Fresh<T>>): Write {
  const { mac: _, ...kept } = was as Row<T> & { mac: unknown };
  return put(table, { ...kept, ...changes } as Fresh<T>, was);
}

export function aside<T extends Sealed>(table: T, was: Row<T>, changes: Partial<Fresh<T>>): Write {
  return { ...amended(table, was, changes), first: true };
}

export function drop<T extends Sealed>(table: T, was: Row<T>): Write {
  return { table, row: null, was };
}

export type Value = { version: Omit<Row<typeof secretVersions>, keyof Envelope> } & ({ text: Buffer; copy?: undefined } | { copy: Row<typeof secretVersions>; text?: undefined });

export const MOST_COPIED = 8 * 1024 * 1024;

const weight = (row: Pick<Row<typeof secretVersions>, 'ciphertext' | 'wrappedDek' | 'plaintext'>) => row.ciphertext.length + row.wrappedDek.length + (row.plaintext === null ? 0 : Buffer.byteLength(row.plaintext));

export function copying(where: SQL): { part: Part<typeof secretVersions>; weighed: SQL } {
  const total = sql`(SELECT coalesce(sum(octet_length(ciphertext) + octet_length(wrapped_dek) + coalesce(octet_length(plaintext), 0)), 0)::float8 FROM ${secretVersions} WHERE ${where})`;
  return { part: part(secretVersions, sql`${where} AND ${total} <= ${MOST_COPIED}`), weighed: sql`SELECT jsonb_build_object('bytes', ${total}) AS row` };
}

export const overweight = (weighed: readonly Wire[] | undefined): boolean => Number((weighed?.[0] as { bytes?: unknown } | undefined)?.bytes ?? 0) > MOST_COPIED;

export type Refusal = { refused: RefusalCode };

export type Denied = Omit<Said, 'kept' | 'actor'> & { actor: string };
type Denial = Refusal & { said?: Denied | null; databaseTime?: DatabaseTime };

export type Plan<A> = {
  finishBy?: number;
  skipWrite?: boolean;
  writes: readonly Write[];
  values?: readonly Value[];
  vouched?: readonly Row<typeof secretVersions>[];
  erase?: Erase;
  once?: Buffer;
  used?: Row<typeof bindings>;
  until?: number;
  entry: Said;
  answer: A;
};

export type Erase = { projects?: readonly Row<typeof projects>[]; environments?: readonly Row<typeof environments>[] };

export type Operation<P extends Parts, A, C = undefined> = {
  read: P;
  check?(seen: Seen<P>, unsealed: Unsealed<P>): Promise<C>;
  beside?: Readonly<Record<string, SQL>>;
  decide(seen: Seen<P>, at: number, unsealed: Unsealed<P>, checked: C, beside?: Readonly<Record<string, readonly Wire[]>>, firstBeside?: Readonly<Record<string, readonly Wire[]>>): Plan<A> | Refusal;
  denied?(seen: Seen<P>, at: number, refusal: Refusal): Denied | null;
};

export type Prepared<A> = { answer: A; statement: SQL; hash: Buffer; finishBy?: number } | { answer: A; skipped: true };

const REPLAYED: Refusal = { refused: 'replayed' };

export const CHANGE_LOCK = 109330110509669;

const ATTEMPTS = 5;

const LOCK_WAIT_MS = 2000;
export { WRITE_MS };

export class Busy extends Error {
  override readonly name = 'Busy';
  readonly code: string;
  constructor(message: string, code = '55P03', cause?: unknown) {
    super(message, { cause });
    this.code = code;
  }
}

export async function bounded<Row>(db: Database, statement: SQL, { first, runMs = WRITE_MS, finishBy }: { first?: SQL; runMs?: number; finishBy?: number } = {}): Promise<Row[]> {
  let rows!: Promise<Row[]>;
  await db
    .transaction(
      async (tx) => {
        later(tx, sql`SELECT set_config('lock_timeout', ${String(LOCK_WAIT_MS)}, true), set_config('statement_timeout', ${String(runMs)}, true)${first === undefined ? sql`` : sql`, ${first}`}`);
        if (finishBy !== undefined) later(tx, sql`SELECT set_config('statement_timeout',
          greatest(1, least(${runMs}, floor(${finishBy}::float8 - extract(epoch FROM clock_timestamp()) * 1000)))::int::text, true)`);
        rows = laterRows<Row>(tx, statement);
      },
      { isolationLevel: 'read committed' },
    )
    .catch((error: unknown) => {
      const code = gaveUpCode(error);
      throw code === undefined ? error : new Busy(`a statement waited ${LOCK_WAIT_MS} ms for a lock, or ran ${runMs} ms`, code, error);
    });
  return rows;
}

const id = (name: string) => sql.identifier(name);
const list = (names: readonly { name: string }[], of?: string) => sql.join(names.map(({ name }) => (of === undefined ? id(name) : sql`${id(of)}.${id(name)}`)), sql`, `);

function packSeen<P extends Parts>(entries: Record<string, object[]>): Seen<P>;
function packSeen(entries: Record<string, object[]>): Record<string, object[]> {
  return entries;
}

function packUnsealed<P extends Parts>(entries: Record<string, number>): Unsealed<P>;
function packUnsealed(entries: Record<string, number>): Record<string, number> {
  return entries;
}

export async function readParts<P extends Parts, B extends string = never>(
  vault: Pick<Running, 'db' | 'keys'>,
  read: P,
  beside?: Readonly<Record<B, SQL>>,
): Promise<{ seen: Seen<P>; unsealed: Unsealed<P>; named: Map<object, string>; versions: Set<object>; tokens: string[]; readAt: number; beside: Record<B, Wire[]>; firstBeside: Record<B, Wire[]> }> {
  const parts = Object.entries(read);
  if (parts.length === 0) throw new Error('a read names at least one part');
  const asides = Object.entries<SQL>(beside ?? {});
  if (asides.some(([name]) => Object.hasOwn(read, name))) throw new Error('what rides beside a read has a name no part has');
  const arms = [
    ...parts.map(([name, { table, where, rootTimes }]) => {
      const row = rootTimes ? sql`jsonb_build_object('id', credentials.id, 'bytes', coalesce(octet_length(scope), 0) + coalesce(octet_length(places), 0))` : sql`to_jsonb(${table})`;
      return sql`SELECT ${sql.raw(`'${label(name)}'`)} AS part, ${row} AS row, ${tokenOf(table)} AS token FROM ${table} WHERE ${where}`;
    }),
    ...asides.map(([name, query]) => sql`SELECT ${sql.raw(`'${label(name)}'`)} AS part, aside.row, ${besideToken} AS token FROM (${query}) aside`),
  ];
  const snapshot = () => bounded<{ part: string | null; row: Wire | null; token: string | null; read_at: number }>(
    vault.db,
    sql`SELECT part, row, token, read_at FROM (SELECT (extract(epoch FROM clock_timestamp()) * 1000)::float8 AS read_at) _clock LEFT JOIN (${sql.join(arms, sql` UNION ALL `)}) parts ON true`,
  );
  const runAttempt = async (attempt: number, firstBeside: Record<B, Wire[]> | undefined): Promise<{ seen: Seen<P>; unsealed: Unsealed<P>; named: Map<object, string>; versions: Set<object>; tokens: string[]; readAt: number; beside: Record<B, Wire[]>; firstBeside: Record<B, Wire[]> }> => {
    const found = await snapshot();
    const aside = Object.fromEntries(asides.map(([name]) => [name, [] as Wire[]])) as Record<B, Wire[]>;
    const seen = Object.fromEntries(parts.map(([name]) => [name, [] as object[]]));
    const unsealed = Object.fromEntries(parts.map(([name]) => [name, 0]));
    const named = new Map<object, string>();
    const versions = new Set<object>();
    const tokens: string[] = [];
    const roots = new Map<string, { id: string; mac: string; bytes: number }[]>();
    for (const { part: name, row: wire, token } of found) {
      if (name === null || wire === null) continue;
      if (Object.hasOwn(aside, name)) {
        aside[name as B].push(wire);
        tokens.push(`${name}:${token}`);
        continue;
      }
      const partEntry = read[name];
      if (partEntry === undefined) continue;
      const { table } = partEntry;
      tokens.push(`${name}:${token}`);
      if (partEntry.rootTimes) {
        if (typeof wire.id !== 'string' || token === null) throw new Error('expected string credential id and mac token');
        const refs = roots.get(name) ?? [];
        refs.push({ id: wire.id, mac: token, bytes: Number(wire.bytes) });
        roots.set(name, refs);
        continue;
      }
      if (!('mac' in table)) {
        const row = fromWire(table, wire);
        seen[name]?.push(row);
        versions.add(row);
        continue;
      }
      const row = fromWire(table, wire);
      if (sealedBy(vault.keys, table, row) === undefined) {
        unsealed[name] = (unsealed[name] ?? 0) + 1;
        continue;
      }
      seen[name]?.push(row);
      named.set(row, nameOf(table, row));
    }
    const capturedFirst = firstBeside ?? aside;
    const rootEntries = [...roots.entries()];
    const verifiedGroups = await Promise.all(rootEntries.map(async ([name, refs]) => ({ name, refs, verified: await verifyRootTimes(vault, refs) })));
    for (const { name, refs, verified } of verifiedGroups) {
      if (!verified) {
        if (attempt + 1 >= ATTEMPTS) throw new Busy('enrollment roots kept changing while their MACs were verified');
        return runAttempt(attempt + 1, capturedFirst);
      }
      unsealed[name] = (unsealed[name] ?? 0) + refs.length - verified.length;
      for (const root of verified) {
        seen[name]?.push(root);
        named.set(root, nameOf(credentials, root));
      }
    }
    const readAt = Number(found[0]?.read_at);
    if (!Number.isFinite(readAt)) throw new Error('database clock returned no timestamp');
    return {
      seen: packSeen<P>(seen),
      unsealed: packUnsealed<P>(unsealed),
      named,
      versions,
      tokens,
      readAt,
      beside: aside,
      firstBeside: capturedFirst,
    };
  };
  return runAttempt(0, undefined);
}

async function verifyRootTimes(vault: Pick<Running, 'db' | 'keys'>, refs: readonly { id: string; mac: string; bytes: number }[]): Promise<RootTime[] | undefined> {
  const verified: RootTime[] = [];
  let i = 0;
  while (i < refs.length) {
    const expected = new Map<string, string>();
    let bytes = 0;
    do {
      const ref = refs[i++]!;
      expected.set(ref.id, ref.mac);
      bytes += ref.bytes;
    } while (i < refs.length && expected.size < 64 && bytes + refs[i]!.bytes <= 2 * 1024 * 1024);
    const batch = await bounded<{ row: Wire }>(vault.db, sql`SELECT to_jsonb(credentials) AS row FROM credentials WHERE id = ANY(${sql.param([...expected.keys()])}::uuid[])`);
    if (batch.length !== expected.size) return undefined;
    for (const { row } of batch) {
      const root = fromWire(credentials, row);
      const { id, mac, createdAt, expiresAt, revokedAt } = root;
      if (mac.toString('hex') !== expected.get(id)) return undefined;
      if (sealedBy(vault.keys, credentials, root)) verified.push({ id, mac, createdAt, expiresAt, revokedAt });
    }
  }
  return verified;
}

const tokenOf = (table: Readable) => ('mac' in table ? sql`encode(${table}.mac, 'hex')` : sql`md5(to_jsonb(${table})::text)`);
const besideToken = sql`md5(aside.row::text)`;

async function decided<P extends Parts, A, C = undefined>(vault: Running, operation: Operation<P, A, C>, initialBeside?: Readonly<Record<string, readonly Wire[]>>) {
  const parts = Object.entries(operation.read);
  const env = resolveEnv(vault);
  const started = env.monotonic();
  const { seen, unsealed, named: read, versions: copied, tokens, readAt, beside, firstBeside } = await readParts(vault, operation.read, operation.beside);
  const checked = (operation.check === undefined ? undefined : await operation.check(seen, unsealed)) as C;
  const enrolled = hasEnrollment(seen.credential, seen.ancestor);
  const dbAt = env.databaseClock === undefined ? readAt : env.databaseClock();
  const at = Math.floor(dbAt);
  let authorized = seen;
  let grantEnd = Infinity;
  if (enrolled && operation.read.grant?.table === grants && seen.grant) {
    const standing = seen.grant.filter(row => {
      const expires = (row as Row<typeof grants>).expiresAt?.getTime() ?? Infinity;
      if (expires <= at + WRITE_MS) return false;
      grantEnd = Math.min(grantEnd, expires);
      return true;
    });
    authorized = { ...seen, grant: standing };
  }
  const priorBeside = initialBeside ?? firstBeside;
  const plan = operation.decide(authorized, at, unsealed, checked, beside, priorBeside);
  if (!('refused' in plan) && plan.once !== undefined && !(Buffer.isBuffer(plan.once) && plan.once.length === 32)) throw new Error('a change spends a proof by the 32 bytes of its SHA-256');
  const databaseTime: DatabaseTime = { timestamp: readAt, started };
  const refuse = (refusal: Refusal) => {
    let said: Denied | null | undefined;
    try {
      said = operation.denied?.(seen, at, refusal);
    } catch (error) {
      console.error('coffre: a refused change was not logged', logged(error));
    }
    return {
      refused: refusal.refused,
      ...(said === undefined ? {} : { said }),
      databaseTime,
    };
  };
  if ('refused' in plan) return refuse(plan);
  if (enrolled && plan.entry.action !== 'sign_out' && operation.read.credential?.table === credentials && seen.credential?.[0]) {
    const end = endOf(seen.credential[0] as Row<typeof credentials>, seen.ancestor?.map(row => row as Row<typeof credentials>));
    if (end <= at + WRITE_MS) return refuse({ refused: 'expired' });
    plan.until = Math.min(plan.until ?? Infinity, Math.min(end, grantEnd) - WRITE_MS);
  }

  const key = vault.keys[0]!;
  const rows: Entry['rows'][number][] = [];
  const written = new Map<string, { table: Sealed | Loose; first: boolean; inserts: Wire[]; updates: Wire[]; deletes: Wire[] }>();
  const loose = new Set<string>();
  for (const { table, row, was, first = false } of plan.writes) {
    const sealed = 'mac' in table;
    if (was !== null && !(sealed ? read.has(was) : copied.has(was))) throw new Error(`a change of ${shapeOf(table).name} replaces a row its decision did not read`);
    const name = nameOf(table, row ?? was!);
    if (row !== null && was !== null && nameOf(table, was) !== name) throw new Error(`a change of ${name} moves its key`);
    if (rows.some((other) => other.row === name) || loose.has(name)) throw new Error(`a change writes ${name} twice`);
    const shape = shapeOf(table);
    const group = written.get(`${first} ${shape.name}`) ?? { table, first, inserts: [], updates: [], deletes: [] };
    written.set(`${first} ${shape.name}`, group);
    if (row === null) group.deletes.push(toWire(table, was!, shape.key));
    if (!sealed) {
      loose.add(name);
      if (row !== null) (was === null ? group.inserts : group.updates).push(toWire(table, row));
      continue;
    }
    const mac = row === null ? null : seal(key, table, row);
    rows.push({ row: name, was: was === null ? null : (was as { mac: Buffer }).mac.toString('hex'), now: mac?.toString('hex') ?? null });
    if (row !== null) (was === null ? group.inserts : group.updates).push({ ...toWire(table, row), mac: `\\x${mac!.toString('hex')}` });
  }
  const { used, until, erase } = plan;
  for (const place of [...(erase?.projects ?? []), ...(erase?.environments ?? [])]) {
    if (!read.has(place)) throw new Error('a change erases the values of a place its decision read');
  }
  if (until !== undefined && !(Number.isFinite(until) && until > at && tokens.length > 0)) throw new Error('a change holds until a time after its decision, by a row it read');
  if (used !== undefined) {
    if (read.get(used) !== nameOf(bindings, used)) throw new Error('a change is a use of a binding its decision read');
    if (rows.some((other) => other.row === nameOf(bindings, used))) throw new Error(`a change that writes ${nameOf(bindings, used)} does not move its last use on too`);
  }
  for (const [row, name] of read) {
    const mac = (row as { mac: Buffer }).mac.toString('hex');
    if (!rows.some((other) => other.row === name)) rows.push({ row: name, was: mac, now: mac });
  }
  return { plan, at, readAt, started, parts, tokens, read, copied, key, rows, written, refuse, firstBeside: priorBeside };
}

export async function prepare<P extends Parts, A, C = undefined>(vault: Running, operation: Operation<P, A, C>, initialBeside?: Readonly<Record<string, readonly Wire[]>>): Promise<(Prepared<A> & { firstBeside?: Readonly<Record<string, readonly Wire[]>> }) | Denial> {
  const found = await decided(vault, operation, initialBeside);
  if ('refused' in found) return found;
  const { plan, at, readAt, started, parts, tokens, read, copied, key, rows, written, refuse, firstBeside } = found;
  if (plan.skipWrite && plan.writes.length === 0) return { answer: plan.answer, skipped: true };
  const { once, used, finishBy } = plan;
  const until = finishBy === undefined ? plan.until : Math.min(plan.until ?? Infinity, finishBy);
  const versions: Wire[] = [];
  const rowOf = <T extends Sealed>(table: T, key: object): Fresh<T> | undefined => {
    const name = nameOf(table, key);
    const made = plan.writes.find((write) => write.table === table && nameOf(table, write.row ?? write.was!) === name);
    if (made !== undefined) return (made.row ?? undefined) as Fresh<T> | undefined;
    for (const [row, of] of read) if (of === name) return row as Fresh<T>;
    return undefined;
  };
  const opened = async (copy: Row<typeof secretVersions>): Promise<Buffer | undefined> => {
    const of = copied.has(copy) ? rowOf(secrets, { id: copy.secretId }) : undefined;
    const where = of && rowOf(environments, { id: of.environmentId });
    if (of === undefined || where === undefined) throw new Error('a change opens a version it read, of a secret and in an environment it read');
    try {
      return await open(copy, contextOf(of, copy, where.owner), vault.keks);
    } catch (error) {
      if (error instanceof KekUnavailableError) throw error;
      return undefined;
    }
  };
  if ((plan.values ?? []).reduce((sum, value) => sum + (value.copy === undefined ? 0 : weight(value.copy)), 0) > MOST_COPIED) return refuse({ refused: 'too_much_to_copy' });
  for (const row of plan.vouched ?? []) {
    const text = await opened(row);
    if (text === undefined) return refuse({ refused: 'unreadable' });
    text.fill(0);
  }
  for (const value of plan.values ?? []) {
    const { version, copy } = value;
    const held = plan.writes.find((write) => write.table === secrets && (write.row as { id?: string } | null)?.id === version.secretId)?.row as Fresh<typeof secrets> | undefined;
    const place = held && rowOf(environments, { id: held.environmentId });
    if (held === undefined || place === undefined || place.projectId !== held.projectId || held.currentVersion !== version.version || held.versions !== version.version) {
      throw new Error('a change writes a value as the current version of a secret it writes, in an environment of its project that it read');
    }
    if (held.nature !== natureOf(version)) throw new Error(`a value sealed as ${natureOf(version)} is the current version of a secret whose row says ${held.nature}`);
    let text = value.text;
    if (copy !== undefined) {
      text = await opened(copy);
      if (text === undefined) return refuse({ refused: 'unreadable' });
    }
    try {
      if (version.plaintext !== null && version.plaintext !== text!.toString('utf8')) {
        if (copy !== undefined) return refuse({ refused: 'unreadable' });
        throw new Error("a plain value's copy is the value");
      }
      versions.push(toWire(secretVersions, { ...version, ...(await sealValue(text!, contextOf(held, version, place.owner), vault.keks)) }));
    } finally {
      if (copy !== undefined) text!.fill(0);
    }
  }
  const env = resolveEnv(vault);
  const dated = env.databaseClock === undefined ? databaseNow({ timestamp: readAt, started }, env.monotonic) : env.databaseClock();
  const entry = pending(key, plan.entry, dated, rows, env.uuid);

  const again = sql.join([
    ...parts.map(([name, { table, where }]) => sql`SELECT ${sql.raw(`'${label(name)}:'`)} || ${tokenOf(table)} FROM ${table} WHERE ${where}`),
    ...Object.entries<SQL>(operation.beside ?? {}).map(([name, query]) => sql`SELECT ${sql.raw(`'${label(name)}:'`)} || ${besideToken} FROM (${query}) aside`),
  ], sql` UNION ALL `);
  const inTime = until === undefined ? sql`` : sql` AND extract(epoch FROM clock_timestamp()) * 1000 < ${env.databaseClock === undefined ? until : readAt + (until - at)}::float8`;
  const statements: SQL[] = [sql`same AS (SELECT (SELECT coalesce(array_agg(x ORDER BY x COLLATE "C"), '{}') FROM (${again}) seen (x)) = ${sql.param(tokens.sort())}::text[]${inTime} AS ok)`];
  const when = sql`${new Date(dated).toISOString()}::timestamptz`;
  if (once !== undefined) statements.push(sql`spent AS (INSERT INTO spent_id_tokens (hash, spent_at) SELECT decode(${once.toString('hex')}, 'hex'), ${when} FROM same WHERE same.ok ON CONFLICT DO NOTHING RETURNING hash)`);
  const gates = once === undefined ? sql`same` : sql`same, spent`;
  const made = sql`${gates} WHERE same.ok`;
  if (used !== undefined) statements.push(sql`used AS (UPDATE ${bindings} SET last_used_at = ${when} FROM ${made} AND ${bindings}.id = ${used.id} AND (${bindings}.last_used_at IS NULL OR ${bindings}.last_used_at < ${when}))`);
  const fromRows = (table: PgTable, wires: Wire[]) => sql`jsonb_populate_recordset(null::${table}, ${JSON.stringify(wires)}::jsonb) j, ${made}`;
  const firsts: string[] = [];
  const groups = [...written.values()].sort((a, b) => Number(b.first) - Number(a.first));
  for (const { table, first, inserts, updates, deletes } of groups) {
    const shape = shapeOf(table);
    const after = first || firsts.length === 0 ? made : sql`${gates}, (SELECT count(*) FROM (${sql.join(firsts.map((name) => sql`SELECT FROM ${sql.raw(name)}`), sql` UNION ALL `)}) f) firsts WHERE same.ok`;
    const from = (wires: Wire[]) => sql`jsonb_populate_recordset(null::${table}, ${JSON.stringify(wires)}::jsonb) j, ${after}`;
    const onKey = sql.join(shape.key.map(({ name }) => sql`${table}.${id(name)} = j.${id(name)}`), sql` AND `);
    const stored = shape.columns.filter((column) => !column.generated);
    const set = shape.columns.filter((column) => (column.sealed || column.name === 'mac') && !column.primary);
    const write = (statement: SQL) => {
      const name = `w${statements.length}`;
      if (first) firsts.push(name);
      statements.push(sql`${sql.raw(name)} AS (${statement}${first ? sql` RETURNING 1` : sql``})`);
    };
    if (inserts.length > 0) write(sql`INSERT INTO ${table} (${list(stored)}) SELECT ${list(stored, 'j')} FROM ${from(inserts)}`);
    if (updates.length > 0) write(sql`UPDATE ${table} SET (${list(set)}) = ROW(${list(set, 'j')}) FROM ${from(updates)} AND ${onKey}`);
    if (deletes.length > 0) write(sql`DELETE FROM ${table} USING ${from(deletes)} AND ${onKey}`);
  }
  const erased = [...(plan.erase?.projects ?? []).map(({ id }) => sql`s.project_id = ${id}::uuid`), ...(plan.erase?.environments ?? []).map(({ id }) => sql`s.environment_id = ${id}::uuid`)];
  if (erased.length > 0) {
    statements.push(sql`erased AS (UPDATE ${secretVersions} v SET ciphertext = ''::bytea, wrapped_dek = ''::bytea, plaintext = NULL FROM ${made}
      AND v.secret_id IN (SELECT s.id FROM ${secrets} s WHERE ${sql.join(erased, sql` OR `)})
      AND (octet_length(v.ciphertext) > 0 OR octet_length(v.wrapped_dek) > 0 OR v.plaintext IS NOT NULL))`);
  }
  if (versions.length > 0) {
    const stored = shapeOf(secretVersions).columns.filter((column) => !column.generated);
    statements.push(sql`versions AS (INSERT INTO ${secretVersions} (${list(stored)}) SELECT ${list(stored, 'j')} FROM ${fromRows(secretVersions, versions)})`);
  }
  statements.push(sql`entry AS (INSERT INTO log_pending (kept, body, mac) SELECT ${entry.kept}, ${entry.body}, decode(${entry.mac.toString('hex')}, 'hex') FROM ${made})`);
  const fresh = once === undefined ? sql`NULL::boolean` : sql`EXISTS (SELECT 1 FROM spent)`;
  return {
    answer: plan.answer,
    statement: sql`WITH ${sql.join(statements, sql`, `)} SELECT ok, ${fresh} AS fresh FROM same`,
    hash: entry.hash,
    firstBeside,
    ...(finishBy === undefined ? {} : { finishBy }),
  };
}

function label(name: string): string {
  if (!/^[a-z][A-Za-z0-9]*$/.test(name)) throw new Error(`a part's name is a plain word, not ${JSON.stringify(name)}`);
  return name;
}

export async function commit<A>(vault: Running, prepared: Prepared<A>): Promise<boolean> {
  return (await written(vault, prepared)) === 'made';
}

export async function written<A>(vault: Running, prepared: Prepared<A>): Promise<'made' | 'moved' | 'spent'> {
  if ('skipped' in prepared) return 'made';
  const [same] = await bounded<{ ok: boolean; fresh: boolean | null }>(vault.db, prepared.statement, {
    first: sql`pg_advisory_xact_lock(${sql.raw(String(CHANGE_LOCK))})`,
    ...(prepared.finishBy === undefined ? {} : { finishBy: prepared.finishBy }),
  }).catch((error: unknown) => {
    if (prepared.finishBy !== undefined && error instanceof Busy && error.code === '57014') return [{ ok: false, fresh: null }];
    throw error;
  });
  if (!same!.ok) return 'moved';
  if (same!.fresh === false) return 'spent';
  vault.wake(prepared.hash);
  return 'made';
}

const REFUSED_MS = 60_000;
export const MOST = 1000;

export function keep<V extends { at: number }>(map: Map<string, V>, key: string, value: V, since: number): void {
  map.delete(key);
  map.set(key, value);
  for (const [old, { at }] of map) if (at < since || map.size > MOST) map.delete(old);
}

async function deny(vault: Running, said: Denied, databaseTime?: DatabaseTime): Promise<void> {
  const env = resolveEnv(vault);
  const at = vault.now();
  const mark = `${said.actor} ${said.action}`;
  if ((vault.refused.get(mark)?.at ?? -Infinity) + REFUSED_MS > at) return;
  keep(vault.refused, mark, { at }, at - REFUSED_MS);
  const dated = env.databaseClock === undefined && databaseTime !== undefined ? databaseNow(databaseTime, env.monotonic) : env.databaseClock ? env.databaseClock() : at;
  const key = vault.keys[0];
  if (key === undefined) throw new Error('a vault has at least one signing key');
  const entry = pending(key, { ...said, kept: false }, dated, [], env.uuid);
  try {
    await bounded(vault.db, sql`INSERT INTO log_pending (kept, body, mac) VALUES (${entry.kept}, ${entry.body}, decode(${entry.mac.toString('hex')}, 'hex'))`);
  } catch (error) {
    console.error('coffre: a refused change was not logged', logged(error));
    if (vault.refused.get(mark)?.at === at) vault.refused.delete(mark);
    return;
  }
  vault.wake(entry.hash);
}

export async function change<P extends Parts, A, C = undefined>(vault: Running, operation: Operation<P, A, C>): Promise<{ answer: A } | Refusal> {
  const attempt = async (n: number, firstBeside: Readonly<Record<string, readonly Wire[]>> | undefined): Promise<{ answer: A } | Refusal> => {
    const prepared = await prepare(vault, operation, firstBeside);
    if ('refused' in prepared) return refused(vault, prepared);
    const nextFirst = firstBeside ?? prepared.firstBeside;
    const outcome = await written(vault, prepared);
    if (outcome === 'made') return { answer: prepared.answer };
    if (outcome === 'spent') return REPLAYED;
    if (n + 1 >= ATTEMPTS) throw new Busy(`a change started ${ATTEMPTS} times over, each time behind another change to the rows it read, or too late for its decision`);
    return attempt(n + 1, nextFirst);
  };
  return attempt(0, undefined);
}

export async function weigh<P extends Parts, A, C = undefined>(vault: Running, operation: Operation<P, A, C>): Promise<{ answer: A } | Refusal> {
  const found = await decided(vault, operation);
  return 'refused' in found ? refused(vault, found) : { answer: found.plan.answer };
}

async function refused(vault: Running, { refused, said, databaseTime }: Denial): Promise<Refusal> {
  if (said != null) await deny(vault, said, databaseTime);
  return { refused };
}
