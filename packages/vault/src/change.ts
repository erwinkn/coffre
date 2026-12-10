import { open, seal as sealValue, type Envelope } from '@coffre/core/envelope';
import { KekUnavailableError, type KekRegistry } from '@coffre/core/kek';
import type { Database } from '@coffre/db';
import { gaveUpCode, logged } from '@coffre/db/dialect';
import { later, laterRows } from '@coffre/db/later';
import { bindings, credentials, environments, grants, mcpApprovals, projects, secrets, secretVersions } from '@coffre/db/schema';
import { sql, type SQL } from 'drizzle-orm';
import type { PgTable } from 'drizzle-orm/pg-core';

import { endOf, databaseNow, hasEnrollment, rootReceipt, type DatabaseTime } from './credential-time.ts';
import { pending, type Entry, type Said } from './entry.ts';
import { fromWire, nameOf, seal, sealedBy, shapeOf, toWire, type Fresh, type Key, type Row, type Sealed, type Wire } from './rows.ts';
import { contextOf, natureOf } from './value.ts';

/**
 * A change: anything that writes. Every
 * one runs the same way, in two database calls.
 *
 * 1. One read of the rows it depends on. A row whose MAC is not the vault's
 *    is not a row: no decision sees it.
 * 2. The decision, one function of those rows.
 * 3. One write, under the change lock: it reads the same rows again, and
 *    only if each still carries the MAC first read does it write the new
 *    rows and the log entry. Otherwise nothing is written, and the change
 *    starts again.
 *
 * The entry names every row the decision read, written or not, with its
 * MAC, and the signer holds each to its mirror: a row put back for the
 * decision and withdrawn after is found. A row the read looked for and did
 * not find has no name to give. So a decision takes nothing from a missing
 * row: with fewer rows it refuses, or allows less.
 *
 * Two tables are read that carry no MAC. The versions of values, for a
 * change that copies one (`Value`) or goes by one's label (`vouched`): a
 * version's encryption names what it is, so its row is held to that when it
 * is opened, before anything is written. And the approvals of the changes
 * MCP clients ask for (`Loose`), a row of which grants nothing (D240): a
 * change writes them as they are, and its entry does not list them. The
 * write reads either again, as any row, by a hash of all of it: two
 * decisions of one approval at once, the second finds it changed.
 *
 * So what an operation says is what it reads and how it decides. Reading
 * again, comparing, writing, sealing each row and logging what it replaced
 * are here, once.
 *
 * A value is the one thing a change writes that carries no MAC and is
 * worth anything: a version's encryption names what it is. The decision says what the version holds,
 * and the value is sealed here, after it and before the write, since
 * sealing draws a key and may call a key service, which no decision does.
 *
 * Nothing else writes what a MAC covers. A use moves a row's last-seen
 * columns on, one row a statement, and the signer's upkeep is changes like
 * any other. So under the lock, the rows a write compared are the rows it
 * writes over.
 */

/** The vault as it runs: its database, its keys (the first seals, each verifies), the keys values are wrapped under, its clock, and the signer's wake-up. */
export type Running = {
  db: Database;
  keys: readonly Key[];
  keks: KekRegistry;
  now(): number;
  /** Told the hash of each entry once it is committed. It does not hold the reply. */
  wake(hash: Buffer): void;
  /** What this instance logged refusing in the last minute, by who asked and what: a refusal is logged once in it. */
  refused: Map<string, { at: number }>;
};

/** A table a change writes whose rows carry no MAC: an approval changes nothing by itself (D240). */
export type Loose = typeof mcpApprovals;

/** A table a change reads: one whose rows carry the vault's MAC, the versions of values, or approvals, which carry none. */
export type Readable = Sealed | typeof secretVersions | Loose;

/**
 * Rows a decision depends on: those of `table` that `where` holds for, a
 * condition on its columns as Drizzle writes one (`eq(principals.id, id)`).
 * Each an index lookup, and few.
 */
export type Part<T extends Readable = Readable> = { table: T; where: SQL; rootTimes?: true };

export function part<T extends Readable>(table: T, where: SQL | undefined): Part<T> {
  if (where === undefined) throw new Error('a part reads the rows a condition holds for, never a whole table by default');
  return { table, where };
}

/** Root decisions need only the sealed lifetime and row identity. Their scopes can each be hundreds of KiB. */
export function rootTimes(where: SQL) {
  return { table: credentials, where, rootTimes: true as const };
}
type RootTime = Pick<Row<typeof credentials>, 'id' | 'mac' | 'createdAt' | 'expiresAt' | 'revokedAt'>;

export type Parts = Readonly<Record<string, Part>>;

/** What a read found, by part: the rows whose MAC is the vault's, and every version found. */
export type Seen<P extends Parts> = { [K in keyof P]: (P[K] extends { rootTimes: true } ? RootTime : RowOf<P[K]['table']>)[] };
/** A row of each table a part may read, one by one. */
type RowOf<T extends Readable> = T extends PgTable ? Row<T> : never;

/**
 * How many rows each part found whose MAC is not the vault's: written
 * behind it, and so no row of `Seen`. A decision that allows more for a
 * row that is not there reads this: a row it cannot trust is not a row
 * that is absent.
 */
export type Unsealed<P extends Parts> = { readonly [K in keyof P]: number };

/**
 * One row written. A row is put in place of the one read (`was`), which has
 * its key, or as a new one; or the row read is dropped. Within one change a
 * row is written once. Postgres checks a unique value as it writes each
 * row, in no set order, so a unique value one row gives up is taken by
 * another only if the first goes `first` (`aside`): every write that goes
 * first is made before any other.
 */
export type Write = { table: Sealed | Loose; row: object | null; was: object | null; first?: boolean };

export function put<T extends Sealed | Loose>(table: T, row: Fresh<T>, was: Row<T> | null = null): Write {
  return { table, row, was };
}

/** A row read, put back with what a change says of it: every other column as it was. */
export function amended<T extends Sealed | Loose>(table: T, was: Row<T>, changes: Partial<Fresh<T>>): Write {
  const { mac: _, ...kept } = was as Row<T> & { mac: unknown };
  return put(table, { ...kept, ...changes } as Fresh<T>, was);
}

/** A row read, put back with what a change says of it, before any other write: what it gives up, a key's name, another may then take. */
export function aside<T extends Sealed>(table: T, was: Row<T>, changes: Partial<Fresh<T>>): Write {
  return { ...amended(table, was, changes), first: true };
}

export function drop<T extends Sealed>(table: T, was: Row<T>): Write {
  return { table, row: null, was };
}

/**
 * A value a change writes: its version's row but for the encryption, and
 * its text, or the version it is a `copy` of (a restore), which the change
 * read: the engine opens that one as its row labels it, in the secret and
 * environment its row names, which the change read too, and the decision
 * never holds the value. One that does not open, relabelled or erased, or a
 * plain one whose copy in its row is not its value, refuses the change,
 * `unreadable`. A value is the current version of a secret the same change
 * writes, in an environment the change read or makes: those two rows say
 * what its encryption names, and nothing the operation says beside them. Its
 * nature is the one the secret's row says.
 */
export type Value = { version: Omit<Row<typeof secretVersions>, keyof Envelope> } & ({ text: Buffer; copy?: undefined } | { copy: Row<typeof secretVersions>; text?: undefined });

/**
 * The most one change copies (`Value`'s `copy`, a mark's, a fork's or a
 * restore's), in bytes as stored: each version's ciphertext, wrapped key
 * and plain copy. Workers give an isolate 128 MiB, for the vault's code
 * and everything it holds, and a value copied is held several times over
 * on its way through. Read, Postgres sends each version as JSON, its bytes
 * in hex (2x), which the driver holds as bytes and as a string (4x), and
 * parsing it makes another string (2x) before it is a Buffer (1x): about
 * 7x at the read's peak, 1x after. Written, each copy sealed again is hex
 * in the statement's JSON (2x), that JSON is a string (2x) the driver
 * encodes for the wire (2x): with the rows read, about 7x again. So 8 MiB
 * copied peaks near 56 MiB, under half the isolate, which leaves the rest
 * to the vault's code, the other rows of the change and the runtime. 2,000
 * values of 4 KiB, certificates, fit in one change; values of the usual
 * few hundred bytes, many times over.
 */
export const MOST_COPIED = 8 * 1024 * 1024;

/** What a version weighs as stored, to `MOST_COPIED`: its ciphertext, its wrapped key and a plain one's copy. */
const weight = (row: Pick<Row<typeof secretVersions>, 'ciphertext' | 'wrappedDek' | 'plaintext'>) => row.ciphertext.length + row.wrappedDek.length + (row.plaintext === null ? 0 : Buffer.byteLength(row.plaintext));

/**
 * The versions a change reads to copy, those `where` holds for, read only
 * if together they weigh `MOST_COPIED` at most; and to ride beside the read
 * (`Operation.beside`), what they weigh, which `overweight` tells. So a
 * copy past it is refused from the lengths Postgres stores, before any of
 * its ciphertext reaches the vault. A decision refuses one,
 * `too_much_to_copy`, before it misses its versions, which a read past it
 * finds none of.
 */
export function copying(where: SQL): { part: Part<typeof secretVersions>; weighed: SQL } {
  // In a subquery of its own, which `where`'s columns, named by their table's name, name the rows of.
  const total = sql`(SELECT coalesce(sum(octet_length(ciphertext) + octet_length(wrapped_dek) + coalesce(octet_length(plaintext), 0)), 0)::float8 FROM ${secretVersions} WHERE ${where})`;
  return { part: part(secretVersions, sql`${where} AND ${total} <= ${MOST_COPIED}`), weighed: sql`SELECT jsonb_build_object('bytes', ${total}) AS row` };
}

/** Whether the versions `copying` read the weight of weigh more than a change copies. */
export const overweight = (weighed: readonly Wire[] | undefined): boolean => Number((weighed?.[0] as { bytes?: unknown } | undefined)?.bytes ?? 0) > MOST_COPIED;

/** Why a change is not made. Nothing it asked is written. */
export type Refusal = { refused: string };

/**
 * A refusal's entry, as an operation says it: its own action, who asked,
 * and in `detail.refused` why not, which is what tells it from the entry
 * of a change that was made. Always among the entries that age out.
 */
export type Denied = Omit<Said, 'kept' | 'actor'> & { actor: string };
type Denial = Refusal & { said?: Denied | null; databaseTime?: DatabaseTime };

/**
 * What a decision writes. `once` is a proof the change spends, by the
 * SHA-256 of what was signed (`spent_id_tokens`, a table with no MAC, where an enrollment
 * retry can recognize its own prior spend but only the atomic insert grants use): the change is made
 * only if that hash was never spent, and is refused `replayed` otherwise.
 * `used` is a trust binding the decision read, which the change is a use
 * of: its last use moves on to the entry's date, in the change's own
 * statement, so if and only if the change is made. No MAC covers that date
 * (rows.ts), so the row stays as every other change read it. `until` is
 * the instant, on the clock the decision was given (`at`), past which it
 * would not be made: a session renewed only while it has seconds left. A
 * write waits after its decision, for a connection and for the change lock,
 * and time changes no row. So the write is made only if its statement
 * starts within `until - at` of the read, by the database's clock at both
 * ends, which the vault's need not agree with; and otherwise the change
 * starts over, as behind a row that changed, and is decided at a later time.
 * `vouched` are versions the change read whose label its decision went by:
 * the engine opens each as its row labels it, as a copy's, before anything
 * is written, and one that does not open refuses the change, `unreadable`.
 */
export type Plan<A> = {
  /** Date a transition after its rows are written, for the contention window. */
  receipt?: 'lift' | { root: string; event: 'admitted' | 'ended' };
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

/**
 * The places whose every version a change erases, a deletion's: each
 * version of each secret in those projects, or in those environments,
 * that still holds a value has its ciphertext and wrapped data key
 * emptied and a plain one's copy cleared, in the change's own statement,
 * however many there are. Its row stays, as the log names it. Each place
 * is a row the decision read, so a place that changed since starts the
 * change over; and what it erases is the operation's to count beside its
 * read (`Operation.beside`), which is asked again with the rows, so a
 * version written meanwhile, in a personal config deleted live, starts it
 * over too. How many it erases is the operation's to bound.
 */
export type Erase = { projects?: readonly Row<typeof projects>[]; environments?: readonly Row<typeof environments>[] };

export type Operation<P extends Parts, A, C = undefined> = {
  read: P;
  /** Enrollment uses one database clock across replicas for admission, renewal and contention. */
  databaseClock?(seen: Seen<P>): boolean;
  /**
   * What a decision needs that is neither a row nor the time, and cannot
   * be had in it: a signature held to keys the read found, which is
   * asynchronous where the vault runs. Between the read and the decision,
   * on the rows read, with no transaction open, and again each time the
   * change starts over. It reads nothing and writes nothing.
   */
  check?(seen: Seen<P>, unsealed: Unsealed<P>): Promise<C>;
  /**
   * What rides beside the read, no part, by name: each a query of one
   * jsonb column, `row`, read with the parts under no MAC (`readParts`),
   * and read again with them under the change lock: an answer that differs
   * then starts the change over, as a row that moved does. For what no row
   * says and no decision of access goes by: how many versions a deletion
   * would erase, which a write beside it may add to.
   */
  beside?: Readonly<Record<string, SQL>>;
  /** Pin a transition seen in the initial snapshot, even if verifying a subsequent batch requires a retry. */
  observe?(beside: Readonly<Record<string, readonly Wire[]>>): void;
  /** From the rows read, the time and what `check` found. Caller and target each use their issuer’s clock. `unsealed` counts rows the vault did not seal. */
  decide(seen: Seen<P>, at: number, unsealed: Unsealed<P>, checked: C, beside?: Readonly<Record<string, readonly Wire[]>>, clocks?: { caller: number; target: number }): Plan<A> | Refusal;
  /**
   * What the log says of a refusal, from the same rows: who was refused
   * what, and why. Null for a caller who does not stand, who is told one
   * thing and logged nowhere.
   */
  denied?(seen: Seen<P>, at: number, refusal: Refusal): Denied | null;
};

/** A change read and decided, not yet written. */
export type Prepared<A> = { answer: A; statement: SQL; hash: Buffer } | { answer: A; skipped: true };

/** A proof spent already: the one refusal a write makes, since no read sees the table of them. */
const REPLAYED: Refusal = { refused: 'replayed' };

/**
 * Only changes take it, each for its one write. Under it a write reads
 * what its decision read as of now: every change before it has committed,
 * and none runs beside it. `coffre` in ASCII, 0x636f66667265, in decimal:
 * Postgres reads a hex number from 16 on only.
 */
export const CHANGE_LOCK = 109330110509669;

/**
 * How often a change starts again before it answers busy. Each new start
 * means another change committed to the very rows this one read, so several
 * in a row is a crowd on those rows, not bad luck. Each start reads again
 * and dates its entry anew.
 */
const ATTEMPTS = 5;

/**
 * How long a write waits for a lock, in milliseconds: the change lock, then
 * any row it writes that another session holds. A write holds the change
 * lock for one statement, milliseconds, so two seconds behind it is a
 * holder that is stuck, or hundreds of changes queued. The change answers
 * busy then: every waiter holds a database connection, which uses need too.
 */
const LOCK_WAIT_MS = 2000;
/**
 * How long a write's statement runs, in milliseconds, once it has the
 * change lock, its waits for rows included. It is milliseconds of work, so
 * five seconds is a database that cannot keep up, and the write answers
 * busy. An entry is dated as its write is sent, so once its transaction has
 * a connection it commits within the two waits of its date, seven seconds,
 * well inside the minute the signer takes it in (`FRESH_MS` in signer.ts).
 * The wait for that connection comes before, and is the pool's to bound:
 * Hyperdrive's does, at 15 seconds; postgres.js's own, on Node, does not. An operation whose decision holds until a time
 * (`Plan.until`) leaves this much before what it must land ahead of: the
 * write's statement starts by then and ends within this, with its commit
 * right behind.
 */
export const WRITE_MS = 5000;

/**
 * The database had no turn for it in time: a wait that gave up, its cause,
 * or a change that started over too often. It carries Postgres's code for
 * the wait that ended, `lock_not_available` for a change that never had its
 * turn, and by it the app answers the outage it is, 503, and not a bug.
 * The code is its own, not only its cause's: an error crosses to the app
 * with its own fields, on Workers, and a cause may not (as `Overdue` and
 * `HeadBusy`).
 */
export class Busy extends Error {
  override readonly name = 'Busy';
  readonly code: string;
  constructor(message: string, code = '55P03', cause?: unknown) {
    super(message, { cause });
    this.code = code;
  }
}

/**
 * One statement in a transaction of its own that bounds its lock waits and
 * its run, and its rows. `first` is selected ahead of it, in a statement of
 * its own, which only its lock wait bounds: Postgres times a statement from
 * its start, by the bound in force then. One round trip: nothing is waited
 * for inside the transaction, so the driver sends BEGIN, the statements and
 * COMMIT together (`later` in @coffre/db). Postgres still runs them one
 * after the other, and skips the rest once one fails. Read committed, said here and not left to the
 * database's default: the statement sees the database as of when it starts,
 * after whatever `first` waited for.
 */
export async function bounded<Row>(db: Database, statement: SQL, { first, runMs = WRITE_MS }: { first?: SQL; runMs?: number } = {}): Promise<Row[]> {
  let rows!: Promise<Row[]>;
  await db
    .transaction(
      async (tx) => {
        // The bounds are set ahead of the wait they bound: a select list is worked out in order.
        later(tx, sql`SELECT set_config('lock_timeout', ${String(LOCK_WAIT_MS)}, true), set_config('statement_timeout', ${String(runMs)}, true)${first === undefined ? sql`` : sql`, ${first}`}`);
        rows = laterRows<Row>(tx, statement);
      },
      { isolationLevel: 'read committed' },
    )
    .catch((error: unknown) => {
      const code = gaveUpCode(error);
      throw code === undefined ? error : new Busy(`a statement waited ${LOCK_WAIT_MS} ms for a lock, or ran ${runMs} ms`, code, error);
    });
  // Read once the transaction has resolved: it committed.
  return rows;
}

const id = (name: string) => sql.identifier(name);
const list = (names: readonly { name: string }[], of?: string) => sql.join(names.map(({ name }) => (of === undefined ? id(name) : sql`${id(of)}.${id(name)}`)), sql`, `);

/**
 * Parts read in one statement: each part's rows whose MAC is the vault's,
 * `named` by table and key; `versions`, the rows of a table with no MAC
 * (a secret's versions, and approvals), given unchecked: the engine opens one under its
 * label before a change copies it or goes by it (`Value`, `vouched`);
 * `tokens`, every row the statement found,
 * by its part and what it is read again by (`tokenOf`), the vault's or
 * not; and `readAt`, the database's clock as it read them, in
 * milliseconds (none when it found no row, of a part or beside one): a
 * number, which no session's settings read another way. `beside` rides in
 * the same statement and is no part: each a query of one jsonb column,
 * `row`, given back as read, and its token a hash of it, by which a change
 * reads it again.
 * No MAC is checked on it here, so whoever asks for one holds it to its
 * own (the log's head, sealed as the signer seals it: caller.ts).
 */
export async function readParts<P extends Parts, B extends string = never>(
  vault: Pick<Running, 'db' | 'keys'>,
  read: P,
  beside?: Readonly<Record<B, SQL>>,
  observe?: Operation<P, unknown>['observe'],
): Promise<{ seen: Seen<P>; unsealed: Unsealed<P>; named: Map<object, string>; versions: Set<object>; tokens: string[]; readAt: number | undefined; beside: Record<B, Wire[]> }> {
  const parts = Object.entries(read);
  if (parts.length === 0) throw new Error('a read names at least one part');
  const asides = Object.entries<SQL>(beside ?? {});
  if (asides.some(([name]) => Object.hasOwn(read, name))) throw new Error('what rides beside a read has a name no part has');
  const arms = [
    ...parts.map(([name, { table, where, rootTimes }]) => {
      const row = rootTimes ? sql`jsonb_build_object('id', credentials.id, 'bytes', coalesce(octet_length(scope), 0) + coalesce(octet_length(places), 0))` : sql`to_jsonb(${table})`;
      return sql`SELECT ${sql.raw(`'${label(name)}'`)} AS part, ${row} AS row, ${tokenOf(table)} AS token FROM ${table} WHERE ${where}`;
    }),
    // What rides beside is read again by a hash of what it said, as a version is.
    ...asides.map(([name, query]) => sql`SELECT ${sql.raw(`'${label(name)}'`)} AS part, aside.row, ${besideToken} AS token FROM (${query}) aside`),
  ];
  // With the database's clock, so that no pooler answers the read from a cache (as a use's read, use.ts). Bounded as a
  // change's write is: a lock someone holds on a table it reads makes the call busy, and never holds it, nor the signer's upkeep.
  const snapshot = () => bounded<{ part: string; row: Wire; token: string | null; read_at: number }>(
    vault.db,
    sql`SELECT part, row, token, (extract(epoch FROM clock_timestamp()) * 1000)::float8 AS read_at FROM (${sql.join(arms, sql` UNION ALL `)}) parts`,
  );
  retry: for (let attempt = 0; attempt < ATTEMPTS; attempt++) {
    const found = await snapshot();
    const aside = Object.fromEntries(asides.map(([name]) => [name, [] as Wire[]])) as Record<B, Wire[]>;
    const seen = Object.fromEntries(parts.map(([name]) => [name, [] as object[]]));
    const unsealed = Object.fromEntries(parts.map(([name]) => [name, 0]));
    /** Each row read, with its name. One that several parts found is one object each time. */
    const named = new Map<object, string>();
    /** Each version read, which carries no MAC. */
    const versions = new Set<object>();
    const tokens: string[] = [];
    const roots = new Map<string, { id: string; mac: string; bytes: number }[]>();
    for (const { part: name, row: wire, token } of found) {
      if (Object.hasOwn(aside, name)) {
        aside[name as B].push(wire);
        tokens.push(`${name}:${token}`);
        continue;
      }
      const { table } = read[name]!;
      tokens.push(`${name}:${token}`);
      if (read[name]!.rootTimes) {
        const refs = roots.get(name) ?? [];
        refs.push({ id: String(wire.id), mac: token!, bytes: Number(wire.bytes) });
        roots.set(name, refs);
        continue;
      }
      if (!('mac' in table)) {
        const row = fromWire(table, wire);
        seen[name]!.push(row);
        versions.add(row);
        continue;
      }
      const row = fromWire(table, wire) as Row<Sealed> & { mac: Buffer };
      if (sealedBy(vault.keys, table, row) === undefined) {
        unsealed[name]! += 1;
        continue;
      }
      seen[name]!.push(row);
      named.set(row, nameOf(table, row));
    }
    observe?.(aside);
    for (const [name, refs] of roots) {
      const verified = await verifyRootTimes(vault, refs);
      if (!verified) continue retry;
      unsealed[name]! += refs.length - verified.length;
      for (const root of verified) {
        seen[name]!.push(root);
        named.set(root, nameOf(credentials, root));
      }
    }
    return { seen: seen as Seen<P>, unsealed: unsealed as Unsealed<P>, named, versions, tokens, readAt: found[0] && Number(found[0].read_at), beside: aside };
  }
  throw new Busy('enrollment roots kept changing while their MACs were verified');
}

/** Read full preimages only long enough to check their original MAC. If a root moved since
 * the snapshot, retry the read. An intact but unsealed row is counted as tampering as usual.
 * Each batch carries at most 2 MiB of scopes/places (or a single larger row) plus its small fields. */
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

/** What a row is read again by: its MAC, or for a version or an approval, which have none, a hash of all of it. */
const tokenOf = (table: Readable) => ('mac' in table ? sql`encode(${table}.mac, 'hex')` : sql`md5(to_jsonb(${table})::text)`);
/** What an answer beside the parts is read again by: a hash of it. */
const besideToken = sql`md5(aside.row::text)`;

/**
 * A change's read and its decision, and what it writes held to what it
 * read: all of a change that asks nothing of a key service, and writes
 * nothing.
 */
async function decided<P extends Parts, A, C = undefined>(vault: Running, operation: Operation<P, A, C>) {
  const parts = Object.entries(operation.read);
  const started = performance.now();
  const { seen, unsealed, named: read, versions: copied, tokens, readAt, beside } = await readParts(vault, operation.read, operation.beside, operation.observe);
  const checked = (operation.check === undefined ? undefined : await operation.check(seen, unsealed)) as C;
  // After the read, and the check: the entry's date is the decision's, and the write is sent next.
  const enrolled = hasEnrollment(seen.credential, seen.ancestor);
  const databaseTarget = operation.databaseClock?.(seen) === true;
  const databaseClock = readAt !== undefined && (enrolled || databaseTarget);
  // Enrollment rows use the database clock. A person or a CI credential managing those rows
  // still stands on its issuer's clock, including its passkey confirmation and grants.
  const vaultAt = vault.now();
  const callerAt = enrolled ? Math.floor(readAt!) : vaultAt;
  const at = databaseClock ? Math.floor(readAt!) : callerAt;
  // An enrolled mutation can reach the database after sealing values. Decide using only
  // grants that stand for the full write window, and retry if any of those expires.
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
  const plan = operation.decide(authorized, at, unsealed, checked, beside, { caller: callerAt, target: databaseTarget ? at : vaultAt });
  // Told before anything is sealed: a proof is spent by its hash's own bytes.
  if (!('refused' in plan) && plan.once !== undefined && !(Buffer.isBuffer(plan.once) && plan.once.length === 32)) throw new Error('a change spends a proof by the 32 bytes of its SHA-256');
  const refuse = (refusal: Refusal) => {
    // What the log says of it is the operation's to say, and never costs the refusal: one that cannot be said is not logged.
    let said: Denied | null | undefined;
    try {
      said = operation.denied?.(seen, callerAt, refusal);
    } catch (error) {
      console.error('coffre: a refused change was not logged', logged(error));
    }
    return { refused: refusal.refused, said, databaseTime: databaseClock ? { timestamp: readAt!, started } : undefined };
  };
  if ('refused' in plan) return refuse(plan);
  // Self-logout only relinquishes the credential that was authenticated. Its MAC still fences the write.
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
    // A row with no MAC is written as it is, and the entry does not list it: the signer's mirror holds MACs.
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
  // The time a decision goes by is a row's, an expiry it read: a decision that read no row has none to hold until.
  if (until !== undefined && !(Number.isFinite(until) && until > at && Number.isFinite(readAt))) throw new Error('a change holds until a time after its decision, by a row it read');
  if (used !== undefined) {
    if (read.get(used) !== nameOf(bindings, used)) throw new Error('a change is a use of a binding its decision read');
    // Postgres writes a row once in a statement: which of two writes it kept would be anyone's guess.
    if (rows.some((other) => other.row === nameOf(bindings, used))) throw new Error(`a change that writes ${nameOf(bindings, used)} does not move its last use on too`);
  }
  // What it read and left, by the MAC it carried: the same twice.
  for (const [row, name] of read) {
    const mac = (row as { mac: Buffer }).mac.toString('hex');
    if (!rows.some((other) => other.row === name)) rows.push({ row: name, was: mac, now: mac });
  }
  return { plan, at, readAt, databaseClock, started, parts, tokens, read, copied, key, rows, written, refuse };
}

/** A change's read, its decision and its write, ready to send: its values sealed, and the versions it restores or vouches for opened. */
export async function prepare<P extends Parts, A, C = undefined>(vault: Running, operation: Operation<P, A, C>): Promise<Prepared<A> | Denial> {
  const found = await decided(vault, operation);
  if ('refused' in found) return found;
  const { plan, at, readAt, databaseClock, started, parts, tokens, read, copied, key, rows, written, refuse } = found;
  if (plan.skipWrite && plan.writes.length === 0) return { answer: plan.answer, skipped: true };
  const { once, used, until } = plan;
  const versions: Wire[] = [];
  /** A row of `table` as this change leaves it, by its key: the one it writes, or else the one it read. None for a row it drops. */
  const rowOf = <T extends Sealed>(table: T, key: object): Fresh<T> | undefined => {
    const name = nameOf(table, key);
    const made = plan.writes.find((write) => write.table === table && nameOf(table, write.row ?? write.was!) === name);
    if (made !== undefined) return (made.row ?? undefined) as Fresh<T> | undefined;
    for (const [row, of] of read) if (of === name) return row as Fresh<T>;
    return undefined;
  };
  /** A version this change read, opened as its own rows say, as a use opens it: its secret's and its environment's, which this change read. Undefined for one that is not what it says. */
  const opened = async (copy: Row<typeof secretVersions>): Promise<Buffer | undefined> => {
    const of = copied.has(copy) ? rowOf(secrets, { id: copy.secretId }) : undefined;
    const where = of && rowOf(environments, { id: of.environmentId });
    if (of === undefined || where === undefined) throw new Error('a change opens a version it read, of a secret and in an environment it read');
    try {
      return await open(copy, contextOf(of, copy, where.owner), vault.keks);
    } catch (error) {
      // A key service that cannot answer is an outage. Anything else is a row that is not what it says: relabelled, moved, erased.
      if (error instanceof KekUnavailableError) throw error;
      return undefined;
    }
  };
  // Weighed before anything is opened: what a change copies is held several times over, which only so much fits.
  if ((plan.values ?? []).reduce((sum, value) => sum + (value.copy === undefined ? 0 : weight(value.copy)), 0) > MOST_COPIED) return refuse({ refused: 'too_much_to_copy' });
  for (const row of plan.vouched ?? []) {
    const text = await opened(row);
    if (text === undefined) return refuse({ refused: 'unreadable' });
    text.fill(0);
  }
  for (const value of plan.values ?? []) {
    const { version, copy } = value;
    // Sealed under what its secret's row and its environment's say, as this change leaves them: a use opens it by the same rows.
    const held = plan.writes.find((write) => write.table === secrets && (write.row as { id?: string } | null)?.id === version.secretId)?.row as Fresh<typeof secrets> | undefined;
    const place = held && rowOf(environments, { id: held.environmentId });
    if (held === undefined || place === undefined || place.projectId !== held.projectId || held.currentVersion !== version.version || held.versions !== version.version) {
      throw new Error('a change writes a value as the current version of a secret it writes, in an environment of its project that it read');
    }
    // What the secret's row says of its value, which a change reads, is what the value is sealed as.
    if (held.nature !== natureOf(version)) throw new Error(`a value sealed as ${natureOf(version)} is the current version of a secret whose row says ${held.nature}`);
    let text = value.text;
    if (copy !== undefined) {
      text = await opened(copy);
      if (text === undefined) return refuse({ refused: 'unreadable' });
    }
    try {
      if (version.plaintext !== null && version.plaintext !== text!.toString('utf8')) {
        // A version's copy of its plain value is under no MAC: one that is not the value was written behind the vault.
        if (copy !== undefined) return refuse({ refused: 'unreadable' });
        throw new Error("a plain value's copy is the value");
      }
      versions.push(toWire(secretVersions, { ...version, ...(await sealValue(text!, contextOf(held, version, place.owner), vault.keks)) }));
    } finally {
      // A value opened here is the engine's own: nobody else holds it.
      if (copy !== undefined) text!.fill(0);
    }
  }
  // Dated now, as the write is sent: sealing a value, through a key service, takes as long as it takes.
  const dated = databaseClock ? databaseNow({ timestamp: readAt!, started }) : vault.now();
  const entry = pending(key, plan.entry, dated, rows, databaseClock);

  // The same rows, read again by the same conditions: one that changed, went or came since makes the lists differ.
  const again = sql.join([
    ...parts.map(([name, { table, where }]) => sql`SELECT ${sql.raw(`'${label(name)}:'`)} || ${tokenOf(table)} FROM ${table} WHERE ${where}`),
    // And what rode beside them, asked again: a count a write beside it moved makes the lists differ too.
    ...Object.entries<SQL>(operation.beside ?? {}).map(([name, query]) => sql`SELECT ${sql.raw(`'${label(name)}:'`)} || ${besideToken} FROM (${query}) aside`),
  ], sql` UNION ALL `);
  // A database-clock decision has an absolute deadline. Other deadlines are relative to the read on the vault and database clocks.
  const inTime = until === undefined ? sql`` : sql` AND extract(epoch FROM clock_timestamp()) * 1000 < ${databaseClock ? until : readAt! + (until - at)}::float8`;
  const statements: SQL[] = [sql`same AS (SELECT (SELECT coalesce(array_agg(x ORDER BY x COLLATE "C"), '{}') FROM (${again}) seen (x)) = ${sql.param(tokens.sort())}::text[]${inTime} AS ok)`];
  // Spent only if the rows have not moved, so that a change that starts over does not find its own; and then everything
  // else is written only if it was not spent before: each write below selects from it, and so writes nothing without it.
  const when = sql`${new Date(dated).toISOString()}::timestamptz`;
  if (once !== undefined) statements.push(sql`spent AS (INSERT INTO spent_id_tokens (hash, spent_at) SELECT decode(${once.toString('hex')}, 'hex'), ${when} FROM same WHERE same.ok ON CONFLICT DO NOTHING RETURNING hash)`);
  const gates = once === undefined ? sql`same` : sql`same, spent`;
  const made = sql`${gates} WHERE same.ok`;
  // With everything else or not at all, as each write below. Never put back: a later date the row has stays.
  if (used !== undefined) statements.push(sql`used AS (UPDATE ${bindings} SET last_used_at = ${when} FROM ${made} AND ${bindings}.id = ${used.id} AND (${bindings}.last_used_at IS NULL OR ${bindings}.last_used_at < ${when}))`);
  const fromRows = (table: PgTable, wires: Wire[]) => sql`jsonb_populate_recordset(null::${table}, ${JSON.stringify(wires)}::jsonb) j, ${made}`;
  // The writes that go first, then the others, which each read how many rows those wrote: none of them can write a row
  // before every one of those has been written, so a unique value given up first is free for them.
  const firsts: string[] = [];
  const stamped: string[] = [];
  const groups = [...written.values()].sort((a, b) => Number(b.first) - Number(a.first));
  for (const { table, first, inserts, updates, deletes } of groups) {
    const shape = shapeOf(table);
    const after = first || firsts.length === 0 ? made : sql`${gates}, (SELECT count(*) FROM (${sql.join(firsts.map((name) => sql`SELECT FROM ${sql.raw(name)}`), sql` UNION ALL `)}) f) firsts WHERE same.ok`;
    const from = (wires: Wire[]) => sql`jsonb_populate_recordset(null::${table}, ${JSON.stringify(wires)}::jsonb) j, ${after}`;
    const onKey = sql.join(shape.key.map(({ name }) => sql`${table}.${id(name)} = j.${id(name)}`), sql` AND `);
    const stored = shape.columns.filter((column) => !column.generated);
    // A row keeps its key, and what only says when it was last seen, which a use may have moved on since the read.
    const set = shape.columns.filter((column) => (column.sealed || column.name === 'mac') && !column.primary);
    const write = (statement: SQL) => {
      const name = `w${statements.length}`;
      if (first) firsts.push(name);
      if (plan.receipt) stamped.push(name);
      statements.push(sql`${sql.raw(name)} AS (${statement}${first || plan.receipt ? sql` RETURNING 1` : sql``})`);
    };
    if (inserts.length > 0) write(sql`INSERT INTO ${table} (${list(stored)}) SELECT ${list(stored, 'j')} FROM ${from(inserts)}`);
    if (updates.length > 0) write(sql`UPDATE ${table} SET (${list(set)}) = ROW(${list(set, 'j')}) FROM ${from(updates)} AND ${onKey}`);
    if (deletes.length > 0) write(sql`DELETE FROM ${table} USING ${from(deletes)} AND ${onKey}`);
  }
  // Every version under the places, emptied as 0.14 emptied one: what is left of it is what the log names.
  const erased = [...(plan.erase?.projects ?? []).map(({ id }) => sql`s.project_id = ${id}::uuid`), ...(plan.erase?.environments ?? []).map(({ id }) => sql`s.environment_id = ${id}::uuid`)];
  if (erased.length > 0) {
    statements.push(sql`erased AS (UPDATE ${secretVersions} v SET ciphertext = ''::bytea, wrapped_dek = ''::bytea, plaintext = NULL FROM ${made}
      AND v.secret_id IN (SELECT s.id FROM ${secrets} s WHERE ${sql.join(erased, sql` OR `)})
      AND (octet_length(v.ciphertext) > 0 OR octet_length(v.wrapped_dek) > 0 OR v.plaintext IS NOT NULL))`);
  }
  // In the statement that writes its secret's row: the two are there together, or neither.
  if (versions.length > 0) {
    const stored = shapeOf(secretVersions).columns.filter((column) => !column.generated);
    statements.push(sql`versions AS (INSERT INTO ${secretVersions} (${list(stored)}) SELECT ${list(stored, 'j')} FROM ${fromRows(secretVersions, versions)})`);
  }
  statements.push(sql`entry AS (INSERT INTO log_pending (kept, body, mac) SELECT ${entry.kept}, ${entry.body}, decode(${entry.mac.toString('hex')}, 'hex') FROM ${made}${plan.receipt ? sql` RETURNING 1` : sql``})`);
  if (plan.receipt) {
    // All changed rows and the entry must have been written before this timestamp. In
    // particular, waiting for a row lock while lifting must not charge the overlap to the new epoch.
    const hash = plan.receipt === 'lift' ? sql`decode(${entry.hash.toString('hex')}, 'hex')` : rootReceipt(sql`${plan.receipt.root}`, plan.receipt.event);
    const writes = sql.join(stamped.map(name => sql`(SELECT count(*) FROM ${sql.raw(name)}) > 0`), sql` AND `);
    statements.push(sql`receipt AS (INSERT INTO spent_id_tokens (hash, spent_at)
      SELECT ${hash}, clock_timestamp() FROM entry WHERE ${writes})`);
  }
  // `fresh`: whether the proof was this change's to spend. Null for a change that spends none.
  const fresh = once === undefined ? sql`NULL::boolean` : sql`EXISTS (SELECT 1 FROM spent)`;
  return { answer: plan.answer, statement: sql`WITH ${sql.join(statements, sql`, `)} SELECT ok, ${fresh} AS fresh FROM same`, hash: entry.hash };
}

/** A part's name goes into the statement as written, so it is a plain word. */
function label(name: string): string {
  if (!/^[a-z][A-Za-z0-9]*$/.test(name)) throw new Error(`a part's name is a plain word, not ${JSON.stringify(name)}`);
  return name;
}

/**
 * Whether a prepared change's write was made. False when nothing was
 * written: a row it read has changed since, the time its decision held
 * until has passed, or its proof was spent before (`written` says which). The lock is taken by a statement of its own,
 * ahead of the write: a statement sees the database as of when it starts,
 * so a write that took the lock itself would compare against rows from
 * before it waited (`bounded`).
 */
export async function commit<A>(vault: Running, prepared: Prepared<A>): Promise<boolean> {
  return (await written(vault, prepared)) === 'made';
}

/**
 * A prepared change's write: made; `moved`, a row it read has changed
 * since or the time its decision held until has passed, either of which
 * starts the change over; or `spent`, its proof was spent before, which
 * refuses it. Only the first writes anything. A row that
 * moved is told first: its proof was not this write's to spend yet.
 */
export async function written<A>(vault: Running, prepared: Prepared<A>): Promise<'made' | 'moved' | 'spent'> {
  // Were the write's answer lost on its way back, this throws for a write that landed, and the signer finds its entry unannounced, as after a vault that died.
  if ('skipped' in prepared) return 'made';
  const [same] = await bounded<{ ok: boolean; fresh: boolean | null }>(vault.db, prepared.statement, { first: sql`pg_advisory_xact_lock(${sql.raw(String(CHANGE_LOCK))})` });
  if (!same!.ok) return 'moved';
  if (same!.fresh === false) return 'spent';
  vault.wake(prepared.hash);
  return 'made';
}

/** A refusal is logged once a minute for whoever asked and what they asked: a loop of them does not fill the log. */
const REFUSED_MS = 60_000;
/** The most a memory's map holds, whatever the rate: past it, the oldest go. */
export const MOST = 1000;

/** Remember `value`, and forget what is older than `since`, and past `MOST` entries the ones that came first. */
export function keep<V extends { at: number }>(map: Map<string, V>, key: string, value: V, since: number): void {
  map.delete(key);
  map.set(key, value);
  for (const [old, { at }] of map) if (at < since || map.size > MOST) map.delete(old);
}

/**
 * A refused change's entry (D236): among those that age out, with its
 * operation's action and why it was refused. One statement, without the
 * change lock. It never costs the caller their answer: the refusal stands
 * whether or not it could be logged.
 */
async function deny(vault: Running, said: Denied, databaseTime?: DatabaseTime): Promise<void> {
  const at = vault.now();
  const mark = `${said.actor} ${said.action}`;
  if ((vault.refused.get(mark)?.at ?? -Infinity) + REFUSED_MS > at) return;
  // Remembered before the write, not after: refusals side by side log one entry between them, and hold one connection.
  keep(vault.refused, mark, { at }, at - REFUSED_MS);
  const entry = pending(vault.keys[0]!, { ...said, kept: false }, databaseTime ? databaseNow(databaseTime) : at, [], databaseTime !== undefined);
  try {
    await bounded(vault.db, sql`INSERT INTO log_pending (kept, body, mac) VALUES (${entry.kept}, ${entry.body}, decode(${entry.mac.toString('hex')}, 'hex'))`);
  } catch (error) {
    console.error('coffre: a refused change was not logged', logged(error));
    // Forgotten, so that the next one is tried: unless a later one took its place meanwhile.
    if (vault.refused.get(mark)?.at === at) vault.refused.delete(mark);
    return;
  }
  vault.wake(entry.hash);
}

/** Make a change: its answer, once committed, or why it is refused. */
export async function change<P extends Parts, A, C = undefined>(vault: Running, operation: Operation<P, A, C>): Promise<{ answer: A } | Refusal> {
  for (let attempt = 0; attempt < ATTEMPTS; attempt += 1) {
    const prepared = await prepare(vault, operation);
    if ('refused' in prepared) return refused(vault, prepared);
    const outcome = await written(vault, prepared);
    if (outcome === 'made') return { answer: prepared.answer };
    // Not logged: a proof comes with a change nobody asks, and a refusal nobody who stands asked writes nothing (D236).
    if (outcome === 'spent') return REPLAYED;
  }
  throw new Busy(`a change started ${ATTEMPTS} times over, each time behind another change to the rows it read, or too late for its decision`);
}

/**
 * What a change would answer, made now: its read, its check and its
 * decision, with the rows it writes held to what it read, and then nothing
 * is sealed or sent. So nothing is written, no proof spent and no binding
 * used, and no key service is asked anything: a call to one is paired with
 * an entry (docs/keys.md), and a weighing writes none. What the write
 * alone tells, a weighing answers as if it were not there: a proof spent
 * before (`replayed`), a version the write opens that does not open
 * (`unreadable`), and a fault in the values a decision writes. Its answer
 * is as of its read: the change made after it reads and decides again. A
 * weighing refused is logged as the change refused is (D236), with the
 * same entry; one that would be made leaves nothing.
 */
export async function weigh<P extends Parts, A, C = undefined>(vault: Running, operation: Operation<P, A, C>): Promise<{ answer: A } | Refusal> {
  const found = await decided(vault, operation);
  return 'refused' in found ? refused(vault, found) : { answer: found.plan.answer };
}

/** A refusal, once its entry is logged, if it has one. */
async function refused(vault: Running, { refused, said, databaseTime }: Denial): Promise<Refusal> {
  if (said != null) await deny(vault, said, databaseTime);
  return { refused };
}
