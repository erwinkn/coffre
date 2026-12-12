import { AsyncLocalStorage } from 'node:async_hooks';

import {
  createTableRelationsHelpers,
  extractTablesRelationalConfig,
  getTableName,
  is,
  Table,
  type Assume,
  type ExtractTablesWithRelations,
  type RelationalSchemaConfig,
} from 'drizzle-orm';
import { PgDatabase, PgDialect, type PgQueryResultHKT, type PgTransactionConfig } from 'drizzle-orm/pg-core';
import { PostgresJsSession, PostgresJsTransaction } from 'drizzle-orm/postgres-js/session';

import { trackCommits } from './commits.ts';
import type { Row, RowList } from './postgres-js/index.ts';
import { textTypes, type PostgresClient } from './postgres.ts';
import * as schema from './schema.ts';

export { schema };
export type { PostgresClient } from './postgres.ts';

export interface QueryResult extends PgQueryResultHKT {
  type: RowList<Assume<this['row'], Row>[]>;
}

type Relations = ExtractTablesWithRelations<typeof schema>;

export type Database = PgDatabase<QueryResult, typeof schema, Relations>;
export type Transaction = Parameters<Parameters<Database['transaction']>[0]>[0];
export type Queryable = Database | Transaction;

export class QueryOutsideTransaction extends Error {
  constructor() {
    super('query outside its transaction: use tx. A query on the database inside one of its own transactions waits for that transaction, which waits for it');
    this.name = 'QueryOutsideTransaction';
  }
}

const inside = new AsyncLocalStorage<{ client: Client; open: boolean }>();

const ASKS = new Set<PropertyKey>(['unsafe', 'begin', 'reserve']);

const preparing = new AsyncLocalStorage<true>();

export function sentPrepared<T>(work: () => Promise<T>): Promise<T> {
  return preparing.run(true, work);
}

function guarded(client: Client): Client {
  const refuse = (target: Client) => {
    const open = inside.getStore();
    if (open?.open === true && open.client === target) throw new QueryOutsideTransaction();
  };
  return new Proxy(client, {
    get(target, key) {
      const value: unknown = Reflect.get(target, key, target);
      if (typeof value !== 'function' || !ASKS.has(key)) return value;
      return (...args: unknown[]) => {
        refuse(target);
        if (key === 'unsafe' && preparing.getStore() === true) args = [args[0], args[1] ?? [], { ...(args[2] as object | undefined), prepare: true }];
        return (value as (...args: unknown[]) => unknown).apply(target, args);
      };
    },
  });
}

function brokenRule(error: unknown): QueryOutsideTransaction | undefined {
  for (let cause = error; cause instanceof Error; cause = cause.cause) {
    if (cause instanceof QueryOutsideTransaction) return cause;
  }
  return undefined;
}

type Relational = RelationalSchemaConfig<Relations>;
let relational: Relational | undefined;

function relationalSchema(): Relational {
  if (relational === undefined) {
    const { tables, tableNamesMap } = extractTablesRelationalConfig(schema, createTableRelationsHelpers);
    relational = { fullSchema: schema, schema: tables as Relational['schema'], tableNamesMap };
  }
  return relational;
}

class Session extends PostgresJsSession<PostgresClient, typeof schema, Relations> {
  override transaction<T>(work: (tx: PostgresJsTransaction<typeof schema, Relations>) => Promise<T>, config?: PgTransactionConfig): Promise<T> {
    const { dialect, schema: tables, options } = this as unknown as { dialect: PgDialect; schema: Relational; options: object };
    return this.client.begin(config === undefined ? '' : transactionOptions(config), (client) =>
      work(new PostgresJsTransaction(dialect, new PostgresJsSession(client, dialect, tables, options), tables))) as Promise<T>;
  }
}

function transactionOptions(config: PgTransactionConfig): string {
  return [
    config.isolationLevel === undefined ? null : `isolation level ${config.isolationLevel}`,
    config.accessMode ?? null,
    config.deferrable === undefined ? null : config.deferrable ? 'deferrable' : 'not deferrable',
  ].filter((option) => option !== null).join(' ');
}

export type Client = Pick<PostgresClient, 'unsafe' | 'begin'>;

export function createDatabase(client: Client): Database {
  if ('options' in client) textTypes(client as PostgresClient);
  const dialect = new PgDialect();
  const config = relationalSchema();
  const db = new PgDatabase(dialect, new Session(guarded(client) as PostgresClient, dialect, config), config) as Database;
  const run = db.transaction.bind(db);
  db.transaction = (async (work, config) => {
    const open = { client, open: true };
    try {
      return await run(
        (tx) =>
          inside.run(open, async () => {
            try {
              return await work(tx);
            } finally {
              open.open = false;
            }
          }),
        config,
      );
    } catch (error) {
      throw brokenRule(error) ?? error;
    }
  }) as Database['transaction'];
  return trackCommits(db);
}

export function tablesOf(db: Queryable): typeof schema {
  return db._.fullSchema;
}

const byName = new WeakMap<object, Map<string, Table>>();

export function own<T extends Table>(db: Queryable, table: T): T {
  const tables = tablesOf(db);
  let named = byName.get(tables);
  if (named === undefined) {
    named = new Map(
      Object.values(tables)
        .filter((value) => is(value, Table))
        .map((value) => [getTableName(value), value]),
    );
    byName.set(tables, named);
  }
  const found = named.get(getTableName(table));
  if (found === undefined) throw new Error(`no table ${getTableName(table)} in this database`);
  return found as T;
}

export { prepared } from './prepared.ts';
