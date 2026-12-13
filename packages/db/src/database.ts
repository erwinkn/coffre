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
import { causes, guarded, textTypes, type PostgresClient } from './postgres.ts';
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

const preparing = new AsyncLocalStorage<true>();

export function sentPrepared<T>(work: () => Promise<T>): Promise<T> {
  return preparing.run(true, work);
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
    const tables = relationalSchema();
    return this.client.begin(config === undefined ? '' : transactionOptions(config), (client) =>
      work(new PostgresJsTransaction(this.dialect, new PostgresJsSession(client, this.dialect, tables), tables))) as Promise<T>;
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
  const pool = guarded(client, (key, args) => {
    const open = inside.getStore();
    if (open?.open === true && open.client === client) throw new QueryOutsideTransaction();
    if (key === 'unsafe' && preparing.getStore() === true) {
      args[1] ??= [];
      args[2] = { ...(args[2] as object | undefined), prepare: true };
    }
    return undefined;
  });
  const session = new Session(pool as PostgresClient, dialect, config);
  const db = new PgDatabase(dialect, session, config) as Database;
  db.transaction = async (work, options) => {
    const scope = { client, open: true };
    try {
      return await session.transaction(tx => inside.run(scope, async () => {
        try {
          return await work(tx);
        } finally {
          scope.open = false;
        }
      }), options);
    } catch (error) {
      for (const cause of causes(error)) {
        if (!(cause instanceof Error)) break;
        if (cause instanceof QueryOutsideTransaction) throw cause;
      }
      throw error;
    }
  };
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
