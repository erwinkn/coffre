import type { Query } from 'drizzle-orm';
import type { PgPreparedQuery, PreparedQueryConfig } from 'drizzle-orm/pg-core';

import { tablesOf, type Queryable } from './database.ts';

type Bindings = Parameters<PgPreparedQuery<PreparedQueryConfig>['execute']>[0];

type Built = { query: Query; fields: unknown; joinsNotNullableMap: unknown };

type Select = PromiseLike<unknown> & { toSQL(): Query; prepare(...name: never[]): object };

export function prepared<Q extends Select>(
  build: (db: Queryable) => Q,
): (db: Queryable, values?: Bindings) => Promise<Awaited<Q>> {
  const builds = new WeakMap<object, Built>();
  return (db, values = {}) => {
    const tables = tablesOf(db);
    let built = builds.get(tables);
    if (built === undefined) {
      const builder = build(db);
      // Safety: Drizzle’s prepared select stores these two mappings for decoding rows.
      const { fields, joinsNotNullableMap } = (builder as { prepare(): { fields: unknown; joinsNotNullableMap: unknown } }).prepare();
      built = { query: builder.toSQL(), fields, joinsNotNullableMap };
      builds.set(tables, built);
    }
    const database: object = db;
    // Safety: Drizzle installs session in PgDatabase’s constructor for databases and transactions.
    const { session } = database as { session: Session<Awaited<Q>> };
    const query = session.prepareQuery(built.query, built.fields, undefined, true);
    query.joinsNotNullableMap = built.joinsNotNullableMap;
    return query.execute(values);
  };
}

type Session<T> = {
  prepareQuery(query: Query, fields: unknown, nameOrMethod: string | undefined, isResponseInArrayMode: boolean): {
    joinsNotNullableMap: unknown;
    execute(values: Bindings): Promise<T>;
  };
};
