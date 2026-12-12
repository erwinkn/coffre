import type { Query } from 'drizzle-orm';

import { tablesOf, type Queryable } from './database.ts';

type Built = { query: Query; fields: unknown; joinsNotNullableMap: unknown };

type Select = PromiseLike<unknown> & { toSQL(): Query; prepare(...name: never[]): unknown };

export function prepared<Q extends Select>(
  build: (db: Queryable) => Q,
): (db: Queryable, values?: Record<string, unknown>) => Promise<Awaited<Q>> {
  const builds = new WeakMap<object, Built>();
  return (db, values = {}) => {
    const tables = tablesOf(db);
    let built = builds.get(tables);
    if (built === undefined) {
      const builder = build(db);
      const { fields, joinsNotNullableMap } = (builder as unknown as { prepare(): { fields: unknown; joinsNotNullableMap: unknown } }).prepare();
      built = { query: builder.toSQL(), fields, joinsNotNullableMap };
      builds.set(tables, built);
    }
    const session = (db as unknown as { session: Session }).session;
    const query = session.prepareQuery(built.query, built.fields, undefined, true);
    query.joinsNotNullableMap = built.joinsNotNullableMap;
    return query.execute(values) as Promise<Awaited<Q>>;
  };
}

type Session = {
  prepareQuery(query: Query, fields: unknown, nameOrMethod: string | undefined, isResponseInArrayMode: boolean): {
    joinsNotNullableMap: unknown;
    execute(values: Record<string, unknown>): Promise<unknown>;
  };
};
