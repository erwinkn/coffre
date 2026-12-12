import { count, getTableColumns, getTableName, is, sql } from 'drizzle-orm';
import { getTableConfig, PgTable } from 'drizzle-orm/pg-core';

import type { Queryable } from './database.ts';
import { migrationLedger } from './dialect.ts';
import journal from './migrations/postgres/meta/_journal.json' with { type: 'json' };
import * as schema from './schema.ts';

export const KNOWN_MIGRATIONS: readonly string[] = journal.entries.map((entry) => entry.tag);

export type SchemaObject = { kind: 'primary key' | 'unique' | 'foreign key' | 'check' | 'index' | 'unique index'; name: string };

export function schemaTables(): Map<string, { columns: string[]; objects: SchemaObject[] }> {
  const tables = (Object.values(schema) as unknown[]).filter((table): table is PgTable => is(table, PgTable));
  const of = (kind: SchemaObject['kind'], name: string | undefined): SchemaObject[] => (name === undefined ? [] : [{ kind, name: name.slice(0, 63) }]);
  return new Map(
    tables.map((table) => {
      const config = getTableConfig(table);
      const columns = Object.values(getTableColumns(table));
      const objects = [
        ...(columns.some((column) => column.primary) ? of('primary key', `${config.name}_pkey`) : []),
        ...config.primaryKeys.flatMap((key) => of('primary key', key.getName())),
        ...columns.filter((column) => column.isUnique).flatMap((column) => of('unique', column.uniqueName)),
        ...config.uniqueConstraints.flatMap((unique) => of('unique', unique.getName())),
        ...config.foreignKeys.flatMap((key) => of('foreign key', key.getName())),
        ...config.checks.flatMap((check) => of('check', check.name)),
        ...config.indexes.flatMap((index) => of(index.config.unique ? 'unique index' : 'index', index.config.name)),
      ];
      return [config.name, { columns: columns.map((column) => column.name), objects }];
    }),
  );
}

export async function migrated(db: Queryable): Promise<boolean> {
  if (!(await hasLedger(db))) return false;
  const [ledger] = await db.select({ n: count() }).from(migrationLedger(db));
  return (ledger?.n ?? 0) >= KNOWN_MIGRATIONS.length;
}

async function hasLedger(db: Queryable): Promise<boolean> {
  const [found] = await db.execute<{ present: boolean }>(sql`SELECT to_regclass('drizzle.__drizzle_migrations') IS NOT NULL AS present`);
  return found?.present === true;
}
