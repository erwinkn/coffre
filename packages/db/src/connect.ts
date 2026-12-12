import { createDatabase, type Database } from './database.ts';
import { postgresClient } from './postgres.ts';

export { postgresClient, postgresOptions, postgresSession, quoteIdentifier, quoteLiteral, SessionLost, type ClientOptions, type PostgresClient } from './postgres.ts';

export async function openDatabase(url: string): Promise<OpenDatabase> {
  checkDatabaseUrl(url);
  const client = postgresClient(url, { max: 10, idle_timeout: 10 });
  return { db: createDatabase(client), close: () => client.end() };
}

export type OpenDatabase = { db: Database; close: () => Promise<void> };

export function checkDatabaseUrl(url: string): void {
  const scheme = url.slice(0, url.indexOf(':'));
  if (scheme === 'postgres' || scheme === 'postgresql') return;
  if (scheme === 'mysql') throw new Error('coffre supports Postgres; MySQL support was removed');
  throw new Error(`unsupported database URL scheme: ${scheme}:`);
}
