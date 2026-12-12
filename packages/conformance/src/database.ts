import type { JsonValue } from '@coffre/client';
import { postgresSession } from '@coffre/db/connect';

export type Sql = {
  readonly schema: string;
  query<Row = Record<string, JsonValue | Uint8Array | Date>>(statement: string, params?: unknown[]): Promise<Row[]>;
  exec(statements: string): Promise<void>;
  close(): Promise<void>;
};

export async function postgres(url: string, schema = 'public'): Promise<Sql> {
  const client = postgresSession(url);
  await client.unsafe('SELECT 1');
  return {
    schema,
    query: async <Row>(statement: string, params: unknown[] = []) => [...await client.unsafe(statement, params as never[])] as Row[],
    exec: async (statements) => void (await client.unsafe(statements)),
    close: () => client.end(),
  };
}

export async function using<T>(open: Sql | Promise<Sql>, use: (sql: Sql) => Promise<T>): Promise<T> {
  const sql = await open;
  try {
    return await use(sql);
  } finally {
    await sql.close();
  }
}
