import type { Queryable } from '@coffre/db';
import { rowsOf } from '@coffre/db/dialect';
import { sql } from 'drizzle-orm';

export type ProxyRow = { name: string; definition: string; digest: string; savedBy: string; savedAt: Date };

export async function storedProxyRoutes(db: Queryable): Promise<ProxyRow[]> {
  // A parameter-free simple-query message runs both commands in one implicit transaction.
  // SET LOCAL expires at its end, including when a lock wait times out.
  const [, rows] = await rowsOf<ProxyRow[]>(db, sql`SET LOCAL statement_timeout = '20s';
    SELECT name, definition, digest, saved_by AS "savedBy", saved_at AS "savedAt" FROM proxy_routes ORDER BY name LIMIT 129`);
  if (!rows) throw new Error('the proxy route query returned no result');
  if (rows.length > 128) throw new Error('the proxy route table exceeds its limit of 128');
  return rows;
}

// Only the built-in proxy needs the runtime's route reader.
export const proxyReader = Symbol.for('@coffre/server/proxy-reader');
