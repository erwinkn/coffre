import type { Queryable } from '@coffre/db';
import { rowsOf } from '@coffre/db/dialect';
import { sql } from 'drizzle-orm';

export type ProxyRow = { name: string; definition: string; digest: string; savedBy: string; savedAt: Date };

export async function storedProxyRoutes(db: Queryable): Promise<ProxyRow[]> {
  const [, rows] = await rowsOf<ProxyRow[]>(db, sql`SET LOCAL statement_timeout = '20s';
    SELECT name, definition, digest, saved_by AS "savedBy", saved_at AS "savedAt" FROM proxy_routes ORDER BY name LIMIT 129`);
  if (!rows) throw new Error('the proxy route query returned no result');
  if (rows.length > 128) throw new Error('the proxy route table exceeds its limit of 128');
  return rows;
}

export const proxyReader = Symbol.for('@coffre/server/proxy-reader');
