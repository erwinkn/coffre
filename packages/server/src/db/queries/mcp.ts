import { decodeJson, isJsonObject } from '@coffre/client';
import { clientIdKept, parseScopes, type McpScope } from '@coffre/core/mcp';
import type { Queryable } from '@coffre/db';
import { rowsOf } from '@coffre/db/dialect';
import { sql } from 'drizzle-orm';

export type RegisteredClient = { name: string; redirectUris: string[] };

export type ConnectedApp = {
  id: string;
  name: string;
  host: string | null;
  registration: 'cimd' | 'dcr';
  scopes: McpScope[];
  createdAt: string;
  lastUsedAt: string | null;
  lastUsedIp: string | null;
  expiresAt: string;
};

export const REGISTERED = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

const redeemed = (principal: string, at: Date) => sql`c.principal = ${principal} AND c.revoked_at IS NULL AND c.expires_at > ${at} AND ${CONNECTION}`;

export const CONNECTION = sql`c.kind = 'mcp' AND c.ancestors IS NULL AND c.challenge IS NULL`;

export type AppRow = { id: string; label: string | null; client: string; createdAt: Date | string; lastUsedAt: Date | string | null; lastUsedIp: string | null; expiresAt: Date | string };

export const APP_JSON = sql`json_build_object('id', c.id, 'label', c.label, 'client', c.client, 'createdAt', c.created_at, 'lastUsedAt', c.last_used_at, 'lastUsedIp', c.last_used_ip, 'expiresAt', c.expires_at)`;

export function appOf(row: AppRow): ConnectedApp[] {
  const client = clientOf(row.client);
  if (client === undefined) return [];
  const iso = (value: Date | string) => new Date(value).toISOString();
  return [{
    id: row.id,
    name: row.label ?? 'Unnamed app',
    host: client.host,
    registration: client.registration,
    scopes: client.scopes,
    createdAt: iso(row.createdAt),
    lastUsedAt: row.lastUsedAt === null ? null : iso(row.lastUsedAt),
    lastUsedIp: row.lastUsedIp,
    expiresAt: iso(row.expiresAt),
  }];
}

export function clientOf(stored: string): { host: string | null; registration: 'cimd' | 'dcr'; scopes: McpScope[] } | undefined {
  const decoded = decodeJson(stored);
  if (!decoded.ok || !isJsonObject(decoded.value)) return undefined;
  const { host, registration, scopes } = decoded.value;
  if (!(host === null || typeof host === 'string') || (registration !== 'cimd' && registration !== 'dcr') || typeof scopes !== 'string') return undefined;
  return { host, registration, scopes: parseScopes(scopes).scopes };
}

function registeredOf(stored: { name: string; redirectUris: string } | null): RegisteredClient | null {
  if (stored === null) return null;
  try {
    const uris: unknown = JSON.parse(stored.redirectUris);
    return Array.isArray(uris) && uris.every((uri) => typeof uri === 'string') ? { name: stored.name, redirectUris: uris } : null;
  } catch {
    return null;
  }
}

export async function registeredClient(db: Queryable, id: string): Promise<RegisteredClient | null> {
  if (!REGISTERED.test(id)) return null;
  const [row] = await rowsOf<{ name: string; redirectUris: string }>(db, sql`SELECT name, redirect_uris AS "redirectUris" FROM oauth_clients WHERE id = ${id}::uuid AND revoked_at IS NULL`);
  return registeredOf(row ?? null);
}

export async function consentRead(db: Queryable, principal: string, clientId: string, at: Date): Promise<{ registered: RegisteredClient | null; connections: McpScope[][] }> {
  if (!clientIdKept(clientId)) return { registered: null, connections: [] };
  const id = REGISTERED.test(clientId) ? clientId : null;
  const [row] = await rowsOf<{ registered: { name: string; redirectUris: string } | null; connections: string[] }>(db, sql`
    SELECT
      (SELECT json_build_object('name', o.name, 'redirectUris', o.redirect_uris) FROM oauth_clients o WHERE o.id = ${id}::uuid AND o.revoked_at IS NULL) AS registered,
      ARRAY(SELECT c.client FROM credentials c WHERE ${redeemed(principal, at)} AND c.client::jsonb ->> 'id' = ${clientId}) AS connections`);
  return {
    registered: registeredOf(row?.registered ?? null),
    connections: (row?.connections ?? []).flatMap((stored) => {
      const client = clientOf(stored);
      return client === undefined ? [] : [client.scopes];
    }),
  };
}

export async function connectedApps(db: Queryable, principal: string, at: Date): Promise<ConnectedApp[]> {
  const rows = await rowsOf<AppRow>(db, sql`
    SELECT c.id, c.label, c.client, c.created_at AS "createdAt", c.last_used_at AS "lastUsedAt", c.last_used_ip AS "lastUsedIp", c.expires_at AS "expiresAt"
    FROM credentials c WHERE ${redeemed(principal, at)} ORDER BY c.created_at DESC, c.id`);
  return rows.flatMap(appOf);
}
