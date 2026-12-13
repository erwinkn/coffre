import type { Queryable } from '@coffre/db';
import { rowsOf } from '@coffre/db/dialect';
import { sql } from 'drizzle-orm';

export type RoutedSession = { id: string; principal: string; jkt: string; expiresAt: Date };

export async function routedSession(db: Queryable, tokenHash: Buffer): Promise<RoutedSession | null> {
  const [row] = await rowsOf<Omit<RoutedSession, 'expiresAt'> & { expiresAt: Date | string }>(db, sql`
    SELECT id, principal, jkt, expires_at AS "expiresAt" FROM credentials
    WHERE token_hash = ${tokenHash} AND kind = 'workload' AND jkt IS NOT NULL
  `, { prepare: true });
  return row === undefined ? null : { ...row, expiresAt: new Date(row.expiresAt) };
}

export type RoutedPlace = { path: string; personal: boolean } | null;

export type RoutedCredential = { id: string; kind: 'handle' | 'workload'; principal: string; jkt: string | null; expiresAt: Date; places: RoutedPlace[] | null };

export async function routedCredential(db: Queryable, tokenHash: Buffer): Promise<RoutedCredential | null> {
  const [row] = await rowsOf<Omit<RoutedCredential, 'expiresAt'> & { expiresAt: Date | string }>(db, sql`
    SELECT c.id, c.kind, c.principal, c.jkt, c.expires_at AS "expiresAt",
      CASE WHEN c.places IS JSON ARRAY THEN (
        SELECT coalesce(json_agg(
          CASE WHEN p.id IS NULL THEN NULL ELSE json_build_object('path', p.slug || '/' || e.slug, 'personal', coalesce(x.place -> 'personal' = 'true'::jsonb, false)) END
          ORDER BY x.n), '[]'::json)
        FROM jsonb_array_elements(c.places::jsonb) WITH ORDINALITY AS x(place, n)
        LEFT JOIN environments e ON e.id = CASE WHEN jsonb_typeof(x.place) = 'object' AND x.place ->> 'environmentId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN (x.place ->> 'environmentId')::uuid END
          AND e.slug NOT LIKE '%~%'
        LEFT JOIN projects p ON p.id = e.project_id AND p.slug NOT LIKE '%~%'
      ) END AS places
    FROM credentials c
    WHERE c.token_hash = ${tokenHash} AND c.kind IN ('handle', 'workload')
  `, { prepare: true });
  return row === undefined ? null : { ...row, expiresAt: new Date(row.expiresAt) };
}

export async function routedBinding(db: Queryable, principal: string): Promise<string | null | undefined> {
  const found = await rowsOf<{ path: string | null }>(db, sql`
    SELECT DISTINCT CASE WHEN p.id IS NULL THEN NULL ELSE p.slug || '/' || e.slug END AS path
    FROM bindings b
    JOIN principals member ON member.id = b.principal AND member.generation = b.generation AND member.status = 'active'
    LEFT JOIN LATERAL jsonb_array_elements(CASE WHEN b.scope IS JSON ARRAY THEN b.scope::jsonb ELSE '[]'::jsonb END) AS g(grant_) ON true
    LEFT JOIN environments e ON e.id = CASE WHEN jsonb_typeof(g.grant_) = 'object' AND g.grant_ ->> 'environmentId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN (g.grant_ ->> 'environmentId')::uuid END
      AND e.slug NOT LIKE '%~%'
    LEFT JOIN projects p ON p.id = e.project_id AND p.slug NOT LIKE '%~%'
    WHERE b.principal = ${principal} AND b.profile = 'cloudflare' AND b.revoked_at IS NULL
  `, { prepare: true });
  return found.length === 0 ? undefined : found.length === 1 ? found[0]!.path : null;
}
