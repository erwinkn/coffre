import type { Queryable } from '@coffre/db';
import { rowsOf } from '@coffre/db/dialect';
import { sql } from 'drizzle-orm';

export type BindingRow = {
  id: string;
  profile: string;
  issuer: string;
  jwksUri: string;
  jwks: string | null;
  claims: string;
  scope: string | null;
  policy: string | null;
  label: string | null;
  createdAt: string;
  createdBy: string;
  lastUsedAt: string | null;
};

export type ServiceGrantRow = {
  projectId: string;
  environmentId: string | null;
  project: string | null;
  environment: string | null;
  role: string;
  definition: { name: string; permissions: string[]; protected: string[] } | null;
};

export type ServiceBindings = {
  status: string;
  admittedBy: string;
  setting: string | null;
  grants: ServiceGrantRow[];
  bindings: BindingRow[];
  paths: Record<string, string>;
  keys: Record<string, string>;
};

type Raw = {
  status: string;
  status_changed_by: string;
  setting: string | null;
  grants: RawGrant[];
  bindings: { id: string; profile: string; issuer: string; jwks_uri: string; jwks: string | null; claims: string; scope: string | null; policy: string | null; label: string | null; created_at: string; created_by: string; last_used_at: string | null }[];
  paths: Record<string, string>;
  keys: Record<string, string>;
};

export type RawGrant = { project_id: string; environment_id: string | null; project: string | null; environment: string | null; role: string; name: string | null; permissions: string[] | null; protected: string[] | null };

export const GRANT_JSON = sql`json_build_object(
    'project_id', coalesce(g.project_id, e.project_id), 'environment_id', g.environment_id,
    'project', pr.slug, 'environment', e.slug, 'role', g.role,
    'name', r.name, 'permissions', r.permissions, 'protected', r.protected)`;

export const GRANT_PLACES = sql`LEFT JOIN environments e ON e.id = g.environment_id
  LEFT JOIN projects pr ON pr.id = coalesce(g.project_id, e.project_id)
  LEFT JOIN roles r ON r.id = g.role AND NOT r.instance`;

export const liveFor = (now: Date) => sql`g.principal = m.id AND g.generation = m.generation AND (g.expires_at IS NULL OR g.expires_at > ${now})`;

export const liveGrants = (now: Date) => sql`(SELECT coalesce(json_agg(${GRANT_JSON}), '[]') FROM grants g ${GRANT_PLACES} WHERE ${liveFor(now)})`;

export const grantRow = (grant: RawGrant): ServiceGrantRow => ({
  projectId: grant.project_id,
  environmentId: grant.environment_id,
  project: grant.project,
  environment: grant.environment,
  role: grant.role,
  definition: grant.name === null ? null : { name: grant.name, permissions: grant.permissions ?? [], protected: grant.protected ?? [] },
});

const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';

export async function serviceBindings(db: Queryable, member: string, now: Date): Promise<ServiceBindings | null> {
  const [row] = await rowsOf<Raw>(db, sql`
    WITH member AS (SELECT id, status, generation, status_changed_by FROM principals WHERE id = ${member}),
    live AS (
      SELECT b.* FROM bindings b JOIN member m ON b.principal = m.id AND b.generation = m.generation
      WHERE b.revoked_at IS NULL
    ),
    named AS (
      SELECT DISTINCT (found[1])::uuid AS id
      FROM live, regexp_matches(coalesce(live.scope, '') || ' ' || coalesce(live.policy, ''), ${UUID}, 'g') AS found
    )
    SELECT m.status, m.status_changed_by,
      (SELECT service_accounts FROM policy WHERE only_row) AS setting,
      ${liveGrants(now)} AS grants,
      (SELECT coalesce(json_agg(json_build_object(
          'id', b.id, 'profile', b.profile, 'issuer', b.issuer, 'jwks_uri', b.jwks_uri, 'jwks', b.jwks, 'claims', b.claims,
          'scope', b.scope, 'policy', b.policy, 'label', b.label, 'created_at', b.created_at, 'created_by', b.created_by,
          'last_used_at', b.last_used_at) ORDER BY b.created_at, b.id), '[]')
        FROM live b) AS bindings,
      (SELECT coalesce(json_object_agg(place.id, place.path), '{}') FROM (
        SELECT pr.id::text AS id, pr.slug AS path FROM projects pr WHERE pr.id IN (SELECT id FROM named) AND strpos(pr.slug, '~') = 0
        UNION ALL
        SELECT e.id::text, pr.slug || '/' || e.slug FROM environments e JOIN projects pr ON pr.id = e.project_id
          WHERE e.id IN (SELECT id FROM named) AND strpos(pr.slug, '~') = 0 AND strpos(e.slug, '~') = 0
      ) place) AS paths,
      (SELECT coalesce(json_object_agg(s.id, s.key), '{}') FROM secrets s WHERE s.id IN (SELECT id FROM named)) AS keys
    FROM member m
  `);
  if (row === undefined) return null;
  return {
    status: row.status,
    admittedBy: row.status_changed_by,
    setting: row.setting,
    grants: row.grants.map(grantRow),
    bindings: row.bindings.map((binding) => ({
      id: binding.id,
      profile: binding.profile,
      issuer: binding.issuer,
      jwksUri: binding.jwks_uri,
      jwks: binding.jwks,
      claims: binding.claims,
      scope: binding.scope,
      policy: binding.policy,
      label: binding.label,
      createdAt: new Date(binding.created_at).toISOString(),
      createdBy: binding.created_by,
      lastUsedAt: binding.last_used_at === null ? null : new Date(binding.last_used_at).toISOString(),
    })),
    paths: row.paths,
    keys: row.keys,
  };
}

export type IssuerBinding = { id: string; profile: string; jwksUri: string; jwks: string | null; claims: string; policy: string | null; bearer: boolean };

export async function issuerBindings(db: Queryable, member: string, issuer: string, most: number): Promise<IssuerBinding[]> {
  const rows = await rowsOf<{ id: string; profile: string; jwks_uri: string; jwks: string | null; claims: string; policy: string | null }>(db, sql`
    SELECT b.id, b.profile, b.jwks_uri, b.jwks, b.claims, b.policy
    FROM principals p
    JOIN bindings b ON b.principal = p.id AND b.issuer = ${issuer} AND b.generation = p.generation AND b.revoked_at IS NULL
    WHERE p.id = ${member} AND p.status = 'active'
    ORDER BY b.created_at, b.id
    LIMIT ${most}
  `);
  return rows.map((row) => ({ id: row.id, profile: row.profile, jwksUri: row.jwks_uri, jwks: row.jwks, claims: row.claims, policy: row.policy, bearer: row.policy === null }));
}

export async function mayMintFromSession(db: Queryable, id: string): Promise<boolean> {
  const eligible = await rowsOf(db, sql`SELECT 1 FROM credentials WHERE id = ${id} AND enrollment_id IS NULL AND ancestors IS NULL`);
  return eligible.length === 1;
}

export async function enrollmentList(db: Queryable, binding: string) {
  const rows = await rowsOf<{ id: string; hint: string; createdAt: string; createdBy: string; expiresAt: string; supersededAt: string | null; activeSessions: number }>(db, sql`
    SELECT e.id, e.code_hint AS hint, e.created_at AS "createdAt", e.created_by AS "createdBy",
      e.expires_at AS "expiresAt", e.superseded_at AS "supersededAt",
      (SELECT count(*)::int FROM credentials c WHERE c.enrollment_id = e.id AND c.kind = 'workload'
        AND c.ancestors IS NULL AND c.revoked_at IS NULL AND c.expires_at > statement_timestamp()) AS "activeSessions"
    FROM enrollment_codes e WHERE e.binding_id = ${binding}
    ORDER BY e.superseded_at DESC NULLS FIRST, e.created_at DESC, e.id LIMIT 64
  `);
  return rows.map(row => ({ ...row, createdAt: new Date(row.createdAt).toISOString(), expiresAt: new Date(row.expiresAt).toISOString(),
    supersededAt: row.supersededAt === null ? null : new Date(row.supersededAt).toISOString() }));
}
