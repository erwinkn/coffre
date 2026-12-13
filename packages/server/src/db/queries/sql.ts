import type { Queryable } from '@coffre/db';
import { rowsOf } from '@coffre/db/dialect';
import { sql, type SQL } from 'drizzle-orm';

export type Definition = { name: string; permissions: string[]; protected: string[] };

export type RawGrant = {
  project_id: string;
  environment_id: string | null;
  project: string | null;
  environment: string | null;
  role: string;
  name: string | null;
  permissions: string[] | null;
  protected: string[] | null;
};

export type ServiceGrantRow = {
  projectId: string;
  environmentId: string | null;
  project: string | null;
  environment: string | null;
  role: string;
  definition: Definition | null;
};

export type ServiceAuthorityRow = {
  status: string;
  admittedBy: string;
  setting: string | null;
  grants: ServiceGrantRow[];
};

export type RawTokenRow = {
  id: string;
  kind: string;
  principal?: string;
  label: string | null;
  hint: string | null;
  scope: string | null;
  created_at: string;
  created_by: string;
  expires_at: string;
  last_used_at: string | null;
  last_used_ip: string | null;
};

export type TokenRow = {
  id: string;
  kind: string;
  label: string | null;
  hint: string | null;
  scope: string | null;
  createdAt: string;
  createdBy: string;
  expiresAt: string;
  lastUsedAt: string | null;
  lastUsedIp: string | null;
};

export const UUID_RE = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
export const SCOPE_ID = `"(?:projectId|environmentId)":"(${UUID_RE})"`;

export const iso = (value: Date | string): string => new Date(value).toISOString();
export const isoOrNull = (value: Date | string | null): string | null => (value === null ? null : new Date(value).toISOString());
export const atTime = (at: Date): SQL => sql`${at.toISOString()}::timestamptz`;
export const liveSlug = (column: SQL): SQL => sql`strpos(${column}, '~') = 0`;
export const uuidIn = (ids: readonly string[]): SQL => sql`ANY(${sql.param([...ids])}::uuid[])`;
export const withinProjects = (column: SQL, within: readonly string[] | null): SQL => (within === null ? sql`true` : sql`${column} = ${uuidIn(within)}`);
export const SERVICE_ACCOUNT_SETTING = sql`(SELECT service_accounts FROM policy WHERE only_row)`;

export const definitionOfRaw = (name: string | null, permissions: string[] | null, guarded: string[] | null): Definition | null =>
  (name === null ? null : { name, permissions: permissions ?? [], protected: guarded ?? [] });

export const GRANT_JSON = sql`json_build_object(
  'project_id', coalesce(g.project_id, e.project_id), 'environment_id', g.environment_id,
  'project', pr.slug, 'environment', e.slug, 'role', g.role,
  'name', r.name, 'permissions', r.permissions, 'protected', r.protected)`;

export const GRANT_PLACES = sql`LEFT JOIN environments e ON e.id = g.environment_id
  LEFT JOIN projects pr ON pr.id = coalesce(g.project_id, e.project_id)
  LEFT JOIN roles r ON r.id = g.role AND NOT r.instance`;

export const liveFor = (now: Date): SQL => sql`g.principal = m.id AND g.generation = m.generation AND (g.expires_at IS NULL OR g.expires_at > ${now})`;
export const liveGrants = (now: Date): SQL => sql`(SELECT coalesce(json_agg(${GRANT_JSON}), '[]') FROM grants g ${GRANT_PLACES} WHERE ${liveFor(now)})`;

export const liveCredential = (alias: SQL, now: Date | SQL): SQL =>
  sql`${alias}.principal = m.id AND ${alias}.generation = m.generation AND ${alias}.revoked_at IS NULL AND ${alias}.expires_at > ${now instanceof Date ? atTime(now) : now}`;

export const grantRow = (grant: RawGrant): ServiceGrantRow => ({
  projectId: grant.project_id,
  environmentId: grant.environment_id,
  project: grant.project,
  environment: grant.environment,
  role: grant.role,
  definition: definitionOfRaw(grant.name, grant.permissions, grant.protected),
});

export const TOKEN_JSON = sql`json_build_object(
  'id', c.id, 'kind', c.kind, 'principal', c.principal, 'label', c.label, 'hint', c.token_hint, 'scope', c.scope,
  'created_at', c.created_at, 'created_by', c.created_by, 'expires_at', c.expires_at,
  'last_used_at', c.last_used_at, 'last_used_ip', c.last_used_ip)`;

export const tokenRowOf = (token: RawTokenRow): TokenRow => ({
  id: token.id,
  kind: token.kind,
  label: token.label,
  hint: token.hint,
  scope: token.scope,
  createdAt: iso(token.created_at),
  createdBy: token.created_by,
  expiresAt: iso(token.expires_at),
  lastUsedAt: isoOrNull(token.last_used_at),
  lastUsedIp: token.last_used_ip,
});

export const livePlaceSlugs = (ids: SQL): SQL => sql`
  SELECT p.id, p.slug FROM projects p WHERE p.id IN (${ids}) AND ${liveSlug(sql`p.slug`)}
  UNION ALL SELECT e.id, e.slug FROM environments e WHERE e.id IN (${ids}) AND ${liveSlug(sql`e.slug`)}`;

export async function liveServiceGrants(db: Queryable, member: string, now: Date): Promise<ServiceAuthorityRow | null> {
  const [row] = await rowsOf<{ status: string; status_changed_by: string; setting: string | null; grants: RawGrant[] }>(db, sql`
    SELECT m.status, m.status_changed_by, ${SERVICE_ACCOUNT_SETTING} AS setting, ${liveGrants(now)} AS grants
    FROM principals m WHERE m.id = ${member}
  `);
  if (row === undefined) return null;
  return { status: row.status, admittedBy: row.status_changed_by, setting: row.setting, grants: row.grants.map(grantRow) };
}
