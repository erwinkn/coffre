import type { JsonObject } from '@coffre/client';
import type { Place } from '@coffre/core/access';
import type { Queryable } from '@coffre/db';
import { rowsOf } from '@coffre/db/dialect';
import { sql, type SQL } from 'drizzle-orm';

import { APP_JSON, appOf, CONNECTION, type AppRow, type ConnectedApp } from './mcp.ts';
import type { PlaceRow } from './places.ts';
import { ENVIRONMENT, environmentOf, PROJECT, projectOf, SECRET, secretOf, type EnvironmentRow, type ProjectRow, type SecretRow } from './secrets.ts';
import {
  atTime,
  definitionOfRaw,
  grantRow,
  iso,
  isoOrNull,
  liveCredential,
  liveGrants,
  liveSlug,
  SCOPE_ID,
  SERVICE_ACCOUNT_SETTING,
  TOKEN_JSON,
  tokenRowOf,
  uuidIn,
  withinProjects,
  type Definition,
  type RawGrant,
  type RawTokenRow,
  type ServiceGrantRow,
  type TokenRow,
} from './sql.ts';

export { projectNamed } from './places.ts';
export type { Definition };

export type MemberRow = {
  id: string;
  status: 'active' | 'removed';
  role: string;
  scope: string | null;
  roleHolds: boolean;
  roleDefinition: Definition | null;
  scopeSlugs: Record<string, string>;
  statusChangedAt: string;
  passkeyCount: number;
  statusChangedBy: string;
  grants: GrantRow[];
  queriedPlace: Place | null;
  toRotate: number | null;
  account: ServiceGrantRow[] | null;
  setting: string | null;
};

export type GrantRow = {
  project: { id: string; slug: string };
  environment: PlaceRow['environments'][number] | null;
  role: string;
  definition: Definition | null;
  expiresAt: string | null;
};

type Raw = {
  queried_place: Place | null;
  id: string;
  status: 'active' | 'removed';
  role: string;
  scope: string | null;
  role_holds: boolean | null;
  role_name: string | null;
  role_permissions: string[] | null;
  role_protected: string[] | null;
  scope_slugs: Record<string, string> | null;
  status_changed_at: Date | string;
  passkeys: number | null;
  status_changed_by: string;
  to_rotate: number | string | null;
  account: RawGrant[] | null;
  setting: string | null;
  grants: {
    project_id: string; project: string; role: string; expires_at: string | null; role_name: string | null; permissions: string[] | null; guarded: string[] | null;
    environment_id: string | null; environment: string | null; archived_at: string | null; protected: boolean | null; owner: string | null;
    parent_id: string | null; parent: string | null; parent_archived: boolean | null; parent_protected: boolean | null;
  }[] | null;
};

const standing = (row: Pick<Raw, 'id' | 'status' | 'role' | 'scope' | 'scope_slugs' | 'status_changed_at' | 'passkeys' | 'status_changed_by'>) => ({
  id: row.id,
  status: row.status,
  role: row.role,
  scope: row.scope,
  scopeSlugs: row.scope_slugs ?? {},
  statusChangedAt: iso(row.status_changed_at),
  passkeyCount: row.passkeys ?? 0,
  statusChangedBy: row.status_changed_by,
});

const liveGrantWhere = (now: SQL) => sql`
  m.status = 'active' AND g.principal = m.id AND g.generation = m.generation
  AND (g.expires_at IS NULL OR g.expires_at > ${now})
  AND (g.environment_id IS NULL OR (e.id IS NOT NULL AND ${liveSlug(sql`e.slug`)})) AND ${liveSlug(sql`gp.slug`)}`;

const scopedSlugs = (enabled: SQL) => sql`
  LEFT JOIN LATERAL (
    SELECT json_object_agg(sp.id, sp.slug) AS slugs FROM projects sp
    WHERE ${enabled} AND m.scope IS NOT NULL AND ${liveSlug(sql`sp.slug`)} AND strpos(m.scope, sp.id::text) > 0
  ) scoped ON true`;

export async function members(
  db: Queryable,
  query: { path?: { project: string; environment?: string }; member?: string; within: readonly string[] | null; project?: string; listed: 'all' | 'held'; roles?: boolean; removed: boolean; scopes: boolean; reaching?: { instance: boolean; role: string }; most?: number; accounts?: { actor: string }; now: Date },
): Promise<MemberRow[]> {
  const now = atTime(query.now);
  const reaching = query.reaching === undefined ? sql`true` : query.reaching.instance ? sql`m.role = ${query.reaching.role}`
    : sql`EXISTS (SELECT 1 FROM grants rg WHERE rg.principal = m.id AND rg.generation = m.generation AND rg.role = ${query.reaching.role} AND (rg.expires_at IS NULL OR rg.expires_at > ${now}))`;
  const most = query.most === undefined ? sql`` : sql` LIMIT ${query.most + 1}`;
  const onProject = query.project === undefined ? sql`true` : sql`gp.id = ${query.project}::uuid`;
  const member = query.member === undefined ? sql`true` : sql`m.id = ${query.member}`;
  const status = query.removed ? sql`true` : sql`m.status = 'active'`;
  const admitted = query.accounts === undefined ? sql`` : sql` OR (m.id LIKE 'token:%' AND m.status_changed_by = ${query.accounts.actor})`;
  const listed = query.listed === 'all' ? sql`true` : query.roles === true ? sql`(held.grants IS NOT NULL OR m.role <> 'member'${admitted})` : sql`(held.grants IS NOT NULL${admitted})`;
  const account = query.accounts === undefined ? sql`NULL` : sql`CASE WHEN m.id LIKE 'token:%' AND m.status = 'active' THEN ${liveGrants(query.now)} END`;
  const setting = query.accounts === undefined ? sql`NULL` : SERVICE_ACCOUNT_SETTING;
  const queried = query.path === undefined ? sql`NULL` : sql`(
    SELECT CASE WHEN e.id IS NULL THEN json_build_object('projectId', p.id)
      ELSE json_build_object('projectId', p.id, 'environmentId', e.id, 'environmentSlug', e.slug) END
    FROM projects p LEFT JOIN environments e ON e.project_id = p.id AND e.owner IS NULL AND e.slug = ${query.path.environment ?? null}
    WHERE p.slug = ${query.path.project})`;
  const rows = await rowsOf<Raw>(
    db,
    sql`
      SELECT m.id, m.status, m.role, m.scope, m.status_changed_at, m.status_changed_by, m.passkeys,
        cardinality(ir.permissions) > 0 AS role_holds, ir.name AS role_name, ir.permissions AS role_permissions, ir.protected AS role_protected, scoped.slugs AS scope_slugs, held.grants,
        ${query.removed ? sql`CASE WHEN m.status = 'removed' THEN coalesce(rotating.keys, 0) END` : sql`NULL`} AS to_rotate,
        ${account} AS account, ${setting} AS setting, ${queried} AS queried_place
      FROM principals m
      LEFT JOIN roles ir ON ir.instance AND ir.id = m.role
      LEFT JOIN LATERAL (
        SELECT json_agg(one.grant ORDER BY one.project, one.environment NULLS LAST) AS grants FROM (
          SELECT gp.slug AS project, e.slug AS environment, json_build_object(
            'project_id', gp.id, 'project', gp.slug, 'role', g.role, 'expires_at', g.expires_at, 'role_name', r.name, 'permissions', r.permissions, 'guarded', r.protected,
            'environment_id', e.id, 'environment', e.slug, 'archived_at', e.archived_at, 'protected', e.protected, 'owner', e.owner,
            'parent_id', parent.id, 'parent', parent.slug, 'parent_archived', parent.archived_at IS NOT NULL, 'parent_protected', parent.protected
          ) AS grant
          FROM grants g
          LEFT JOIN environments e ON e.id = g.environment_id
          LEFT JOIN environments parent ON parent.id = e.parent_id AND ${liveSlug(sql`parent.slug`)}
          JOIN projects gp ON gp.id = COALESCE(g.project_id, e.project_id)
          LEFT JOIN roles r ON NOT r.instance AND r.id = g.role
          WHERE ${liveGrantWhere(now)} AND ${withinProjects(sql`gp.id`, query.within)} AND ${onProject}${most}
        ) one
      ) held ON true
      ${scopedSlugs(query.scopes ? sql`true` : sql`false`)}
      ${query.removed ? sql`LEFT JOIN (
        SELECT seen.principal, count(*) FILTER (WHERE seen.rotate) AS keys FROM (${seenBy(sql`SELECT m.id FROM principals m WHERE m.status = 'removed' AND ${member}`)}) seen GROUP BY seen.principal
      ) rotating ON rotating.principal = m.id` : sql``}
      WHERE ${member} AND ${status} AND ${listed} AND ${reaching}
      ORDER BY m.id${most}`,
  );
  return rows.map((row) => ({
    ...standing(row),
    queriedPlace: row.queried_place,
    roleHolds: row.role_holds === true,
    roleDefinition: definitionOfRaw(row.role_name, row.role_permissions, row.role_protected),
    toRotate: row.to_rotate === null ? null : Number(row.to_rotate),
    account: row.account === null ? null : row.account.map(grantRow),
    setting: row.setting,
    grants: (row.grants ?? []).map((grant) => ({
      project: { id: grant.project_id, slug: grant.project },
      environment: grant.environment_id === null ? null : {
        id: grant.environment_id,
        slug: grant.environment!,
        archived: grant.archived_at !== null,
        archivedAt: isoOrNull(grant.archived_at),
        protected: grant.protected === true,
        owner: grant.owner,
        parent: grant.parent_id === null ? null : { id: grant.parent_id, slug: grant.parent!, archived: grant.parent_archived === true, protected: grant.parent_protected === true },
      },
      role: grant.role,
      definition: definitionOfRaw(grant.role_name, grant.permissions, grant.guarded),
      expiresAt: isoOrNull(grant.expires_at),
    })),
  }));
}

export async function projectSlugs(db: Queryable, ids: readonly string[]): Promise<Record<string, string>> {
  const rows = await rowsOf<{ id: string; slug: string }>(db, sql`SELECT id, slug FROM projects WHERE id = ${uuidIn(ids)} AND ${liveSlug(sql`slug`)}`);
  return Object.fromEntries(rows.map((row) => [row.id, row.slug]));
}

export function seenBy(who: SQL): SQL {
  return sql`
    SELECT t.principal, sp.slug AS project, se.slug AS environment, s.key, s.current_version AS version,
      coalesce(bool_or(t.wrote = c.first_written_at), false) AS wrote,
      coalesce(bool_or(t.seen_at >= c.first_written_at OR t.wrote = c.first_written_at), false) AS rotate,
      max(greatest(CASE WHEN t.seen_at >= c.first_written_at THEN t.seen_at END, CASE WHEN t.wrote = c.first_written_at THEN t.wrote END)) AS at
    FROM (
      SELECT principal, secret_id, seen_at, NULL::timestamptz AS wrote FROM exposures WHERE principal IN (${who})
      UNION ALL
      SELECT created_by, secret_id, NULL, first_written_at FROM secret_versions WHERE created_by IN (${who}) AND created_at = first_written_at
    ) t
    JOIN secrets s ON s.id = t.secret_id
    JOIN secret_versions c ON c.secret_id = s.id AND c.version = s.current_version
    JOIN environments se ON se.id = s.environment_id
    JOIN projects sp ON sp.id = s.project_id
    WHERE s.archived_at IS NULL AND se.archived_at IS NULL AND sp.archived_at IS NULL AND ${liveSlug(sql`se.slug`)} AND ${liveSlug(sql`sp.slug`)}
    GROUP BY t.principal, s.id, sp.slug, se.slug, c.first_written_at`;
}

export type SeenKey = { project: string; environment: string; key: string; version: number; wrote: boolean; rotate: boolean; at: string | null };

export type ReportRow = Omit<MemberRow, 'grants' | 'queriedPlace' | 'roleHolds' | 'roleDefinition' | 'toRotate' | 'account' | 'setting'> & {
  live: { grants: number; sessions: number; tokens: number; identities: number; apps: number };
  keys: SeenKey[];
  personal: { project: string; of: string; slug: string }[];
  issued: IssuedRow[];
  tokens: TokenRow[];
  apps: ConnectedApp[];
  slugs: Record<string, string>;
  made: MadeRow[];
  totals: { issued: number; tokens: number; made: number };
};

export const LISTED = 200;

export type MadeRow = { holder: SecretRow; source: SecretRow | undefined; projects: ProjectRow[]; environments: EnvironmentRow[] };
export type IssuedRow = { id: string; service: string; label: string | null; hint: string | null; scope: string | null; expiresAt: string; lastUsedAt: string | null };

const credentialPage = (order: SQL, body: SQL) => sql`
  SELECT json_agg(${TOKEN_JSON} ORDER BY ${order}) AS list, array_agg(c.scope) AS scopes, max(c.total) AS total
  FROM (${body} ORDER BY ${order} LIMIT ${LISTED}) c`;

export async function reportOf(db: Queryable, principal: string, now: Date): Promise<ReportRow | null> {
  const at = atTime(now);
  const [row] = await rowsOf<{
    id: string; status: 'active' | 'removed'; role: string; scope: string | null; scope_slugs: Record<string, string> | null;
    status_changed_at: Date | string; passkeys: number | null; status_changed_by: string;
    grants: number | string; sessions: number | string; tokens: number | string; apps: number | string; identities: number | string;
    keys: (SeenKey & { principal: string })[] | null;
    personal: { project: string; of: string; slug: string }[] | null;
    issued: RawTokenRow[] | null;
    own: RawTokenRow[] | null;
    connected: AppRow[] | null;
    slugs: Record<string, string> | null;
    made: JsonObject[] | null;
    issued_total: number | string | null; own_total: number | string | null; made_total: number | string | null;
  }>(
    db,
    sql`
      SELECT m.id, m.status, m.role, m.scope, m.status_changed_at, m.status_changed_by, m.passkeys, scoped.slugs AS scope_slugs,
        (SELECT count(*) FROM grants g LEFT JOIN environments e ON e.id = g.environment_id JOIN projects gp ON gp.id = COALESCE(g.project_id, e.project_id) WHERE ${liveGrantWhere(at)}) AS grants,
        held.sessions, held.tokens, held.apps,
        (SELECT count(*) FROM identities i WHERE i.principal = m.id AND i.generation = m.generation AND i.revoked_at IS NULL) AS identities,
        (SELECT json_agg(seen) FROM (${seenBy(sql`m.id`)}) seen) AS keys,
        (SELECT json_agg(json_build_object('project', pp.slug, 'of', parent.slug, 'slug', pe.slug) ORDER BY pp.slug, pe.slug)
          FROM environments pe JOIN projects pp ON pp.id = pe.project_id JOIN environments parent ON parent.id = pe.parent_id
          WHERE pe.owner = m.id AND ${liveSlug(sql`pe.slug`)} AND ${liveSlug(sql`pp.slug`)}) AS personal,
        issued.list AS issued, issued.total AS issued_total, mine.list AS own, mine.total AS own_total, named.slugs, made.list AS made, made.total AS made_total,
        (SELECT json_agg(${APP_JSON} ORDER BY c.created_at DESC, c.id) FROM credentials c WHERE m.id LIKE 'user:%' AND ${liveCredential(sql`c`, at)} AND ${CONNECTION}) AS connected
      FROM principals m
      LEFT JOIN LATERAL (
        SELECT count(*) FILTER (WHERE c.kind IN ('browser', 'cli')) AS sessions,
          count(*) FILTER (WHERE ${CONNECTION}) AS apps,
          count(*) FILTER (WHERE c.kind NOT IN ('browser', 'cli', 'mcp')) AS tokens
        FROM credentials c WHERE ${liveCredential(sql`c`, at)}
      ) held ON true
      ${scopedSlugs(sql`true`)}
      LEFT JOIN LATERAL (${credentialPage(
        sql`c.principal, c.created_at, c.id`,
        sql`SELECT c.*, count(*) OVER () AS total FROM principals sa JOIN credentials c ON c.principal = sa.id AND c.created_by = m.id AND c.generation = sa.generation
          WHERE sa.id LIKE 'token:%' AND sa.status = 'active' AND c.kind = 'service' AND c.revoked_at IS NULL AND c.expires_at > ${at}`,
      )}) issued ON true
      LEFT JOIN LATERAL (${credentialPage(
        sql`c.created_at DESC, c.id`,
        sql`SELECT c.*, count(*) OVER () AS total FROM credentials c WHERE m.id LIKE 'user:%' AND ${liveCredential(sql`c`, at)} AND c.kind IN ('personal', 'handle')`,
      )}) mine ON true
      LEFT JOIN LATERAL (
        SELECT json_agg(json_build_object(
            'holder', (SELECT ${SECRET} FROM secrets t WHERE t.id = r.id),
            'source', (SELECT ${SECRET} FROM secrets t WHERE t.id = r.source_id),
            'projects', (SELECT json_agg(${PROJECT}) FROM projects t WHERE t.id IN (r.project_id, (SELECT s.project_id FROM secrets s WHERE s.id = r.source_id))),
            'environments', (SELECT json_agg(${ENVIRONMENT}) FROM environments t WHERE t.id IN (r.environment_id, (SELECT s.environment_id FROM secrets s WHERE s.id = r.source_id)))
          ) ORDER BY r.source_set_at, r.id) AS list, max(r.total) AS total
        FROM (
          SELECT h.id, h.project_id, h.environment_id, h.source_id, h.source_set_at, count(*) OVER () AS total
          FROM (SELECT * FROM secrets h WHERE h.source_set_by = m.id AND h.source_id IS NOT NULL AND h.archived_at IS NULL OFFSET 0) h
          JOIN environments he ON he.id = h.environment_id
          JOIN projects hp ON hp.id = h.project_id
          WHERE he.archived_at IS NULL AND hp.archived_at IS NULL AND ${liveSlug(sql`he.slug`)} AND ${liveSlug(sql`hp.slug`)}
          ORDER BY h.source_set_at, h.id LIMIT ${LISTED}
        ) r
      ) made ON true
      LEFT JOIN LATERAL (
        SELECT json_object_agg(place.id, place.slug) AS slugs FROM (
          SELECT DISTINCT (regexp_matches(scope, ${SCOPE_ID}, 'g'))[1]::uuid AS id FROM unnest(issued.scopes || mine.scopes) scope WHERE scope IS NOT NULL
        ) ids
        JOIN LATERAL (
          SELECT p.id, p.slug FROM projects p WHERE p.id = ids.id AND ${liveSlug(sql`p.slug`)}
          UNION ALL SELECT e.id, e.slug FROM environments e WHERE e.id = ids.id AND ${liveSlug(sql`e.slug`)}
        ) place ON true
      ) named ON true
      WHERE m.id = ${principal}`,
  );
  if (row === undefined) return null;
  return {
    ...standing(row),
    live: { grants: Number(row.grants), sessions: Number(row.sessions), tokens: Number(row.tokens), identities: Number(row.identities), apps: Number(row.apps) },
    keys: (row.keys ?? []).map(({ principal: _, ...key }) => ({ ...key, at: isoOrNull(key.at) })),
    personal: row.personal ?? [],
    issued: (row.issued ?? []).map((token) => ({
      id: token.id,
      service: token.principal!,
      label: token.label,
      hint: token.hint,
      scope: token.scope,
      expiresAt: iso(token.expires_at),
      lastUsedAt: isoOrNull(token.last_used_at),
    })),
    tokens: (row.own ?? []).map(tokenRowOf),
    apps: (row.connected ?? []).flatMap(appOf),
    slugs: row.slugs ?? {},
    made: (row.made ?? []).map((item) => ({
      holder: secretOf(item.holder as JsonObject),
      source: item.source === null ? undefined : secretOf(item.source as JsonObject),
      projects: ((item.projects ?? []) as JsonObject[]).map(projectOf),
      environments: ((item.environments ?? []) as JsonObject[]).map(environmentOf),
    })),
    totals: { issued: Number(row.issued_total ?? 0), tokens: Number(row.own_total ?? 0), made: Number(row.made_total ?? 0) },
  };
}
