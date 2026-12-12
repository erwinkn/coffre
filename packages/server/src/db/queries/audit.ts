import type { Queryable } from '@coffre/db';
import { rowsOf } from '@coffre/db/dialect';
import { sql, type SQL } from 'drizzle-orm';

export type LogRow = { seq: number; kept: boolean; leaf: number; body: string };

export type LogEnvironment = { id: string; projectId: string; slug: string; protected: boolean; owner: string | null; parent: { id: string; slug: string; protected: boolean } | null };

export type LogPlaces = { projects: Map<string, string>; environments: Map<string, LogEnvironment> };

export async function logPlaces(db: Queryable, at: { slug: string; key?: string; within?: readonly string[] | null } | { within: readonly string[] | null }): Promise<LogPlaces & { secrets: { id: string; environmentId: string }[] }> {
  const within = at.within === undefined ? null : at.within === null ? sql`true` : sql`p.id = ANY(${sql.param([...at.within])}::uuid[])`;
  const named = 'slug' in at ? sql`p.slug = ${at.slug}` : null;
  const where = named === null ? within! : within === null ? named : sql`(${named} OR ${within})`;
  const keyed = 'slug' in at && at.key !== undefined
    ? sql`UNION ALL SELECT s.project_id::text, NULL, s.environment_id::text, NULL, NULL, NULL, NULL, NULL, NULL, s.id::text FROM secrets s WHERE s.project_id IN (SELECT id FROM projects WHERE slug = ${at.slug}) AND s.key = ${at.key}`
    : sql``;
  const rows = await rowsOf<{ project_id: string; project: string | null; id: string | null; slug: string | null; protected: boolean | null; owner: string | null; parent_id: string | null; parent_slug: string | null; parent_protected: boolean | null; secret: string | null }>(
    db,
    sql`
      SELECT p.id::text AS project_id, p.slug AS project, e.id::text AS id, e.slug, e.protected, e.owner,
        parent.id::text AS parent_id, parent.slug AS parent_slug, parent.protected AS parent_protected, NULL AS secret
      FROM projects p
      LEFT JOIN environments e ON e.project_id = p.id
      LEFT JOIN environments parent ON parent.id = e.parent_id
      WHERE ${where}
      ${keyed}`,
  );
  const found: LogPlaces & { secrets: { id: string; environmentId: string }[] } = { projects: new Map(), environments: new Map(), secrets: [] };
  for (const row of rows) {
    if (row.secret !== null) {
      found.secrets.push({ id: row.secret, environmentId: row.id! });
      continue;
    }
    found.projects.set(row.project_id, row.project!);
    if (row.id === null) continue;
    const parent = row.parent_id === null ? null : { id: row.parent_id, slug: row.parent_slug!, protected: row.parent_protected! };
    found.environments.set(row.id, { id: row.id, projectId: row.project_id, slug: row.slug!, protected: row.protected!, owner: row.owner, parent });
  }
  return found;
}

export const MOST_OBJECTS = 1000;

const COPIES = 2;

export type Stretch = { rows: LogRow[]; more: boolean; firsts: Map<string, LogRow> };

export async function logStretch(db: Queryable, at: { objects: readonly string[] | null; below: number | null; rows: number }): Promise<Stretch> {
  const { objects, rows } = at;
  if (objects !== null && objects.length === 0) return { rows: [], more: false, firsts: new Map() };
  const read = await rowsOf<LogRow & { merged: number; first: string | null }>(
    db,
    sql`
      WITH stretch AS MATERIALIZED (${stretchOf(at)}),
      credentials AS (
        SELECT DISTINCT b ->> 'credential' AS id
        FROM (SELECT CASE WHEN s.body IS JSON OBJECT THEN s.body::jsonb END AS b FROM stretch s) parsed
        WHERE b ->> 'actor' LIKE 'token:%' AND b ->> 'action' IS DISTINCT FROM 'token.exchange' AND jsonb_typeof(b -> 'credential') = 'string')
      SELECT s.seq, s.kept, s.leaf, s.body, s.merged, NULL::text AS first FROM stretch s
      UNION ALL SELECT l.seq::float8, l.kept, l.leaf::float8, l.body, 0, c.id
        FROM credentials c JOIN log l ON l.seq = (SELECT min(x.seq) FROM log_index x WHERE x.object = 'credential:' || c.id)
      ORDER BY first NULLS FIRST, seq DESC`,
  );
  const stretch = read.filter((row) => row.first === null);
  const more = stretch.length === rows || (objects !== null && stretch[0]?.merged === rows * COPIES);
  const firsts = new Map(read.flatMap(({ merged: _, first, ...row }) => (first === null ? [] : [[first, row] as const])));
  return { rows: stretch.map(({ merged: _, first: __, ...row }) => row), more, firsts };
}

export function stretchOf(at: { objects: readonly string[] | null; below: number | null; rows: number }): SQL {
  const { objects, below, rows } = at;
  if (objects === null) {
    const where = below === null ? sql`` : sql`WHERE l.seq <= ${below}`;
    return sql`SELECT l.seq::float8 AS seq, l.kept, l.leaf::float8 AS leaf, l.body, 0 AS merged FROM log l ${where} ORDER BY l.seq DESC LIMIT ${rows}`;
  }
  const where = below === null ? sql`` : sql`AND seq <= ${below}`;
  const each: SQL[] = objects.map((object) => sql`(SELECT seq FROM log_index WHERE object = ${object} ${where} ORDER BY seq DESC LIMIT ${rows})`);
  return sql`
    WITH merged AS MATERIALIZED (SELECT seq FROM (${sql.join(each, sql` UNION ALL `)}) each ORDER BY seq DESC LIMIT ${rows * COPIES})
    SELECT l.seq::float8 AS seq, l.kept, l.leaf::float8 AS leaf, l.body, (SELECT count(*) FROM merged)::int AS merged
    FROM (SELECT DISTINCT seq FROM merged ORDER BY seq DESC LIMIT ${rows}) found
    JOIN log l ON l.seq = found.seq
    ORDER BY l.seq DESC`;
}

export type TileAt = { kept: boolean; level: number; index: number };

export async function logProofs(
  db: Queryable,
  tiles: readonly TileAt[],
  ids: { projects: readonly string[]; environments: readonly string[]; secrets: readonly string[]; credentials: readonly string[] },
): Promise<{ tiles: { kept: Map<string, Buffer>; aging: Map<string, Buffer> }; projects: Map<string, string>; environments: Map<string, { slug: string; projectId: string }>; secrets: Map<string, string>; credentials: Map<string, { kind: string; label: string | null }> }> {
  const tiled = tiles.length === 0 ? sql`false` : sql`(t.kept, t.level, t.number) IN (${sql.join(tiles.map(({ kept, level, index }) => sql`(${kept}, ${level}, ${index})`), sql`, `)})`;
  const list = (values: readonly string[]) => sql`ANY(${sql.param([...values])}::uuid[])`;
  const rows = await rowsOf<{ kind: 'tile' | 'project' | 'environment' | 'secret' | 'credential'; kept: boolean | null; level: number | null; number: number | null; hashes: Buffer | null; id: string | null; name: string | null; more: string | null }>(
    db,
    sql`
      SELECT 'tile' AS kind, t.kept, t.level::int AS level, t.number::float8 AS number, t.hashes, NULL AS id, NULL AS name, NULL AS more FROM log_tiles t WHERE ${tiled}
      UNION ALL SELECT 'project', NULL, NULL, NULL, NULL, p.id::text, p.slug, NULL FROM projects p WHERE p.id = ${list(ids.projects)}
      UNION ALL SELECT 'environment', NULL, NULL, NULL, NULL, e.id::text, e.slug, e.project_id::text FROM environments e WHERE e.id = ${list(ids.environments)}
      UNION ALL SELECT 'secret', NULL, NULL, NULL, NULL, s.id::text, s.key, NULL FROM secrets s WHERE s.id = ${list(ids.secrets)}
      UNION ALL SELECT 'credential', NULL, NULL, NULL, NULL, c.id::text, c.label, c.kind FROM credentials c WHERE c.id = ${list(ids.credentials)}`,
  );
  const found = { tiles: { kept: new Map<string, Buffer>(), aging: new Map<string, Buffer>() }, projects: new Map<string, string>(), environments: new Map<string, { slug: string; projectId: string }>(), secrets: new Map<string, string>(), credentials: new Map<string, { kind: string; label: string | null }>() };
  for (const row of rows) {
    if (row.kind === 'tile') found.tiles[row.kept! ? 'kept' : 'aging'].set(`${row.level}/${row.number}`, Buffer.from(row.hashes!));
    else if (row.kind === 'project') found.projects.set(row.id!, row.name!);
    else if (row.kind === 'environment') found.environments.set(row.id!, { slug: row.name!, projectId: row.more! });
    else if (row.kind === 'secret') found.secrets.set(row.id!, row.name!);
    else found.credentials.set(row.id!, { kind: row.more!, label: row.name });
  }
  return found;
}
