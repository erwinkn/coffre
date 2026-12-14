import type { JsonObject } from '@coffre/client';
import type { Queryable } from '@coffre/db';
import { rowsOf } from '@coffre/db/dialect';
import { sql } from 'drizzle-orm';
import { z } from 'zod';

import { iso, isoOrNull, liveSlug } from './sql.ts';

export type Nature = 'plain' | 'secret' | 'sensitive';
export type ProjectRow = { id: string; slug: string; archived: boolean; deleted: boolean };
export type EnvironmentRow = { id: string; projectId: string; slug: string; parentId: string | null; owner: string | null; archived: boolean; deleted: boolean; protected: boolean };
export type SecretRow = {
  id: string;
  projectId: string;
  environmentId: string;
  key: string;
  archived: boolean;
  folder: string | null;
  sourceId: string | null;
  sourceSetBy: string | null;
  sourceSetAt: string | null;
  currentVersion: number | null;
  nature: Nature | null;
  recipe: string | null;
  pairId: string | null;
  pairHalf: 'private' | 'public' | null;
  current: { id: string; createdAt: string; createdBy: string; plaintext: string | null } | null;
};

export type ChainRead = {
  project: ProjectRow | null;
  base: EnvironmentRow | null;
  mine: EnvironmentRow | null;
  projects: Map<string, ProjectRow>;
  environments: Map<string, EnvironmentRow>;
  secrets: Map<string, SecretRow>;
  dismissed: { environmentId: string; key: string }[];
};

type Wire = JsonObject;

const projectWire = z.object({
  id: z.string(),
  slug: z.string(),
  archived: z.boolean(),
});

const environmentWire = projectWire.extend({
  projectId: z.string(),
  parentId: z.string().nullable(),
  owner: z.string().nullable(),
  protected: z.boolean(),
});

const currentWire = z.object({
  id: z.string(),
  createdAt: z.string(),
  createdBy: z.string(),
  plaintext: z.string().nullable().optional(),
});

const secretWire = z.object({
  id: z.string(),
  projectId: z.string(),
  environmentId: z.string(),
  key: z.string(),
  archived: z.boolean(),
  folder: z.string().nullable(),
  sourceId: z.string().nullable(),
  sourceSetBy: z.string().nullable(),
  sourceSetAt: z.string().nullable().optional(),
  currentVersion: z.number().nullable(),
  nature: z.enum(['plain', 'secret', 'sensitive']).nullable(),
  recipe: z.string().nullable(),
  pairId: z.string().nullable(),
  pairHalf: z.enum(['private', 'public']).nullable(),
  current: currentWire.nullable(),
});

const dismissedWire = z.object({
  environmentId: z.string(),
  key: z.string(),
});

const versionWire = z.object({
  version: z.number(),
  createdAt: z.string(),
  createdBy: z.string(),
  kek: z.string(),
  plain: z.boolean(),
  sensitive: z.boolean(),
});

const holderWire = z.object({ id: z.string() });

const keyNameWire = z.object({
  environmentId: z.string(),
  key: z.string(),
  folder: z.string().nullable(),
  archived: z.boolean(),
});

const dismissedMetaWire = z.object({
  environmentId: z.string(),
  key: z.string(),
  dismissedBy: z.string(),
  dismissedAt: z.string(),
});

export const PROJECT = sql`jsonb_build_object('id', t.id, 'slug', t.slug, 'archived', t.archived_at IS NOT NULL)`;
export const ENVIRONMENT = sql`jsonb_build_object('id', t.id, 'projectId', t.project_id, 'slug', t.slug, 'parentId', t.parent_id, 'owner', t.owner, 'archived', t.archived_at IS NOT NULL, 'protected', t.protected)`;
export const SECRET = sql`jsonb_build_object('id', t.id, 'projectId', t.project_id, 'environmentId', t.environment_id, 'key', t.key, 'archived', t.archived_at IS NOT NULL, 'folder', t.folder,
  'sourceId', t.source_id, 'sourceSetBy', t.source_set_by, 'sourceSetAt', t.source_set_at, 'currentVersion', t.current_version, 'nature', t.nature, 'recipe', t.recipe, 'pairId', t.pair_id, 'pairHalf', t.pair_half,
  'current', (SELECT jsonb_build_object('id', v.id, 'createdAt', v.created_at, 'createdBy', v.created_by, 'plaintext', CASE WHEN t.nature = 'plain' THEN v.plaintext END)
    FROM secret_versions v WHERE v.secret_id = t.id AND v.version = t.current_version))`;

export const projectOf = (row: Wire): ProjectRow => {
  const parsed = projectWire.parse(row);
  return { id: parsed.id, slug: parsed.slug, archived: parsed.archived, deleted: parsed.slug.includes('~') };
};

export const environmentOf = (row: Wire): EnvironmentRow => {
  const parsed = environmentWire.parse(row);
  return {
    id: parsed.id,
    slug: parsed.slug,
    archived: parsed.archived,
    deleted: parsed.slug.includes('~'),
    projectId: parsed.projectId,
    parentId: parsed.parentId,
    owner: parsed.owner,
    protected: parsed.protected,
  };
};

export const secretOf = (row: Wire): SecretRow => {
  const parsed = secretWire.parse(row);
  return {
    id: parsed.id,
    projectId: parsed.projectId,
    environmentId: parsed.environmentId,
    key: parsed.key,
    archived: parsed.archived,
    folder: parsed.folder,
    sourceId: parsed.sourceId,
    sourceSetBy: parsed.sourceSetBy,
    sourceSetAt: isoOrNull(parsed.sourceSetAt ?? null),
    currentVersion: parsed.currentVersion,
    nature: parsed.nature,
    recipe: parsed.recipe,
    pairId: parsed.pairId,
    pairHalf: parsed.pairHalf,
    current: parsed.current === null
      ? null
      : {
          id: parsed.current.id,
          createdAt: iso(parsed.current.createdAt),
          createdBy: parsed.current.createdBy,
          plaintext: parsed.current.plaintext ?? null,
        },
  };
};

const placeTargetCtes = (project: string, environment: string, owner: string | null) => sql`
  p AS (SELECT * FROM projects WHERE slug = ${project}),
  base AS (SELECT e.* FROM environments e, p WHERE e.project_id = p.id AND e.slug = ${environment}),
  mine AS (SELECT e.* FROM environments e, base WHERE ${owner}::text IS NOT NULL AND e.parent_id = base.id AND e.owner = ${owner}::text AND ${liveSlug(sql`e.slug`)} AND e.archived_at IS NULL)`;

export async function chainOf(db: Queryable, project: string, environment: string, owner: string | null): Promise<ChainRead> {
  const rows = await rowsOf<{ part: 'project' | 'base' | 'mine' | 'environment' | 'secret' | 'dismissed'; row: Wire }>(
    db,
    sql`
      WITH RECURSIVE
        ${placeTargetCtes(project, environment, owner)},
        -- UNION, not UNION ALL: a loop written around the vault ends where it closes.
        chain AS (SELECT id, parent_id FROM base UNION SELECT id, parent_id FROM mine UNION SELECT e.id, e.parent_id FROM environments e JOIN chain ON e.id = chain.parent_id),
        keyed AS (SELECT s.* FROM secrets s WHERE s.project_id = (SELECT id FROM p) AND s.environment_id IN (SELECT id FROM chain)),
        held AS (SELECT * FROM keyed UNION SELECT s.* FROM secrets s WHERE s.id IN (SELECT source_id FROM keyed))
      SELECT 'base' AS part, ${ENVIRONMENT} AS row FROM base t
      UNION ALL SELECT 'mine', ${ENVIRONMENT} FROM mine t
      UNION ALL SELECT 'project', ${PROJECT} FROM projects t WHERE t.id IN (SELECT id FROM p UNION SELECT project_id FROM held)
      UNION ALL SELECT 'environment', ${ENVIRONMENT} FROM environments t WHERE t.id IN (SELECT id FROM chain UNION SELECT environment_id FROM held)
      UNION ALL SELECT 'secret', ${SECRET} FROM held t
      UNION ALL SELECT 'dismissed', jsonb_build_object('environmentId', t.environment_id, 'key', t.key) FROM dismissed_keys t WHERE t.environment_id IN (SELECT id FROM chain) AND t.restored_at IS NULL`,
  );
  const read: ChainRead = { project: null, base: null, mine: null, projects: new Map(), environments: new Map(), secrets: new Map(), dismissed: [] };
  for (const { part, row } of rows) {
    if (part === 'base') read.base = environmentOf(row);
    else if (part === 'mine') read.mine = environmentOf(row);
    else if (part === 'project') {
      const parsed = projectOf(row);
      read.projects.set(parsed.id, parsed);
    } else if (part === 'environment') {
      const parsed = environmentOf(row);
      read.environments.set(parsed.id, parsed);
    } else if (part === 'secret') {
      const parsed = secretOf(row);
      read.secrets.set(parsed.id, parsed);
    } else read.dismissed.push(dismissedWire.parse(row));
  }
  read.project = [...read.projects.values()].find((row) => row.slug === project) ?? null;
  return read;
}

export type VersionRow = { version: number; createdAt: string; createdBy: string; kek: string; plain: boolean; sensitive: boolean };

export async function historyOf(
  db: Queryable,
  at: { project: string; environment: string; owner: string | null; key: string },
  before: number | null,
  limit: number,
): Promise<{ project: ProjectRow | null; base: EnvironmentRow | null; parent: EnvironmentRow | null; mine: EnvironmentRow | null; secret: SecretRow | null; versions: VersionRow[] }> {
  const rows = await rowsOf<{ part: 'project' | 'base' | 'parent' | 'mine' | 'secret' | 'version'; row: Wire }>(
    db,
    sql`
      WITH
        ${placeTargetCtes(at.project, at.environment, at.owner)},
        parent AS (SELECT e.* FROM environments e, base WHERE e.id = base.parent_id),
        k AS (SELECT s.* FROM secrets s, p WHERE s.project_id = p.id AND s.key = ${at.key} AND s.environment_id = coalesce((SELECT id FROM mine), (SELECT id FROM base)))
      SELECT 'project' AS part, ${PROJECT} AS row FROM p t
      UNION ALL SELECT 'base', ${ENVIRONMENT} FROM base t
      UNION ALL SELECT 'parent', ${ENVIRONMENT} FROM parent t
      UNION ALL SELECT 'mine', ${ENVIRONMENT} FROM mine t
      UNION ALL SELECT 'secret', ${SECRET} FROM k t
      UNION ALL (SELECT 'version', jsonb_build_object('version', v.version, 'createdAt', v.created_at, 'createdBy', v.created_by, 'kek', v.kek_provider || ':' || v.kek_id,
          'plain', v.plaintext IS NOT NULL, 'sensitive', v.sensitive)
        FROM secret_versions v JOIN k ON v.secret_id = k.id
        WHERE ${before}::int IS NULL OR v.version < ${before}::int
        ORDER BY v.version DESC LIMIT ${limit})`,
  );
  const found: Awaited<ReturnType<typeof historyOf>> = { project: null, base: null, parent: null, mine: null, secret: null, versions: [] };
  for (const { part, row } of rows) {
    if (part === 'project') found.project = projectOf(row);
    else if (part === 'base') found.base = environmentOf(row);
    else if (part === 'parent') found.parent = environmentOf(row);
    else if (part === 'mine') found.mine = environmentOf(row);
    else if (part === 'secret') found.secret = secretOf(row);
    else {
      const parsed = versionWire.parse(row);
      found.versions.push({ ...parsed, createdAt: iso(parsed.createdAt) });
    }
  }
  found.versions.sort((a, b) => b.version - a.version);
  return found;
}

export async function referencesOf(db: Queryable, project: string): Promise<{ project: ProjectRow | null; projects: Map<string, ProjectRow>; environments: Map<string, EnvironmentRow>; secrets: Map<string, SecretRow>; holders: string[] }> {
  const rows = await rowsOf<{ part: 'project' | 'environment' | 'secret' | 'holder'; row: Wire }>(
    db,
    sql`
      WITH
        p AS (SELECT * FROM projects WHERE slug = ${project}),
        holders AS (
          SELECT s.* FROM secrets s WHERE s.project_id = (SELECT id FROM p) AND s.source_id IS NOT NULL
          UNION SELECT s.* FROM secrets s WHERE s.source_id IN (SELECT id FROM secrets WHERE project_id = (SELECT id FROM p))
        ),
        ends AS (SELECT * FROM holders UNION SELECT s.* FROM secrets s WHERE s.id IN (SELECT source_id FROM holders))
      SELECT 'holder' AS part, jsonb_build_object('id', t.id) AS row FROM holders t
      UNION ALL SELECT 'secret', ${SECRET} FROM ends t
      UNION ALL SELECT 'project', ${PROJECT} FROM projects t WHERE t.id IN (SELECT id FROM p UNION SELECT project_id FROM ends)
      UNION ALL SELECT 'environment', ${ENVIRONMENT} FROM environments t WHERE t.project_id = (SELECT id FROM p) OR t.id IN (SELECT environment_id FROM ends)
        OR t.id IN (SELECT e.parent_id FROM environments e WHERE e.owner IS NOT NULL AND e.id IN (SELECT environment_id FROM ends))`,
  );
  const found: Awaited<ReturnType<typeof referencesOf>> = { project: null, projects: new Map(), environments: new Map(), secrets: new Map(), holders: [] };
  for (const { part, row } of rows) {
    if (part === 'holder') found.holders.push(holderWire.parse(row).id);
    else if (part === 'secret') {
      const parsed = secretOf(row);
      found.secrets.set(parsed.id, parsed);
    } else if (part === 'project') {
      const parsed = projectOf(row);
      found.projects.set(parsed.id, parsed);
    } else {
      const parsed = environmentOf(row);
      found.environments.set(parsed.id, parsed);
    }
  }
  found.project = [...found.projects.values()].find((row) => row.slug === project) ?? null;
  return found;
}

export async function keyNamesOf(db: Queryable, project: string, owner: string | null): Promise<{ project: ProjectRow | null; environments: EnvironmentRow[]; keys: { environmentId: string; key: string; folder: string | null; archived: boolean }[]; dismissed: { environmentId: string; key: string; dismissedBy: string; dismissedAt: string }[] }> {
  const rows = await rowsOf<{ part: 'project' | 'environment' | 'key' | 'dismissed'; row: Wire }>(
    db,
    sql`
      WITH
        p AS (SELECT * FROM projects WHERE slug = ${project}),
        e AS (SELECT * FROM environments WHERE project_id = (SELECT id FROM p) AND (owner IS NULL OR owner = ${owner}::text))
      SELECT 'project' AS part, ${PROJECT} AS row FROM p t
      UNION ALL SELECT 'environment', ${ENVIRONMENT} FROM e t
      UNION ALL SELECT 'key', jsonb_build_object('environmentId', s.environment_id, 'key', s.key, 'folder', s.folder, 'archived', s.archived_at IS NOT NULL) FROM secrets s
        WHERE s.project_id = (SELECT id FROM p) AND s.environment_id IN (SELECT id FROM e)
      UNION ALL SELECT 'dismissed', jsonb_build_object('environmentId', d.environment_id, 'key', d.key, 'dismissedBy', d.dismissed_by, 'dismissedAt', d.dismissed_at) FROM dismissed_keys d
        WHERE d.environment_id IN (SELECT id FROM e) AND d.restored_at IS NULL`,
  );
  const found: Awaited<ReturnType<typeof keyNamesOf>> = { project: null, environments: [], keys: [], dismissed: [] };
  for (const { part, row } of rows) {
    if (part === 'project') found.project = projectOf(row);
    else if (part === 'environment') found.environments.push(environmentOf(row));
    else if (part === 'key') found.keys.push(keyNameWire.parse(row));
    else {
      const parsed = dismissedMetaWire.parse(row);
      found.dismissed.push({ ...parsed, dismissedAt: iso(parsed.dismissedAt) });
    }
  }
  return found;
}
