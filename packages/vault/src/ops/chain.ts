import { environments, type projects } from '@coffre/db/schema';
import { sql, type SQL } from 'drizzle-orm';

import { live } from '../caller.ts';
import { part, type Refusal } from '../change.ts';
import type { Row } from '../rows.ts';
import { MAX_PARENTS } from './services.ts';

export const projectOf = (slug: string) => sql`(SELECT p.id FROM projects p WHERE p.slug = ${slug})`;

export function placeChain(root: SQL, depth = MAX_PARENTS, columns = sql`id`) {
  return sql`(WITH RECURSIVE chain (id, parent_id, depth) AS (
    SELECT e.id, e.parent_id, 0 FROM environments e WHERE ${root}
    UNION SELECT e.id, e.parent_id, chain.depth + 1 FROM environments e JOIN chain ON e.id = chain.parent_id WHERE chain.depth < ${depth}
  ) SELECT ${columns} FROM chain)`;
}

export const namedRoot = (project: SQL, slug: string) => sql`e.project_id = ${project} AND e.slug = ${slug}`;

export const chainFrom = (project: SQL, slug: string, depth = MAX_PARENTS) =>
  part(environments, sql`${environments.id} IN ${placeChain(namedRoot(project, slug), depth)}`);

type Environment = Row<typeof environments>;

export function resolveChain(start: Environment, rows: readonly Environment[], purpose: 'extend' | 'copy' | 'restore'): Environment[] | Refusal {
  const layers = [start];
  for (let child = start; child.parentId !== null;) {
    if (purpose === 'extend' && layers.length >= MAX_PARENTS) return { refused: 'too_deep' };
    if (layers.length > MAX_PARENTS) return { refused: 'broken_chain' };
    const parent = rows.find(row => row.id === child.parentId);
    if (!parent || parent.projectId !== start.projectId || (purpose === 'restore' && parent.owner !== null)) return { refused: 'broken_chain' };
    if (!live(parent)) return { refused: purpose === 'restore' ? 'parent_archived' : 'broken_chain' };
    layers.push(parent);
    child = parent;
  }
  return layers;
}

export function placeChainPart(token: Buffer, projectSlug: string, environmentSlug: string, mine: boolean) {
  const project = projectOf(projectSlug);
  const named = sql`(SELECT e.id FROM environments e WHERE e.project_id = ${project} AND e.slug = ${environmentSlug})`;
  const principal = sql`(SELECT c.principal FROM credentials c WHERE c.token_hash = decode(${token.toString('hex')}, 'hex'))`;
  const config = sql`(SELECT e.id FROM environments e WHERE e.parent_id = ${named} AND e.owner = ${principal} AND strpos(e.slug, '~') = 0)`;
  return {
    project,
    named,
    here: mine ? config : named,
    environment: part(environments, mine ? sql`${environments.id} = ${named} OR ${environments.id} = ${config}` : sql`${environments.projectId} = ${project} AND ${environments.slug} = ${environmentSlug}`),
  };
}

export function isProjectRow(row: unknown): row is Row<typeof projects> {
  return typeof row === 'object' && row !== null && 'slug' in row && 'folder' in row;
}

export function isEnvironmentRow(row: unknown): row is Row<typeof environments> {
  return typeof row === 'object' && row !== null && 'projectId' in row && 'owner' in row && 'slug' in row;
}

export function placeOf(projectSlug: string, environmentSlug: string) {
  return (seen: { project: readonly unknown[]; environment: readonly unknown[] }) => {
    const place = seen.project.filter(isProjectRow).find((row) => row.slug === projectSlug && live(row));
    const envRows = seen.environment.filter(isEnvironmentRow);
    const environment = place && envRows.find((row) => row.projectId === place.id && row.slug === environmentSlug && live(row));
    const config = environment && envRows.find((row) => row.parentId === environment.id && row.owner !== null && !row.slug.includes('~'));
    return { place, environment, config };
  };
}
