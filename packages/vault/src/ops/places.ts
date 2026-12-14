import { createHash, randomBytes } from 'node:crypto';

import { allows, makesProjects, ownsProject, runsInstance, useOnly } from '@coffre/core/access';
import { asSecretId, asSecretVersionId, isUserPrincipal, newEnvironmentId, newProjectId } from '@coffre/core/brands';
import { CREDENTIAL_NAME } from '@coffre/core/identity';
import { PROJECT_PAGES } from '@coffre/core/pages';
import { tombstoneOf, type JsonObject } from '@coffre/core/schemas';
import type {
  Answers, Asked, EnvironmentCopy, EnvironmentEdit, EnvironmentEdited, Forked, LogAction, PlaceDelete,
  PlaceDeleted, PlacesChanges, Presented, ProjectEdit, ProjectEdited,
} from '@coffre/core/vault';
import { dismissedKeys, environments, grants, principals, projects, proxyRoutes, secrets, secretVersions } from '@coffre/db/schema';
import { sql, type SQL } from 'drizzle-orm';

import { live, type Asking } from '../caller.ts';
import { amended, copying, drop, overweight, part, put, type Operation, type Part, type Parts, type Plan, type Refusal, type Seen, type Unsealed, type Value, type Write } from '../change.ts';
import type { Said } from '../entry.ts';
import type { Fresh, Row } from '../rows.ts';
import { natureOf } from '../value.ts';
import type { Deciding } from '../vault.ts';
import { by } from './asking.ts';
import { chainFrom, isEnvironmentRow, isProjectRow, namedRoot, placeChain, projectOf, resolveChain } from './chain.ts';
import type { Operations } from './index.ts';
import { isJsonObject, isProjectFolder, isSlug, MOST_KEYS, presented, text } from './input.ts';
import { authenticatedOp, defineOp, type CallerParts } from './op.ts';
import { MAX_PARENTS } from './services.ts';

const environmentSlug = (slug: unknown): slug is string => isSlug(slug) && !PROJECT_PAGES.some((page) => page === slug);

function drawn(seed: Buffer, what: string): string {
  const hash = createHash('sha256').update(seed).update(what).digest();
  hash[6] = ((hash[6] ?? 0) & 0x0f) | 0x40;
  hash[8] = ((hash[8] ?? 0) & 0x3f) | 0x80;
  const hex = hash.subarray(0, 16).toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

const NO_ACCESS: Refusal = { refused: 'no_access' };

const projectCreate = defineOp({
  action: 'project.create',
  parse(input: Asked<'project.create'>) {
    const { project: slug } = input;
    if (!isSlug(slug)) throw new TypeError('a project is made by a slug of 1 to 63 of a-z, 0-9 and -, starting with a letter or digit');
    return { slug, id: newProjectId() };
  },
  read: ({ slug }) => ({
    route: part(proxyRoutes, sql`${proxyRoutes.name} = ${slug}`),
    taken: part(projects, sql`${projects.slug} = ${slug}`),
  }),
  denied: ({ slug }) => ({
    where: { project: slug },
    objects: (seen) => seen.taken.filter((row) => row.slug === slug && live(row)).map((row) => `project:${row.id}`),
  }),
  decide({ parsed: { slug, id }, caller, seen, at, unsealed, shown }) {
    if (!makesProjects(caller.holds) || !Object.hasOwn(caller.holds.policy.instanceRoles, caller.holds.role)) return NO_ACCESS;
    if (unsealed.route || seen.route.length > 0 || seen.taken.length > 0) return { refused: 'exists' };
    const row = { id, slug, name: slug, createdAt: new Date(at), archivedAt: null, folder: null };
    return {
      writes: [put(projects, row)],
      entry: { ...by(caller, shown), action: 'project.create', objects: [`project:${id}`, `principal:${caller.principal}`, `credential:${caller.credential.id}`], detail: { slug } },
      answer: { id },
    };
  },
});

const NONE = sql`(SELECT NULL::uuid WHERE false)`;

const copies = (copy: unknown, parent: string | null): copy is EnvironmentCopy | undefined =>
  copy === undefined || (isJsonObject(copy) && text(copy.from) && typeof copy.references === 'boolean' && parent === null);

const environmentCreate = defineOp({
  action: 'environment.create',
  parse(input: Asked<'environment.create'>) {
    const { project: projectSlug, environment: named, mine } = input;
    const copy = mine ? undefined : input.copy;
    const parentSlug = mine ? named : input.parent;
    const hasMineCopy = mine && 'copy' in input && input.copy !== undefined;
    if (!text(projectSlug) || typeof mine !== 'boolean' || (mine ? !text(named) || hasMineCopy : !environmentSlug(named) || !(parentSlug === null || text(parentSlug)) || typeof input.protected !== 'boolean' || !copies(copy, parentSlug))) {
      throw new TypeError("an environment is made in a project by its slug, of 1 to 63 of a-z, 0-9 and -, none of a project's pages, with the environment it inherits from, the one it copies or neither, and whether it is protected; or as the caller's personal config of one");
    }
    const id = newEnvironmentId();
    const seed = randomBytes(32);
    const slug = mine ? `${named.slice(0, 48)}-p-${randomBytes(4).toString('hex')}` : named;
    const baseSlug = copy?.from ?? parentSlug;
    const project = projectOf(projectSlug);
    const layers = copy === undefined ? NONE : placeChain(namedRoot(project, copy.from));
    const referred = sql`(SELECT s.source_id FROM secrets s WHERE s.project_id = ${project} AND s.environment_id IN ${layers} AND s.archived_at IS NULL AND s.source_id IS NOT NULL)`;
    const depths = copy === undefined ? NONE : placeChain(namedRoot(project, copy.from), MAX_PARENTS, sql`id, depth`);
    const weighing = copying(copy === undefined ? sql`false` : sql`(${secretVersions.secretId}, ${secretVersions.version}) IN (
      SELECT coalesce(src.id, s.id), coalesce(src.current_version, s.current_version) FROM (SELECT DISTINCT ON (k.key) k.secret FROM (
          SELECT s.key, s.id AS secret, c.depth, 0 AS dismissed FROM secrets s JOIN ${depths} AS c ON c.id = s.environment_id WHERE s.project_id = ${project} AND s.archived_at IS NULL
          UNION ALL SELECT d.key, NULL, c.depth, 1 FROM dismissed_keys d JOIN ${depths} AS c ON c.id = d.environment_id WHERE d.restored_at IS NULL
        ) k ORDER BY k.key, k.depth, k.dismissed) passed
      JOIN secrets s ON s.id = passed.secret LEFT JOIN secrets src ON src.id = s.source_id
      WHERE ${copy.references ? sql`(s.source_id IS NULL AND s.nature = 'sensitive') OR (src.id IS NOT NULL AND src.nature <> 'sensitive')` : sql`s.source_id IS NULL OR src.nature <> 'sensitive'`})`);
    const isProtected = !mine && input.protected;
    return { projectSlug, named, mine, copy, parentSlug, isProtected, id, seed, slug, baseSlug, project, layers, referred, weighing };
  },
  projects: ({ copy, project, projectSlug, referred }) =>
    (copy === undefined ? project : sql`(SELECT p.id FROM projects p WHERE p.slug = ${projectSlug} UNION SELECT s.project_id FROM secrets s WHERE s.id IN ${referred})`),
  read({ projectSlug, named, mine, slug, baseSlug, project, layers, referred, weighing }, shown) {
    const principal = sql`(SELECT c.principal FROM credentials c WHERE c.token_hash = decode(${shown.token.toString('hex')}, 'hex'))`;
    return {
      project: part(projects, sql`${projects.slug} = ${projectSlug}`),
      chain: baseSlug === null ? part(environments, sql`false`) : chainFrom(project, baseSlug),
      held: part(secrets, sql`${secrets.projectId} = ${project} AND ${secrets.environmentId} IN ${layers}`),
      dismissed: part(dismissedKeys, sql`${dismissedKeys.environmentId} IN ${layers}`),
      source: part(secrets, sql`${secrets.id} IN ${referred}`),
      sourcePlace: part(environments, sql`${environments.id} IN (SELECT s.environment_id FROM secrets s WHERE s.id IN ${referred})`),
      sourceProject: part(projects, sql`${projects.id} IN (SELECT s.project_id FROM secrets s WHERE s.id IN ${referred})`),
      version: weighing.part,
      taken: part(environments, sql`(${environments.projectId} = ${project} AND ${environments.slug} = ${slug})${mine
        ? sql` OR (${environments.parentId} = (SELECT e.id FROM environments e WHERE e.project_id = ${project} AND e.slug = ${named}) AND ${environments.owner} = ${principal} AND strpos(${environments.slug}, '~') = 0)`
        : sql``}`),
    };
  },
  beside: ({ copy, weighing }) => (copy === undefined ? undefined : { weighed: weighing.weighed }),
  denied: ({ projectSlug, named, mine, parentSlug, copy, baseSlug, slug }) => ({
    where: { project: projectSlug, environment: named, ...(mine || parentSlug === null ? {} : { parent: parentSlug }), ...(copy === undefined ? {} : { from: copy.from }) },
    objects: (seen) => {
      const place = seen.project.find((row) => row.slug === projectSlug && live(row));
      const parent = place === undefined || baseSlug === null ? null : seen.chain.find((row) => row.projectId === place.id && row.slug === baseSlug && live(row) && row.owner === null);
      const there = place === undefined ? undefined : seen.taken.find((row) => row.projectId === place.id && row.slug === slug && live(row));
      return [...(place === undefined ? [] : [`project:${place.id}`]), ...(there === undefined ? [] : [`environment:${there.id}`]), ...(parent == null ? [] : [`environment:${parent.id}`])];
    },
  }),
  decide({ parsed: { projectSlug, mine, copy, isProtected, id, seed, slug, baseSlug }, caller, seen, at, unsealed, beside, shown }) {
    const place = seen.project.find((row) => row.slug === projectSlug && live(row));
    const parent = place === undefined || baseSlug === null ? null : seen.chain.find((row) => row.projectId === place.id && row.slug === baseSlug && live(row) && row.owner === null);
    if (place === undefined || parent === undefined) return NO_ACCESS;
    let owner = null;
    if (mine) {
      if (parent === null) return NO_ACCESS;
      if (!isUserPrincipal(caller.principal)) return { refused: 'not_a_person' };
      if (!caller.may('secret.read', parent) && !caller.may('secret.use', parent)) return NO_ACCESS;
      owner = caller.principal;
    } else {
      if (!allows(caller.holds, 'environment.manage', { projectId: place.id })) return NO_ACCESS;
      if (parent !== null && !caller.may('secret.read', parent)) return NO_ACCESS;
    }
    const chained = parent === null || copy !== undefined ? null : resolveChain(parent, seen.chain, 'extend');
    if (chained !== null && 'refused' in chained) return chained;
    if (seen.taken.some((row) => (row.projectId === place.id && row.slug === slug) || (mine && parent !== null && row.parentId === parent.id && row.owner === caller.principal))) return { refused: 'exists' };

    const guarded = !mine && (isProtected || parent?.protected === true);
    const row = { id, projectId: place.id, slug, name: slug, createdAt: new Date(at), archivedAt: null, parentId: copy === undefined ? (parent?.id ?? null) : null, owner, protected: guarded, frozenCredentials: [] };
    const forked = copy === undefined ? undefined : parent === null ? NO_ACCESS : copied(seen, unsealed, { caller, place, from: parent, made: row, copy, seed, at, heavy: overweight(beside?.weighed) });
    if (forked !== undefined && 'refused' in forked) return forked;
    return {
      writes: [put(environments, row), ...(forked?.writes ?? [])],
      values: forked?.values ?? [],
      entry: {
        ...by(caller, shown),
        action: 'environment.create',
        objects: [...new Set([`project:${place.id}`, `environment:${id}`, ...(parent === null ? [] : [`environment:${parent.id}`]), `principal:${caller.principal}`, `credential:${caller.credential.id}`, ...(forked?.objects ?? [])])],
        detail: { slug, protected: guarded, ...(parent === null ? {} : mine ? { personal: parent.slug } : copy === undefined || forked === undefined ? { inherits: parent.slug } : { from: parent.slug, references: copy.references, keys: forked.lines }) },
      },
      answer: { id, slug, protected: mine && parent !== null ? parent.protected : guarded, ...(forked === undefined ? {} : { forked: forked.forked }) },
    };
  },
});

type CopyParts = {
  chain: Part<typeof environments>;
  held: Part<typeof secrets>;
  dismissed: Part<typeof dismissedKeys>;
  source: Part<typeof secrets>;
  sourcePlace: Part<typeof environments>;
  sourceProject: Part<typeof projects>;
  version: Part<typeof secretVersions>;
};

function copied(
  seen: Seen<CopyParts>,
  unsealed: Unsealed<CopyParts>,
  { caller, place, from, made, copy, seed, at, heavy }: { caller: Asking; place: Row<typeof projects>; from: Row<typeof environments>; made: Fresh<typeof environments>; copy: EnvironmentCopy; seed: Buffer; at: number; heavy: boolean },
): Refusal | { writes: Write[]; values: Value[]; lines: JsonObject[]; objects: string[]; forked: Forked } {
  if (unsealed.chain + unsealed.held + unsealed.dismissed + unsealed.source + unsealed.sourcePlace + unsealed.sourceProject > 0) return { refused: 'unreadable' };
  const layers = resolveChain(from, seen.chain, 'copy');
  if ('refused' in layers) return layers;
  const keyed = new Map(seen.held.filter((row) => row.archivedAt === null && row.projectId === place.id).map((row) => [`${row.environmentId} ${row.key}`, row]));
  const off = new Set(seen.dismissed.filter((row) => row.restoredAt === null).map((row) => `${row.environmentId} ${row.key}`));
  const sources = new Map(seen.source.map((row) => [row.id, row]));
  const versions = new Map(seen.version.map((row) => [`${row.secretId} ${row.version}`, row]));
  const names = [...new Set([...keyed.values()].filter((row) => layers.some((layer) => layer.id === row.environmentId)).map((row) => row.key))].sort();
  const now = new Date(at);
  const writes: Write[] = [];
  const values: Value[] = [];
  const lines: JsonObject[] = [];
  const objects = new Set<string>();
  const forked: Forked = { keys: 0, references: 0, copied: [] };
  for (const key of names) {
    let asked: Row<typeof secrets> | undefined;
    let layer = from;
    for (const each of layers) {
      asked = keyed.get(`${each.id} ${key}`);
      layer = each;
      if (asked !== undefined || off.has(`${each.id} ${key}`)) break;
    }
    if (asked === undefined) continue;
    if (!caller.may('secret.read', layer)) return { refused: 'parent_unreadable' };
    let held = asked;
    let where = layer;
    if (asked.sourceId !== null) {
      const source = sources.get(asked.sourceId);
      const there = source && seen.sourcePlace.find((row) => row.id === source.environmentId && row.projectId === source.projectId);
      const whose = source && seen.sourceProject.find((row) => row.id === source.projectId);
      if (source === undefined || source.archivedAt !== null || source.sourceId !== null || there === undefined || !live(there) || there.owner !== null || whose === undefined || !live(whose)) return { refused: 'unreadable' };
      held = source;
      where = there;
    }
    if (held.currentVersion === null) {
      if (held === asked) continue;
      return { refused: 'unreadable' };
    }
    const nature = held.nature;
    if (nature === null) return { refused: 'unreadable' };
    if (nature !== 'plain' && useOnly(caller.holds, { projectId: held.projectId, environmentId: held.environmentId, secretId: held.id })) return { refused: 'use_only' };
    const refers = caller.may('secret.read', where) && (nature !== 'sensitive' || caller.may('secret.use', where));
    const kept = held !== asked && nature === 'sensitive';
    if (kept && !refers) return NO_ACCESS;
    if (kept && where.projectId !== place.id && !owns(caller, where.projectId)) return { refused: 'reference_not_owner' };
    const secret = asSecretId(drawn(seed, `secret ${key}`));
    const row = { id: secret, projectId: place.id, environmentId: made.id, key, createdAt: now, updatedAt: now, minVersion: null, archivedAt: null, folder: asked.folder, recipe: null, pairId: null, pairHalf: null };
    if ((copy.references || kept) && refers) {
      writes.push(put(secrets, { ...row, versions: 0, currentVersion: null, sourceId: held.id, sourceSetAt: now, sourceSetBy: caller.principal, nature: null }));
      lines.push({ key, secret, refers: held.id, ...(asked.folder === null ? {} : { folder: asked.folder }) });
      forked.references += 1;
    } else {
      const version = versions.get(`${held.id} ${held.currentVersion}`);
      if (version === undefined) return { refused: heavy ? 'too_much_to_copy' : 'unreadable' };
      if (natureOf(version) !== nature) return { refused: 'unreadable' };
      writes.push(put(secrets, { ...row, versions: 1, currentVersion: 1, sourceId: null, sourceSetAt: null, sourceSetBy: null, nature }));
      values.push({ version: { id: asSecretVersionId(drawn(seed, `version ${key}`)), secretId: secret, version: 1, createdAt: now, createdBy: caller.principal, sensitive: nature === 'sensitive', firstWrittenAt: version.firstWrittenAt, plaintext: nature === 'plain' ? version.plaintext : null }, copy: version });
      lines.push({ key, secret, version: 1, nature, copied: held.id, ...(asked.folder === null ? {} : { folder: asked.folder }) });
      if (copy.references) forked.copied.push(key);
    }
    forked.keys += 1;
    objects.add(`secret:${secret}`);
    objects.add(`secret:${held.id}`);
    if (where.projectId !== place.id) objects.add(`project:${where.projectId}`);
    if (held !== asked) objects.add(`environment:${where.id}`);
  }
  if (values.length > MOST_KEYS) return { refused: 'too_many_keys' };
  return { writes, values, lines, objects: [...objects], forked };
}

const standing = (row: { slug: string }) => !row.slug.includes('~');

function projectLeft(was: Row<typeof projects>, changes: Partial<Fresh<typeof projects>> = {}): ProjectEdited {
  const now = { ...was, ...changes };
  return { id: now.id, slug: now.slug, archivedAt: now.archivedAt?.toISOString() ?? null, folder: now.folder };
}

function environmentLeft(was: Row<typeof environments>, changes: Partial<Fresh<typeof environments>> = {}): EnvironmentEdited {
  const now = { ...was, ...changes };
  return { id: now.id, slug: now.slug, archivedAt: now.archivedAt?.toISOString() ?? null, protected: now.protected };
}

function projectEdit(place: Row<typeof projects>, changes: Partial<Fresh<typeof projects>> | null, entry: Said): Plan<ProjectEdited> {
  return { writes: changes === null ? [] : [amended(projects, place, changes)], entry, answer: projectLeft(place, changes ?? {}) };
}

export function owns(caller: Asking, projectId: string): boolean {
  const { holds } = caller;
  const { roles, instanceRoles } = holds.policy;
  return ownsProject({ ...holds, role: Object.hasOwn(instanceRoles, holds.role) ? holds.role : 'member', grants: holds.grants.filter((grant) => Object.hasOwn(roles, grant.role)) }, projectId);
}

type EditRead = { project: ReturnType<typeof part<typeof projects>>; environment: ReturnType<typeof part<typeof environments>> };

type EditContext<E extends Parts> = {
  caller: Asking;
  place: Row<typeof projects>;
  seen: Seen<EditRead & E>;
  unsealed: Unsealed<EditRead & E>;
  at: number;
  entry(detail: JsonObject, objects?: readonly string[]): Said;
};

function editing<E extends Parts, A>(
  input: Presented & { op: LogAction; project: string },
  environmentSlug: string | undefined,
  vault: Deciding,
  how: {
    where?: Record<string, string>;
    projects?(project: SQL, environment: SQL): SQL;
    read?(project: SQL, environment: SQL): E;
    decide(asked: EditContext<E> & { environment: Row<typeof environments> | undefined }): Plan<A> | Refusal;
  },
): Operation<Parts, A> {
  const shown = presented(input);
  const { op: action, project: projectSlug } = input;
  if (!text(projectSlug)) throw new TypeError('an edit names a project by its slug');
  const project = projectOf(projectSlug);
  const environment = environmentSlug === undefined ? NONE : sql`(SELECT e.id FROM environments e WHERE e.project_id = ${project} AND e.slug = ${environmentSlug})`;
  const base: EditRead = {
    project: part(projects, sql`${projects.slug} = ${projectSlug}`),
    environment: part(environments, environmentSlug === undefined ? sql`false` : sql`${environments.projectId} = ${project} AND ${environments.slug} = ${environmentSlug}`),
  };
  const extra = how.read?.(project, environment);
  const read: EditRead & E = Object.assign({}, base, extra);
  const placed = (seen: { project: readonly unknown[]; environment: readonly unknown[] }) => {
    const place = seen.project.filter(isProjectRow).find((row) => row.slug === projectSlug && standing(row));
    const there = place === undefined ? undefined : seen.environment.filter(isEnvironmentRow).find((row) => row.projectId === place.id && row.slug === environmentSlug && standing(row) && row.owner === null);
    return { place, there };
  };
  return authenticatedOp(shown, vault, {
    action,
    projects: how.projects?.(project, environment) ?? project,
    read,
    denied: {
      where: { project: projectSlug, ...(environmentSlug === undefined ? {} : { environment: environmentSlug }), ...how.where },
      objects: (seen) => {
        const { place, there } = placed(seen);
        return [...(place === undefined ? [] : [`project:${place.id}`]), ...(there === undefined ? [] : [`environment:${there.id}`])];
      },
    },
    decide({ caller, seen, at, unsealed }) {
      const { place, there } = placed(seen);
      if (place === undefined || (environmentSlug !== undefined && there === undefined)) return NO_ACCESS;
      const entry = (detail: JsonObject, objects: readonly string[] = []): Said => ({
        ...by(caller, shown),
        action,
        objects: [`project:${place.id}`, ...(there === undefined ? [] : [`environment:${there.id}`]), ...objects, `principal:${caller.principal}`, `credential:${caller.credential.id}`],
        detail,
      });
      return how.decide({ caller, place, environment: there, seen, unsealed, at, entry });
    },
  });
}

const onProject = <E extends Parts, A>(
  input: Presented & ProjectEdit,
  vault: Deciding,
  how: { where?: Record<string, string>; projects?(project: SQL): SQL; read?(project: SQL): E; decide(asked: EditContext<E>): Plan<A> | Refusal },
) => editing<E, A>(input, undefined, vault, how);

function onEnvironment<E extends Parts, A>(
  input: Presented & EnvironmentEdit,
  vault: Deciding,
  how: { where?: Record<string, string>; projects?(project: SQL, environment: SQL): SQL; read?(project: SQL, environment: SQL): E; decide(asked: EditContext<E> & { environment: Row<typeof environments> }): Plan<A> | Refusal },
) {
  if (!text(input.environment)) throw new TypeError('an edit names an environment by its slug in its project');
  return editing<E, A>(input, input.environment, vault, {
    ...how,
    decide(asked) {
      if (asked.environment === undefined) return NO_ACCESS;
      return how.decide({ ...asked, environment: asked.environment });
    },
  });
}

const manages = (caller: Asking, place: Row<typeof projects>) => allows(caller.holds, 'project.manage', { projectId: place.id });
const managesEnvironments = (caller: Asking, place: Row<typeof projects>) => allows(caller.holds, 'environment.manage', { projectId: place.id });

function readers(inside: SQL, outside: SQL) {
  const held = (column: SQL) => sql`SELECT ${column} FROM secrets h JOIN secrets s ON s.id = h.source_id WHERE ${inside} AND ${outside}`;
  return {
    reader: part(secrets, sql`${secrets.id} IN (${held(sql`h.id`)})`),
    source: part(secrets, sql`${secrets.id} IN (${held(sql`s.id`)})`),
    end: part(environments, sql`${environments.id} IN (${held(sql`h.environment_id`)}) OR ${environments.id} IN (${held(sql`s.environment_id`)})`),
    endProject: part(projects, sql`${projects.id} IN (${held(sql`h.project_id`)})`),
  };
}

function stopped(seen: Seen<ReturnType<typeof readers>>, inside: (row: Row<typeof secrets>) => boolean): Row<typeof secrets>[] {
  const reads = (environmentId: string) => {
    const at = seen.end.find((row) => row.id === environmentId);
    return at === undefined || (live(at) && at.owner === null);
  };
  return seen.reader.filter((holder) => {
    if (holder.sourceId === null || inside(holder) || holder.archivedAt !== null || !reads(holder.environmentId)) return false;
    const whose = seen.endProject.find((row) => row.id === holder.projectId);
    if (whose !== undefined && !live(whose)) return false;
    const source = seen.source.find((row) => row.id === holder.sourceId);
    return source === undefined || (inside(source) && source.archivedAt === null && source.sourceId === null && source.currentVersion !== null && reads(source.environmentId));
  });
}

type Op<C extends { op: string }, K extends C['op']> = Presented & Extract<C, { op: K }>;

function projectUpdate(input: Op<ProjectEdit, 'project.update'>, vault: Deciding): Operation<Parts, Answers['project.update']> {
  const { slug } = input;
  if (!isSlug(slug)) throw new TypeError('a project is re-slugged to 1 to 63 of a-z, 0-9 and -, starting with a letter or digit');
  return onProject(input, vault, {
    where: { slug },
    read: () => ({ route: part(proxyRoutes, sql`${proxyRoutes.name} = ${slug}`), taken: part(projects, sql`${projects.slug} = ${slug}`) }),
    decide({ caller, place, seen, unsealed, entry }) {
      if (!manages(caller, place)) return NO_ACCESS;
      if (place.slug !== slug && (unsealed.route || seen.route.length > 0 || seen.taken.some((row) => row.slug === slug))) return { refused: 'exists' };
      return projectEdit(place, place.slug === slug ? null : { slug }, entry({ from: place.slug, slug }));
    },
  });
}

function projectArchive(input: Op<ProjectEdit, 'project.archive'>, vault: Deciding): Operation<Parts, Answers['project.archive']> {
  return onProject(input, vault, {
    read: (project) => readers(sql`s.project_id = ${project}`, sql`h.project_id <> ${project}`),
    decide({ caller, place, seen, at, entry }) {
      if (!manages(caller, place)) return NO_ACCESS;
      if (place.archivedAt !== null) return projectEdit(place, null, entry({ slug: place.slug }));
      if (stopped(seen, (row) => row.projectId === place.id).length > 0) return { refused: 'referenced' };
      return projectEdit(place, { archivedAt: new Date(at) }, entry({ slug: place.slug }));
    },
  });
}

function projectRestore(input: Op<ProjectEdit, 'project.restore'>, vault: Deciding): Operation<Parts, Answers['project.restore']> {
  const liveEnv = (project: SQL) => sql`SELECT e.id FROM environments e WHERE e.project_id = ${project} AND e.archived_at IS NULL AND e.owner IS NULL AND strpos(e.slug, '~') = 0`;
  const outgoing = (project: SQL) => sql`SELECT h.source_id FROM secrets h WHERE h.project_id = ${project} AND h.environment_id IN (${liveEnv(project)}) AND h.archived_at IS NULL AND h.source_id IS NOT NULL`;
  return onProject(input, vault, {
    projects: (project) => sql`(${project} UNION SELECT src.project_id FROM secrets src WHERE src.id IN (${outgoing(project)}) AND src.project_id <> ${project})`,
    read: (project) => ({
      route: part(proxyRoutes, sql`${proxyRoutes.name} = ${input.project}`),
      envs: part(environments, sql`${environments.projectId} = ${project} AND ${environments.archivedAt} IS NULL AND ${environments.owner} IS NULL AND strpos(${environments.slug}, '~') = 0`),
      ref: part(secrets, sql`${secrets.projectId} = ${project} AND ${secrets.environmentId} IN (${liveEnv(project)}) AND ${secrets.archivedAt} IS NULL AND ${secrets.sourceId} IS NOT NULL`),
      source: part(secrets, sql`${secrets.id} IN (${outgoing(project)}) AND ${secrets.projectId} <> ${project}`),
    }),
    decide({ caller, place, seen, unsealed, entry }) {
      if (!manages(caller, place)) return NO_ACCESS;
      if (place.archivedAt !== null) {
        if (unsealed.route || seen.route.length) return { refused: 'exists' };
        if (unsealed.envs + unsealed.ref + unsealed.source > 0) return { refused: 'unreadable' };
        const liveEnvs = new Set(seen.envs.filter((row) => row.projectId === place.id && live(row) && row.owner === null).map((row) => row.id));
        const sources = new Map(seen.source.map((row) => [row.id, row]));
        for (const ref of seen.ref) {
          if (!liveEnvs.has(ref.environmentId) || ref.archivedAt !== null || ref.sourceId === null) continue;
          const src = sources.get(ref.sourceId);
          if (src !== undefined && src.projectId !== place.id && src.nature === 'sensitive' && !owns(caller, src.projectId)) return { refused: 'reference_not_owner' };
        }
      }
      return projectEdit(place, place.archivedAt === null ? null : { archivedAt: null }, entry({ slug: place.slug }));
    },
  });
}

function projectMove(input: Op<ProjectEdit, 'project.move'>, vault: Deciding): Operation<Parts, Answers['project.move']> {
  const { folder: to } = input;
  if (!isProjectFolder(to)) throw new TypeError('a project is filed in a folder of 1 to 64 characters, with no "/", no control character and no space at either end, or in none');
  return onProject(input, vault, {
    decide({ caller, place, entry }) {
      if (!manages(caller, place)) return NO_ACCESS;
      return projectEdit(place, place.folder === to ? null : { folder: to }, entry({ slug: place.slug, from: place.folder, to }));
    },
  });
}

const folderRefile = defineOp({
  action: 'folder.refile',
  parse(input: Asked<'folder.refile'>) {
    const { folder: from, to } = input;
    if (from === null || !isProjectFolder(from) || !isProjectFolder(to)) throw new TypeError('a folder is renamed to one of 1 to 64 characters, with no "/", no control character and no space at either end, or emptied');
    return { from, to };
  },
  projects: ({ from }) => sql`(SELECT p.id FROM projects p WHERE p.folder = ${from})`,
  read: ({ from }) => ({ filed: part(projects, sql`${projects.folder} = ${from}`) }),
  denied: ({ from }) => ({
    objects: (seen) => seen.filed.filter((row) => row.folder === from && standing(row)).map((row) => `project:${row.id}`),
  }),
  decide({ parsed: { from, to }, caller, seen, shown }) {
    const projectsThere = seen.filed.filter((row) => row.folder === from && standing(row));
    if (projectsThere.length === 0 || projectsThere.some((row) => !manages(caller, row))) return NO_ACCESS;
    const moved = projectsThere.map((row) => row.slug).sort();
    return {
      writes: to === from ? [] : projectsThere.map((row) => amended(projects, row, { folder: to })),
      entry: { ...by(caller, shown), action: 'folder.refile', objects: [...projectsThere.map((row) => `project:${row.id}`), `principal:${caller.principal}`, `credential:${caller.credential.id}`], detail: { folder: from, to, projects: moved } },
      answer: { moved },
    };
  },
});

function environmentUpdate(input: Op<EnvironmentEdit, 'environment.update'>, vault: Deciding): Operation<Parts, Answers['environment.update']> {
  const { slug } = input;
  if (!environmentSlug(slug)) throw new TypeError("an environment is re-slugged to 1 to 63 of a-z, 0-9 and -, none of a project's pages");
  return onEnvironment(input, vault, {
    where: { slug },
    read: (project) => ({ taken: part(environments, sql`${environments.projectId} = ${project} AND ${environments.slug} = ${slug}`) }),
    decide({ caller, place, environment, seen, entry }) {
      if (!managesEnvironments(caller, place)) return NO_ACCESS;
      if (environment.slug !== slug && seen.taken.some((row) => row.projectId === place.id && row.slug === slug)) return { refused: 'exists' };
      return { writes: environment.slug === slug ? [] : [amended(environments, environment, { slug })], entry: entry({ from: environment.slug, slug }), answer: environmentLeft(environment, { slug }) };
    },
  });
}

const childrenOf = (environment: SQL) => ({ child: part(environments, sql`${environments.parentId} = ${environment}`) });

function environmentArchive(input: Op<EnvironmentEdit, 'environment.archive'>, vault: Deciding): Operation<Parts, Answers['environment.archive']> {
  return onEnvironment(input, vault, {
    read: (project, environment) => ({ ...childrenOf(environment), ...readers(sql`s.project_id = ${project} AND s.environment_id = ${environment}`, sql`h.environment_id <> ${environment}`) }),
    decide({ caller, place, environment, seen, at, entry }) {
      if (!managesEnvironments(caller, place)) return NO_ACCESS;
      if (environment.archivedAt !== null) return { writes: [], entry: entry({ slug: environment.slug }), answer: environmentLeft(environment) };
      if (place.archivedAt === null && stopped(seen, (row) => row.environmentId === environment.id).length > 0) return { refused: 'referenced' };
      const children = seen.child.filter((row) => row.parentId === environment.id && row.projectId === place.id && live(row));
      if (children.some((row) => row.owner === null)) return { refused: 'inherited' };
      const archivedAt = new Date(at);
      return {
        writes: [amended(environments, environment, { archivedAt }), ...children.map((row) => amended(environments, row, { archivedAt }))],
        entry: entry({ slug: environment.slug, ...(children.length === 0 ? {} : { personal: children.map((row) => row.slug) }) }, children.map((row) => `environment:${row.id}`)),
        answer: environmentLeft(environment, { archivedAt }),
      };
    },
  });
}

function environmentRestore(input: Op<EnvironmentEdit, 'environment.restore'>, vault: Deciding): Operation<Parts, Answers['environment.restore']> {
  const outgoing = (project: SQL, environment: SQL) => sql`SELECT h.source_id FROM secrets h WHERE h.project_id = ${project} AND h.environment_id = ${environment} AND h.archived_at IS NULL AND h.source_id IS NOT NULL`;
  return onEnvironment(input, vault, {
    projects: (project, environment) => sql`(${project} UNION SELECT src.project_id FROM secrets src WHERE src.id IN (${outgoing(project, environment)}) AND src.project_id <> ${project})`,
    read: (project, environment) => ({
      ...childrenOf(environment),
      chain: chainFrom(project, input.environment, MAX_PARENTS + 1),
      ref: part(secrets, sql`${secrets.projectId} = ${project} AND ${secrets.environmentId} = ${environment} AND ${secrets.archivedAt} IS NULL AND ${secrets.sourceId} IS NOT NULL`),
      source: part(secrets, sql`${secrets.id} IN (${outgoing(project, environment)}) AND ${secrets.projectId} <> ${project}`),
    }),
    decide({ caller, place, environment, seen, unsealed, entry }) {
      if (!managesEnvironments(caller, place)) return NO_ACCESS;
      if (environment.archivedAt === null) return { writes: [], entry: entry({ slug: environment.slug }), answer: environmentLeft(environment) };
      const parents = resolveChain(environment, seen.chain, 'restore');
      if ('refused' in parents) return parents;
      if (unsealed.ref + unsealed.source > 0) return { refused: 'unreadable' };
      const sources = new Map(seen.source.map((row) => [row.id, row]));
      for (const ref of seen.ref) {
        if (ref.environmentId !== environment.id || ref.archivedAt !== null || ref.sourceId === null) continue;
        const src = sources.get(ref.sourceId);
        if (src !== undefined && src.projectId !== place.id && src.nature === 'sensitive' && !owns(caller, src.projectId)) return { refused: 'reference_not_owner' };
      }
      const children = seen.child.filter((row) => row.parentId === environment.id && row.projectId === place.id && row.owner !== null && standing(row) && row.archivedAt !== null);
      return {
        writes: [amended(environments, environment, { archivedAt: null }), ...children.map((row) => amended(environments, row, { archivedAt: null }))],
        entry: entry({ slug: environment.slug, ...(children.length === 0 ? {} : { personal: children.map((row) => row.slug) }) }, children.map((row) => `environment:${row.id}`)),
        answer: environmentLeft(environment, { archivedAt: null }),
      };
    },
  });
}

function protection(on: boolean) {
  return (input: Op<EnvironmentEdit, 'environment.protect' | 'environment.unprotect'>, vault: Deciding): Operation<Parts, EnvironmentEdited> =>
    onEnvironment(input, vault, {
      decide({ caller, place, environment, entry }) {
        if (!managesEnvironments(caller, place)) return NO_ACCESS;
        if (caller.workload !== null) return { refused: 'workload_cannot_issue' };
        if (!on && !owns(caller, place.id)) return NO_ACCESS;
        return { writes: environment.protected === on ? [] : [amended(environments, environment, { protected: on })], entry: entry({ slug: environment.slug }), answer: environmentLeft(environment, { protected: on }) };
      },
    });
}

function freezing(on: boolean) {
  return (input: Op<EnvironmentEdit, 'upstream.freeze' | 'upstream.thaw'>, vault: Deciding): Operation<Parts, EnvironmentEdited> => {
    const { upstream } = input;
    if (typeof upstream !== 'string' || !CREDENTIAL_NAME.test(upstream)) throw new TypeError('an upstream credential is named as the deployment names it: a-z, then up to 31 of a-z, 0-9 and -');
    return onEnvironment(input, vault, {
      where: { upstream },
      decide({ caller, place, environment, entry }) {
        if (!live(place) || !live(environment)) return NO_ACCESS;
        if (on ? !caller.may('secret.write', environment) : !owns(caller, place.id)) return NO_ACCESS;
        const frozen = environment.frozenCredentials.includes(upstream);
        const next = on ? [...environment.frozenCredentials, upstream].sort() : environment.frozenCredentials.filter((name) => name !== upstream);
        return { writes: frozen === on ? [] : [amended(environments, environment, { frozenCredentials: next })], entry: entry({ slug: environment.slug, upstream }), answer: environmentLeft(environment) };
      },
    });
  };
}

export const MOST_ERASED = 20_000;

const configName = (parent: string, owner: string) => `${parent}@${owner.replace(/^user:/, '')}`;

const placeDelete = defineOp({
  parse(input: Presented & PlaceDelete, _vault, shown) {
    const { op: action, project: projectSlug } = input;
    const named = input.op === 'environment.delete' ? input.environment : null;
    const mine = input.op === 'environment.delete' && input.mine;
    if (!text(projectSlug) || (input.op === 'environment.delete' && (!text(named) || typeof input.mine !== 'boolean'))) {
      throw new TypeError("a deletion names a project by its slug, or an environment in one by its slug, or the caller's personal config of one");
    }
    const project = projectOf(projectSlug);
    const principal = sql`(SELECT c.principal FROM credentials c WHERE c.token_hash = decode(${shown.token.toString('hex')}, 'hex'))`;
    const environment = named === null
      ? null
      : mine
        ? sql`(SELECT e.id FROM environments e WHERE e.project_id = ${project} AND e.owner = ${principal} AND strpos(e.slug, '~') = 0
            AND e.parent_id = (SELECT p.id FROM environments p WHERE p.project_id = ${project} AND p.slug = ${named}))`
        : sql`(SELECT e.id FROM environments e WHERE e.project_id = ${project} AND e.slug = ${named})`;
    const within = environment === null
      ? sql`s.project_id = ${project}`
      : sql`s.environment_id IN (SELECT e.id FROM environments e WHERE e.id = ${environment} OR (e.parent_id = ${environment} AND e.owner IS NOT NULL AND strpos(e.slug, '~') = 0))`;
    const granted = environment === null
      ? sql`(g.project_id = ${project} OR g.environment_id IN (SELECT e.id FROM environments e WHERE e.project_id = ${project}))`
      : sql`g.environment_id = ${environment}`;
    const holders = sql`SELECT s.id FROM secrets s WHERE s.source_id IS NOT NULL AND (${within} OR s.source_id IN (SELECT s.id FROM secrets s WHERE ${within}))`;
    const ends = sql`SELECT h.id FROM secrets h WHERE h.id IN (${holders}) UNION SELECT h.source_id FROM secrets h WHERE h.id IN (${holders})`;
    return { action, projectSlug, named, mine, project, within, granted, ends };
  },
  action: ({ action }) => action,
  projects: ({ project }) => project,
  read: ({ projectSlug, project, granted, ends }) => ({
    project: part(projects, sql`${projects.slug} = ${projectSlug} OR strpos(${projects.slug}, ${`${projectSlug}~deleted-`}) = 1`),
    places: part(environments, sql`${environments.projectId} = ${project}`),
    grantee: part(principals, sql`${principals.id} IN (SELECT g.principal FROM grants g WHERE ${granted})`),
    held: part(grants, sql`${grants.principal} IN (SELECT g.principal FROM grants g WHERE ${granted})`),
    end: part(secrets, sql`${secrets.id} IN (${ends})`),
    endPlace: part(environments, sql`${environments.id} IN (SELECT s.environment_id FROM secrets s WHERE s.id IN (${ends}))`),
    endProject: part(projects, sql`${projects.id} IN (SELECT s.project_id FROM secrets s WHERE s.id IN (${ends}))`),
  }),
  beside: ({ within }) => ({
    counted: sql`SELECT jsonb_build_object(
      'keys', (SELECT count(*) FROM secrets s WHERE ${within}),
      'versions', (SELECT count(*) FROM secret_versions v JOIN secrets s ON s.id = v.secret_id WHERE ${within}
        AND (octet_length(v.ciphertext) > 0 OR octet_length(v.wrapped_dek) > 0 OR v.plaintext IS NOT NULL))) AS row`,
  }),
  denied: ({ projectSlug, named, mine }) => ({
    where: { project: projectSlug, ...(named === null ? {} : { environment: named }) },
    objects: (seen: Seen<CallerParts & { project: Part<typeof projects>; places: Part<typeof environments> }>) => {
      const place = seen.project.find((row) => row.slug === projectSlug && standing(row));
      if (place === undefined || named === null) return place === undefined ? [] : [`project:${place.id}`];
      const ofProject = (row: Row<typeof environments>) => row.projectId === place.id && standing(row);
      const there = !mine
        ? seen.places.find((row) => ofProject(row) && row.slug === named)
        : (() => {
            const parent = seen.places.find((row) => ofProject(row) && row.slug === named && row.owner === null);
            const callerId = seen.principal[0]?.id;
            return parent && seen.places.find((row) => ofProject(row) && row.parentId === parent.id && row.owner !== null && row.owner === callerId);
          })();
      return [`project:${place.id}`, ...(there === undefined ? [] : [`environment:${there.id}`])];
    },
  }),
  decide({ parsed: { action, projectSlug, named, mine }, caller, seen, at, beside: rode, shown }) {
    if (caller.credential.kind === 'personal') return NO_ACCESS;
    const place = seen.project.find((row) => row.slug === projectSlug && standing(row));
    if (place === undefined) return NO_ACCESS;
    const ofProject = (row: Row<typeof environments>) => row.projectId === place.id && standing(row);
    const there = named === null
      ? undefined
      : !mine
        ? seen.places.find((row) => ofProject(row) && row.slug === named)
        : (() => {
            const parent = seen.places.find((row) => ofProject(row) && row.slug === named && row.owner === null);
            return parent && seen.places.find((row) => ofProject(row) && row.parentId === parent.id && row.owner !== null && row.owner === caller.principal);
          })();
    if (named !== null && there === undefined) return NO_ACCESS;
    const ofPlace = (row: Row<typeof environments>) => row.projectId === place.id;
    const parentOf = there?.owner == null ? undefined : seen.places.find((row) => ofPlace(row) && row.id === there.parentId);
    const personal = there !== undefined && there.owner !== null;
    if (personal) {
      if (there.owner !== caller.principal && !allows(caller.holds, 'environment.manage', { projectId: place.id })) return NO_ACCESS;
    } else {
      if (!runsInstance(caller.holds) || !Object.hasOwn(caller.holds.policy.instanceRoles, caller.holds.role)) return NO_ACCESS;
      if ((there ?? place).archivedAt === null) return { refused: 'not_archived' };
      if (there !== undefined && seen.places.some((row) => ofPlace(row) && row.parentId === there.id && row.owner === null && standing(row))) return { refused: 'inherited' };
    }
    const countRow = rode?.counted?.[0];
    const keys = Number(countRow?.keys ?? 0);
    const versions = Number(countRow?.versions ?? 0);
    if (versions > MOST_ERASED) return { refused: 'too_large' };

    const day = new Date(at);
    const tombstone = (slug: string, taken: readonly { slug: string }[]) => {
      let n = 1;
      while (taken.some((row) => row.slug === tombstoneOf(slug, day, n))) n += 1;
      return tombstoneOf(slug, day, n);
    };
    const configs = there === undefined || personal ? [] : seen.places.filter((row) => ofPlace(row) && row.parentId === there.id && row.owner !== null && standing(row));
    const taken = seen.places.filter(ofPlace);
    const gone = there === undefined ? [] : [there, ...configs];
    const marks = gone.map((row) => ({ row, slug: tombstone(row.slug, taken) }));
    const mark = there === undefined ? tombstone(place.slug, seen.project) : (marks[0]?.slug ?? tombstone(there.slug, taken));
    const inside = (environmentId: string, projectId: string) => (there === undefined ? projectId === place.id : gone.some((row) => row.id === environmentId));

    const doomed = seen.held.filter((grant) => (there === undefined
      ? grant.projectId === place.id || seen.places.some((row) => ofPlace(row) && row.id === grant.environmentId)
      : grant.environmentId === there.id));
    const envSlug = (id: string | null) => seen.places.find((row) => row.id === id)?.slug ?? id;
    const stranded = seen.grantee
      .filter((member) => doomed.some((grant) => grant.principal === member.id) && member.role === 'member')
      .filter((member) => seen.held.every((grant) => grant.principal !== member.id || doomed.includes(grant) || (grant.expiresAt !== null && grant.expiresAt.getTime() <= at)))
      .map((member) => member.id)
      .sort();

    const pathOf = (secret: Row<typeof secrets> | undefined) => {
      if (secret === undefined) return '(gone)';
      const where = seen.endPlace.find((row) => row.id === secret.environmentId && row.projectId === secret.projectId);
      if (where === undefined) return '(gone)';
      const whose = seen.endProject.find((row) => row.id === where.projectId);
      if (whose === undefined) return '(gone)';
      return `${whose.slug}/${where.owner === null ? where.slug : configName(seen.endPlace.find((row) => row.id === where.parentId)?.slug ?? '?', where.owner)}/${secret.key}`;
    };
    const ended = seen.end.filter((holder) => holder.sourceId !== null && (inside(holder.environmentId, holder.projectId)
      || seen.end.some((source) => source.id === holder.sourceId && inside(source.environmentId, source.projectId))));

    const path = there === undefined ? place.slug : `${place.slug}/${there.owner !== null ? configName(parentOf?.slug ?? '?', there.owner) : there.slug}`;
    const answer: PlaceDeleted = {
      path,
      tombstone: mark,
      environments: there === undefined
        ? seen.places.filter((row) => ofPlace(row) && standing(row))
          .map((row) => (row.owner === null ? row.slug : configName(seen.places.find((parent) => parent.id === row.parentId)?.slug ?? '?', row.owner))).sort()
        : personal ? [there.slug] : [there.slug, ...configs.map((row) => (row.owner === null ? row.slug : configName(there.slug, row.owner)))],
      keys,
      versions,
      grants: doomed.map((grant) => ({ member: grant.principal, place: grant.environmentId === null ? place.slug : `${place.slug}/${envSlug(grant.environmentId)}`, role: grant.role }))
        .sort((a, b) => a.member.localeCompare(b.member) || a.place.localeCompare(b.place)),
      references: ended.map((holder) => ({ holder: pathOf(holder), source: pathOf(seen.end.find((row) => row.id === holder.sourceId)) }))
        .sort((a, b) => a.holder.localeCompare(b.holder) || a.source.localeCompare(b.source)),
      stranded,
    };
    return {
      writes: [
        ...(there === undefined ? [amended(projects, place, { slug: mark })] : marks.map(({ row, slug }) => amended(environments, row, { slug }))),
        ...doomed.map((grant) => drop(grants, grant)),
        ...ended.map((holder) => amended(secrets, holder, { sourceId: null, sourceSetAt: null, sourceSetBy: null, updatedAt: new Date(at) })),
      ],
      erase: there === undefined ? { projects: [place] } : { environments: gone },
      entry: {
        ...by(caller, shown),
        action,
        objects: [...new Set([
          `project:${place.id}`,
          ...gone.map((row) => `environment:${row.id}`),
          ...doomed.map((grant) => `principal:${grant.principal}`),
          ...ended.flatMap((holder) => [`secret:${holder.id}`, `secret:${holder.sourceId}`]),
          `principal:${caller.principal}`,
          `credential:${caller.credential.id}`,
        ])],
        detail: {
          path,
          tombstone: mark,
          keys,
          versions,
          grants: doomed.length,
          references: ended.length,
          ...(personal ? { personal: true } : configs.length === 0 ? {} : { personal: configs.map((row) => row.slug) }),
        },
      },
      answer,
    };
  },
});

export const placeOperations: Operations<PlacesChanges> = {
  'project.create': projectCreate,
  'environment.create': environmentCreate,
  'project.update': projectUpdate,
  'project.archive': projectArchive,
  'project.restore': projectRestore,
  'project.move': projectMove,
  'folder.refile': folderRefile,
  'environment.update': environmentUpdate,
  'environment.archive': environmentArchive,
  'environment.restore': environmentRestore,
  'environment.protect': protection(true),
  'environment.unprotect': protection(false),
  'upstream.freeze': freezing(true),
  'upstream.thaw': freezing(false),
  'project.delete': placeDelete,
  'environment.delete': placeDelete,
};
