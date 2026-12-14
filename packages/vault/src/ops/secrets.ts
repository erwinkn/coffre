import { isUserPrincipal, newEnvironmentId, newPairId, newSecretId, newSecretVersionId, type PairHalf } from '@coffre/core/brands';
import type { JsonObject } from '@coffre/core/schemas';
import { randomBytes } from 'node:crypto';

import { allows, useOnly, withinCredential, type Permission } from '@coffre/core/access';
import { formatRecipe, parseRecipe, recipeProblem } from '@coffre/core/recipe';
import type {
  Answers, Asked, KeyOutcome, KeyWrite, MissingDismiss, Nature, Presented, Replaces, SecretPath, SecretPrune,
  SecretRefile, SecretRename, SecretsChanges,
} from '@coffre/core/vault';
import { dismissedKeys, environments, projects, secrets, secretVersions } from '@coffre/db/schema';
import { sql } from 'drizzle-orm';

import { live, type Asking } from '../caller.ts';
import { amended, aside, copying, drop, overweight, part, put, type Operation, type Parts, type Plan, type Refusal, type Seen, type Unsealed, type Value, type Write } from '../change.ts';
import type { Said } from '../entry.ts';
import type { Fresh, Row } from '../rows.ts';
import { natureOf } from '../value.ts';
import type { Deciding } from '../vault.ts';
import { by as attributed } from './asking.ts';
import { placeChain, placeChainPart, placeOf, projectOf, resolveChain } from './chain.ts';
import type { Operations } from './index.ts';
import { isFolder, isJsonObject, isKey, isUuid, long, MOST_KEYS, presented, text } from './input.ts';
import { authenticatedOp, defineOp } from './op.ts';
import { owns } from './places.ts';
import { MAX_PARENTS } from './services.ts';

const VALUE_LENGTH = 64 * 1024;
const WRITE_BYTES = 1024 * 1024;
const VALUE_BYTES = 3 * VALUE_LENGTH;
const NATURES = ['secret', 'sensitive', 'plain'];
const STRICTNESS: readonly Nature[] = ['plain', 'secret', 'sensitive'];
const stricterOf = (a: Nature, b: Nature) => (STRICTNESS.indexOf(a) >= STRICTNESS.indexOf(b) ? a : b);
const MOST_VERSION = 2 ** 31 - 1;
const ASIDE_SUFFIX = 6;

const written = (value: unknown): value is string => long(value, VALUE_LENGTH);

const wrong = () => new TypeError('a write names a place by its slugs, or the caller\'s personal config of it, and 1 to 2,000 keys, each once, with a value of well-formed text, 64 Ki characters at most and 1 MiB in all, a version restored counted as 192 KiB, the most a value weighs, and its nature if any, a version to restore, or a reference to a key by its slugs and name, an archiving or a folder; or alone, a reset to what it inherits or its undoing');

const configSlug = (of: string) => `${of.slice(0, 48)}-p-${randomBytes(4).toString('hex')}`;

function firstBy<T>(rows: readonly T[], key: (row: T) => string) {
  const index = new Map<string, T>();
  for (const row of rows) {
    const name = key(row);
    if (!index.has(name)) index.set(name, row);
  }
  return index;
}

const byName = (row: { environmentId: string; key: string }) => `${row.environmentId} ${row.key}`;

function deniedIn(caller: Asking, environment: Row<typeof environments>, mine: boolean, needs: Iterable<Permission>): Refusal | undefined {
  if (!mine) return [...needs].every((permission) => caller.may(permission, environment)) ? undefined : { refused: 'no_access' };
  if (!caller.principal.startsWith('user:')) return { refused: 'not_a_person' };
  const there = { projectId: environment.projectId, environmentId: environment.id, environmentSlug: environment.slug };
  const permitted = (caller.may('secret.read', environment) || caller.may('secret.use', environment))
    && [...needs].every((permission) => withinCredential(caller.holds, permission === 'secret.read' ? 'secret.use' : permission, there));
  return permitted ? undefined : { refused: 'no_access' };
}

function generatedBy(key: string, generated: unknown): boolean {
  if (!isJsonObject(generated)) return false;
  const { recipe, pair } = generated;
  if (typeof recipe !== 'string' || recipeProblem(recipe) !== null || formatRecipe(parseRecipe(recipe)) !== recipe) return false;
  if (parseRecipe(recipe).kind !== 'pair') return pair === undefined;
  if (!isJsonObject(pair)) return false;
  const { private: privately, public: publicly } = pair;
  return isKey(privately) && isKey(publicly) && privately !== publicly && (key === privately || key === publicly);
}

const located = (path: unknown): path is SecretPath =>
  isJsonObject(path) && text(path.project) && text(path.environment) && isKey(path.key);

const replacing = (replaces: unknown): replaces is Replaces =>
  replaces === null || isUuid(replaces)
  || (isJsonObject(replaces) && Object.keys(replaces).length === 1 && isUuid(replaces.source));

function stale(replaces: Replaces, now: Row<typeof secrets> | null, replaced: ReadonlyMap<string, Row<typeof secretVersions>>): boolean {
  if (replaces === null || typeof replaces === 'object') {
    const source = replaces?.source ?? null;
    return now === null ? source !== null : now.currentVersion !== null || now.sourceId !== source;
  }
  const listed = replaced.get(replaces);
  return now === null || listed?.secretId !== now.id || listed.version !== now.currentVersion;
}

function valid(item: KeyWrite): boolean {
  if (typeof item !== 'object' || item === null || !isKey(item.key)) return false;
  if (item.inherit !== undefined) {
    return typeof item.inherit === 'boolean' && [item.value, item.nature, item.generated, item.replaces, item.restore, item.ref, item.archived, item.folder].every((said) => said === undefined);
  }
  if (!(item.archived === undefined || typeof item.archived === 'boolean') || !(item.folder === undefined || isFolder(item.folder)) || !(item.replaces === undefined || replacing(item.replaces))) return false;
  if (item.value !== undefined) {
    return written(item.value) && (item.nature === undefined || NATURES.includes(item.nature)) && item.ref === undefined && item.restore === undefined && item.archived !== true
      && (item.generated === undefined || (generatedBy(item.key, item.generated) && item.nature !== 'plain'));
  }
  if (item.generated !== undefined) return false;
  if (item.restore !== undefined) return Number.isSafeInteger(item.restore) && item.restore >= 1 && item.restore <= MOST_VERSION && item.nature === undefined && item.ref === undefined && item.archived !== true;
  if (item.ref !== undefined) return located(item.ref) && item.nature === undefined && item.archived !== true;
  if (item.nature !== undefined) return NATURES.includes(item.nature) && item.archived === undefined && item.folder === undefined;
  return item.archived !== undefined || item.folder !== undefined;
}

const secretWrite = defineOp({
  action: 'secret.write',
  parse(input: Asked<'secret.write'>, _vault, shown) {
    const { project: projectSlug, environment: environmentSlug, keys } = input;
    const mine = input.mine ?? false;
    const items = Array.isArray(keys) ? [...keys] : [];
    if (!text(projectSlug) || !text(environmentSlug) || typeof mine !== 'boolean' || items.length === 0 || items.length > MOST_KEYS || !items.every(valid) || new Set(items.map((item) => item.key)).size !== items.length
      || items.reduce((bytes, item) => bytes + (item.value !== undefined ? Buffer.byteLength(item.value) : item.restore !== undefined ? VALUE_BYTES : 0), 0) > WRITE_BYTES) {
      throw wrong();
    }
    const byKey = new Map(items.map((item) => [item.key, item]));
    for (const { key, generated } of items) {
      if (generated === undefined || generated.pair === undefined) continue;
      const { pair } = generated;
      const other = byKey.get(key === pair.private ? pair.public : pair.private)?.generated;
      if (other?.recipe !== generated.recipe || other.pair?.private !== pair.private || other.pair.public !== pair.public) throw wrong();
    }
    const fresh = new Map(items.map((item) => [item.key, { secret: newSecretId(), version: newSecretVersionId() }]));
    const config = { id: newEnvironmentId(), slug: configSlug(environmentSlug) };
    const pairs = new Map(items.flatMap((item) => (item.generated?.pair === undefined ? [] : [[item.generated.pair.private, newPairId()] as const])));
    const needs = new Set<Permission>(items.flatMap((item): Permission[] => [
      ...(item.value !== undefined || item.nature !== undefined || item.restore !== undefined || item.ref !== undefined || item.folder !== undefined || item.inherit !== undefined ? ['secret.write' as const] : []),
      ...(item.archived === undefined ? [] : ['secret.archive' as const]),
      ...(item.archived === false || item.restore !== undefined || item.inherit === false ? ['secret.read' as const] : []),
    ]));
    const archiving = items.flatMap((item) => (item.archived === true || item.inherit === true ? [item.key] : []));
    const bare = items.flatMap((item) => ((item.value !== undefined && item.nature === undefined) || item.restore !== undefined ? [item.key] : []));
    const inheriting = items.flatMap((item) => ([item.value, item.restore, item.ref, item.inherit, item.replaces].some((said) => said !== undefined) || item.archived === false ? [item.key] : []));
    const markPairs = items.flatMap((item) => (item.value === undefined && item.nature !== undefined ? [{ key: item.key, nature: item.nature }] : []));
    const marks = markPairs.map((m) => m.key);
    const resolving = [...inheriting, ...marks];
    const restores = items.flatMap((item) => (item.restore === undefined ? [] : [{ key: item.key, version: item.restore }]));
    const replacingIds = items.flatMap((item) => (typeof item.replaces === 'string' ? [item.replaces] : []));
    const refs = items.flatMap((item) => (item.ref === undefined ? [] : [{ key: item.key, to: item.ref }]));
    const stopping = [...archiving, ...refs.map((ref) => ref.key), ...restores.map((each) => each.key)];
    const returning = items.flatMap((item) => (item.archived === false || item.inherit === false ? [item.key] : []));
    const sourced = [...new Set([...bare, ...returning])];
    const slugs = [...new Set([projectSlug, ...refs.map((ref) => ref.to.project)])];
    const { project, named, here, environment: environmentPart } = placeChainPart(shown.token, projectSlug, environmentSlug, mine);
    const marked = copying(sql`(${secretVersions.secretId}, ${secretVersions.version}) IN (SELECT s.id, s.current_version FROM secrets s
      JOIN unnest(${sql.param(markPairs.map((m) => m.key))}::text[], ${sql.param(markPairs.map((m) => m.nature))}::text[]) AS m (key, nature) ON m.key = s.key
      WHERE s.project_id = ${project} AND s.environment_id = ${here} AND s.current_version IS NOT NULL AND s.nature IS DISTINCT FROM m.nature)`);
    return {
      projectSlug, environmentSlug, mine, items, fresh, config, pairs, needs, marks, resolving, restores,
      replacingIds, refs, stopping, returning, sourced, slugs, project, named, here, environmentPart, marked,
    };
  },
  projects: ({ slugs, project, here, returning }) =>
    sql`(SELECT p.id FROM projects p WHERE p.slug = ANY(${sql.param(slugs)}::text[])
      UNION SELECT src.project_id FROM secrets s JOIN secrets src ON src.id = s.source_id WHERE s.project_id = ${project} AND s.environment_id = ${here} AND s.key = ANY(${sql.param(returning)}::text[]))`,
  read({ mine, items, resolving, restores, replacingIds, refs, stopping, sourced, slugs, project, named, here, environmentPart, marked }) {
    const chain = placeChain(sql`${resolving.length > 0 || mine ? sql`true` : sql`false`} AND (e.id = ${here} OR e.id = ${named})`, MAX_PARENTS + (mine ? 1 : 0));
    const readers = sql`(SELECT r.id FROM secrets r WHERE r.source_id IN (SELECT s.id FROM secrets s WHERE s.project_id = ${project} AND s.environment_id = ${here} AND s.key = ANY(${sql.param(stopping)}::text[])))`;
    const sourcePlaces = sql`(SELECT e.id FROM environments e JOIN projects p ON p.id = e.project_id WHERE (p.slug, e.slug) IN (SELECT * FROM unnest(${sql.param(refs.map((ref) => ref.to.project))}::text[], ${sql.param(refs.map((ref) => ref.to.environment))}::text[])))`;
    return {
      project: part(projects, sql`${projects.slug} = ANY(${sql.param(slugs)}::text[])`),
      environment: environmentPart,
      secret: part(secrets, sql`${secrets.projectId} = ${project} AND ${secrets.environmentId} = ${here} AND ${secrets.key} = ANY(${sql.param(items.map((item) => item.key))}::text[])`),
      parent: part(environments, sql`${environments.id} IN ${chain} AND ${environments.id} IS DISTINCT FROM ${here}`),
      inherited: part(secrets, sql`${secrets.projectId} = ${project} AND ${secrets.environmentId} IN ${chain} AND ${secrets.environmentId} IS DISTINCT FROM ${here} AND ${secrets.key} = ANY(${sql.param(resolving)}::text[])`),
      dismissed: part(dismissedKeys, sql`${dismissedKeys.environmentId} IN ${chain} AND ${dismissedKeys.key} = ANY(${sql.param(resolving)}::text[])`),
      source: part(secrets, sql`${secrets.id} IN (SELECT s.source_id FROM secrets s WHERE s.project_id = ${project} AND s.environment_id IN ${chain} AND s.key = ANY(${sql.param(sourced)}::text[]))`),
      target: part(secrets, sql`${secrets.id} IN (SELECT s.id FROM secrets s JOIN environments e ON e.id = s.environment_id JOIN projects p ON p.id = e.project_id
        WHERE (p.slug, e.slug, s.key) IN (SELECT * FROM unnest(${sql.param(refs.map((ref) => ref.to.project))}::text[], ${sql.param(refs.map((ref) => ref.to.environment))}::text[], ${sql.param(refs.map((ref) => ref.to.key))}::text[])))`),
      targetPlace: part(environments, sql`${environments.id} IN ${sourcePlaces}`),
      reader: part(secrets, sql`${secrets.id} IN ${readers}`),
      readerPlace: part(environments, sql`${environments.id} IN (SELECT r.environment_id FROM secrets r WHERE r.id IN ${readers})`),
      readerProject: part(projects, sql`${projects.id} IN (SELECT r.project_id FROM secrets r WHERE r.id IN ${readers})`),
      version: part(secretVersions, sql`(${secretVersions.secretId}, ${secretVersions.version}) IN (SELECT s.id, r.version FROM secrets s
        JOIN unnest(${sql.param(restores.map((each) => each.key))}::text[], ${sql.param(restores.map((each) => each.version))}::int[]) AS r (key, version) ON r.key = s.key
        WHERE s.project_id = ${project} AND s.environment_id = ${here}
        UNION SELECT s.id, s.versions FROM secrets s WHERE s.project_id = ${project} AND s.environment_id = ${here} AND s.key = ANY(${sql.param(restores.map((each) => each.key))}::text[])
        UNION SELECT f.secret_id, (SELECT c.version FROM secret_versions c WHERE c.secret_id = f.secret_id AND c.first_written_at = f.first_written_at
            ORDER BY CASE WHEN EXISTS (SELECT 1 FROM secret_versions o JOIN secret_versions e ON e.secret_id = o.secret_id AND e.first_written_at = o.first_written_at AND e.version < o.version
              WHERE o.secret_id = f.secret_id AND o.first_written_at = f.first_written_at AND o.created_at = o.first_written_at)
            THEN c.sensitive::int * 2 + (c.plaintext IS NULL)::int ELSE 0 END DESC, c.version DESC LIMIT 1)
          FROM secret_versions f JOIN secrets s ON s.id = f.secret_id
          JOIN unnest(${sql.param(restores.map((each) => each.key))}::text[], ${sql.param(restores.map((each) => each.version))}::int[]) AS r (key, version) ON r.key = s.key AND r.version = f.version
          WHERE s.project_id = ${project} AND s.environment_id = ${here})`),
      marked: marked.part,
      replaced: part(secretVersions, sql`${secretVersions.id} = ANY(${sql.param(replacingIds)}::uuid[])`),
    };
  },
  beside: ({ marks, marked }) => (marks.length > 0 ? { weighed: marked.weighed } : undefined),
  denied: ({ projectSlug, environmentSlug }) => ({
    action: (code) => (code === 'not_owner' ? 'secret.loosen' : 'secret.write'),
    where: { project: projectSlug, environment: environmentSlug },
    objects: (seen) => {
      const { place, environment, config: own } = placeOf(projectSlug, environmentSlug)(seen);
      return [...(place === undefined ? [] : [`project:${place.id}`]), ...[environment, own].flatMap((row) => (row === undefined ? [] : [`environment:${row.id}`]))];
    },
  }),
  decide({ parsed: { projectSlug, environmentSlug, mine, items, fresh, config, pairs, needs, marks, refs }, caller, seen, at, unsealed, beside, shown }) {
    const now = new Date(at);
    const { place, environment: named, config: own } = placeOf(projectSlug, environmentSlug)(seen);
    if (place === undefined || named === undefined || named.owner !== null) return { refused: 'no_access' };
    const denied = deniedIn(caller, named, mine, needs);
    if (denied !== undefined) return denied;
    if (marks.length > 0 && overweight(beside?.weighed)) return { refused: 'too_much_to_copy' };
    let environment: Fresh<typeof environments> = named;
    let made: Fresh<typeof environments> | undefined;
    if (mine) {
      if (refs.length > 0) return { refused: 'no_access' };
      if (!isUserPrincipal(caller.principal)) return { refused: 'not_a_person' };
      if (own !== undefined && own.owner !== caller.principal) return { refused: 'unreadable' };
      if (own !== undefined && !live(own)) return { refused: 'no_access' };
      if (own !== undefined) environment = own;
      else if (unsealed.environment > 0) return { refused: 'unreadable' };
      else if (!items.some((item) => item.value !== undefined)) return { refused: 'unknown_key' };
      else {
        const chained = resolveChain(named, seen.parent, 'extend');
        if ('refused' in chained) return chained;
        environment = made = { id: config.id, projectId: place.id, slug: config.slug, name: config.slug, createdAt: now, archivedAt: null, parentId: named.id, owner: caller.principal, protected: false, frozenCredentials: [] };
      }
    }
    if (unsealed.secret > 0) return { refused: 'unreadable' };
    const projectsBySlug = firstBy(seen.project.filter(live), (row) => row.slug);
    const placesBySlug = firstBy(seen.targetPlace.filter(live), (row) => `${row.projectId} ${row.slug}`);
    const targetRows = firstBy(seen.target, (row) => `${row.projectId} ${byName(row)}`);
    const targets = new Map<string, { row: Row<typeof secrets>; where: Row<typeof environments> }>();
    for (const { key, to } of refs) {
      const whose = projectsBySlug.get(to.project);
      const where = whose && placesBySlug.get(`${whose.id} ${to.environment}`);
      if (where === undefined || where.owner !== null || !caller.may('secret.read', where)) return { refused: 'no_access' };
      const row = targetRows.get(`${where.projectId} ${where.id} ${to.key}`);
      if (row === undefined) return { refused: unsealed.target > 0 ? 'unreadable' : 'unknown_key' };
      targets.set(key, { row, where });
    }

    const held = new Map(seen.secret.map((row) => [row.key, row]));
    const sources = new Map(seen.source.map((row) => [row.id, row]));
    const parents = new Map(seen.parent.map((row) => [row.id, row]));
    const inherited = new Map(seen.inherited.filter((row) => row.archivedAt === null).map((row) => [`${row.environmentId} ${row.key}`, row]));
    const dismissed = firstBy(seen.dismissed.filter((row) => row.restoredAt === null), byName);
    const blind = unsealed.parent + unsealed.inherited + unsealed.dismissed > 0;
    const passedDown = (key: string, as?: 'read' | 'reset'): Row<typeof secrets> | null | undefined => {
      if (blind) return undefined;
      const deepest = MAX_PARENTS + (environment.owner === null ? 0 : 1);
      for (let layer = environment, depth = 0; !(dismissed.has(`${layer.id} ${key}`) && !(as === 'reset' && layer === environment)) && layer.parentId !== null; depth += 1) {
        const parent = parents.get(layer.parentId);
        if (parent === undefined || parent.projectId !== place.id || depth >= deepest) return undefined;
        if (as !== undefined && !live(parent)) return null;
        const row = inherited.get(`${parent.id} ${key}`);
        if (row !== undefined) return row;
        layer = parent;
      }
      return null;
    };
    const writes: Write[] = [];
    const sealed: Value[] = [];
    const vouched: Row<typeof secretVersions>[] = [];
    const lineEntries: { secretId: string; line: JsonObject }[] = [];
    const leaves = new Map<string, Fresh<typeof secrets>>();
    const answered: [string, { version: number; nature: Nature }][] = [];
    const outcomes: [string, KeyOutcome][] = [];
    const referring = new Set<string>();
    const reactivated = new Set<string>();
    const versions = new Map(seen.version.map((row) => [`${row.secretId} ${row.version}`, row]));
    const current = new Map(seen.marked.map((row) => [`${row.secretId} ${row.version}`, row]));
    const replaced = firstBy(seen.replaced, (row) => row.id);
    let loosened = false;
    for (const { key, value, nature: asked, generated, replaces, restore, ref, archived, folder, inherit } of items) {
      const ids = fresh.get(key);
      if (ids === undefined) return { refused: 'invalid' };
      const was = held.get(key) ?? null;
      if (replaces !== undefined) {
        const active = was !== null && was.archivedAt === null ? was : passedDown(key, 'read');
        if (active === undefined) return { refused: 'unreadable' };
        if (stale(replaces, active, replaced)) return { refused: 'stale' };
      }
      if (value === undefined && asked !== undefined) {
        if (was === null) {
          const down = passedDown(key, 'read');
          if (down === undefined) return { refused: 'unreadable' };
          return { refused: down === null ? 'unknown_key' : 'inherited_key' };
        }
        if (was.archivedAt !== null) return { refused: 'archived' };
        if (was.sourceId !== null) return { refused: 'is_reference' };
        if (was.currentVersion === null || was.nature === null) return { refused: 'no_value' };
        if (asked === was.nature) {
          answered.push([key, { version: was.currentVersion, nature: asked }]);
          outcomes.push([key, 'unchanged']);
          continue;
        }
        if (stricterOf(asked, was.nature) === was.nature) {
          if (asked === 'plain') return { refused: 'looser' };
          if (!owns(caller, place.id)) return { refused: 'not_owner' };
          loosened = true;
        }
        const from = current.get(`${was.id} ${was.currentVersion}`);
        if (from === undefined) return { refused: 'unreadable' };
        const { mac: _, ...kept } = was;
        const version = kept.versions + 1;
        const secret = { ...kept, versions: version, currentVersion: version, updatedAt: now, nature: asked };
        sealed.push({ version: { id: ids.version, secretId: was.id, version, createdAt: now, createdBy: caller.principal, sensitive: asked === 'sensitive', firstWrittenAt: from.firstWrittenAt, plaintext: null }, copy: from });
        answered.push([key, { version, nature: asked }]);
        outcomes.push([key, 'changed']);
        writes.push(put(secrets, secret, was));
        leaves.set(secret.id, secret);
        lineEntries.push({ secretId: was.id, line: { key, secret: was.id, version, nature: asked, was: was.nature, kept: was.currentVersion } });
        continue;
      }
      if (was === null && value === undefined && ref === undefined) return { refused: 'unknown_key' };
      const down = inherit === undefined && !(was?.archivedAt != null && (value !== undefined || restore !== undefined || ref !== undefined) && archived !== false) ? null : passedDown(key, 'reset');
      if (down === undefined) return { refused: 'unreadable' };
      if (inherit !== undefined && down === null) return { refused: 'not_inherited' };
      if (inherit === undefined && down === null && was?.archivedAt != null && (value !== undefined || restore !== undefined || ref !== undefined) && archived !== false) return { refused: 'archived' };
      const archiving = inherit ?? (down === null ? archived : false);
      const { mac: _, ...kept } = was ?? { mac: null, id: ids.secret, projectId: place.id, environmentId: environment.id, key, createdAt: now, updatedAt: now, versions: 0, currentVersion: null, minVersion: null, archivedAt: null, folder: null, sourceId: null, sourceSetAt: null, sourceSetBy: null, nature: null, recipe: null, pairId: null, pairHalf: null };
      let secret: Fresh<typeof secrets> = { ...kept, archivedAt: archiving === undefined ? kept.archivedAt : archiving ? (kept.archivedAt ?? now) : null, folder: folder === undefined ? kept.folder : folder };
      const line: JsonObject = { key, secret: secret.id };
      if (value !== undefined || restore !== undefined) {
        const from = restore === undefined ? undefined : versions.get(`${kept.id} ${restore}`);
        const newest = restore === undefined ? undefined : versions.get(`${kept.id} ${kept.versions}`);
        if (restore !== undefined && (restore > kept.versions || (kept.minVersion !== null && restore < kept.minVersion))) return { refused: 'unknown_version' };
        if (restore !== undefined && (from === undefined || newest === undefined)) return { refused: 'unreadable' };
        const currentRows = asked !== undefined ? [] : was === null ? [passedDown(key)] : was.archivedAt === null ? [kept] : [kept, passedDown(key)];
        const natures = currentRows.map((row) => (row == null || row.sourceId === null ? row : sources.get(row.sourceId)));
        if (natures.includes(undefined)) return { refused: 'unreadable' };
        const unsaid = restore !== undefined && kept.currentVersion !== kept.versions ? newest : undefined;
        if (unsaid !== undefined && unsaid !== from) vouched.push(unsaid);
        const dated = from === undefined ? [] : seen.version.filter((row) => row.secretId === kept.id && row.firstWrittenAt.getTime() === from.firstWrittenAt.getTime());
        const copy = from === undefined ? undefined : dated.reduce((pick, row) => {
          const [a, b] = [natureOf(row), natureOf(pick)];
          return a !== b ? (stricterOf(a, b) === a ? row : pick) : row.version > pick.version ? row : pick;
        }, from);
        for (const row of dated) if (row !== from && row !== unsaid) vouched.push(row);
        const sticks = natures.some((row) => row?.nature === 'sensitive') || unsaid?.sensitive === true;
        const plain = generated === undefined && environment.owner !== null && natures.at(-1)?.nature === 'plain';
        const nature: Nature = asked ?? (sticks ? 'sensitive' : from !== undefined && copy !== undefined ? stricterOf(natureOf(from), natureOf(copy)) : plain ? 'plain' : 'secret');
        const version = kept.versions + 1;
        const pairHalf: PairHalf = key === generated?.pair?.private ? 'private' : 'public';
        const pairId = generated?.pair === undefined ? undefined : pairs.get(generated.pair.private);
        const pair = pairId === undefined ? null : { id: pairId, half: pairHalf };
        secret = { ...secret, versions: version, currentVersion: version, updatedAt: now, sourceId: null, sourceSetAt: null, sourceSetBy: null, nature, recipe: generated?.recipe ?? null, pairId: pair?.id ?? null, pairHalf: pair?.half ?? null };
        const row = { id: ids.version, secretId: secret.id, version, createdAt: now, createdBy: caller.principal, sensitive: nature === 'sensitive' };
        if (from === undefined) {
          if (value === undefined) return { refused: 'unreadable' };
          sealed.push({ version: { ...row, firstWrittenAt: now, plaintext: nature === 'plain' ? value : null }, text: Buffer.from(value) });
        } else {
          sealed.push({ version: { ...row, firstWrittenAt: from.firstWrittenAt, plaintext: nature === 'plain' ? from.plaintext : null }, copy: from });
        }
        answered.push([key, { version, nature }]);
        Object.assign(line, { version, nature }, was === null ? { made: true } : {}, restore === undefined ? {} : { restored: restore }, was?.sourceId == null ? {} : { source: was.sourceId },
          generated === undefined ? {} : { recipe: generated.recipe }, pair === null ? {} : { pair: pair.id, half: pair.half });
      }
      const target = ref === undefined ? undefined : targets.get(key)?.row;
      if (target !== undefined && kept.sourceId !== target.id) {
        secret = { ...secret, updatedAt: now, sourceId: target.id, sourceSetAt: now, sourceSetBy: caller.principal, currentVersion: null, nature: null, recipe: null, pairId: null, pairHalf: null };
        Object.assign(line, { refers: target.id }, was === null ? { made: true } : {}, was?.sourceId == null ? {} : { source: was.sourceId });
        referring.add(key);
      }
      if ((secret.archivedAt === null) !== (kept.archivedAt === null)) line.archived = secret.archivedAt !== null;
      if (was !== null && was.archivedAt !== null && secret.archivedAt === null) {
        reactivated.add(key);
        if (ref === undefined && secret.sourceId !== null) {
          const src = sources.get(secret.sourceId);
          if (src === undefined && unsealed.source > 0) return { refused: 'unreadable' };
          if (src !== undefined && src.projectId !== place.id && src.nature === 'sensitive' && !owns(caller, src.projectId)) return { refused: 'reference_not_owner' };
        }
      }
      if (inherit !== undefined && line.archived !== undefined) line.reset = inherit;
      if (secret.folder !== kept.folder) line.folder = secret.folder;
      const removal = dismissed.get(`${environment.id} ${key}`);
      if (removal !== undefined && secret.archivedAt === null && (line.version !== undefined || line.refers !== undefined || line.archived === false)) {
        writes.push(amended(dismissedKeys, removal, { restoredAt: now, restoredBy: caller.principal }));
        line.dismissed = false;
      }
      const sameVersion = was !== null && was.currentVersion !== null ? was.currentVersion : null;
      const same = value !== undefined && was !== null && sameVersion !== null && was.recipe === null && was.pairId === null
        && was.nature === secret.nature && Object.keys(line).length === 4;
      outcomes.push([key, was === null ? 'added' : same && sameVersion !== null ? { compare: { secret: was.id, version: sameVersion } }
        : line.archived === true ? 'archived' : Object.keys(line).length === 2 ? 'unchanged' : 'changed']);
      if (Object.keys(line).length === 2) continue;
      writes.push(put(secrets, secret, was));
      leaves.set(secret.id, secret);
      lineEntries.push({ secretId: secret.id, line });
    }
    const gone = (row: { slug: string; archivedAt: Date | null } | undefined) => row !== undefined && !live(row);
    const deleted = (row: { slug: string } | undefined) => row !== undefined && row.slug.includes('~');
    const readerPlaces = firstBy(seen.readerPlace, (row) => row.id);
    const readerProjects = firstBy(seen.readerProject, (row) => row.id);
    const reading = new Set<string>();
    const crossReferred = new Set<string>();
    for (const row of [...seen.reader, ...leaves.values()]) {
      const reader = leaves.get(row.id) ?? row;
      if (reader.sourceId === null) continue;
      const readerPlace = readerPlaces.get(reader.environmentId);
      const readerProject = readerProjects.get(reader.projectId);
      if (reader.archivedAt === null && !gone(readerPlace) && !gone(readerProject)) reading.add(reader.sourceId);
      if (reader.projectId !== place.id && !deleted(readerPlace) && !deleted(readerProject)) crossReferred.add(reader.sourceId);
    }
    if (lineEntries.some(({ secretId, line }) => line.archived === true && reading.has(secretId))) return { refused: 'referenced' };
    if (lineEntries.some(({ secretId, line }) => line.restored !== undefined && line.nature === 'sensitive' && crossReferred.has(secretId)) && !owns(caller, place.id)) {
      return { refused: 'reference_not_owner' };
    }
    const also = new Set<string>();
    for (const { key } of refs) {
      const targetEntry = targets.get(key);
      const holder = held.get(key)?.id ?? fresh.get(key)?.secret;
      if (targetEntry === undefined || holder === undefined) return { refused: 'unknown_key' };
      const { row, where } = targetEntry;
      const source = leaves.get(row.id) ?? row;
      if (source.archivedAt !== null) return { refused: 'unknown_key' };
      if (source.id === holder) return { refused: 'reference_to_itself' };
      if (source.sourceId !== null) return { refused: 'reference_to_reference' };
      if (reading.has(holder)) return { refused: 'referenced' };
      if (source.nature === 'sensitive' && !caller.may('secret.use', where)) return { refused: 'no_access' };
      if (source.nature !== 'plain' && useOnly(caller.holds, { projectId: source.projectId, environmentId: source.environmentId, secretId: source.id })) return { refused: 'use_only' };
      if (source.nature === 'sensitive' && where.projectId !== place.id && (referring.has(key) || reactivated.has(key)) && !owns(caller, where.projectId)) return { refused: 'reference_not_owner' };
      if (referring.has(key) || reactivated.has(key)) for (const object of [`project:${where.projectId}`, `environment:${where.id}`, `secret:${source.id}`]) also.add(object);
    }
    return {
      writes: made === undefined ? writes : [put(environments, made), ...writes],
      values: sealed,
      vouched,
      entry: {
        action: loosened ? 'secret.loosen' : 'secret.write',
        ...attributed(caller, shown),
        objects: [...new Set([...keyObjects(caller, place, environment, mine ? named : undefined),
          ...lineEntries.map(({ secretId }) => `secret:${secretId}`), ...also])],
        detail: { ...(mine ? { personal: named.slug } : {}), ...(made === undefined ? {} : { made: made.slug }), keys: lineEntries.map(({ line }) => line) },
      },
      answer: { keys: Object.fromEntries(answered), outcomes: Object.fromEntries(outcomes) },
    };
  },
});

function keyObjects(caller: Asking, project: { id: string }, environment: { id: string }, personal?: { id: string }) {
  return [
    `project:${project.id}`, `environment:${environment.id}`, ...(personal ? [`environment:${personal.id}`] : []),
    `principal:${caller.principal}`, `credential:${caller.credential.id}`,
  ];
}

function keyReads(token: Buffer, slug: string, name: string, mine: boolean) {
  const { project, here, environment } = placeChainPart(token, slug, name, mine);
  const base = { project: part(projects, sql`${projects.slug} = ${slug}`), environment };
  return { project, here, base };
}

type KeyBase = ReturnType<typeof keyReads>['base'];
type KeyEdit = SecretRename | SecretPrune | SecretRefile | MissingDismiss;

function editKeys<P extends KeyBase, A>(
  input: KeyEdit, shown: ReturnType<typeof presented>, vault: Deciding, read: P,
  decide: (context: {
    caller: Asking; place: Row<typeof projects>; named: Row<typeof environments>; environment: Row<typeof environments>;
    seen: Seen<P>; unsealed: Unsealed<P>; at: number;
  }) => Plan<NoInfer<A>> | Refusal,
): Operation<Parts, A> {
  const { project, environment, mine = false, op } = input;
  const placed = placeOf(project, environment);
  const over = op === 'missing.dismiss' && input.keys.length > MOST_KEYS;
  return authenticatedOp(shown, vault, {
    action: op, projects: projectOf(project), read,
    denied: {
      where: { project, environment },
      objects: (seen) => {
        const { place, environment: named, config } = placed(seen);
        return [
          ...(place === undefined ? [] : [`project:${place.id}`]),
          ...(named === undefined ? [] : [`environment:${named.id}`]),
          ...(mine && op !== 'secret.refile' && config !== undefined ? [`environment:${config.id}`] : []),
        ];
      },
    },
    decide({ caller, seen, at, unsealed }) {
      const { place, environment: named, config } = placed(seen);
      if (place === undefined || named === undefined || named.owner !== null) return { refused: 'no_access' };
      const denied = deniedIn(caller, named, mine, ['secret.write']);
      if (denied !== undefined) return denied;
      if (over) return { refused: 'too_many_dismissals' };
      if (!mine) return decide({ caller, place, named, environment: named, seen, unsealed, at });
      if (config === undefined) {
        if (unsealed.environment > 0) return { refused: 'unreadable' };
        return { refused: op === 'secret.refile' ? 'no_folder' : op === 'missing.dismiss' ? 'no_config' : 'unknown_key' };
      }
      if (config.owner !== caller.principal) return { refused: 'unreadable' };
      if (!live(config)) return { refused: 'no_access' };
      return decide({ caller, place, named, environment: config, seen, unsealed, at });
    },
  });
}

function secretRename(input: Presented & SecretRename, vault: Deciding): Operation<Parts, Answers['secret.rename']> {
  const shown = presented(input);
  const { project: projectSlug, environment: environmentSlug, key, to, replaces } = input;
  const mine = input.mine ?? false;
  if (!text(projectSlug) || !text(environmentSlug) || typeof mine !== 'boolean' || !isKey(key) || !isKey(to)
    || !(replaces === undefined || replacing(replaces))) {
    throw new TypeError('a key is renamed by its place\'s slugs, or the caller\'s personal config of it, its name and the one it takes, each as a key is named, and what it replaces, as a write says it');
  }
  const { project, here, base } = keyReads(shown.token, projectSlug, environmentSlug, mine);
  const stem = to.slice(0, 128 - ASIDE_SUFFIX);
  const namedCol = (column: typeof secrets.key | typeof dismissedKeys.key) => sql`(${column} = ${key} OR starts_with(${column}, ${stem}))`;
  const below = sql`(WITH RECURSIVE below (id) AS (
    SELECT e.id FROM environments e WHERE e.parent_id = ${here}
    UNION SELECT e.id FROM environments e JOIN below ON e.parent_id = below.id
  ) SELECT id FROM below)`;
  const above = placeChain(sql`e.id = ${here}`);
  const read = {
    ...base,
    environments: part(environments, sql`${environments.projectId} = ${project}`),
    secret: part(secrets, sql`${secrets.projectId} = ${project} AND (${secrets.environmentId} = ${here} OR ${secrets.environmentId} IN ${below}) AND ${namedCol(secrets.key)}`),
    inherited: part(secrets, sql`${secrets.projectId} = ${project} AND ${secrets.environmentId} IN ${above} AND ${secrets.environmentId} IS DISTINCT FROM ${here} AND starts_with(${secrets.key}, ${stem})`),
    dismissed: part(dismissedKeys, sql`(${dismissedKeys.environmentId} = ${here} OR ${dismissedKeys.environmentId} IN ${below}) AND ${namedCol(dismissedKeys.key)}`),
    reader: part(secrets, sql`${secrets.sourceId} IN (SELECT s.id FROM secrets s WHERE s.project_id = ${project} AND s.environment_id = ${here} AND s.key = ${to})`),
    replaced: part(secretVersions, sql`${secretVersions.id} = ANY(${sql.param(typeof replaces === 'string' ? [replaces] : [])}::uuid[])`),
  };
  return editKeys(input, shown, vault, read, ({ caller, place, named, environment, seen, unsealed, at }) => {
    if (unsealed.environments + unsealed.secret + unsealed.dismissed > 0) return { refused: 'unreadable' };
    const keys = new Map<string, Map<string, Row<typeof secrets>>>();
    for (const found of seen.secret) {
      const layer = keys.get(found.environmentId);
      if (layer === undefined) keys.set(found.environmentId, new Map([[found.key, found]]));
      else if (!layer.has(found.key)) layer.set(found.key, found);
    }
    const row = keys.get(environment.id)?.get(key);
    if (row === undefined) return { refused: 'unknown_key' };
    if (replaces !== undefined && stale(replaces, row.archivedAt === null ? row : null, firstBy(seen.replaced, (version) => version.id))) return { refused: 'stale' };
    if (row.archivedAt !== null) return { refused: 'archived' };
    const entry = (lines: JsonObject[], secretIds: string[], forks: string[]): Said => ({
      action: 'secret.rename',
      ...attributed(caller, shown),
      objects: [...new Set([...keyObjects(caller, place, environment, mine ? named : undefined),
        ...secretIds.map((id) => `secret:${id}`), ...forks.map((id) => `environment:${id}`)])],
      detail: { ...(mine ? { personal: named.slug } : {}), key, to, changes: lines },
    });
    if (to === key) return { writes: [], entry: entry([], [], []), answer: { id: row.id } };
    const now = new Date(at);
    const actor = caller.principal;
    const tree = seen.environments.filter((layer) => layer.projectId === place.id);
    const under = new Set<string>([environment.id]);
    for (let size = 0; size < under.size;) {
      size = under.size;
      for (const layer of tree) if (layer.parentId !== null && under.has(layer.parentId)) under.add(layer.id);
    }
    const forks = tree.filter((layer) => layer.id !== environment.id && under.has(layer.id)).sort((a, b) => (a.slug < b.slug ? -1 : 1));

    const taken = keys.get(environment.id)?.get(to);
    if (taken !== undefined) {
      if (taken.sourceId !== row.id || taken.archivedAt !== null || taken.versions > 0 || row.sourceId !== null) return { refused: 'duplicate_key' };
      if (seen.reader.length > 0 || unsealed.reader > 0) return { refused: 'duplicate_key' };
      if (seen.secret.some((found) => found.environmentId !== environment.id && under.has(found.environmentId) && found.key === key)) return { refused: 'duplicate_key_below' };
      const lines = [{ secret: taken.id, environment: environment.id, key: to, replaced: true }, { secret: row.id, environment: environment.id, key, to }];
      return { writes: [{ ...drop(secrets, taken), first: true }, amended(secrets, row, { key: to, updatedAt: now })], entry: entry(lines, [taken.id, row.id], []), answer: { id: row.id } };
    }
    const layers = new Map([environment, ...forks].map((layer) => [layer.id, layer]));
    const writes: Write[] = [amended(secrets, row, { key: to, updatedAt: now })];
    const lines: JsonObject[] = [{ secret: row.id, environment: environment.id, key, to }];
    const secretIds: string[] = [row.id];
    const dismissals = firstBy(seen.dismissed, byName);
    const dismissal = (where: string, name: string) => dismissals.get(`${where} ${name}`);
    const revive = (where: string, name: string) => {
      const off = dismissal(where, name);
      if (off === undefined || off.restoredAt !== null) return;
      writes.push(amended(dismissedKeys, off, { restoredAt: now, restoredBy: actor }));
      lines.push({ environment: where, key: name, dismissed: false });
    };
    revive(environment.id, to);
    const asideIn = (config: Row<typeof environments>): string | undefined => {
      const used = new Set([to, ...seen.inherited.map((found) => found.key)]);
      for (let layer: Row<typeof environments> | undefined = config; layer !== undefined; layer = layer.id === environment.id || layer.parentId === null ? undefined : layers.get(layer.parentId)) {
        for (const name of keys.get(layer.id)?.keys() ?? []) used.add(name);
      }
      for (let n = 2; `_${n}`.length <= ASIDE_SUFFIX; n++) {
        const name = `${to.slice(0, 128 - `_${n}`.length)}_${n}`;
        if (!used.has(name)) return name;
      }
      return undefined;
    };
    const touched: string[] = [];
    for (const fork of forks) {
      const own = keys.get(fork.id)?.get(key);
      const conflict = keys.get(fork.id)?.get(to);
      const before = lines.length;
      if (conflict !== undefined) {
        if (fork.owner === null) return { refused: 'duplicate_key_below' };
        const moved = asideIn(fork);
        if (moved === undefined) return { refused: 'duplicate_key_below' };
        writes.push(aside(secrets, conflict, { key: moved, updatedAt: now }));
        lines.push({ secret: conflict.id, environment: fork.id, key: to, to: moved, aside: true });
        secretIds.push(conflict.id);
        if (conflict.archivedAt === null) revive(fork.id, moved);
      }
      if (own !== undefined) {
        writes.push(amended(secrets, own, { key: to, updatedAt: now }));
        lines.push({ secret: own.id, environment: fork.id, key, to });
        secretIds.push(own.id);
      }
      const off = dismissal(fork.id, key);
      if (off !== undefined && off.restoredAt === null) {
        const there = dismissal(fork.id, to);
        const dismissed = { dismissedAt: now, dismissedBy: actor, restoredAt: null, restoredBy: null };
        writes.push(amended(dismissedKeys, off, { restoredAt: now, restoredBy: actor }));
        writes.push(there === undefined ? put(dismissedKeys, { environmentId: fork.id, key: to, ...dismissed }) : amended(dismissedKeys, there, dismissed));
        lines.push({ environment: fork.id, key, to, dismissed: true });
      } else revive(fork.id, to);
      if (lines.length > before) touched.push(fork.id);
    }
    if (unsealed.inherited > 0 && lines.some((line) => line.aside === true)) return { refused: 'unreadable' };
    return { writes, entry: entry(lines, secretIds, touched), answer: { id: row.id } };
  });
}

function secretRefile(input: Presented & SecretRefile, vault: Deciding): Operation<Parts, Answers['secret.refile']> {
  const shown = presented(input);
  const { project: projectSlug, environment: environmentSlug, folder: from, to } = input;
  const mine = input.mine ?? false;
  if (!text(projectSlug) || !text(environmentSlug) || typeof mine !== 'boolean' || from === null || !isFolder(from) || to === undefined || !isFolder(to)) {
    throw new TypeError('a folder of keys is named by its place\'s slugs, or the caller\'s personal config of it, and its name, and renamed to one of 1 to 64 characters, with no "/", no control character and no space at either end, or emptied');
  }
  const { project, here, base } = keyReads(shown.token, projectSlug, environmentSlug, mine);
  const read = {
    ...base,
    keys: part(secrets, sql`${secrets.projectId} = ${project} AND ${secrets.environmentId} = ${here}`),
  };
  return editKeys(input, shown, vault, read, ({ caller, place, named, environment, seen, unsealed }) => {
    if (unsealed.keys > 0) return { refused: 'unreadable' };
    const there = seen.keys.filter((row) => row.environmentId === environment.id && row.folder === from);
    if (there.length === 0) return { refused: 'no_folder' };
    const moved = there.map((row) => row.key).sort();
    return {
      writes: to === from ? [] : there.map((row) => amended(secrets, row, { folder: to })),
      entry: {
        action: 'secret.refile',
        ...attributed(caller, shown),
        objects: [...keyObjects(caller, place, environment, mine ? named : undefined), ...there.map((row) => `secret:${row.id}`)],
        detail: { ...(mine ? { personal: named.slug } : {}), folder: from, to, keys: moved },
      },
      answer: { moved },
    };
  });
}

const referenceBreak = defineOp({
  action: 'reference.break',
  parse(input: Asked<'reference.break'>, _vault, shown) {
    const { project: projectSlug, environment: environmentSlug, key } = input;
    if (!text(projectSlug) || !text(environmentSlug) || !isKey(key)) throw new TypeError('a reference is broken by its key, named by its place\'s slugs and its name');
    const { project, here, environment } = placeChainPart(shown.token, projectSlug, environmentSlug, false);
    const source = sql`(SELECT s.source_id FROM secrets s WHERE s.project_id = ${project} AND s.environment_id = ${here} AND s.key = ${key})`;
    const sourceProject = sql`(SELECT s.project_id FROM secrets s WHERE s.id IN ${source})`;
    return { projectSlug, environmentSlug, key, project, here, environment, source, sourceProject };
  },
  projects: ({ project, sourceProject }) => sql`(SELECT ${project} UNION SELECT * FROM ${sourceProject} AS source (project_id))`,
  read: ({ projectSlug, key, project, here, environment, source, sourceProject }) => ({
    project: part(projects, sql`${projects.slug} = ${projectSlug} OR ${projects.id} IN ${sourceProject}`),
    environment,
    secret: part(secrets, sql`${secrets.projectId} = ${project} AND ${secrets.environmentId} = ${here} AND ${secrets.key} = ${key}`),
    source: part(secrets, sql`${secrets.id} IN ${source}`),
    sourcePlace: part(environments, sql`${environments.id} IN (SELECT s.environment_id FROM secrets s WHERE s.id IN ${source})`),
  }),
  denied: ({ projectSlug, environmentSlug }) => ({
    where: { project: projectSlug, environment: environmentSlug },
    objects: (seen) => {
      const { place, environment } = placeOf(projectSlug, environmentSlug)(seen);
      return [...(place === undefined ? [] : [`project:${place.id}`]), ...(environment === undefined ? [] : [`environment:${environment.id}`])];
    },
  }),
  decide({ parsed: { projectSlug, environmentSlug, key }, caller, seen, at, unsealed, shown }) {
    const { place, environment } = placeOf(projectSlug, environmentSlug)(seen);
    if (place === undefined || environment === undefined || environment.owner !== null) return { refused: 'no_access' };
    const writes = caller.may('secret.write', environment);
    const holder = seen.secret.find((row) => row.environmentId === environment.id && row.key === key);
    const from = holder?.sourceId == null ? undefined : seen.source.find((row) => row.id === holder.sourceId);
    const whose = from && seen.project.find((row) => row.id === from.projectId);
    const manages = whose !== undefined && allows(caller.holds, 'grant.manage', { projectId: whose.id });
    if (!writes && !manages) return { refused: 'no_access' };
    if (holder === undefined) return { refused: unsealed.secret > 0 ? 'unreadable' : 'unknown_key' };
    if (holder.sourceId === null) return { refused: 'no_reference' };
    const where = from && seen.sourcePlace.find((row) => row.id === from.environmentId);
    return {
      writes: [amended(secrets, holder, { sourceId: null, sourceSetAt: null, sourceSetBy: null, updatedAt: new Date(at) })],
      entry: {
        action: 'reference.break',
        ...attributed(caller, shown),
        objects: [...new Set([`project:${place.id}`, `environment:${environment.id}`, `principal:${caller.principal}`, `credential:${caller.credential.id}`, `secret:${holder.id}`,
          `secret:${holder.sourceId}`, ...(from === undefined ? [] : [`project:${from.projectId}`, `environment:${from.environmentId}`])])],
        detail: { key, secret: holder.id, source: holder.sourceId },
      },
      answer: { source: from === undefined || whose === undefined || where === undefined ? null : { project: whose.slug, environment: where.slug, key: from.key } },
    };
  },
});

function missingDismiss(input: Presented & MissingDismiss, vault: Deciding): Operation<Parts, Answers['missing.dismiss']> {
  const shown = presented(input);
  const { project: projectSlug, environment: environmentSlug, keys } = input;
  const mine = input.mine ?? false;
  if (!text(projectSlug) || !text(environmentSlug) || typeof mine !== 'boolean' || !Array.isArray(keys) || keys.length === 0
    || !keys.every((item) => typeof item === 'object' && item !== null && isKey(item.key) && typeof item.dismissed === 'boolean')
    || new Set(keys.map((item) => item.key)).size !== keys.length) {
    throw new TypeError('keys are dismissed or restored by their place\'s slugs, or the caller\'s personal config of it, and at least one key, each once, as a key is named, with whether it is dismissed');
  }
  const over = keys.length > MOST_KEYS;
  const names = sql.param(over ? [] : keys.map((item) => item.key));
  const { project, here, base } = keyReads(shown.token, projectSlug, environmentSlug, mine);
  const read = {
    ...base,
    secret: part(secrets, sql`${secrets.projectId} = ${project} AND ${secrets.environmentId} = ${here} AND ${secrets.key} = ANY(${names}::text[])`),
    dismissed: part(dismissedKeys, sql`${dismissedKeys.environmentId} = ${here} AND ${dismissedKeys.key} = ANY(${names}::text[])`),
  };
  return editKeys(input, shown, vault, read, ({ caller, place, named, environment, seen, unsealed, at }) => {
    if (unsealed.secret + unsealed.dismissed > 0) return { refused: 'unreadable' };
    const holds = new Set(seen.secret.filter((row) => row.environmentId === environment.id && row.archivedAt === null).map((row) => row.key));
    if (environment.parentId !== null && keys.some((item) => item.dismissed && holds.has(item.key))) return { refused: 'held_here' };
    const now = new Date(at);
    const rows = new Map(seen.dismissed.filter((row) => row.environmentId === environment.id).map((row) => [row.key, row]));
    const writes: Write[] = [];
    const outcomes: [string, 'dismissed' | 'restored' | 'unchanged'][] = [];
    for (const { key, dismissed } of keys) {
      const row = rows.get(key);
      if ((row !== undefined && row.restoredAt === null) === dismissed) {
        outcomes.push([key, 'unchanged']);
        continue;
      }
      const actor = { dismissedAt: now, dismissedBy: caller.principal, restoredAt: null, restoredBy: null };
      if (!dismissed) {
        if (row !== undefined) writes.push(amended(dismissedKeys, row, { restoredAt: now, restoredBy: caller.principal }));
      } else {
        writes.push(row === undefined ? put(dismissedKeys, { environmentId: environment.id, key, ...actor }) : amended(dismissedKeys, row, actor));
      }
      outcomes.push([key, dismissed ? 'dismissed' : 'restored']);
    }
    const said = (outcome: string) => outcomes.flatMap(([key, was]) => (was === outcome ? [key] : []));
    return {
      writes,
      entry: {
        action: 'missing.dismiss',
        ...attributed(caller, shown),
        objects: keyObjects(caller, place, environment, mine ? named : undefined),
        detail: { ...(mine ? { personal: named.slug } : {}), dismissed: said('dismissed'), restored: said('restored') },
      },
      answer: { keys: Object.fromEntries(outcomes) },
    };
  });
}

function secretPrune(input: Presented & SecretPrune, vault: Deciding): Operation<Parts, Answers['secret.prune']> {
  const shown = presented(input);
  const { project: projectSlug, environment: environmentSlug, key, minVersion } = input;
  const mine = input.mine ?? false;
  if (!text(projectSlug) || !text(environmentSlug) || typeof mine !== 'boolean' || !isKey(key)
    || !Number.isSafeInteger(minVersion) || minVersion < 1 || minVersion > MOST_VERSION) {
    throw new TypeError("a key's versions are pruned by its place's slugs, or the caller's personal config of it, its name, and a positive integer minVersion");
  }
  const { project, here, base } = keyReads(shown.token, projectSlug, environmentSlug, mine);
  const read = {
    ...base,
    secret: part(secrets, sql`${secrets.projectId} = ${project} AND ${secrets.environmentId} = ${here} AND ${secrets.key} = ${key}`),
  };
  return editKeys(input, shown, vault, read, ({ caller, place, named, environment, seen, unsealed, at }) => {
    if (unsealed.secret > 0) return { refused: 'unreadable' };
    const row = seen.secret.find((found) => found.environmentId === environment.id && found.key === key);
    if (row === undefined) return { refused: 'unknown_key' };
    if (row.archivedAt !== null) return { refused: 'archived' };
    if (row.sourceId !== null) return { refused: 'is_reference' };
    if (row.currentVersion === null) return { refused: 'no_value' };
    if (minVersion > row.currentVersion) return { refused: 'unknown_version' };
    const from = row.minVersion ?? 1;
    if (minVersion < from) return { refused: 'looser' };
    const writes: Write[] = from === minVersion ? [] : [amended(secrets, row, { minVersion, updatedAt: new Date(at) })];
    return {
      writes,
      entry: {
        action: 'secret.prune',
        ...attributed(caller, shown),
        objects: [...new Set([...keyObjects(caller, place, environment, mine ? named : undefined), `secret:${row.id}`])],
        detail: { ...(mine ? { personal: named.slug } : {}), key, from, minVersion },
      },
      answer: { key, minVersion, currentVersion: row.currentVersion },
    };
  });
}

export const secretOperations: Operations<SecretsChanges> = {
  'secret.write': secretWrite,
  'secret.prune': secretPrune,
  'secret.rename': secretRename,
  'secret.refile': secretRefile,
  'reference.break': referenceBreak,
  'missing.dismiss': missingDismiss,
};
