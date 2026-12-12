import type { JsonObject } from '@coffre/core/schemas';
import { randomBytes, randomUUID } from 'node:crypto';

import { allows, useOnly, withinCredential, type Permission } from '@coffre/core/access';
import { formatRecipe, parseRecipe, recipeProblem } from '@coffre/core/recipe';
import type { Answers, KeyOutcome, KeyWrite, MissingDismiss, Nature, Presented, ReferenceBreak, Replaces, SecretPath, SecretPrune, SecretRefile, SecretRename, SecretsChanges, SecretWrite } from '@coffre/core/vault';
import { dismissedKeys, environments, projects, secrets, secretVersions } from '@coffre/db/schema';
import { sql } from 'drizzle-orm';

import { callerParts, live, refusedTo, type Asking } from '../caller.ts';
import { amended, aside, copying, drop, overweight, part, put, type Operation, type Parts, type Refusal, type Seen, type Value, type Write } from '../change.ts';
import type { Said } from '../entry.ts';
import type { Fresh, Row } from '../rows.ts';
import { natureOf } from '../value.ts';
import type { Deciding } from '../vault.ts';
import { asking } from './asking.ts';
import type { Operations } from './index.ts';
import { KEY, MOST_KEYS, presented, text } from './input.ts';
import { chainOf, owns } from './places.ts';

const VALUE_LENGTH = 64 * 1024;
const WRITE_BYTES = 1024 * 1024;
const VALUE_BYTES = 3 * VALUE_LENGTH;
const NATURES = ['secret', 'sensitive', 'plain'];
const STRICTNESS: readonly Nature[] = ['plain', 'secret', 'sensitive'];
const stricterOf = (a: Nature, b: Nature) => (STRICTNESS.indexOf(a) >= STRICTNESS.indexOf(b) ? a : b);
const MOST_VERSION = 2 ** 31 - 1;
const MAX_PARENTS = 3;
const ASIDE_SUFFIX = 6;

const wellFormed = (value: string) => !value.includes('\0') && Buffer.from(value).toString() === value;
const written = (value: unknown): value is string => typeof value === 'string' && value.length <= VALUE_LENGTH && wellFormed(value);
const filed = (value: unknown) => value === null || (typeof value === 'string' && wellFormed(value) && value.length >= 1 && value.length <= 64 && !/[/\p{Cc}]/u.test(value) && value === value.trim());

const wrong = () => new TypeError('a write names a place by its slugs, or the caller\'s personal config of it, and 1 to 2,000 keys, each once, with a value of well-formed text, 64 Ki characters at most and 1 MiB in all, a version restored counted as 192 KiB, the most a value weighs, and its nature if any, a version to restore, or a reference to a key by its slugs and name, an archiving or a folder; or alone, a reset to what it inherits or its undoing');

const configSlug = (of: string) => `${of.slice(0, 48)}-p-${randomBytes(4).toString('hex')}`;

function keysPlace(token: Buffer, projectSlug: string, environmentSlug: string, mine: boolean) {
  const project = sql`(SELECT p.id FROM projects p WHERE p.slug = ${projectSlug})`;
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

function placeOf(projectSlug: string, environmentSlug: string) {
  return (seen: { project: Row<typeof projects>[]; environment: Row<typeof environments>[] }) => {
    const place = seen.project.find((row) => row.slug === projectSlug && live(row));
    const environment = place && seen.environment.find((row) => row.projectId === place.id && row.slug === environmentSlug && live(row));
    const config = environment && seen.environment.find((row) => row.parentId === environment.id && row.owner !== null && !row.slug.includes('~'));
    return { place, environment, config };
  };
}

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
  const owns = (caller.may('secret.read', environment) || caller.may('secret.use', environment))
    && [...needs].every((permission) => withinCredential(caller.holds, permission === 'secret.read' ? 'secret.use' : permission, there));
  return owns ? undefined : { refused: 'no_access' };
}

const VERSION_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function generatedBy(key: string, generated: unknown): boolean {
  if (typeof generated !== 'object' || generated === null) return false;
  const { recipe, pair } = generated as { recipe: unknown; pair: unknown };
  if (typeof recipe !== 'string' || recipeProblem(recipe) !== null || formatRecipe(parseRecipe(recipe)) !== recipe) return false;
  if (parseRecipe(recipe).kind !== 'pair') return pair === undefined;
  if (typeof pair !== 'object' || pair === null) return false;
  const { private: privately, public: publicly } = pair as { private: unknown; public: unknown };
  return typeof privately === 'string' && typeof publicly === 'string' && KEY.test(privately) && KEY.test(publicly) && privately !== publicly && (key === privately || key === publicly);
}

const located = (path: unknown): path is SecretPath =>
  typeof path === 'object' && path !== null && text((path as SecretPath).project) && text((path as SecretPath).environment) && typeof (path as SecretPath).key === 'string' && KEY.test((path as SecretPath).key);

const replacing = (replaces: unknown): replaces is Replaces => replaces === null || (typeof replaces === 'string' && VERSION_ID.test(replaces))
  || (typeof replaces === 'object' && Object.keys(replaces).length === 1 && typeof (replaces as { source: unknown }).source === 'string' && VERSION_ID.test((replaces as { source: string }).source));

function stale(replaces: Replaces, now: Row<typeof secrets> | null, replaced: ReadonlyMap<string, Row<typeof secretVersions>>): boolean {
  if (replaces === null || typeof replaces === 'object') {
    const source = replaces?.source ?? null;
    return now === null ? source !== null : now.currentVersion !== null || now.sourceId !== source;
  }
  const listed = replaced.get(replaces);
  return now === null || listed?.secretId !== now.id || listed.version !== now.currentVersion;
}

function valid(item: KeyWrite): boolean {
  if (typeof item !== 'object' || item === null || typeof item.key !== 'string' || !KEY.test(item.key)) return false;
  if (item.inherit !== undefined) {
    return typeof item.inherit === 'boolean' && [item.value, item.nature, item.generated, item.replaces, item.restore, item.ref, item.archived, item.folder].every((said) => said === undefined);
  }
  if (!(item.archived === undefined || typeof item.archived === 'boolean') || !(item.folder === undefined || filed(item.folder)) || !(item.replaces === undefined || replacing(item.replaces))) return false;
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

function secretWrite(input: Presented & SecretWrite, vault: Deciding): Operation<Parts, Answers['secret.write']> {
  const shown = presented(input);
  const { project: projectSlug, environment: environmentSlug, keys } = input;
  const mine = input.mine ?? false;
  const items = Array.isArray(keys) ? [...keys] : [];
  if (!text(projectSlug) || !text(environmentSlug) || typeof mine !== 'boolean' || items.length === 0 || items.length > MOST_KEYS || !items.every(valid) || new Set(items.map((item) => item.key)).size !== items.length
    || items.reduce((sum, item) => sum + (item.restore === undefined ? Buffer.byteLength(item.value ?? '') : VALUE_BYTES), 0) > WRITE_BYTES) {
    throw wrong();
  }
  const byKey = new Map(items.map((item) => [item.key, item]));
  for (const { key, generated } of items) {
    const pair = generated?.pair;
    if (pair === undefined) continue;
    const other = byKey.get(key === pair.private ? pair.public : pair.private)?.generated;
    if (other?.recipe !== generated!.recipe || other.pair?.private !== pair.private || other.pair.public !== pair.public) throw wrong();
  }
  const fresh = new Map(items.map((item) => [item.key, { secret: randomUUID(), version: randomUUID() }]));
  const config = { id: randomUUID(), slug: configSlug(environmentSlug) };
  const pairs = new Map(items.flatMap((item) => (item.generated?.pair === undefined ? [] : [[item.generated.pair.private, randomUUID()] as const])));
  const needs = new Set<Permission>(items.flatMap((item): Permission[] => [
    ...(item.value !== undefined || item.nature !== undefined || item.restore !== undefined || item.ref !== undefined || item.folder !== undefined || item.inherit !== undefined ? ['secret.write' as const] : []),
    ...(item.archived === undefined ? [] : ['secret.archive' as const]),
    ...(item.archived === false || item.restore !== undefined || item.inherit === false ? ['secret.read' as const] : []),
  ]));
  const archiving = items.flatMap((item) => (item.archived === true || item.inherit === true ? [item.key] : []));
  const bare = items.flatMap((item) => ((item.value !== undefined && item.nature === undefined) || item.restore !== undefined ? [item.key] : []));
  const inheriting = items.flatMap((item) => ([item.value, item.restore, item.ref, item.inherit, item.replaces].some((said) => said !== undefined) || item.archived === false ? [item.key] : []));
  const marks = items.flatMap((item) => (item.value === undefined && item.nature !== undefined ? [item.key] : []));
  const resolving = [...inheriting, ...marks];
  const restores = items.flatMap((item) => (item.restore === undefined ? [] : [{ key: item.key, version: item.restore }]));
  const replacing = items.flatMap((item) => (typeof item.replaces === 'string' ? [item.replaces] : []));
  const refs = items.flatMap((item) => (item.ref === undefined ? [] : [{ key: item.key, to: item.ref }]));
  const stopping = [...archiving, ...refs.map((ref) => ref.key), ...restores.map((each) => each.key)];
  const returning = items.flatMap((item) => (item.archived === false || item.inherit === false ? [item.key] : []));
  const sourced = [...new Set([...bare, ...returning])];
  const slugs = [...new Set([projectSlug, ...refs.map((ref) => ref.to.project)])];

  const { project, named, here, environment: environmentPart } = keysPlace(shown.token, projectSlug, environmentSlug, mine);
  const chain = sql`(WITH RECURSIVE chain (id, parent_id, depth) AS (
    SELECT e.id, e.parent_id, 0 FROM environments e WHERE ${resolving.length > 0 || mine ? sql`true` : sql`false`} AND (e.id = ${here} OR e.id = ${named})
    UNION SELECT e.id, e.parent_id, chain.depth + 1 FROM environments e JOIN chain ON e.id = chain.parent_id WHERE chain.depth < ${MAX_PARENTS + (mine ? 1 : 0)}
  ) SELECT id FROM chain)`;
  const readers = sql`(SELECT r.id FROM secrets r WHERE r.source_id IN (SELECT s.id FROM secrets s WHERE s.project_id = ${project} AND s.environment_id = ${here} AND s.key = ANY(${sql.param(stopping)}::text[])))`;
  const sourcePlaces = sql`(SELECT e.id FROM environments e JOIN projects p ON p.id = e.project_id WHERE (p.slug, e.slug) IN (SELECT * FROM unnest(${sql.param(refs.map((ref) => ref.to.project))}::text[], ${sql.param(refs.map((ref) => ref.to.environment))}::text[])))`;
  const marked = copying(sql`(${secretVersions.secretId}, ${secretVersions.version}) IN (SELECT s.id, s.current_version FROM secrets s
    JOIN unnest(${sql.param(marks)}::text[], ${sql.param(marks.map((key) => byKey.get(key)!.nature!))}::text[]) AS m (key, nature) ON m.key = s.key
    WHERE s.project_id = ${project} AND s.environment_id = ${here} AND s.current_version IS NOT NULL AND s.nature IS DISTINCT FROM m.nature)`);
  const read = {
    ...callerParts(shown.token, sql`(SELECT p.id FROM projects p WHERE p.slug = ANY(${sql.param(slugs)}::text[])
      UNION SELECT src.project_id FROM secrets s JOIN secrets src ON src.id = s.source_id WHERE s.project_id = ${project} AND s.environment_id = ${here} AND s.key = ANY(${sql.param(returning)}::text[]))`),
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
    replaced: part(secretVersions, sql`${secretVersions.id} = ANY(${sql.param(replacing)}::uuid[])`),
  };
  const placed = placeOf(projectSlug, environmentSlug);
  const refused = refusedTo('secret.write', shown, vault, {
    where: { project: projectSlug, environment: environmentSlug },
    objects: (seen: Seen<typeof read>) => {
      const { place, environment, config: own } = placed(seen);
      return [...(place === undefined ? [] : [`project:${place.id}`]), ...[environment, own].flatMap((row) => (row === undefined ? [] : [`environment:${row.id}`]))];
    },
  });
  return {
    read,
    ...(marks.length > 0 ? { beside: { weighed: marked.weighed } } : {}),
    denied: (seen: Seen<typeof read>, at: number, refusal: Refusal) => {
      const said = refused(seen, at, refusal);
      return said !== null && refusal.refused === 'not_owner' ? { ...said, action: 'secret.loosen' } : said;
    },
    decide(seen: Seen<typeof read>, at: number, unsealed, _checked, beside) {
      const caller = asking(seen, shown, vault, at);
      if ('refused' in caller) return caller;
      const now = new Date(at);
      const { place, environment: named, config: own } = placed(seen);
      if (place === undefined || named === undefined || named.owner !== null) return { refused: 'no_access' };
      const denied = deniedIn(caller, named, mine, needs);
      if (denied !== undefined) return denied;
      if (marks.length > 0 && overweight(beside?.weighed)) return { refused: 'too_much_to_copy' };
      let environment: Fresh<typeof environments> = named;
      let made: Fresh<typeof environments> | undefined;
      if (mine) {
        if (refs.length > 0) return { refused: 'no_access' };
        if (own !== undefined && own.owner !== caller.principal) return { refused: 'unreadable' };
        if (own !== undefined && !live(own)) return { refused: 'no_access' };
        if (own !== undefined) environment = own;
        else if (unsealed.environment > 0) return { refused: 'unreadable' };
        else if (!items.some((item) => item.value !== undefined)) return { refused: 'unknown_key' };
        else {
          const chained = chainOf(named, seen.parent);
          if (chained !== 'ok') return { refused: chained };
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
      const lines: JsonObject[] = [];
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
        const was = held.get(key) ?? null;
        if (replaces !== undefined) {
          const now = was !== null && was.archivedAt === null ? was : passedDown(key, 'read');
          if (now === undefined) return { refused: 'unreadable' };
          if (stale(replaces, now, replaced)) return { refused: 'stale' };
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
          sealed.push({ version: { id: fresh.get(key)!.version, secretId: was.id, version, createdAt: now, createdBy: caller.principal, sensitive: asked === 'sensitive', firstWrittenAt: from.firstWrittenAt, plaintext: null }, copy: from });
          answered.push([key, { version, nature: asked }]);
          outcomes.push([key, 'changed']);
          writes.push(put(secrets, secret, was));
          leaves.set(secret.id, secret);
          lines.push({ key, secret: was.id, version, nature: asked, was: was.nature, kept: was.currentVersion });
          continue;
        }
        if (was === null && value === undefined && ref === undefined) return { refused: 'unknown_key' };
        const down = inherit === undefined && !(was?.archivedAt != null && (value !== undefined || restore !== undefined || ref !== undefined) && archived !== false) ? null : passedDown(key, 'reset');
        if (down === undefined) return { refused: 'unreadable' };
        if (inherit !== undefined && down === null) return { refused: 'not_inherited' };
        if (inherit === undefined && down === null && was?.archivedAt != null && (value !== undefined || restore !== undefined || ref !== undefined) && archived !== false) return { refused: 'archived' };
        const archiving = inherit ?? (down === null ? archived : false);
        const ids = fresh.get(key)!;
        const { mac: _, ...kept } = was ?? { mac: null, id: ids.secret, projectId: place.id, environmentId: environment.id, key, createdAt: now, updatedAt: now, versions: 0, currentVersion: null, minVersion: null, archivedAt: null, folder: null, sourceId: null, sourceSetAt: null, sourceSetBy: null, nature: null, recipe: null, pairId: null, pairHalf: null };
        let secret: Fresh<typeof secrets> = { ...kept, archivedAt: archiving === undefined ? kept.archivedAt : archiving ? (kept.archivedAt ?? now) : null, folder: folder === undefined ? kept.folder : folder };
        const line: JsonObject = { key, secret: secret.id };
        if (value !== undefined || restore !== undefined) {
          const from = restore === undefined ? undefined : versions.get(`${kept.id} ${restore}`);
          const newest = restore === undefined ? undefined : versions.get(`${kept.id} ${kept.versions}`);
          if (restore !== undefined && (restore > kept.versions || (kept.minVersion !== null && restore < kept.minVersion))) return { refused: 'unknown_version' };
          if (restore !== undefined && (from === undefined || newest === undefined)) return { refused: 'unreadable' };
          const current = asked !== undefined ? [] : was === null ? [passedDown(key)] : was.archivedAt === null ? [kept] : [kept, passedDown(key)];
          const natures = current.map((row) => (row == null || row.sourceId === null ? row : sources.get(row.sourceId)));
          if (natures.includes(undefined)) return { refused: 'unreadable' };
          const unsaid = restore !== undefined && kept.currentVersion !== kept.versions ? newest : undefined;
          if (unsaid !== undefined && unsaid !== from) vouched.push(unsaid);
          const dated = from === undefined ? [] : seen.version.filter((row) => row.secretId === kept.id && row.firstWrittenAt.getTime() === from.firstWrittenAt.getTime());
          const copy = from && dated.reduce((pick, row) => {
            const [a, b] = [natureOf(row), natureOf(pick)];
            return a !== b ? (stricterOf(a, b) === a ? row : pick) : row.version > pick.version ? row : pick;
          }, from);
          for (const row of dated) if (row !== from && row !== unsaid) vouched.push(row);
          const sticks = natures.some((row) => row?.nature === 'sensitive') || unsaid?.sensitive === true;
          const plain = generated === undefined && environment.owner !== null && natures.at(-1)?.nature === 'plain';
          const nature: Nature = asked ?? (sticks ? 'sensitive' : from !== undefined ? stricterOf(natureOf(from), natureOf(copy!)) : plain ? 'plain' : 'secret');
          const version = kept.versions + 1;
          const pair = generated?.pair === undefined ? null : { id: pairs.get(generated.pair.private)!, half: key === generated.pair.private ? 'private' : 'public' };
          secret = { ...secret, versions: version, currentVersion: version, updatedAt: now, sourceId: null, sourceSetAt: null, sourceSetBy: null, nature, recipe: generated?.recipe ?? null, pairId: pair?.id ?? null, pairHalf: pair?.half ?? null };
          const row = { id: ids.version, secretId: secret.id, version, createdAt: now, createdBy: caller.principal, sensitive: nature === 'sensitive' };
          sealed.push(from === undefined
            ? { version: { ...row, firstWrittenAt: now, plaintext: nature === 'plain' ? value! : null }, text: Buffer.from(value!) }
            : { version: { ...row, firstWrittenAt: from.firstWrittenAt, plaintext: nature === 'plain' ? from.plaintext : null }, copy: from });
          answered.push([key, { version, nature }]);
          Object.assign(line, { version, nature }, was === null ? { made: true } : {}, restore === undefined ? {} : { restored: restore }, was?.sourceId == null ? {} : { source: was.sourceId },
            generated === undefined ? {} : { recipe: generated.recipe }, pair === null ? {} : { pair: pair.id, half: pair.half });
        }
        const target = ref === undefined ? undefined : targets.get(key)!.row;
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
        const same = value !== undefined && was !== null && was.currentVersion !== null && was.recipe === null && was.pairId === null
          && was.nature === secret.nature && Object.keys(line).length === 4;
        outcomes.push([key, was === null ? 'added' : same ? { compare: { secret: was.id, version: was.currentVersion! } }
          : line.archived === true ? 'archived' : Object.keys(line).length === 2 ? 'unchanged' : 'changed']);
        if (Object.keys(line).length === 2) continue;
        writes.push(put(secrets, secret, was));
        leaves.set(secret.id, secret);
        lines.push(line);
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
      if (lines.some((line) => line.archived === true && reading.has(line.secret as string))) return { refused: 'referenced' };
      if (lines.some((line) => line.restored !== undefined && line.nature === 'sensitive' && crossReferred.has(line.secret as string)) && !owns(caller, place.id)) {
        return { refused: 'reference_not_owner' };
      }
      const also = new Set<string>();
      for (const { key } of refs) {
        const { row, where } = targets.get(key)!;
        const holder = held.get(key)?.id ?? fresh.get(key)!.secret;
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
          kept: true,
          action: loosened ? 'secret.loosen' : 'secret.write',
          actor: caller.principal,
          credential: caller.credential.id,
          request: shown.request,
          ip: shown.ip,
          objects: [...new Set([`project:${place.id}`, `environment:${environment.id}`, ...(mine ? [`environment:${named.id}`] : []), `principal:${caller.principal}`, `credential:${caller.credential.id}`,
            ...lines.map((line) => `secret:${line.secret as string}`), ...also])],
          detail: { ...(mine ? { personal: named.slug } : {}), ...(made === undefined ? {} : { made: made.slug }), keys: lines },
        },
        answer: { keys: Object.fromEntries(answered), outcomes: Object.fromEntries(outcomes) },
      };
    },
  };
}

function secretRename(input: Presented & SecretRename, vault: Deciding): Operation<Parts, Answers['secret.rename']> {
  const shown = presented(input);
  const { project: projectSlug, environment: environmentSlug, key, to, replaces } = input;
  const mine = input.mine ?? false;
  if (!text(projectSlug) || !text(environmentSlug) || typeof mine !== 'boolean' || typeof key !== 'string' || !KEY.test(key) || typeof to !== 'string' || !KEY.test(to)
    || !(replaces === undefined || replacing(replaces))) {
    throw new TypeError('a key is renamed by its place\'s slugs, or the caller\'s personal config of it, its name and the one it takes, each as a key is named, and what it replaces, as a write says it');
  }
  const { project, here, environment } = keysPlace(shown.token, projectSlug, environmentSlug, mine);
  const stem = to.slice(0, 128 - ASIDE_SUFFIX);
  const named = (column: typeof secrets.key | typeof dismissedKeys.key) => sql`(${column} = ${key} OR starts_with(${column}, ${stem}))`;
  const below = sql`(WITH RECURSIVE below (id) AS (
    SELECT e.id FROM environments e WHERE e.parent_id = ${here}
    UNION SELECT e.id FROM environments e JOIN below ON e.parent_id = below.id
  ) SELECT id FROM below)`;
  const above = sql`(WITH RECURSIVE above (id, parent_id, depth) AS (
    SELECT e.id, e.parent_id, 0 FROM environments e WHERE e.id = ${here}
    UNION SELECT e.id, e.parent_id, above.depth + 1 FROM environments e JOIN above ON e.id = above.parent_id WHERE above.depth < ${MAX_PARENTS}
  ) SELECT id FROM above)`;
  const read = {
    ...callerParts(shown.token, project),
    project: part(projects, sql`${projects.slug} = ${projectSlug}`),
    environment,
    environments: part(environments, sql`${environments.projectId} = ${project}`),
    secret: part(secrets, sql`${secrets.projectId} = ${project} AND (${secrets.environmentId} = ${here} OR ${secrets.environmentId} IN ${below}) AND ${named(secrets.key)}`),
    inherited: part(secrets, sql`${secrets.projectId} = ${project} AND ${secrets.environmentId} IN ${above} AND ${secrets.environmentId} IS DISTINCT FROM ${here} AND starts_with(${secrets.key}, ${stem})`),
    dismissed: part(dismissedKeys, sql`(${dismissedKeys.environmentId} = ${here} OR ${dismissedKeys.environmentId} IN ${below}) AND ${named(dismissedKeys.key)}`),
    reader: part(secrets, sql`${secrets.sourceId} IN (SELECT s.id FROM secrets s WHERE s.project_id = ${project} AND s.environment_id = ${here} AND s.key = ${to})`),
    replaced: part(secretVersions, sql`${secretVersions.id} = ANY(${sql.param(typeof replaces === 'string' ? [replaces] : [])}::uuid[])`),
  };
  const placed = placeOf(projectSlug, environmentSlug);
  return {
    read,
    denied: refusedTo('secret.rename', shown, vault, {
      where: { project: projectSlug, environment: environmentSlug },
      objects: (seen: Seen<typeof read>) => {
        const { place, environment, config } = placed(seen);
        return [...(place === undefined ? [] : [`project:${place.id}`]), ...[environment, mine ? config : undefined].flatMap((row) => (row === undefined ? [] : [`environment:${row.id}`]))];
      },
    }),
    decide(seen: Seen<typeof read>, at: number, unsealed) {
      const caller = asking(seen, shown, vault, at);
      if ('refused' in caller) return caller;
      const { place, environment: named, config } = placed(seen);
      if (place === undefined || named === undefined || named.owner !== null) return { refused: 'no_access' };
      const denied = deniedIn(caller, named, mine, ['secret.write']);
      if (denied !== undefined) return denied;
      if (mine && config !== undefined && config.owner !== caller.principal) return { refused: 'unreadable' };
      if (mine && config !== undefined && !live(config)) return { refused: 'no_access' };
      if (mine && config === undefined) return { refused: unsealed.environment > 0 ? 'unreadable' : 'unknown_key' };
      const environment = mine ? config! : named;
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
      const entry = (lines: JsonObject[], forks: string[]): Said => ({
        kept: true,
        action: 'secret.rename',
        actor: caller.principal,
        credential: caller.credential.id,
        request: shown.request,
        ip: shown.ip,
        objects: [...new Set([`project:${place.id}`, `environment:${environment.id}`, ...(mine ? [`environment:${named.id}`] : []), `principal:${caller.principal}`, `credential:${caller.credential.id}`,
          ...lines.flatMap((line) => (line.secret === undefined ? [] : [`secret:${line.secret as string}`])), ...forks.map((id) => `environment:${id}`)])],
        detail: { ...(mine ? { personal: named.slug } : {}), key, to, changes: lines },
      });
      if (to === key) return { writes: [], entry: entry([], []), answer: { id: row.id } };
      const now = new Date(at);
      const by = caller.principal;
      const tree = seen.environments.filter((layer) => layer.projectId === place.id);
      const under = new Set([environment.id]);
      for (let size = 0; size < under.size; ) {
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
        return { writes: [{ ...drop(secrets, taken), first: true }, amended(secrets, row, { key: to, updatedAt: now })], entry: entry(lines, []), answer: { id: row.id } };
      }
      const layers = new Map([environment, ...forks].map((layer) => [layer.id, layer]));
      const writes: Write[] = [amended(secrets, row, { key: to, updatedAt: now })];
      const lines: JsonObject[] = [{ secret: row.id, environment: environment.id, key, to }];
      const dismissals = firstBy(seen.dismissed, byName);
      const dismissal = (where: string, name: string) => dismissals.get(`${where} ${name}`);
      const revive = (where: string, name: string) => {
        const off = dismissal(where, name);
        if (off === undefined || off.restoredAt !== null) return;
        writes.push(amended(dismissedKeys, off, { restoredAt: now, restoredBy: by }));
        lines.push({ environment: where, key: name, dismissed: false });
      };
      revive(environment.id, to);
      const asideIn = (config: Row<typeof environments>): string | undefined => {
        const taken = new Set([to, ...seen.inherited.map((found) => found.key)]);
        for (let layer: Row<typeof environments> | undefined = config; layer !== undefined; layer = layer.id === environment.id || layer.parentId === null ? undefined : layers.get(layer.parentId)) {
          for (const name of keys.get(layer.id)?.keys() ?? []) taken.add(name);
        }
        for (let n = 2; `_${n}`.length <= ASIDE_SUFFIX; n++) {
          const name = `${to.slice(0, 128 - `_${n}`.length)}_${n}`;
          if (!taken.has(name)) return name;
        }
        return undefined;
      };
      const touched: string[] = [];
      for (const fork of forks) {
        const own = keys.get(fork.id)?.get(key);
        const taken = keys.get(fork.id)?.get(to);
        const before = lines.length;
        if (taken !== undefined) {
          if (fork.owner === null) return { refused: 'duplicate_key_below' };
          const moved = asideIn(fork);
          if (moved === undefined) return { refused: 'duplicate_key_below' };
          writes.push(aside(secrets, taken, { key: moved, updatedAt: now }));
          lines.push({ secret: taken.id, environment: fork.id, key: to, to: moved, aside: true });
          if (taken.archivedAt === null) revive(fork.id, moved);
        }
        if (own !== undefined) {
          writes.push(amended(secrets, own, { key: to, updatedAt: now }));
          lines.push({ secret: own.id, environment: fork.id, key, to });
        }
        const off = dismissal(fork.id, key);
        if (off !== undefined && off.restoredAt === null) {
          const there = dismissal(fork.id, to);
          const dismissed = { dismissedAt: now, dismissedBy: by, restoredAt: null, restoredBy: null };
          writes.push(amended(dismissedKeys, off, { restoredAt: now, restoredBy: by }));
          writes.push(there === undefined ? put(dismissedKeys, { environmentId: fork.id, key: to, ...dismissed }) : amended(dismissedKeys, there, dismissed));
          lines.push({ environment: fork.id, key, to, dismissed: true });
        } else revive(fork.id, to);
        if (lines.length > before) touched.push(fork.id);
      }
      if (unsealed.inherited > 0 && lines.some((line) => line.aside === true)) return { refused: 'unreadable' };
      return { writes, entry: entry(lines, touched), answer: { id: row.id } };
    },
  };
}

function secretRefile(input: Presented & SecretRefile, vault: Deciding): Operation<Parts, Answers['secret.refile']> {
  const shown = presented(input);
  const { project: projectSlug, environment: environmentSlug, folder: from, to } = input;
  const mine = input.mine ?? false;
  if (!text(projectSlug) || !text(environmentSlug) || typeof mine !== 'boolean' || from === null || !filed(from) || to === undefined || !filed(to)) {
    throw new TypeError('a folder of keys is named by its place\'s slugs, or the caller\'s personal config of it, and its name, and renamed to one of 1 to 64 characters, with no "/", no control character and no space at either end, or emptied');
  }
  const { project, here, environment } = keysPlace(shown.token, projectSlug, environmentSlug, mine);
  const read = {
    ...callerParts(shown.token, project),
    project: part(projects, sql`${projects.slug} = ${projectSlug}`),
    environment,
    keys: part(secrets, sql`${secrets.projectId} = ${project} AND ${secrets.environmentId} = ${here}`),
  };
  const placed = placeOf(projectSlug, environmentSlug);
  return {
    read,
    denied: refusedTo('secret.refile', shown, vault, {
      where: { project: projectSlug, environment: environmentSlug },
      objects: (seen: Seen<typeof read>) => {
        const { place, environment } = placed(seen);
        return [...(place === undefined ? [] : [`project:${place.id}`]), ...(environment === undefined ? [] : [`environment:${environment.id}`])];
      },
    }),
    decide(seen: Seen<typeof read>, at: number, unsealed) {
      const caller = asking(seen, shown, vault, at);
      if ('refused' in caller) return caller;
      const { place, environment: named, config } = placed(seen);
      if (place === undefined || named === undefined || named.owner !== null) return { refused: 'no_access' };
      const denied = deniedIn(caller, named, mine, ['secret.write']);
      if (denied !== undefined) return denied;
      const own = mine ? config : named;
      if (own !== undefined && own.owner !== (mine ? caller.principal : null)) return { refused: 'unreadable' };
      if (own === undefined && unsealed.environment > 0) return { refused: 'unreadable' };
      if (own !== undefined && !live(own)) return { refused: 'no_access' };
      if (own === undefined) return { refused: 'no_folder' };
      const environment = own;
      if (unsealed.keys > 0) return { refused: 'unreadable' };
      const there = seen.keys.filter((row) => row.environmentId === environment.id && row.folder === from);
      if (there.length === 0) return { refused: 'no_folder' };
      const moved = there.map((row) => row.key).sort();
      return {
        writes: to === from ? [] : there.map((row) => amended(secrets, row, { folder: to })),
        entry: {
          kept: true,
          action: 'secret.refile',
          actor: caller.principal,
          credential: caller.credential.id,
          request: shown.request,
          ip: shown.ip,
          objects: [`project:${place.id}`, `environment:${environment.id}`, ...(mine ? [`environment:${named.id}`] : []), `principal:${caller.principal}`, `credential:${caller.credential.id}`, ...there.map((row) => `secret:${row.id}`)],
          detail: { ...(mine ? { personal: named.slug } : {}), folder: from, to, keys: moved },
        },
        answer: { moved },
      };
    },
  };
}

function referenceBreak(input: Presented & ReferenceBreak, vault: Deciding): Operation<Parts, Answers['reference.break']> {
  const shown = presented(input);
  const { project: projectSlug, environment: environmentSlug, key } = input;
  if (!text(projectSlug) || !text(environmentSlug) || typeof key !== 'string' || !KEY.test(key)) throw new TypeError('a reference is broken by its key, named by its place\'s slugs and its name');
  const project = sql`(SELECT p.id FROM projects p WHERE p.slug = ${projectSlug})`;
  const here = sql`(SELECT e.id FROM environments e WHERE e.project_id = ${project} AND e.slug = ${environmentSlug})`;
  const source = sql`(SELECT s.source_id FROM secrets s WHERE s.project_id = ${project} AND s.environment_id = ${here} AND s.key = ${key})`;
  const sourceProject = sql`(SELECT s.project_id FROM secrets s WHERE s.id IN ${source})`;
  const read = {
    ...callerParts(shown.token, sql`(SELECT ${project} UNION SELECT * FROM ${sourceProject} AS source (project_id))`),
    project: part(projects, sql`${projects.slug} = ${projectSlug} OR ${projects.id} IN ${sourceProject}`),
    environment: part(environments, sql`${environments.projectId} = ${project} AND ${environments.slug} = ${environmentSlug}`),
    secret: part(secrets, sql`${secrets.projectId} = ${project} AND ${secrets.environmentId} = ${here} AND ${secrets.key} = ${key}`),
    source: part(secrets, sql`${secrets.id} IN ${source}`),
    sourcePlace: part(environments, sql`${environments.id} IN (SELECT s.environment_id FROM secrets s WHERE s.id IN ${source})`),
  };
  const placed = placeOf(projectSlug, environmentSlug);
  return {
    read,
    denied: refusedTo('reference.break', shown, vault, {
      where: { project: projectSlug, environment: environmentSlug },
      objects: (seen: Seen<typeof read>) => {
        const { place, environment } = placed(seen);
        return [...(place === undefined ? [] : [`project:${place.id}`]), ...(environment === undefined ? [] : [`environment:${environment.id}`])];
      },
    }),
    decide(seen: Seen<typeof read>, at: number, unsealed) {
      const caller = asking(seen, shown, vault, at);
      if ('refused' in caller) return caller;
      const { place, environment } = placed(seen);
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
          kept: true,
          action: 'reference.break',
          actor: caller.principal,
          credential: caller.credential.id,
          request: shown.request,
          ip: shown.ip,
          objects: [...new Set([`project:${place.id}`, `environment:${environment.id}`, `principal:${caller.principal}`, `credential:${caller.credential.id}`, `secret:${holder.id}`,
            `secret:${holder.sourceId}`, ...(from === undefined ? [] : [`project:${from.projectId}`, `environment:${from.environmentId}`])])],
          detail: { key, secret: holder.id, source: holder.sourceId },
        },
        answer: { source: whose === undefined || where === undefined ? null : { project: whose.slug, environment: where.slug, key: from!.key } },
      };
    },
  };
}

function missingDismiss(input: Presented & MissingDismiss, vault: Deciding): Operation<Parts, Answers['missing.dismiss']> {
  const shown = presented(input);
  const { project: projectSlug, environment: environmentSlug, keys } = input;
  const mine = input.mine ?? false;
  if (!text(projectSlug) || !text(environmentSlug) || typeof mine !== 'boolean' || !Array.isArray(keys) || keys.length === 0
    || !keys.every((item) => typeof item === 'object' && item !== null && typeof item.key === 'string' && KEY.test(item.key) && typeof item.dismissed === 'boolean')
    || new Set(keys.map((item) => item.key)).size !== keys.length) {
    throw new TypeError('keys are dismissed or restored by their place\'s slugs, or the caller\'s personal config of it, and at least one key, each once, as a key is named, with whether it is dismissed');
  }
  const over = keys.length > MOST_KEYS;
  const names = sql.param(over ? [] : keys.map((item) => item.key));
  const { project, here, environment } = keysPlace(shown.token, projectSlug, environmentSlug, mine);
  const read = {
    ...callerParts(shown.token, project),
    project: part(projects, sql`${projects.slug} = ${projectSlug}`),
    environment,
    secret: part(secrets, sql`${secrets.projectId} = ${project} AND ${secrets.environmentId} = ${here} AND ${secrets.key} = ANY(${names}::text[])`),
    dismissed: part(dismissedKeys, sql`${dismissedKeys.environmentId} = ${here} AND ${dismissedKeys.key} = ANY(${names}::text[])`),
  };
  const placed = placeOf(projectSlug, environmentSlug);
  return {
    read,
    denied: refusedTo('missing.dismiss', shown, vault, {
      where: { project: projectSlug, environment: environmentSlug },
      objects: (seen: Seen<typeof read>) => {
        const { place, environment: named, config } = placed(seen);
        return [...(place === undefined ? [] : [`project:${place.id}`]), ...[named, mine ? config : undefined].flatMap((row) => (row === undefined ? [] : [`environment:${row.id}`]))];
      },
    }),
    decide(seen: Seen<typeof read>, at: number, unsealed) {
      const caller = asking(seen, shown, vault, at);
      if ('refused' in caller) return caller;
      const { place, environment: named, config } = placed(seen);
      if (place === undefined || named === undefined || named.owner !== null) return { refused: 'no_access' };
      const denied = deniedIn(caller, named, mine, ['secret.write']);
      if (denied !== undefined) return denied;
      if (over) return { refused: 'too_many_dismissals' };
      let environment = named;
      if (mine) {
        if (config !== undefined && config.owner !== caller.principal) return { refused: 'unreadable' };
        if (config === undefined) return { refused: unsealed.environment > 0 ? 'unreadable' : 'no_config' };
        if (!live(config)) return { refused: 'no_access' };
        environment = config;
      }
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
        const by = { dismissedAt: now, dismissedBy: caller.principal, restoredAt: null, restoredBy: null };
        writes.push(!dismissed ? amended(dismissedKeys, row!, { restoredAt: now, restoredBy: caller.principal })
          : row === undefined ? put(dismissedKeys, { environmentId: environment.id, key, ...by }) : amended(dismissedKeys, row, by));
        outcomes.push([key, dismissed ? 'dismissed' : 'restored']);
      }
      const said = (outcome: string) => outcomes.flatMap(([key, was]) => (was === outcome ? [key] : []));
      return {
        writes,
        entry: {
          kept: true,
          action: 'missing.dismiss',
          actor: caller.principal,
          credential: caller.credential.id,
          request: shown.request,
          ip: shown.ip,
          objects: [`project:${place.id}`, `environment:${environment.id}`, ...(mine ? [`environment:${named.id}`] : []), `principal:${caller.principal}`, `credential:${caller.credential.id}`],
          detail: { ...(mine ? { personal: named.slug } : {}), dismissed: said('dismissed'), restored: said('restored') },
        },
        answer: { keys: Object.fromEntries(outcomes) },
      };
    },
  };
}

function secretPrune(input: Presented & SecretPrune, vault: Deciding): Operation<Parts, Answers['secret.prune']> {
  const shown = presented(input);
  const { project: projectSlug, environment: environmentSlug, key, minVersion } = input;
  const mine = input.mine ?? false;
  if (!text(projectSlug) || !text(environmentSlug) || typeof mine !== 'boolean' || typeof key !== 'string' || !KEY.test(key)
    || !Number.isSafeInteger(minVersion) || minVersion < 1 || minVersion > MOST_VERSION) {
    throw new TypeError("a key's versions are pruned by its place's slugs, or the caller's personal config of it, its name, and a positive integer minVersion");
  }
  const { project, here, environment } = keysPlace(shown.token, projectSlug, environmentSlug, mine);
  const read = {
    ...callerParts(shown.token, project),
    project: part(projects, sql`${projects.slug} = ${projectSlug}`),
    environment,
    secret: part(secrets, sql`${secrets.projectId} = ${project} AND ${secrets.environmentId} = ${here} AND ${secrets.key} = ${key}`),
  };
  const placed = placeOf(projectSlug, environmentSlug);
  return {
    read,
    denied: refusedTo('secret.prune', shown, vault, {
      where: { project: projectSlug, environment: environmentSlug },
      objects: (seen: Seen<typeof read>) => {
        const { place, environment: named, config } = placed(seen);
        return [...(place === undefined ? [] : [`project:${place.id}`]), ...[named, mine ? config : undefined].flatMap((row) => (row === undefined ? [] : [`environment:${row.id}`]))];
      },
    }),
    decide(seen: Seen<typeof read>, at: number, unsealed) {
      const caller = asking(seen, shown, vault, at);
      if ('refused' in caller) return caller;
      const { place, environment: named, config } = placed(seen);
      if (place === undefined || named === undefined || named.owner !== null) return { refused: 'no_access' };
      const denied = deniedIn(caller, named, mine, ['secret.write']);
      if (denied !== undefined) return denied;
      if (mine && config !== undefined && config.owner !== caller.principal) return { refused: 'unreadable' };
      if (mine && config !== undefined && !live(config)) return { refused: 'no_access' };
      if (mine && config === undefined) return { refused: unsealed.environment > 0 ? 'unreadable' : 'unknown_key' };
      const environment = mine ? config! : named;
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
          kept: true,
          action: 'secret.prune',
          actor: caller.principal,
          credential: caller.credential.id,
          request: shown.request,
          ip: shown.ip,
          objects: [...new Set([`project:${place.id}`, `environment:${environment.id}`, ...(mine ? [`environment:${named.id}`] : []), `principal:${caller.principal}`, `credential:${caller.credential.id}`, `secret:${row.id}`])],
          detail: { ...(mine ? { personal: named.slug } : {}), key, from, minVersion },
        },
        answer: { key, minVersion, currentVersion: row.currentVersion },
      };
    },
  };
}

export const secretOperations: Operations<SecretsChanges> = { 'secret.write': secretWrite, 'secret.prune': secretPrune, 'secret.rename': secretRename, 'secret.refile': secretRefile, 'reference.break': referenceBreak, 'missing.dismiss': missingDismiss };
