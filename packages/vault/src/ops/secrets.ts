import { randomBytes, randomUUID } from 'node:crypto';

import { allows, useOnly, withinCredential, type Permission } from '@coffre/core/access';
import { formatRecipe, parseRecipe, recipeProblem } from '@coffre/core/recipe';
import type { Answers, KeyOutcome, KeyWrite, MissingDismiss, Nature, Presented, ReferenceBreak, Replaces, SecretPath, SecretPrune, SecretRefile, SecretRename, SecretsChanges, SecretWrite } from '@coffre/core/vault';
import { dismissedKeys, environments, projects, secrets, secretVersions } from '@coffre/db/schema';
import { sql } from 'drizzle-orm';

import { callerFrom, callerParts, live, refusedTo, type Asking } from '../caller.ts';
import { amended, aside, copying, drop, overweight, part, put, type Operation, type Parts, type Refusal, type Seen, type Value, type Write } from '../change.ts';
import type { Said } from '../entry.ts';
import type { Fresh, Row } from '../rows.ts';
import { natureOf } from '../value.ts';
import type { Deciding } from '../vault.ts';
import type { Operations } from './index.ts';
import { KEY, MOST_KEYS, presented, text } from './input.ts';
import { chainOf, owns } from './places.ts';

/** The app's own bounds (its routes'): a value's length in characters, and a request's body, which every value of a write came in; and the keys of one write (`MOST_KEYS`). */
const VALUE_LENGTH = 64 * 1024;
const WRITE_BYTES = 1024 * 1024;
/** The most a value weighs in UTF-8, 3 bytes a UTF-16 unit: what a version restored counts for, which is read only after the count. */
const VALUE_BYTES = 3 * VALUE_LENGTH;
const NATURES = ['secret', 'sensitive', 'plain'];
/** The natures from the loosest to the strictest: who sees a value, whoever lists it, whoever reads it, or no person. */
const STRICTNESS: readonly Nature[] = ['plain', 'secret', 'sensitive'];
const stricterOf = (a: Nature, b: Nature) => (STRICTNESS.indexOf(a) >= STRICTNESS.indexOf(b) ? a : b);
/** The most a version's number is, as Postgres keeps it. */
const MOST_VERSION = 2 ** 31 - 1;
/** How many environments a key is inherited through, as a use reads them (use.ts). */
const MAX_PARENTS = 3;
/** The longest suffix a key moved out of a rename's way takes, `_99999`: past that many, the rename is refused. */
const ASIDE_SUFFIX = 6;

/** Text as Postgres stores it and a reader gets it back: no NUL, no half of a surrogate pair. */
const wellFormed = (value: string) => !value.includes('\0') && Buffer.from(value).toString() === value;
const written = (value: unknown): value is string => typeof value === 'string' && value.length <= VALUE_LENGTH && wellFormed(value);
/** A folder as the app's routes have it (`folderName`), within the table's check: 1 to 64 UTF-16 units, no slash or control character, nothing `trim` takes away. */
const filed = (value: unknown) => value === null || (typeof value === 'string' && wellFormed(value) && value.length >= 1 && value.length <= 64 && !/[/\p{Cc}]/u.test(value) && value === value.trim());

const wrong = () => new TypeError('a write names a place by its slugs, or the caller\'s personal config of it, and 1 to 2,000 keys, each once, with a value of well-formed text, 64 Ki characters at most and 1 MiB in all, a version restored counted as 192 KiB, the most a value weighs, and its nature if any, a version to restore, or a reference to a key by its slugs and name, an archiving or a folder; or alone, a reset to what it inherits or its undoing');

/** A personal config's slug, never shown but to delete it: its environment's, and enough at random that two never meet (as `environment.create` makes one). */
const configSlug = (of: string) => `${of.slice(0, 48)}-p-${randomBytes(4).toString('hex')}`;

/**
 * The environment a change of keys is in, as its read finds it: the one
 * named, or with `mine` the caller's personal config of it, whose owner is
 * who holds the token shown.
 */
function keysPlace(token: Buffer, projectSlug: string, environmentSlug: string, mine: boolean) {
  const project = sql`(SELECT p.id FROM projects p WHERE p.slug = ${projectSlug})`;
  const named = sql`(SELECT e.id FROM environments e WHERE e.project_id = ${project} AND e.slug = ${environmentSlug})`;
  const principal = sql`(SELECT c.principal FROM credentials c WHERE c.token_hash = decode(${token.toString('hex')}, 'hex'))`;
  // A deleted config leaves a tombstone, whose slug has a `~`: the one a person has is the one that stands.
  const config = sql`(SELECT e.id FROM environments e WHERE e.parent_id = ${named} AND e.owner = ${principal} AND strpos(e.slug, '~') = 0)`;
  return {
    project,
    named,
    here: mine ? config : named,
    environment: part(environments, mine ? sql`${environments.id} = ${named} OR ${environments.id} = ${config}` : sql`${environments.projectId} = ${project} AND ${environments.slug} = ${environmentSlug}`),
  };
}

/**
 * Whether the caller may do each of `needs` in an environment's keys: by
 * what they hold there; or in their personal config of it (`mine`), as its
 * owner alone, while they read or use the environment, and as far as their
 * credential's scope does there, reading as far as it uses (use.ts's `may`,
 * 0.14's `personalCap`): their viewer's token reads their config, and
 * writes nothing; a Viewer's session keeps a local value. A service
 * account keeps no config. Refused, the reason; undefined where they may.
 */
function deniedIn(caller: Asking, environment: Row<typeof environments>, mine: boolean, needs: Iterable<Permission>): Refusal | undefined {
  if (!mine) return [...needs].every((permission) => caller.may(permission, environment)) ? undefined : { refused: 'no_access' };
  if (!caller.principal.startsWith('user:')) return { refused: 'not_a_person' };
  const there = { projectId: environment.projectId, environmentId: environment.id, environmentSlug: environment.slug };
  const owns = (caller.may('secret.read', environment) || caller.may('secret.use', environment))
    && [...needs].every((permission) => withinCredential(caller.holds, permission === 'secret.read' ? 'secret.use' : permission, there));
  return owns ? undefined : { refused: 'no_access' };
}

/** A version by its id, as Postgres writes a UUID. */
const VERSION_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/**
 * Whether a key's value is said made as a client makes one: by a recipe as
 * `formatRecipe` writes it, which is how it is kept, and for a key pair's
 * recipe, as one of the pair it names, two keys of two names.
 */
function generatedBy(key: string, generated: unknown): boolean {
  if (typeof generated !== 'object' || generated === null) return false;
  const { recipe, pair } = generated as { recipe: unknown; pair: unknown };
  if (typeof recipe !== 'string' || recipeProblem(recipe) !== null || formatRecipe(parseRecipe(recipe)) !== recipe) return false;
  if (parseRecipe(recipe).kind !== 'pair') return pair === undefined;
  if (typeof pair !== 'object' || pair === null) return false;
  const { private: privately, public: publicly } = pair as { private: unknown; public: unknown };
  return typeof privately === 'string' && typeof publicly === 'string' && KEY.test(privately) && KEY.test(publicly) && privately !== publicly && (key === privately || key === publicly);
}

/** A key named where it is held: its project's and environment's slugs, and its name. */
const located = (path: unknown): path is SecretPath =>
  typeof path === 'object' && path !== null && text((path as SecretPath).project) && text((path as SecretPath).environment) && typeof (path as SecretPath).key === 'string' && KEY.test((path as SecretPath).key);

/** What a key read when its author looked, as said: a version's id, a reference's source's, or null. */
const replacing = (replaces: unknown): replaces is Replaces => replaces === null || (typeof replaces === 'string' && VERSION_ID.test(replaces))
  || (typeof replaces === 'object' && Object.keys(replaces).length === 1 && typeof (replaces as { source: unknown }).source === 'string' && VERSION_ID.test((replaces as { source: string }).source));

/**
 * Whether a key no longer reads what its author read (`replaces`): `now`,
 * what it reads, its own live row or the one it inherits, null for none,
 * and `replaced`, the version rows read by the ids changes name. Null: no
 * value and no reference; a source: a reference to it, which holds no
 * version of its own; a version: that one, of that very key, and no other.
 */
function stale(replaces: Replaces, now: Row<typeof secrets> | null, replaced: readonly Row<typeof secretVersions>[]): boolean {
  if (replaces === null || typeof replaces === 'object') {
    const source = replaces?.source ?? null;
    return now === null ? source !== null : now.currentVersion !== null || now.sourceId !== source;
  }
  const listed = replaced.find((row) => row.id === replaces);
  return now === null || listed?.secretId !== now.id || listed.version !== now.currentVersion;
}

/** One key's item, on its own: what it does, with what it says it with. */
function valid(item: KeyWrite): boolean {
  if (typeof item !== 'object' || item === null || typeof item.key !== 'string' || !KEY.test(item.key)) return false;
  // A reset goes alone.
  if (item.inherit !== undefined) {
    return typeof item.inherit === 'boolean' && [item.value, item.nature, item.generated, item.replaces, item.restore, item.ref, item.archived, item.folder].every((said) => said === undefined);
  }
  if (!(item.archived === undefined || typeof item.archived === 'boolean') || !(item.folder === undefined || filed(item.folder)) || !(item.replaces === undefined || replacing(item.replaces))) return false;
  // A key is archived with no value written over it or restored, and made no reference.
  if (item.value !== undefined) {
    return written(item.value) && (item.nature === undefined || NATURES.includes(item.nature)) && item.ref === undefined && item.restore === undefined && item.archived !== true
      // A value a client generated is never plain.
      && (item.generated === undefined || (generatedBy(item.key, item.generated) && item.nature !== 'plain'));
  }
  // Only a value is generated.
  if (item.generated !== undefined) return false;
  if (item.restore !== undefined) return Number.isSafeInteger(item.restore) && item.restore >= 1 && item.restore <= MOST_VERSION && item.nature === undefined && item.ref === undefined && item.archived !== true;
  if (item.ref !== undefined) return located(item.ref) && item.nature === undefined && item.archived !== true;
  // A mark goes alone.
  if (item.nature !== undefined) return NATURES.includes(item.nature) && item.archived === undefined && item.folder === undefined;
  return item.archived !== undefined || item.folder !== undefined;
}

/**
 * Keys written in one environment, all
 * of them or none, one line each in one entry: a key's next version, the
 * key made where the environment has none by that name; its archiving, or
 * its return; the folder it is listed in. A value or a folder takes
 * `secret.write` there, an archiving or a return `secret.archive`, and a
 * return `secret.read` too: the value serves again, to whoever reads the
 * environment now, granted since it was archived included, so only whoever
 * could read it brings it back. 0.14 asked that of a secret, `secret.use`
 * of a sensitive value and nothing more of a plain one or of none; this
 * asks `secret.read` of each. A key that was a reference holds its own value
 * from a write on.
 *
 * A version restored (0.14's `restoreVersion`) is the key's next one, its
 * value opened and sealed again by the engine (`Value`'s `copy`), which the
 * decision never holds. It takes `secret.write` and `secret.read`: the old
 * value serves again, so whoever brings it back could read it. 0.14 asked
 * `secret.use` of a sensitive one and nothing of a plain one; this asks
 * `secret.read` of each, as a return does. The value comes back as it was
 * kept, as its version's row labels it, which its opening holds that row
 * to; and sensitive while the key is, as a value written with no nature
 * finds it (below), or while its newest version's row says its value was:
 * a key made a reference keeps that, with no MAC, so the engine opens that
 * version as labelled before the write (`vouched`), and one relabelled
 * refuses the restore, `unreadable`. A value written again as sensitive is a new value to
 * the vault: an older version of the same text comes back as it was kept,
 * where 0.14 knew it by its ciphertext. Its first date is its source's.
 * Made by a recipe or in a pair, it comes back as typed: Regenerate would
 * make a value of another kind of what the row says, and a half would pair
 * with a half it no longer matches.
 *
 * A value a client generated (0.14's `generated`) is written with the
 * recipe it was made by, which Regenerate makes the next one by, on the
 * key's sealed row: a writer who could shorten it there would have the next
 * value made one byte long. A key pair's two halves are written together,
 * under one id drawn here, each its half; a value typed over either, or
 * either archived, leaves the other a half of a pair that is no more,
 * which a listing shows as typed (`routes/keys.ts`). A generated value is
 * never plain, nor kept plain over a plain one: a secret, or sensitive
 * over a sensitive one. A key's change that says what it `replaces` (a
 * regenerate, 0.14's `regenerated`, or an MCP approval's value, version
 * restored, archiving or return) is made only over that, what the key
 * reads now, its own live value or, where it holds none live, the one it
 * inherits, as their sealed rows say: anything else is `stale`, and the
 * decision, made again under the lock when a row it read moved, finds it
 * so too.
 *
 * A key made a reference (0.14's `referenceTargets`) takes `secret.write`
 * here, and `secret.read` where its source is, `secret.use` too for a
 * sensitive one: its maker hands the value to whoever reads here. Across
 * projects, making or repointing a reference to a sensitive source also
 * takes an Owner of its source project (`owns`, `reference_not_owner`),
 * since reads through the reference are then weighed against the
 * reference's own project. The source is a key of a live project and
 * environment, no personal config's, as is the key made one; it is no
 * reference, and nor is the key made one read by one: one hop. Each is
 * decided on what the write leaves, its other keys included. A reference
 * held elsewhere whose row the vault does not see reads nothing through a
 * second hop either (use.ts): the check that none would is a courtesy to its
 * readers, as an archive's is.
 *
 * A value written with no nature is never looser than the key's value was,
 * as its sealed row says (0.14.7's `bareLevel`): sensitive stays sensitive,
 * and anything else is a secret, a plain value's included, since plain is
 * kept only where a write says so. A key the environment does not hold
 * yet is what it inherits, as a use finds it (use.ts): the nearest parent's
 * key by that name, unless a fork on the way dismissed it; a key inherited
 * from nowhere is a secret. An archived key the environment brings back
 * with a value read what it inherits until then: it is as sensitive as either
 * its own or that. A reference's is its source's, whose row the
 * reference cannot be without. A row the vault does not see, the key's own, a source or a
 * parent, refuses the write, `unreadable`, rather than guess.
 *
 * In a fork, a key reset to what a parent passes down (0.14's
 * `inheritSecret`, `inherit: true`) has its own row archived, with its
 * history, and `false` brings it back over the parent's. Either takes
 * `secret.write`, as writing over a parent's does, since neither loses a
 * value, and a key no live parent passes down is `not_inherited`: that
 * would be an archiving, or its return, which takes more. Undoing one
 * takes `secret.read` too, as any return. A value, a version or a
 * reference written over a reset key makes it an override again, with no
 * `archived: false`, as 0.14 did; any other archived key is `archived`.
 * And whatever makes a key hold a value or a reference here again ends
 * its dismissal here, if any (0.14's `endRemovals`), so that reset later,
 * it reads its parent's.
 *
 * In the caller's personal config of the environment (`mine`, 0.14's
 * `dev@me`), its owner alone writes, while they read or use the
 * environment, and as far as their credential's scope does there (use.ts):
 * a Viewer keeps a local value, and their viewer's token writes nothing.
 * A service account keeps none, `not_a_person`. A write that gives a key a
 * value makes the config where they have none, as `environment.create`
 * does, in the same change; anything else asked of a config not there is
 * asked of a key not there. It holds no reference, and a value typed there
 * with no nature over a plain one, its own or the one it reads now, stays
 * plain (0.14.7's `bareLevel`): nobody but its owner lists it.
 *
 * It answers what it does to each key (`KeyOutcome`), the dry run's answer
 * (`weigh`): a value typed over the key's own live one, as it is kept, is
 * `compare`, with the version it is written over, since only opening both
 * tells them apart (0.14's `dryRunSecrets` opened it there). The app asks a
 * use for that version (purpose `compare`), which logs it read; the
 * decision opens nothing, and the write writes the value again, as 0.14's
 * did.
 */
function secretWrite(input: Presented & SecretWrite, vault: Deciding): Operation<Parts, Answers['secret.write']> {
  const shown = presented(input);
  const { project: projectSlug, environment: environmentSlug, keys } = input;
  const mine = input.mine ?? false;
  const items = Array.isArray(keys) ? [...keys] : [];
  if (!text(projectSlug) || !text(environmentSlug) || typeof mine !== 'boolean' || items.length === 0 || items.length > MOST_KEYS || !items.every(valid) || new Set(items.map((item) => item.key)).size !== items.length
    || items.reduce((sum, item) => sum + (item.restore === undefined ? Buffer.byteLength(item.value ?? '') : VALUE_BYTES), 0) > WRITE_BYTES) {
    throw wrong();
  }
  // A key pair is written whole: each half's other is in the write too, of the same recipe and pair.
  const byKey = new Map(items.map((item) => [item.key, item]));
  for (const { key, generated } of items) {
    const pair = generated?.pair;
    if (pair === undefined) continue;
    const other = byKey.get(key === pair.private ? pair.public : pair.private)?.generated;
    if (other?.recipe !== generated!.recipe || other.pair?.private !== pair.private || other.pair.public !== pair.public) throw wrong();
  }
  // A key the environment does not have yet is made under an id drawn here: a decision draws nothing.
  const fresh = new Map(items.map((item) => [item.key, { secret: randomUUID(), version: randomUUID() }]));
  // And the caller's personal config, where they have none and a value makes it; and the id each key pair's halves share.
  const config = { id: randomUUID(), slug: configSlug(environmentSlug) };
  const pairs = new Map(items.flatMap((item) => (item.generated?.pair === undefined ? [] : [[item.generated.pair.private, randomUUID()] as const])));
  const needs = new Set<Permission>(items.flatMap((item): Permission[] => [
    ...(item.value !== undefined || item.nature !== undefined || item.restore !== undefined || item.ref !== undefined || item.folder !== undefined || item.inherit !== undefined ? ['secret.write' as const] : []),
    ...(item.archived === undefined ? [] : ['secret.archive' as const]),
    ...(item.archived === false || item.restore !== undefined || item.inherit === false ? ['secret.read' as const] : []),
  ]));
  // A reset archives the key too.
  const archiving = items.flatMap((item) => (item.archived === true || item.inherit === true ? [item.key] : []));
  // The keys whose value comes with no nature said, typed or restored: what each is now decides it.
  const bare = items.flatMap((item) => ((item.value !== undefined && item.nature === undefined) || item.restore !== undefined ? [item.key] : []));
  // The keys whose parents decide: one reset, or made live (a reset one written over stops being one), whose dismissal ends.
  // And one that says what it `replaces`, which may be what a parent passes down.
  const inheriting = items.flatMap((item) => ([item.value, item.restore, item.ref, item.inherit, item.replaces].some((said) => said !== undefined) || item.archived === false ? [item.key] : []));
  // The keys marked, whose value is kept: one the environment does not hold is told inherited from one it does not have at all.
  const marks = items.flatMap((item) => (item.value === undefined && item.nature !== undefined ? [item.key] : []));
  const resolving = [...inheriting, ...marks];
  const restores = items.flatMap((item) => (item.restore === undefined ? [] : [{ key: item.key, version: item.restore }]));
  const replacing = items.flatMap((item) => (typeof item.replaces === 'string' ? [item.replaces] : []));
  const refs = items.flatMap((item) => (item.ref === undefined ? [] : [{ key: item.key, to: item.ref }]));
  // The keys whose readers decide: one archived stops them, one made a reference would be a second hop for them,
  // and one restored to a sensitive version must not expose an unreadable historical value through a cross-project reference.
  const stopping = [...archiving, ...refs.map((ref) => ref.key), ...restores.map((each) => each.key)];
  // Archived keys brought back live: an archived cross-project reference whose source is now sensitive needs a source Owner.
  const returning = items.flatMap((item) => (item.archived === false || item.inherit === false ? [item.key] : []));
  const sourced = [...new Set([...bare, ...returning])];
  // A reference's source may be in another project, whose grants and protections the caller is weighed by too.
  const slugs = [...new Set([projectSlug, ...refs.map((ref) => ref.to.project)])];

  const { project, named, here, environment: environmentPart } = keysPlace(shown.token, projectSlug, environmentSlug, mine);
  // The environment and those it inherits from, where its parents decide: what a value is written over may be a parent's.
  // A personal config's start at the environment too, where it has none yet; and they are one more.
  const chain = sql`(WITH RECURSIVE chain (id, parent_id, depth) AS (
    SELECT e.id, e.parent_id, 0 FROM environments e WHERE ${resolving.length > 0 || mine ? sql`true` : sql`false`} AND (e.id = ${here} OR e.id = ${named})
    UNION SELECT e.id, e.parent_id, chain.depth + 1 FROM environments e JOIN chain ON e.id = chain.parent_id WHERE chain.depth < ${MAX_PARENTS + (mine ? 1 : 0)}
  ) SELECT id FROM chain)`;
  // The references that read a key this write archives or makes a reference, from wherever they are held.
  const readers = sql`(SELECT r.id FROM secrets r WHERE r.source_id IN (SELECT s.id FROM secrets s WHERE s.project_id = ${project} AND s.environment_id = ${here} AND s.key = ANY(${sql.param(stopping)}::text[])))`;
  // Where each source is said to be, found by slugs: the decision holds every row found to what it is asked, by its MAC.
  const sourcePlaces = sql`(SELECT e.id FROM environments e JOIN projects p ON p.id = e.project_id WHERE (p.slug, e.slug) IN (SELECT * FROM unnest(${sql.param(refs.map((ref) => ref.to.project))}::text[], ${sql.param(refs.map((ref) => ref.to.environment))}::text[])))`;
  // The value each key marked holds now, read only if it is no more than a change copies: not one already of the nature
  // asked, which is left as it is and copies nothing.
  const marked = copying(sql`(${secretVersions.secretId}, ${secretVersions.version}) IN (SELECT s.id, s.current_version FROM secrets s
    JOIN unnest(${sql.param(marks)}::text[], ${sql.param(marks.map((key) => byKey.get(key)!.nature!))}::text[]) AS m (key, nature) ON m.key = s.key
    WHERE s.project_id = ${project} AND s.environment_id = ${here} AND s.current_version IS NOT NULL AND s.nature IS DISTINCT FROM m.nature)`);
  const read = {
    ...callerParts(shown.token, sql`(SELECT p.id FROM projects p WHERE p.slug = ANY(${sql.param(slugs)}::text[])
      UNION SELECT src.project_id FROM secrets s JOIN secrets src ON src.id = s.source_id WHERE s.project_id = ${project} AND s.environment_id = ${here} AND s.key = ANY(${sql.param(returning)}::text[]))`),
    project: part(projects, sql`${projects.slug} = ANY(${sql.param(slugs)}::text[])`),
    environment: environmentPart,
    secret: part(secrets, sql`${secrets.projectId} = ${project} AND ${secrets.environmentId} = ${here} AND ${secrets.key} = ANY(${sql.param(items.map((item) => item.key))}::text[])`),
    // Not the environment's own row: a personal config the caller has none of yet is none, and its environment is a parent.
    parent: part(environments, sql`${environments.id} IN ${chain} AND ${environments.id} IS DISTINCT FROM ${here}`),
    // What a key is passed down where the environment holds none, or reset it: a parent's, unless dismissed on the way.
    inherited: part(secrets, sql`${secrets.projectId} = ${project} AND ${secrets.environmentId} IN ${chain} AND ${secrets.environmentId} IS DISTINCT FROM ${here} AND ${secrets.key} = ANY(${sql.param(resolving)}::text[])`),
    dismissed: part(dismissedKeys, sql`${dismissedKeys.environmentId} IN ${chain} AND ${dismissedKeys.key} = ANY(${sql.param(resolving)}::text[])`),
    // What a key written with no nature, or brought back from archive, refers to: its value's nature is the source's.
    source: part(secrets, sql`${secrets.id} IN (SELECT s.source_id FROM secrets s WHERE s.project_id = ${project} AND s.environment_id IN ${chain} AND s.key = ANY(${sql.param(sourced)}::text[]))`),
    // Each key a reference is made to, and where it is.
    target: part(secrets, sql`${secrets.id} IN (SELECT s.id FROM secrets s JOIN environments e ON e.id = s.environment_id JOIN projects p ON p.id = e.project_id
      WHERE (p.slug, e.slug, s.key) IN (SELECT * FROM unnest(${sql.param(refs.map((ref) => ref.to.project))}::text[], ${sql.param(refs.map((ref) => ref.to.environment))}::text[], ${sql.param(refs.map((ref) => ref.to.key))}::text[])))`),
    targetPlace: part(environments, sql`${environments.id} IN ${sourcePlaces}`),
    reader: part(secrets, sql`${secrets.id} IN ${readers}`),
    readerPlace: part(environments, sql`${environments.id} IN (SELECT r.environment_id FROM secrets r WHERE r.id IN ${readers})`),
    readerProject: part(projects, sql`${projects.id} IN (SELECT r.project_id FROM secrets r WHERE r.id IN ${readers})`),
    // Each version restored, its key's newest, by number, as the key's sealed row counts them; and the copy of the value
    // restored that says its nature, of the same first date, which a mark or a restore made: the newest. Unless two values
    // may share that date, which a version past the first written at it (`created_at = first_written_at`) says, a value
    // written in the same millisecond or after the clock went back: then the strictest, as it cannot be told which is whose.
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
    // Each version a value replaces, by its id: the decision holds it to the sealed row of what the key reads now.
    replaced: part(secretVersions, sql`${secretVersions.id} = ANY(${sql.param(replacing)}::uuid[])`),
  };
  /** The place asked about, as far as it is there: the environment named, and the personal config of it the read found, if any. */
  const placed = (seen: Seen<typeof read>) => {
    const place = seen.project.find((row) => row.slug === projectSlug && live(row));
    const environment = place && seen.environment.find((row) => row.projectId === place.id && row.slug === environmentSlug && live(row));
    return { place, environment, config: environment && seen.environment.find((row) => row.parentId === environment.id && row.owner !== null && !row.slug.includes('~')) };
  };
  const refused = refusedTo('secret.write', shown, vault, {
    where: { project: projectSlug, environment: environmentSlug },
    objects: (seen: Seen<typeof read>) => {
      const { place, environment, config: own } = placed(seen);
      return [...(place === undefined ? [] : [`project:${place.id}`]), ...[environment, own].flatMap((row) => (row === undefined ? [] : [`environment:${row.id}`]))];
    },
  });
  return {
    read,
    // What the values marked weigh, read beside them.
    ...(marks.length > 0 ? { beside: { weighed: marked.weighed } } : {}),
    // A loosening refused is logged as one, as 0.14.7 did.
    denied: (seen: Seen<typeof read>, at: number, refusal: Refusal) => {
      const said = refused(seen, at, refusal);
      return said !== null && refusal.refused === 'not_owner' ? { ...said, action: 'secret.loosen' } : said;
    },
    decide(seen: Seen<typeof read>, at: number, unsealed, _checked, beside) {
      const caller = callerFrom(seen, shown, vault, at);
      if (caller === null) return { refused: 'unauthenticated' };
      if (caller.workload?.stop != null) return { refused: caller.workload.stop };
      // A narrowed session uses values, and changes nothing.
      if (caller.workload?.narrowed === true) return { refused: 'narrowed' };
      const now = new Date(at);
      const { place, environment: named, config: own } = placed(seen);
      // The same answer whether the place is not there, is someone's personal config, or is not theirs to write in: none says which.
      if (place === undefined || named === undefined || named.owner !== null) return { refused: 'no_access' };
      const denied = deniedIn(caller, named, mine, needs);
      if (denied !== undefined) return denied;
      // Past what a change copies, the values marked were not read: too much, not gone.
      if (marks.length > 0 && overweight(beside?.weighed)) return { refused: 'too_much_to_copy' };
      /** Where the keys are: the environment named, or the caller's config of it, which a value makes where they have none. */
      let environment: Fresh<typeof environments> = named;
      let made: Fresh<typeof environments> | undefined;
      if (mine) {
        // A personal config holds values only: no reference holds one there, nor reads one from there.
        if (refs.length > 0) return { refused: 'no_access' };
        // Its own, by its row: the read found it by who holds the token, which its MAC says nothing of.
        if (own !== undefined && own.owner !== caller.principal) return { refused: 'unreadable' };
        // An archived one is written in no more than any archived environment is.
        if (own !== undefined && !live(own)) return { refused: 'no_access' };
        if (own !== undefined) environment = own;
        // Its row edited behind the vault is not made again beside it.
        else if (unsealed.environment > 0) return { refused: 'unreadable' };
        // None yet: a value makes it, and anything else is asked of a key that is not there.
        else if (!items.some((item) => item.value !== undefined)) return { refused: 'unknown_key' };
        else {
          // As `environment.create` makes one: one more environment that inherits from this one.
          const chained = chainOf(named, seen.parent);
          if (chained !== 'ok') return { refused: chained };
          environment = made = { id: config.id, projectId: place.id, slug: config.slug, name: config.slug, createdAt: now, archivedAt: null, parentId: named.id, owner: caller.principal, protected: false, frozenCredentials: [] };
        }
      }
      // A key's own row edited behind the vault still holds its name: the key is neither made again nor guessed at.
      if (unsealed.secret > 0) return { refused: 'unreadable' };
      // Each reference's source, as its rows say: a live key of a live place, no personal config's, that the caller reads there.
      const targets = new Map<string, { row: Row<typeof secrets>; where: Row<typeof environments> }>();
      for (const { key, to } of refs) {
        const whose = seen.project.find((row) => row.slug === to.project && live(row));
        const where = whose && seen.targetPlace.find((row) => row.projectId === whose.id && row.slug === to.environment && live(row));
        // As for the place written: not there, someone's personal config, or not theirs to read are one answer.
        if (where === undefined || where.owner !== null || !caller.may('secret.read', where)) return { refused: 'no_access' };
        // Archived or not: whether it is is asked of what the write leaves, which may bring it back.
        const row = seen.target.find((found) => found.projectId === where.projectId && found.environmentId === where.id && found.key === to.key);
        // A source's row edited behind the vault is not guessed at either.
        if (row === undefined) return { refused: unsealed.target > 0 ? 'unreadable' : 'unknown_key' };
        targets.set(key, { row, where });
      }

      const held = new Map(seen.secret.map((row) => [row.key, row]));
      const sources = new Map(seen.source.map((row) => [row.id, row]));
      const parents = new Map(seen.parent.map((row) => [row.id, row]));
      const inherited = new Map(seen.inherited.filter((row) => row.archivedAt === null).map((row) => [`${row.environmentId} ${row.key}`, row]));
      const dismissed = new Set(seen.dismissed.filter((row) => row.restoredAt === null).map((row) => `${row.environmentId} ${row.key}`));
      // A parent, a key or a dismissal edited behind the vault may be what decides a nature: none is guessed.
      const blind = unsealed.parent + unsealed.inherited + unsealed.dismissed > 0;
      /**
       * The key a key the environment does not hold reads, as a use finds it: null for none, undefined for one the vault
       * cannot tell. A personal config's chain is one longer. Read (`read`), nothing past a parent archived, as a use reads
       * nothing through one; for a reset (`reset`), the same, whatever this environment dismissed, which its reset ends.
       */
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
      const lines: Record<string, unknown>[] = [];
      const leaves = new Map<string, Fresh<typeof secrets>>();
      const answered: [string, { version: number; nature: Nature }][] = [];
      const outcomes: [string, KeyOutcome][] = [];
      const referring = new Set<string>();
      const reactivated = new Set<string>();
      const versions = new Map(seen.version.map((row) => [`${row.secretId} ${row.version}`, row]));
      const current = new Map(seen.marked.map((row) => [`${row.secretId} ${row.version}`, row]));
      let loosened = false;
      for (const { key, value, nature: asked, generated, replaces, restore, ref, archived, folder, inherit } of items) {
        const was = held.get(key) ?? null;
        if (replaces !== undefined) {
          // What the key reads now, as a listing found it: its own live value, or where it holds none live, what it inherits,
          // which nothing past a parent archived is. Checked first, a mark's too, and before an archived key is refused, as in 0.14.7: a key archived
          // since it was listed is one whose listed version is no longer read, which a client knows to list again.
          const now = was !== null && was.archivedAt === null ? was : passedDown(key, 'read');
          if (now === undefined) return { refused: 'unreadable' };
          if (stale(replaces, now, seen.replaced)) return { refused: 'stale' };
        }
        if (value === undefined && asked !== undefined) {
          // A mark, of a value the environment holds: one it inherits, or a reference's, is marked where it is held.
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
          // Looser takes the value written again, never a flip of the one stored; but an Owner of the project makes a
          // sensitive value a secret in place, a value they read anyway, through a service account they give read.
          if (stricterOf(asked, was.nature) === was.nature) {
            if (asked === 'plain') return { refused: 'looser' };
            if (!owns(caller, place.id)) return { refused: 'not_owner' };
            loosened = true;
          }
          // Its value, which the engine opens as its version's labels say (a relabelled one does not open: unreadable), and
          // seals as the key's next version: what its encryption names, its nature and its number, changes. Its first date,
          // its recipe and its pair are the value's, which is the same.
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
          // `was`: the nature it had; `kept`: the version whose value it is.
          lines.push({ key, secret: was.id, version, nature: asked, was: was.nature, kept: was.currentVersion });
          continue;
        }
        // Only a value or a reference makes a key: there is nothing else to archive, file, restore or reset.
        if (was === null && value === undefined && ref === undefined) return { refused: 'unknown_key' };
        // A reset, or its undoing, is of a key a parent passes down: anything else is an archiving, which takes more.
        const down = inherit === undefined && !(was?.archivedAt != null && (value !== undefined || restore !== undefined || ref !== undefined) && archived !== false) ? null : passedDown(key, 'reset');
        if (down === undefined) return { refused: 'unreadable' };
        if (inherit !== undefined && down === null) return { refused: 'not_inherited' };
        // An archived key keeps its name: it is brought back, not written over. In a fork, one reset to what a parent passes
        // down is an override set aside, which a value, a version or a reference written over it makes one again, as in 0.14.
        if (inherit === undefined && down === null && was?.archivedAt != null && (value !== undefined || restore !== undefined || ref !== undefined) && archived !== false) return { refused: 'archived' };
        const archiving = inherit ?? (down === null ? archived : false);
        const ids = fresh.get(key)!;
        const { mac: _, ...kept } = was ?? { mac: null, id: ids.secret, projectId: place.id, environmentId: environment.id, key, createdAt: now, updatedAt: now, versions: 0, currentVersion: null, minVersion: null, archivedAt: null, folder: null, sourceId: null, sourceSetAt: null, sourceSetBy: null, nature: null, recipe: null, pairId: null, pairHalf: null };
        let secret: Fresh<typeof secrets> = { ...kept, archivedAt: archiving === undefined ? kept.archivedAt : archiving ? (kept.archivedAt ?? now) : null, folder: folder === undefined ? kept.folder : folder };
        const line: Record<string, unknown> = { key, secret: secret.id };
        if (value !== undefined || restore !== undefined) {
          // The version restored, which the key's sealed row counts, and its newest: a row of either gone behind the vault is not guessed at.
          const from = restore === undefined ? undefined : versions.get(`${kept.id} ${restore}`);
          const newest = restore === undefined ? undefined : versions.get(`${kept.id} ${kept.versions}`);
          if (restore !== undefined && (restore > kept.versions || (kept.minVersion !== null && restore < kept.minVersion))) return { refused: 'unknown_version' };
          if (restore !== undefined && (from === undefined || newest === undefined)) return { refused: 'unreadable' };
          // What the key's value is now: its own, or what it inherits, and either one's source's: a source is never deleted while referred to.
          // An archived key read what it inherits, and is brought back as its own: it is as sensitive as either.
          const current = asked !== undefined ? [] : was === null ? [passedDown(key)] : was.archivedAt === null ? [kept] : [kept, passedDown(key)];
          const natures = current.map((row) => (row == null || row.sourceId === null ? row : sources.get(row.sourceId)));
          if (natures.includes(undefined)) return { refused: 'unreadable' };
          // The key's newest value, whose nature its sealed row says while that is its value. Once it holds none of its own (made a
          // reference, or one broken), only the version's row says it, under no MAC: its encryption is held to it (`vouched`).
          const unsaid = restore !== undefined && kept.currentVersion !== kept.versions ? newest : undefined;
          if (unsaid !== undefined && unsaid !== from) vouched.push(unsaid);
          // The copy of the value restored that the read found to say its nature, by its first date, a mark's or a restore's: it
          // comes back no looser than that, as 0.14.7 found it by its ciphertext. A value made sensitive in place is sensitive
          // in its older versions too. Of the versions of that date read, the strictest, the newest of those: the copy the
          // read picked, or the newest of the key, which is that copy when of that date. Each one's encryption is held to it.
          // Its first date has no MAC: one moved or deleted behind the vault hides the copy.
          const dated = from === undefined ? [] : seen.version.filter((row) => row.secretId === kept.id && row.firstWrittenAt.getTime() === from.firstWrittenAt.getTime());
          const copy = from && dated.reduce((pick, row) => {
            const [a, b] = [natureOf(row), natureOf(pick)];
            return a !== b ? (stricterOf(a, b) === a ? row : pick) : row.version > pick.version ? row : pick;
          }, from);
          for (const row of dated) if (row !== from && row !== unsaid) vouched.push(row);
          const sticks = natures.some((row) => row?.nature === 'sensitive') || unsaid?.sensitive === true;
          // In a personal config, a value typed over a plain one, its own or the one it reads now, stays plain: nobody but its owner lists it (0.14.7's `bareLevel`).
          // A generated one is a secret.
          const plain = generated === undefined && environment.owner !== null && natures.at(-1)?.nature === 'plain';
          const nature: Nature = asked ?? (sticks ? 'sensitive' : from !== undefined ? stricterOf(natureOf(from), natureOf(copy!)) : plain ? 'plain' : 'secret');
          const version = kept.versions + 1;
          // Typed or restored, it has no recipe for Regenerate, and is in no pair; generated, the recipe it was made by, and its half of its pair.
          const pair = generated?.pair === undefined ? null : { id: pairs.get(generated.pair.private)!, half: key === generated.pair.private ? 'private' : 'public' };
          secret = { ...secret, versions: version, currentVersion: version, updatedAt: now, sourceId: null, sourceSetAt: null, sourceSetBy: null, nature, recipe: generated?.recipe ?? null, pairId: pair?.id ?? null, pairHalf: pair?.half ?? null };
          const row = { id: ids.version, secretId: secret.id, version, createdAt: now, createdBy: caller.principal, sensitive: nature === 'sensitive' };
          sealed.push(from === undefined
            ? { version: { ...row, firstWrittenAt: now, plaintext: nature === 'plain' ? value! : null }, text: Buffer.from(value!) }
            // The value is its source's, and so is the date it was first written to the key.
            : { version: { ...row, firstWrittenAt: from.firstWrittenAt, plaintext: nature === 'plain' ? from.plaintext : null }, copy: from });
          answered.push([key, { version, nature }]);
          // `restored`: the version whose value it is; `source`: the secret it referred to until now.
          // `recipe`, `pair` and `half`: how a client made it.
          Object.assign(line, { version, nature }, was === null ? { made: true } : {}, restore === undefined ? {} : { restored: restore }, was?.sourceId == null ? {} : { source: was.sourceId },
            generated === undefined ? {} : { recipe: generated.recipe }, pair === null ? {} : { pair: pair.id, half: pair.half });
        }
        const target = ref === undefined ? undefined : targets.get(key)!.row;
        // A key that reads that source already is left as it is.
        if (target !== undefined && kept.sourceId !== target.id) {
          // Its own value, if any, is history: the key has none now, and reads the source's. Who pointed it, and when, go with it.
          // `minVersion` stays on the row so previously pruned versions can never be restored or read if the key later holds a value again.
          secret = { ...secret, updatedAt: now, sourceId: target.id, sourceSetAt: now, sourceSetBy: caller.principal, currentVersion: null, nature: null, recipe: null, pairId: null, pairHalf: null };
          // `refers`: the secret it reads from now on; `source`, the one it read until now.
          Object.assign(line, { refers: target.id }, was === null ? { made: true } : {}, was?.sourceId == null ? {} : { source: was.sourceId });
          referring.add(key);
        }
        if ((secret.archivedAt === null) !== (kept.archivedAt === null)) line.archived = secret.archivedAt !== null;
        if (was !== null && was.archivedAt !== null && secret.archivedAt === null) {
          reactivated.add(key);
          // Bringing back an archived cross-project reference without `ref` (which is checked in the `refs` loop below)
          // whose source is now sensitive takes an Owner of its source project.
          if (ref === undefined && secret.sourceId !== null) {
            const src = sources.get(secret.sourceId);
            if (src === undefined && unsealed.source > 0) return { refused: 'unreadable' };
            if (src !== undefined && src.projectId !== place.id && src.nature === 'sensitive' && !owns(caller, src.projectId)) return { refused: 'reference_not_owner' };
          }
        }
        // `reset`: archived to read what a parent passes down, or brought back from that.
        if (inherit !== undefined && line.archived !== undefined) line.reset = inherit;
        if (secret.folder !== kept.folder) line.folder = secret.folder;
        // A key that holds a value or a reference here again is no longer dismissed here: reset later, it inherits again (0.14's `endRemovals`).
        const removal = seen.dismissed.find((row) => row.environmentId === environment.id && row.key === key && row.restoredAt === null);
        if (removal !== undefined && secret.archivedAt === null && (line.version !== undefined || line.refers !== undefined || line.archived === false)) {
          writes.push(amended(dismissedKeys, removal, { restoredAt: now, restoredBy: caller.principal }));
          line.dismissed = false;
        }
        // What the write does to the key, as a dry run tells it. A value typed over a value of the key's own, typed and kept as
        // it is written, is the same or not only by opening that version, if nothing else changes: the line says only its next
        // version and nature, no recipe (a value generated is new by its making, as 0.14's dry run said), no return (`archived`),
        // no reference ended (`source`), no folder and no dismissal.
        const same = value !== undefined && was !== null && was.currentVersion !== null && was.recipe === null && was.pairId === null
          && was.nature === secret.nature && Object.keys(line).length === 4;
        outcomes.push([key, was === null ? 'added' : same ? { compare: { secret: was.id, version: was.currentVersion! } }
          : line.archived === true ? 'archived' : Object.keys(line).length === 2 ? 'unchanged' : 'changed']);
        // What changes nothing writes nothing: archived already, filed where it is.
        if (Object.keys(line).length === 2) continue;
        writes.push(put(secrets, secret, was));
        leaves.set(secret.id, secret);
        lines.push(line);
      }
      // The keys live references read, as the write leaves them: one held in a key, an environment or a project
      // archived or deleted reads nothing. A place not found is not known to be one.
      const gone = (row: { slug: string; archivedAt: Date | null } | undefined) => row !== undefined && !live(row);
      const deleted = (row: { slug: string } | undefined) => row !== undefined && row.slug.includes('~');
      const reading = new Set<string>();
      const crossReferred = new Set<string>();
      for (const row of [...seen.reader, ...leaves.values()]) {
        const reader = leaves.get(row.id) ?? row;
        if (reader.sourceId === null) continue;
        const readerPlace = seen.readerPlace.find((where) => where.id === reader.environmentId);
        const readerProject = seen.readerProject.find((whose) => whose.id === reader.projectId);
        if (reader.archivedAt === null && !gone(readerPlace) && !gone(readerProject)) reading.add(reader.sourceId);
        // Any cross-project reference in a standing (non-deleted) place — live or archived, since an archived one
        // can be brought back — counts when restoring a historical sensitive version onto its source.
        if (reader.projectId !== place.id && !deleted(readerPlace) && !deleted(readerProject)) crossReferred.add(reader.sourceId);
      }
      // A key archived stops every reference that reads it, so it is not while one does.
      if (lines.some((line) => line.archived === true && reading.has(line.secret as string))) return { refused: 'referenced' };
      // Restoring a historical sensitive version onto a key with a cross-project reference takes an Owner of this
      // project, or a non-Owner could clear a sensitive key's nature, create a cross-project reference, and restore.
      if (lines.some((line) => line.restored !== undefined && line.nature === 'sensitive' && crossReferred.has(line.secret as string)) && !owns(caller, place.id)) {
        return { refused: 'reference_not_owner' };
      }
      const also = new Set<string>();
      for (const { key } of refs) {
        const { row, where } = targets.get(key)!;
        const holder = held.get(key)?.id ?? fresh.get(key)!.secret;
        const source = leaves.get(row.id) ?? row;
        // An archived key is no source, unless the same write brings it back.
        if (source.archivedAt !== null) return { refused: 'unknown_key' };
        if (source.id === holder) return { refused: 'reference_to_itself' };
        // One hop: a reference reads a value, never another reference, nor is one read through.
        if (source.sourceId !== null) return { refused: 'reference_to_reference' };
        if (reading.has(holder)) return { refused: 'referenced' };
        // Its maker hands the source's value to whoever reads here: they read it there, and use it there too if it is
        // sensitive, which nobody reads. A workload refers only to a value it is handed back where it is held: it would
        // otherwise move one it only uses to a place whose keys it reads. Across projects, pointing at a sensitive
        // source takes an Owner of its source project, since readers are weighed against the reference's own project.
        if (source.nature === 'sensitive' && !caller.may('secret.use', where)) return { refused: 'no_access' };
        if (source.nature !== 'plain' && useOnly(caller.holds, { projectId: source.projectId, environmentId: source.environmentId, secretId: source.id })) return { refused: 'use_only' };
        if (source.nature === 'sensitive' && where.projectId !== place.id && (referring.has(key) || reactivated.has(key)) && !owns(caller, where.projectId)) return { refused: 'reference_not_owner' };
        // Its source's pages find the entry of a reference made or brought back too.
        if (referring.has(key) || reactivated.has(key)) for (const object of [`project:${where.projectId}`, `environment:${where.id}`, `secret:${source.id}`]) also.add(object);
      }
      return {
        // The config first, which its keys are made in.
        writes: made === undefined ? writes : [put(environments, made), ...writes],
        values: sealed,
        vouched,
        entry: {
          kept: true,
          // A change that makes any key looser is its own action, which no reader of the log takes for a write.
          action: loosened ? 'secret.loosen' : 'secret.write',
          actor: caller.principal,
          credential: caller.credential.id,
          request: shown.request,
          ip: shown.ip,
          // A personal config's, found from the environment it is a config of too.
          objects: [...new Set([`project:${place.id}`, `environment:${environment.id}`, ...(mine ? [`environment:${named.id}`] : []), `principal:${caller.principal}`, `credential:${caller.credential.id}`,
            ...lines.map((line) => `secret:${line.secret as string}`), ...also])],
          // `personal`: the environment whose config it is; `made`, the config's slug, where this write made it.
          detail: { ...(mine ? { personal: named.slug } : {}), ...(made === undefined ? {} : { made: made.slug }), keys: lines },
        },
        // As entries: a key named `__proto__` is a key like any other.
        answer: { keys: Object.fromEntries(answered), outcomes: Object.fromEntries(outcomes) },
      };
    },
  };
}

/**
 * A key renamed (0.14's `patchSecret` and `renameBelow`), with its history,
 * by whoever writes keys there, as filing one takes: no value moves. A
 * live key only, and onto a name its environment holds nowhere, archived
 * or not (`duplicate_key`). Its references read it by its id, as before.
 * One row of the new name gives way: a live reference to this very key,
 * which never held a value of its own and no other row refers to. The rename drops it and the key
 * takes its name in the same statement, so whoever reads the new name
 * reads the same value before, during and after, and nothing is left
 * under the old one: `PLAIN`, a reference to `OLD` made so that its
 * readers could move over first, gives way to `OLD` renamed. Nothing below
 * changes, since every fork reads the new name as it did; a fork that
 * holds a row of the old name of its own, whose readers of the new one
 * would read that row instead, refuses it, `duplicate_key_below`.
 *
 * The name carries down: a fork's override and dismissal are kept by name, so left
 * alone, a fork would export its old override beside the renamed key. So
 * every environment below, forks of forks, archived ones and personal
 * configs included, has its own row of the key renamed, and its dismissal
 * moved to the new name; one that dismissed the new name alone reads the
 * key renamed, as 0.14 did. Wherever a key holds a value here again under
 * the new name, its dismissal there ends (0.14's `endRemovals`). A shared
 * fork that holds the new name of its own refuses the rename,
 * `duplicate_key_below`. A personal config is named to nobody but its
 * owner: its own key of the new name is moved out of the way, `NEW_2`,
 * `_3` and on, a name nothing it holds or reads has, now or before this
 * change, and the rename goes through. That key gives up its name first
 * (`aside`): Postgres would otherwise find it taken.
 *
 * Every row the cascade decides on is read, by the name and the new one,
 * and the names a key moved aside could take; one whose MAC does not hold
 * refuses the rename, `unreadable`, rather than leave a fork behind. So
 * does any of the project's environments: the forks below and the parents
 * above are found by their `parent_id`, and one edited out of its place
 * would hide a fork from the cascade, or a parent's key from the names a key
 * moved aside avoids, which it would shadow once put back.
 *
 * Saying what it `replaces`, as a write does, it renames only the key its
 * author read: one renamed and another made under its name since is
 * `stale`, by the same check, on the version row its read finds by id.
 */
function secretRename(input: Presented & SecretRename, vault: Deciding): Operation<Parts, Answers['secret.rename']> {
  const shown = presented(input);
  const { project: projectSlug, environment: environmentSlug, key, to, replaces } = input;
  const mine = input.mine ?? false;
  if (!text(projectSlug) || !text(environmentSlug) || typeof mine !== 'boolean' || typeof key !== 'string' || !KEY.test(key) || typeof to !== 'string' || !KEY.test(to)
    || !(replaces === undefined || replacing(replaces))) {
    throw new TypeError('a key is renamed by its place\'s slugs, or the caller\'s personal config of it, its name and the one it takes, each as a key is named, and what it replaces, as a write says it');
  }
  const { project, here, environment } = keysPlace(shown.token, projectSlug, environmentSlug, mine);
  // Each name a key moved aside may take starts with this much of the new one.
  const stem = to.slice(0, 128 - ASIDE_SUFFIX);
  const named = (column: typeof secrets.key | typeof dismissedKeys.key) => sql`(${column} = ${key} OR starts_with(${column}, ${stem}))`;
  // Every environment below this one, however deep: one left out would keep the old name.
  // Found by `parent_id` as stored; the project's environments, each read as sealed, vouch for it.
  const below = sql`(WITH RECURSIVE below (id) AS (
    SELECT e.id FROM environments e WHERE e.parent_id = ${here}
    UNION SELECT e.id FROM environments e JOIN below ON e.parent_id = below.id
  ) SELECT id FROM below)`;
  // And those above, whose keys a personal config below reads: a key moved aside takes none of their names.
  const above = sql`(WITH RECURSIVE above (id, parent_id, depth) AS (
    SELECT e.id, e.parent_id, 0 FROM environments e WHERE e.id = ${here}
    UNION SELECT e.id, e.parent_id, above.depth + 1 FROM environments e JOIN above ON e.id = above.parent_id WHERE above.depth < ${MAX_PARENTS}
  ) SELECT id FROM above)`;
  const read = {
    ...callerParts(shown.token, project),
    project: part(projects, sql`${projects.slug} = ${projectSlug}`),
    environment,
    // Every one of the project's: what is below and above stands on their `parent_id`s, so each one's MAC must hold.
    environments: part(environments, sql`${environments.projectId} = ${project}`),
    // This environment's and those below's, by either name, or one a key moved aside could take.
    secret: part(secrets, sql`${secrets.projectId} = ${project} AND (${secrets.environmentId} = ${here} OR ${secrets.environmentId} IN ${below}) AND ${named(secrets.key)}`),
    inherited: part(secrets, sql`${secrets.projectId} = ${project} AND ${secrets.environmentId} IN ${above} AND ${secrets.environmentId} IS DISTINCT FROM ${here} AND starts_with(${secrets.key}, ${stem})`),
    dismissed: part(dismissedKeys, sql`(${dismissedKeys.environmentId} = ${here} OR ${dismissedKeys.environmentId} IN ${below}) AND ${named(dismissedKeys.key)}`),
    // Every row that refers to the one under the new name, from wherever it is held, archived or not: a reference that gives way holds none.
    reader: part(secrets, sql`${secrets.sourceId} IN (SELECT s.id FROM secrets s WHERE s.project_id = ${project} AND s.environment_id = ${here} AND s.key = ${to})`),
    // The version it replaces, by its id, as a write's.
    replaced: part(secretVersions, sql`${secretVersions.id} = ANY(${sql.param(typeof replaces === 'string' ? [replaces] : [])}::uuid[])`),
  };
  const placed = (seen: Seen<typeof read>) => {
    const place = seen.project.find((row) => row.slug === projectSlug && live(row));
    const environment = place && seen.environment.find((row) => row.projectId === place.id && row.slug === environmentSlug && live(row));
    return { place, environment, config: environment && seen.environment.find((row) => row.parentId === environment.id && row.owner !== null && !row.slug.includes('~')) };
  };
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
      const caller = callerFrom(seen, shown, vault, at);
      if (caller === null) return { refused: 'unauthenticated' };
      if (caller.workload?.stop != null) return { refused: caller.workload.stop };
      if (caller.workload?.narrowed === true) return { refused: 'narrowed' };
      const { place, environment: named, config } = placed(seen);
      // As for a write: not there, someone's personal config, or not theirs to write in, and a personal config's keys, its owner's alone.
      if (place === undefined || named === undefined || named.owner !== null) return { refused: 'no_access' };
      const denied = deniedIn(caller, named, mine, ['secret.write']);
      if (denied !== undefined) return denied;
      if (mine && config !== undefined && config.owner !== caller.principal) return { refused: 'unreadable' };
      if (mine && config !== undefined && !live(config)) return { refused: 'no_access' };
      // A config they do not have holds no key.
      if (mine && config === undefined) return { refused: unsealed.environment > 0 ? 'unreadable' : 'unknown_key' };
      const environment = mine ? config! : named;
      // An environment edited behind the vault anywhere in the project: its place in the tree is not known, so neither what is below nor above.
      if (unsealed.environments + unsealed.secret + unsealed.dismissed > 0) return { refused: 'unreadable' };
      const row = seen.secret.find((found) => found.environmentId === environment.id && found.key === key);
      if (row === undefined) return { refused: 'unknown_key' };
      // Held to what its author read, as a write is, before an archived key is refused: an archived key reads nothing here, and is renamed by nobody.
      if (replaces !== undefined && stale(replaces, row.archivedAt === null ? row : null, seen.replaced)) return { refused: 'stale' };
      if (row.archivedAt !== null) return { refused: 'archived' };
      const entry = (lines: Record<string, unknown>[], forks: string[]): Said => ({
        kept: true,
        action: 'secret.rename',
        actor: caller.principal,
        credential: caller.credential.id,
        request: shown.request,
        ip: shown.ip,
        // Each fork's pages find it too.
        objects: [...new Set([`project:${place.id}`, `environment:${environment.id}`, ...(mine ? [`environment:${named.id}`] : []), `principal:${caller.principal}`, `credential:${caller.credential.id}`,
          ...lines.flatMap((line) => (line.secret === undefined ? [] : [`secret:${line.secret as string}`])), ...forks.map((id) => `environment:${id}`)])],
        // `changes`: each row renamed, `aside` one moved out of the way, and each dismissal moved or ended, by environment.
        detail: { ...(mine ? { personal: named.slug } : {}), key, to, changes: lines },
      });
      // Renamed onto its own name, nothing changes: the entry says it was asked.
      if (to === key) return { writes: [], entry: entry([], []), answer: { id: row.id } };
      const now = new Date(at);
      const by = caller.principal;
      const tree = seen.environments.filter((layer) => layer.projectId === place.id);
      // Below, however deep, by the rows as sealed; by slug, so that the entry says them in one order.
      const under = new Set([environment.id]);
      for (let size = 0; size < under.size; ) {
        size = under.size;
        for (const layer of tree) if (layer.parentId !== null && under.has(layer.parentId)) under.add(layer.id);
      }
      const forks = tree.filter((layer) => layer.id !== environment.id && under.has(layer.id)).sort((a, b) => (a.slug < b.slug ? -1 : 1));

      const taken = seen.secret.find((found) => found.environmentId === environment.id && found.key === to);
      if (taken !== undefined) {
        // Only a live reference to this very key, which never held a value of its own, gives way to it: anything else keeps its name.
        if (taken.sourceId !== row.id || taken.archivedAt !== null || taken.versions > 0 || row.sourceId !== null) return { refused: 'duplicate_key' };
        // Nor one another row refers to, even archived: it would read nothing once dropped, and Postgres keeps the row it names.
        if (seen.reader.length > 0 || unsealed.reader > 0) return { refused: 'duplicate_key' };
        // A fork's own row of the key would take the new name, and its readers of it would read that row instead of the key.
        if (seen.secret.some((found) => found.environmentId !== environment.id && under.has(found.environmentId) && found.key === key)) return { refused: 'duplicate_key_below' };
        // The reference dropped before the key takes its name, in one statement: its readers read the same value throughout.
        // Every fork, and its dismissals, reads the new name as it did, so nothing below changes.
        const lines = [{ secret: taken.id, environment: environment.id, key: to, replaced: true }, { secret: row.id, environment: environment.id, key, to }];
        return { writes: [{ ...drop(secrets, taken), first: true }, amended(secrets, row, { key: to, updatedAt: now })], entry: entry(lines, []), answer: { id: row.id } };
      }
      const layers = new Map([environment, ...forks].map((layer) => [layer.id, layer]));
      const writes: Write[] = [amended(secrets, row, { key: to, updatedAt: now })];
      const lines: Record<string, unknown>[] = [{ secret: row.id, environment: environment.id, key, to }];
      const dismissal = (where: string, name: string) => seen.dismissed.find((found) => found.environmentId === where && found.key === name);
      // A key live under a name a layer dismissed: the dismissal ends there.
      const revive = (where: string, name: string) => {
        const off = dismissal(where, name);
        if (off === undefined || off.restoredAt !== null) return;
        writes.push(amended(dismissedKeys, off, { restoredAt: now, restoredBy: by }));
        lines.push({ environment: where, key: name, dismissed: false });
      };
      revive(environment.id, to);
      /** A name for a personal config's key moved out of the way: one nothing on its chain holds or read, now or after this change. */
      const asideIn = (config: Row<typeof environments>): string | undefined => {
        const taken = new Set([to, ...seen.inherited.map((found) => found.key)]);
        for (let layer: Row<typeof environments> | undefined = config; layer !== undefined; layer = layer.id === environment.id || layer.parentId === null ? undefined : layers.get(layer.parentId)) {
          for (const found of seen.secret) if (found.environmentId === layer.id) taken.add(found.key);
        }
        for (let n = 2; `_${n}`.length <= ASIDE_SUFFIX; n++) {
          const name = `${to.slice(0, 128 - `_${n}`.length)}_${n}`;
          if (!taken.has(name)) return name;
        }
        return undefined;
      };
      const touched: string[] = [];
      for (const fork of forks) {
        const own = seen.secret.find((found) => found.environmentId === fork.id && found.key === key);
        const taken = seen.secret.find((found) => found.environmentId === fork.id && found.key === to);
        const before = lines.length;
        if (taken !== undefined) {
          if (fork.owner === null) return { refused: 'duplicate_key_below' };
          const moved = asideIn(fork);
          if (moved === undefined) return { refused: 'duplicate_key_below' };
          writes.push(aside(secrets, taken, { key: moved, updatedAt: now }));
          lines.push({ secret: taken.id, environment: fork.id, key: to, to: moved, aside: true });
          // Live under its new name, it is no longer dismissed there; an archived one serves nothing, and the dismissal stands.
          if (taken.archivedAt === null) revive(fork.id, moved);
        }
        if (own !== undefined) {
          writes.push(amended(secrets, own, { key: to, updatedAt: now }));
          lines.push({ secret: own.id, environment: fork.id, key, to });
        }
        // Its dismissal follows the key: dismissed under the old name, dismissed under the new; not, not.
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
      // The names a personal config's key moved aside could take were read where a config reads them: one that does not hold is not guessed past.
      if (unsealed.inherited > 0 && lines.some((line) => line.aside === true)) return { refused: 'unreadable' };
      return { writes, entry: entry(lines, touched), answer: { id: row.id } };
    },
  };
}

/**
 * A folder of one environment's keys renamed, or emptied (0.14's
 * `refileSecrets`): every key filed there, archived ones too, in one
 * change, by whoever writes keys there, as filing one key takes. Half a
 * folder renamed would be two folders, and a row's folder is only known
 * once its MAC holds: a row edited behind the vault may have been filed
 * there, or moved out, so the environment's keys are read whole, and one
 * row that does not hold refuses the refile, `unreadable`, rather than
 * leave a key behind. A folder with no
 * key in it is `no_folder`, to whoever may write there; to anyone else, as
 * for a place that is not there, `no_access`.
 */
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
    // Every key of the environment, not those its rows say are in the folder: a row moved out behind the vault says it is not.
    keys: part(secrets, sql`${secrets.projectId} = ${project} AND ${secrets.environmentId} = ${here}`),
  };
  const placed = (seen: Seen<typeof read>) => {
    const place = seen.project.find((row) => row.slug === projectSlug && live(row));
    return { place, environment: place && seen.environment.find((row) => row.projectId === place.id && row.slug === environmentSlug && live(row)) };
  };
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
      const caller = callerFrom(seen, shown, vault, at);
      if (caller === null) return { refused: 'unauthenticated' };
      if (caller.workload?.stop != null) return { refused: caller.workload.stop };
      if (caller.workload?.narrowed === true) return { refused: 'narrowed' };
      const { place, environment: named } = placed(seen);
      // As for a write: not there, someone's personal config, or not theirs to write in, and a personal config's keys, its owner's alone.
      if (place === undefined || named === undefined || named.owner !== null) return { refused: 'no_access' };
      const denied = deniedIn(caller, named, mine, ['secret.write']);
      if (denied !== undefined) return denied;
      const own = mine ? seen.environment.find((row) => row.parentId === named.id && row.owner !== null && !row.slug.includes('~')) : named;
      // Found by who holds the token, which its MAC says nothing of; edited behind the vault, it is not guessed at; archived, it is written in no more.
      if (own !== undefined && own.owner !== (mine ? caller.principal : null)) return { refused: 'unreadable' };
      if (own === undefined && unsealed.environment > 0) return { refused: 'unreadable' };
      if (own !== undefined && !live(own)) return { refused: 'no_access' };
      // A config they do not have files nothing: no folder there.
      if (own === undefined) return { refused: 'no_folder' };
      const environment = own;
      if (unsealed.keys > 0) return { refused: 'unreadable' };
      const there = seen.keys.filter((row) => row.environmentId === environment.id && row.folder === from);
      if (there.length === 0) return { refused: 'no_folder' };
      const moved = there.map((row) => row.key).sort();
      return {
        // Renamed onto itself, nothing moves: the entry says it was asked, as for projects (`folder.refile`).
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

/**
 * End the reference a key is (0.14's `breakReference`): its readers read
 * nothing there until it is given a value, or made a reference again, and
 * its value before the reference stays history. Whoever writes the key
 * may, and whoever manages access in its source's project
 * (`grant.manage`), who decides who reads the source and need not see the
 * key's environment. To anyone else, as to the place that is not there,
 * `no_access`; to its writer, a key that is no reference is `no_reference`.
 */
function referenceBreak(input: Presented & ReferenceBreak, vault: Deciding): Operation<Parts, Answers['reference.break']> {
  const shown = presented(input);
  const { project: projectSlug, environment: environmentSlug, key } = input;
  if (!text(projectSlug) || !text(environmentSlug) || typeof key !== 'string' || !KEY.test(key)) throw new TypeError('a reference is broken by its key, named by its place\'s slugs and its name');
  const project = sql`(SELECT p.id FROM projects p WHERE p.slug = ${projectSlug})`;
  const here = sql`(SELECT e.id FROM environments e WHERE e.project_id = ${project} AND e.slug = ${environmentSlug})`;
  const source = sql`(SELECT s.source_id FROM secrets s WHERE s.project_id = ${project} AND s.environment_id = ${here} AND s.key = ${key})`;
  // The source's project, whose access managers may break it too: weighed by their grants there.
  const sourceProject = sql`(SELECT s.project_id FROM secrets s WHERE s.id IN ${source})`;
  const read = {
    ...callerParts(shown.token, sql`(SELECT ${project} UNION SELECT * FROM ${sourceProject} AS source (project_id))`),
    project: part(projects, sql`${projects.slug} = ${projectSlug} OR ${projects.id} IN ${sourceProject}`),
    environment: part(environments, sql`${environments.projectId} = ${project} AND ${environments.slug} = ${environmentSlug}`),
    secret: part(secrets, sql`${secrets.projectId} = ${project} AND ${secrets.environmentId} = ${here} AND ${secrets.key} = ${key}`),
    source: part(secrets, sql`${secrets.id} IN ${source}`),
    sourcePlace: part(environments, sql`${environments.id} IN (SELECT s.environment_id FROM secrets s WHERE s.id IN ${source})`),
  };
  const placed = (seen: Seen<typeof read>) => {
    const place = seen.project.find((row) => row.slug === projectSlug && live(row));
    return { place, environment: place && seen.environment.find((row) => row.projectId === place.id && row.slug === environmentSlug && live(row)) };
  };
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
      const caller = callerFrom(seen, shown, vault, at);
      if (caller === null) return { refused: 'unauthenticated' };
      if (caller.workload?.stop != null) return { refused: caller.workload.stop };
      if (caller.workload?.narrowed === true) return { refused: 'narrowed' };
      const { place, environment } = placed(seen);
      // A personal config holds no reference.
      if (place === undefined || environment === undefined || environment.owner !== null) return { refused: 'no_access' };
      const writes = caller.may('secret.write', environment);
      const holder = seen.secret.find((row) => row.environmentId === environment.id && row.key === key);
      const from = holder?.sourceId == null ? undefined : seen.source.find((row) => row.id === holder.sourceId);
      // By the source's own row: a project's id the holder's names, unseen, manages nothing.
      const whose = from && seen.project.find((row) => row.id === from.projectId);
      const manages = whose !== undefined && allows(caller.holds, 'grant.manage', { projectId: whose.id });
      if (!writes && !manages) return { refused: 'no_access' };
      // Only its writer gets here without the key's row: one edited behind the vault is not guessed at.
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
          // `source`: the secret it read.
          detail: { key, secret: holder.id, source: holder.sourceId },
        },
        answer: { source: whose === undefined || where === undefined ? null : { project: whose.slug, environment: where.slug, key: from!.key } },
      };
    },
  };
}

/**
 * Keys an environment does without, or does again (0.14's
 * `setDismissals`): one change for every key named, by whoever writes
 * keys there, each key's dismissal a sealed row, since in a fork it is
 * also a removal, which decides what a use there is given. In a fork, or a
 * personal config, a key the environment holds a live row of is not
 * dismissed, `held_here`: it would serve whatever is dismissed. A row of
 * the keys named edited behind the vault, a key's or a dismissal's, is
 * not guessed at, `unreadable`. More keys than one write takes
 * (`MOST_KEYS`) are read not at all, and refused, `too_many_dismissals`,
 * once the caller is known to write there.
 */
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
    // The rows the environment holds of the keys named: in a fork, a live one serves whatever is dismissed.
    secret: part(secrets, sql`${secrets.projectId} = ${project} AND ${secrets.environmentId} = ${here} AND ${secrets.key} = ANY(${names}::text[])`),
    dismissed: part(dismissedKeys, sql`${dismissedKeys.environmentId} = ${here} AND ${dismissedKeys.key} = ANY(${names}::text[])`),
  };
  const placed = (seen: Seen<typeof read>) => {
    const place = seen.project.find((row) => row.slug === projectSlug && live(row));
    const named = place && seen.environment.find((row) => row.projectId === place.id && row.slug === environmentSlug && live(row));
    return { place, named, config: named && seen.environment.find((row) => row.parentId === named.id && row.owner !== null && !row.slug.includes('~')) };
  };
  return {
    read,
    denied: refusedTo('missing.dismiss', shown, vault, {
      where: { project: projectSlug, environment: environmentSlug },
      objects: (seen: Seen<typeof read>) => {
        const { place, named, config } = placed(seen);
        return [...(place === undefined ? [] : [`project:${place.id}`]), ...[named, mine ? config : undefined].flatMap((row) => (row === undefined ? [] : [`environment:${row.id}`]))];
      },
    }),
    decide(seen: Seen<typeof read>, at: number, unsealed) {
      const caller = callerFrom(seen, shown, vault, at);
      if (caller === null) return { refused: 'unauthenticated' };
      if (caller.workload?.stop != null) return { refused: caller.workload.stop };
      if (caller.workload?.narrowed === true) return { refused: 'narrowed' };
      const { place, named, config } = placed(seen);
      // As for a write: not there, someone's personal config, or not theirs to write in are one answer.
      if (place === undefined || named === undefined || named.owner !== null) return { refused: 'no_access' };
      const denied = deniedIn(caller, named, mine, ['secret.write']);
      if (denied !== undefined) return denied;
      if (over) return { refused: 'too_many_dismissals' };
      let environment = named;
      if (mine) {
        // Found by who holds the token, which its MAC says nothing of; edited behind the vault, it is not guessed at.
        if (config !== undefined && config.owner !== caller.principal) return { refused: 'unreadable' };
        // A dismissal makes no config, as 0.14.7's never fell back to the environment.
        if (config === undefined) return { refused: unsealed.environment > 0 ? 'unreadable' : 'no_config' };
        if (!live(config)) return { refused: 'no_access' };
        environment = config;
      }
      if (unsealed.secret + unsealed.dismissed > 0) return { refused: 'unreadable' };
      // In a fork, a dismissal is a removal: one of a key it holds live, a value or a reference, would say one thing and do another.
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
          // What changed, by key; a key named that was so already is in neither.
          detail: { ...(mine ? { personal: named.slug } : {}), dismissed: said('dismissed'), restored: said('restored') },
        },
        // As entries: a key named __proto__ is a key like any other.
        answer: { keys: Object.fromEntries(outcomes) },
      };
    },
  };
}

/**
 * Advance a secret's minimum active version (`minVersion`): versions below it
 * are refused by versioned uses and cannot be restored. Monotonic: `minVersion`
 * may never be lowered past its current floor (`looser`), nor exceed
 * `currentVersion` (`unknown_version`). Requires `secret.write` on the
 * environment (or ownership of the personal config with `mine`).
 */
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
  const placed = (seen: Seen<typeof read>) => {
    const place = seen.project.find((row) => row.slug === projectSlug && live(row));
    const named = place && seen.environment.find((row) => row.projectId === place.id && row.slug === environmentSlug && live(row));
    return { place, named, config: named && seen.environment.find((row) => row.parentId === named.id && row.owner !== null && !row.slug.includes('~')) };
  };
  return {
    read,
    denied: refusedTo('secret.prune', shown, vault, {
      where: { project: projectSlug, environment: environmentSlug },
      objects: (seen: Seen<typeof read>) => {
        const { place, named, config } = placed(seen);
        return [...(place === undefined ? [] : [`project:${place.id}`]), ...[named, mine ? config : undefined].flatMap((row) => (row === undefined ? [] : [`environment:${row.id}`]))];
      },
    }),
    decide(seen: Seen<typeof read>, at: number, unsealed) {
      const caller = callerFrom(seen, shown, vault, at);
      if (caller === null) return { refused: 'unauthenticated' };
      if (caller.workload?.stop != null) return { refused: caller.workload.stop };
      if (caller.workload?.narrowed === true) return { refused: 'narrowed' };
      const { place, named, config } = placed(seen);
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

/** The changes of keys and their values. */
export const secretOperations: Operations<SecretsChanges> = { 'secret.write': secretWrite, 'secret.prune': secretPrune, 'secret.rename': secretRename, 'secret.refile': secretRefile, 'reference.break': referenceBreak, 'missing.dismiss': missingDismiss };
