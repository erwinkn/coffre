import { ownsProject, type Permission } from '@coffre/core/access';
import { parseRecipe, recipeProblem, type Generation } from '@coffre/core/recipe';
import { secretKey, slug } from '@coffre/core/schemas';
import type { Called } from '@coffre/core/vault';
import { z } from 'zod';

import { chainOf, historyOf, keyNamesOf, referencesOf, type EnvironmentRow, type Nature, type ProjectRow, type SecretRow } from '../../db/queries/secrets.ts';
import { can, permissionsAt, placeOf, type Place } from '../caller.ts';
import { badRequest, refusal } from '../errors.ts';
import { parsePath } from '../paths.ts';
import { route } from '../route.ts';
import { readersAt } from './members.ts';
import { environmentOf, stopOf, versionOf } from './secrets.ts';

const MAX_PARENTS = 3;

const live = (row: { archived: boolean; deleted: boolean }) => !row.archived && !row.deleted;

function placeAt(project: { id: string }, environment: EnvironmentRow, environments: ReadonlyMap<string, EnvironmentRow>): Place {
  const parent = environment.parentId === null ? null : (environments.get(environment.parentId) ?? null);
  return placeOf(project, { ...environment, parent });
}

function readsAt(row: EnvironmentRow, environments: ReadonlyMap<string, EnvironmentRow>): boolean {
  if (row.owner === null) return true;
  const parent = row.parentId === null ? undefined : environments.get(row.parentId);
  return parent !== undefined && live(parent);
}

function parentsOf(first: EnvironmentRow, environments: ReadonlyMap<string, EnvironmentRow>, mine: boolean): EnvironmentRow[] | null {
  const parents: EnvironmentRow[] = [];
  for (let id = first.parentId; id !== null; id = parents.at(-1)!.parentId) {
    const parent = environments.get(id);
    if (parent === undefined || !live(parent) || parent.projectId !== first.projectId || parents.length >= MAX_PARENTS + (mine ? 1 : 0)) return null;
    parents.push(parent);
  }
  return parents;
}

const lists = (who: Called, place: Place) => can(who, 'secret.read', place) || can(who, 'secret.use', place);

type ReferenceState = 'live' | 'broken' | 'source_archived' | 'source_deleted' | 'source_is_reference' | 'source_empty';

export type ReferenceView = {
  id: string;
  holder: string;
  source: string;
  state: ReferenceState;
  version: number | null;
  createdBy: string | null;
  createdAt: string | null;
  endedBy: null;
  endedAt: null;
};

type ListedKey = {
  key: string;
  reference: (ReferenceView & { sourceId: string; canOpenSource: boolean }) | null;
  folder: string | null;
  archived: boolean;
  version: number | null;
  versionId: string | null;
  secret: string | null;
  updatedAt: string | null;
  updatedBy: string | null;
  generated: Generation | null;
  value: string | null;
  sensitivity: Nature | null;
  readable: boolean;
  parent: { from: string; state: 'inherited' | 'overridden' | 'removed'; changed: boolean; reset: boolean; held: boolean } | null;
};

const guarded = (who: Called, row: { id: string; protected: boolean }) => row.protected || who.holds.policy.protected.includes(row.id);

function resolvedHere(read: { project: ProjectRow | null; base: EnvironmentRow | null; mine: EnvironmentRow | null }, path: string): { project: ProjectRow; base: EnvironmentRow; here: EnvironmentRow } {
  const { project, base, mine } = read;
  if (project === null || !live(project) || base === null || !live(base)) throw refusal('no_access', path);
  return { project, base, here: mine !== null && live(mine) ? mine : base };
}

function generations(rows: readonly SecretRow[]): Map<string, Generation> {
  const made = rows.filter((row) => !row.archived && row.currentVersion !== null && row.recipe !== null);
  const halves = new Map<string, { private?: SecretRow; public?: SecretRow }>();
  for (const row of made) {
    if (row.pairId === null || row.pairHalf === null) continue;
    const both = halves.get(row.pairId) ?? {};
    both[row.pairHalf] = row;
    halves.set(row.pairId, both);
  }
  const kindOf = (recipe: string) => (recipeProblem(recipe) === null ? parseRecipe(recipe).kind : null);
  const out = new Map<string, Generation>();
  for (const row of made) {
    const recipe = row.recipe!;
    const kind = kindOf(recipe);
    if (row.pairId === null) {
      if (kind !== null && kind !== 'pair') out.set(row.id, { recipe });
      continue;
    }
    const both = halves.get(row.pairId)!;
    if (kind !== 'pair' || both.private === undefined || both.public === undefined) continue;
    if (both.private.recipe !== recipe || both.public.recipe !== recipe) continue;
    out.set(row.id, { recipe, pair: { private: both.private.key, public: both.public.key } });
  }
  return out;
}

function pathIn(places: { projects: ReadonlyMap<string, ProjectRow>; environments: ReadonlyMap<string, EnvironmentRow> }, secret: SecretRow): string {
  return `${places.projects.get(secret.projectId)?.slug ?? '?'}/${places.environments.get(secret.environmentId)?.slug ?? '?'}/${secret.key}`;
}

function stateOf(places: { projects: ReadonlyMap<string, ProjectRow>; environments: ReadonlyMap<string, EnvironmentRow> }, holder: SecretRow, source: SecretRow | undefined): ReferenceState {
  const where = source && places.environments.get(source.environmentId);
  const whose = source && places.projects.get(source.projectId);
  if (source === undefined || where === undefined || whose === undefined || where.deleted || whose.deleted) return 'source_deleted';
  if (source.archived || where.archived || whose.archived) return 'source_archived';
  if (source.sourceId !== null) return 'source_is_reference';
  const held = places.environments.get(holder.environmentId);
  if (where.owner !== null || (held !== undefined && held.owner !== null)) return 'broken';
  if (source.currentVersion === null) return 'source_empty';
  return 'live';
}

export function referenceView(places: Parameters<typeof stateOf>[0], holder: SecretRow, source: SecretRow | undefined): ReferenceView {
  const state = stateOf(places, holder, source);
  return {
    id: holder.id,
    holder: pathIn(places, holder),
    source: source === undefined ? '?' : pathIn(places, source),
    state,
    version: state === 'live' ? source!.currentVersion : null,
    createdBy: holder.sourceSetBy,
    createdAt: holder.sourceSetAt,
    endedBy: null,
    endedAt: null,
  };
}

function resolveKeys(
  environments: readonly EnvironmentRow[],
  keys: readonly { environmentId: string; key: string; folder: string | null; archived: boolean }[],
  dismissed: readonly { environmentId: string; key: string }[],
): Map<string, Map<string, string | null>> {
  const byId = new Map(environments.map((environment) => [environment.id, environment]));
  const own = new Map<string, Map<string, string | null>>(environments.map((environment) => [environment.id, new Map()]));
  for (const row of keys) if (!row.archived) own.get(row.environmentId)?.set(row.key, row.folder);
  const removed = new Map<string, Set<string>>();
  for (const row of dismissed) removed.set(row.environmentId, (removed.get(row.environmentId) ?? new Set()).add(row.key));
  const resolve = (environment: EnvironmentRow): Map<string, string | null> => {
    const found = new Map(own.get(environment.id));
    const without = new Set(removed.get(environment.id));
    for (const parent of parentsOf(environment, byId, environment.owner !== null) ?? []) {
      for (const [key, folder] of own.get(parent.id) ?? []) if (!found.has(key) && !without.has(key)) found.set(key, folder);
      for (const key of removed.get(parent.id) ?? []) without.add(key);
    }
    return found;
  };
  return new Map(environments.map((environment) => [environment.id, resolve(environment)]));
}

function forksBelow(environments: readonly EnvironmentRow[], environmentId: string): Set<string> {
  const below = new Set<string>();
  for (let grew = true; grew; ) {
    grew = false;
    for (const environment of environments) {
      if (environment.parentId === null || below.has(environment.id)) continue;
      if (environment.parentId !== environmentId && !below.has(environment.parentId)) continue;
      below.add(environment.id);
      grew = true;
    }
  }
  return below;
}

function keyLocation(who: Called, { project, environment: slug }: { project: string; environment: string }) {
  const { environment, mine } = environmentOf(slug);
  return { path: `${project}/${slug}`, environment, owner: mine ? who.principal : null };
}

const HISTORY_PAGE = 20;

export const keyRoutes = {
  ...route('GET /secrets/:project/:environment', {
    run: async (ctx, { params }) => {
      const who = await ctx.caller();
      const { path, environment, owner } = keyLocation(who, params);
      const read = await chainOf(ctx.db, params.project, environment, owner);
      const { project, base, here } = resolvedHere(read, path);
      const { environments } = read;
      const at = placeAt(project, here, environments);
      if (!readsAt(here, environments) || !lists(who, at)) throw refusal('no_access', path);

      const parents = parentsOf(here, environments, here !== base);
      if (parents === null) throw refusal('broken_chain', path);
      const secrets = [...read.secrets.values()];
      const rowsAt = (id: string) => secrets.filter((row) => row.environmentId === id);
      const dismissedAt = (id: string) => read.dismissed.filter((row) => row.environmentId === id).map((row) => row.key);

      const held = new Map<string, { row: SecretRow; from: EnvironmentRow }>();
      const cut = new Map<string, EnvironmentRow>();
      const known = new Set<string>();
      const settled = new Set<string>();
      for (const parent of parents) {
        for (const row of rowsAt(parent.id)) {
          known.add(row.key);
          if (settled.has(row.key)) continue;
          if (!row.archived) {
            held.set(row.key, { row, from: parent });
            settled.add(row.key);
          } else if (!cut.has(row.key)) cut.set(row.key, parent);
        }
        for (const key of dismissedAt(parent.id)) {
          if (settled.has(key)) continue;
          settled.add(key);
          if (!cut.has(key)) cut.set(key, parent);
        }
      }
      for (const key of cut.keys()) if (held.has(key) || !known.has(key)) cut.delete(key);
      const removed = new Set(dismissedAt(here.id));

      const rows = rowsAt(here.id);
      const own = new Set(rows.filter((row) => !row.archived).map((row) => row.key));
      const made = generations([...rows, ...[...held].filter(([key]) => !own.has(key) && !removed.has(key)).map(([, { row }]) => row)]);
      const sourceOf = (row: SecretRow) => (row.sourceId === null ? undefined : read.secrets.get(row.sourceId));
      const liveSource = (row: SecretRow) => {
        const source = sourceOf(row);
        return row.sourceId !== null && stateOf(read, row, source) === 'live' ? source! : null;
      };
      const writtenAt = (row: SecretRow): string | null => row.current?.createdAt ?? liveSource(row)?.current?.createdAt ?? null;
      const plainOf = (row: SecretRow): string | null => (row.sourceId === null ? (row.current?.plaintext ?? null) : (liveSource(row)?.current?.plaintext ?? null));
      const view = (row: SecretRow): Omit<ListedKey, 'parent' | 'readable'> => {
        const source = sourceOf(row);
        const reference = row.sourceId === null ? null : referenceView(read, row, source);
        const sourceAt = source === undefined ? undefined : environments.get(source.environmentId);
        return {
          key: row.key,
          reference: reference === null ? null : { ...reference, sourceId: row.sourceId!, canOpenSource: sourceAt !== undefined && lists(who, placeAt({ id: source!.projectId }, sourceAt, environments)) },
          folder: row.folder,
          archived: row.archived,
          version: row.currentVersion,
          versionId: row.current?.id ?? null,
          secret: row.sourceId === null ? row.id : (liveSource(row)?.id ?? null),
          updatedAt: writtenAt(row),
          updatedBy: row.current?.createdBy ?? null,
          generated: made.get(row.id) ?? null,
          value: plainOf(row),
          sensitivity: row.nature ?? liveSource(row)?.nature ?? null,
        };
      };
      const told = (from: EnvironmentRow) => lists(who, placeAt(project, from, environments));
      const readsHere = can(who, 'secret.read', at);
      const readsFrom = (from: EnvironmentRow) => can(who, 'secret.read', placeAt(project, from, environments));
      const readable = (key: Pick<ListedKey, 'value' | 'sensitivity'>, reader: boolean) => key.sensitivity !== null && key.sensitivity !== 'sensitive' && (key.value !== null || reader);

      const reset = new Set(rows.filter((row) => row.archived && (held.has(row.key) || (removed.has(row.key) && cut.has(row.key)))).map((row) => row.key));
      const keys: ListedKey[] = rows.filter((row) => !reset.has(row.key)).map((row) => {
        const shown = view(row);
        const listed = { ...shown, readable: !row.archived && readable(shown, readsHere) };
        const parent = row.archived ? undefined : held.get(row.key);
        if (parent === undefined) return { ...listed, parent: null };
        const [mine, theirs] = [writtenAt(row), writtenAt(parent.row)];
        const changed = told(parent.from) && mine !== null && theirs !== null && Date.parse(theirs) > Date.parse(mine);
        return { ...listed, parent: { from: parent.from.slug, state: 'overridden', changed, reset: false, held: true } };
      });
      for (const [key, { row, from }] of held) {
        if (own.has(key)) continue;
        const isRemoved = removed.has(key);
        const shown = !isRemoved && told(from);
        const listed = {
          ...view(row),
          ...(shown ? {} : { reference: null, version: null, versionId: null, secret: null, updatedAt: null, updatedBy: null, generated: null, value: null, sensitivity: null }),
          ...(isRemoved ? { generated: null, value: null, sensitivity: null } : {}),
        };
        keys.push({
          ...listed,
          archived: false,
          readable: readable(listed, readsHere && readsFrom(from)),
          parent: { from: from.slug, state: isRemoved ? 'removed' : 'inherited', changed: false, reset: reset.has(key), held: true },
        });
      }
      for (const key of removed) {
        const from = cut.get(key);
        if (from === undefined || own.has(key)) continue;
        keys.push({
          key, reference: null, folder: null, archived: false, version: null, versionId: null, secret: null, updatedAt: null, updatedBy: null, generated: null, value: null, sensitivity: null, readable: false,
          parent: { from: from.slug, state: 'removed', changed: false, reset: reset.has(key), held: false },
        });
      }
      keys.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
      const personal = here.owner !== null;
      return {
        permissions: permissionsAt(who, at) as Permission[],
        keys,
        parents: parents.map((parent) => parent.slug),
        personal: owner !== null ? { of: base.slug, fallback: !personal } : null,
        protected: guarded(who, personal ? base : here),
        unprotectable: !personal && ownsProject(who.holds, project.id),
        loosenable: ownsProject(who.holds, project.id),
        rotateAfterDays: ctx.rotateAfterDays,
      };
    },
  }),

  ...route('GET /secrets/:project/:environment/:key/versions', {
    input: z.object({ before: z.string().regex(/^[1-9][0-9]{0,8}$/, 'before is a version: a whole number from 1').transform(Number).optional() }).strict(),
    run: async (ctx, { params, input }) => {
      const who = await ctx.caller();
      const { path, environment, owner } = keyLocation(who, params);
      const found = await historyOf(ctx.db, { project: params.project, environment, owner, key: params.key }, input.before ?? null, HISTORY_PAGE + 1);
      const { project, here } = resolvedHere(found, path);
      const environments = new Map([found.base!, ...[found.parent, found.mine].filter((row) => row !== null)].map((row) => [row.id, row]));
      if (!readsAt(here, environments) || !lists(who, placeAt(project, here, environments))) throw refusal('no_access', path);
      const { secret } = found;
      if (secret === null) throw refusal('unknown_key', `${path}/${params.key}`);
      return {
        key: secret.key,
        archived: secret.archived,
        versions: found.versions.slice(0, HISTORY_PAGE).map((version) => {
          const current = version.version === secret.currentVersion;
          return {
            version: version.version,
            createdAt: version.createdAt,
            createdBy: version.createdBy,
            current,
            kek: version.kek,
            recipe: current ? secret.recipe : null,
            plain: version.plain,
            sensitivity: (version.plain ? 'plain' : version.sensitive ? 'sensitive' : 'secret') as Nature,
          };
        }),
        more: found.versions.length > HISTORY_PAGE,
      };
    },
  }),

  ...route('GET /references', {
    input: z.object({ path: z.string().max(400) }).strict(),
    run: async (ctx, { input }) => {
      const path = parsePath(input.path, [1, 2, 3]);
      if (!slug.safeParse(path.project).success || (path.environment !== undefined && !slug.safeParse(path.environment).success) || (path.key !== undefined && !secretKey.safeParse(path.key).success)) {
        throw badRequest(`"${input.path.slice(0, 80)}" names no project, environment or secret`);
      }
      const who = await ctx.caller();
      const found = await referencesOf(ctx.db, path.project);
      const { project, environments, secrets } = found;
      const team = [...environments.values()].filter((row) => project !== null && row.projectId === project.id && !row.deleted && (row.owner === null || row.owner === who.principal));
      const named = path.environment === undefined ? null : team.find((row) => row.slug === path.environment && row.owner === null);
      if (project === null || project.deleted || named === undefined) throw refusal('no_access', input.path);
      const holds = named === null
        ? permissionsAt(who, { projectId: project.id }).length > 0 || team.some((row) => permissionsAt(who, placeAt(project, row, environments)).length > 0)
        : permissionsAt(who, placeAt(project, named, environments)).length > 0;
      const at = (end: SecretRow) => end.projectId === project.id && (named === null || end.environmentId === named.id) && (path.key === undefined || end.key === path.key);
      const placeOfEnd = (end: SecretRow) => placeAt({ id: end.projectId }, environments.get(end.environmentId)!, environments);
      const reaches = (end: SecretRow) => environments.has(end.environmentId) && (lists(who, placeOfEnd(end)) || can(who, 'grant.manage', { projectId: end.projectId }));
      const references = found.holders.flatMap((id) => {
        const holder = secrets.get(id)!;
        const source = holder.sourceId === null ? undefined : secrets.get(holder.sourceId);
        if (!(at(holder) || (source !== undefined && at(source)))) return [];
        if (!(reaches(holder) || (source !== undefined && reaches(source)))) return [];
        const where = environments.get(holder.environmentId);
        const whose = found.projects.get(holder.projectId);
        const manages = [holder, ...(source === undefined ? [] : [source])].some((end) => can(who, 'grant.manage', { projectId: end.projectId }));
        return [{
          ...referenceView(found, holder, source),
          readAt: manages && where !== undefined ? placeOfEnd(holder) : null,
          canBreak: (where !== undefined && can(who, 'secret.write', placeOfEnd(holder))) || (source !== undefined && can(who, 'grant.manage', { projectId: source.projectId })),
          holderArchived: holder.archived || where === undefined || where.archived || whose === undefined || whose.archived,
        }];
      });
      if (!holds && references.length === 0) throw refusal('no_access', input.path);
      references.sort((a, b) => (a.holder < b.holder ? -1 : a.holder > b.holder ? 1 : 0));
      const readers = await readersAt(ctx.db, who, references.flatMap(({ readAt }) => (readAt === null ? [] : [readAt])), new Date());
      let next = 0;
      return { references: references.map(({ readAt, ...reference }) => ({ ...reference, readers: readAt === null ? null : readers[next++]! })) };
    },
  }),

  ...route('GET /projects/:project/:environment/missing', {
    run: async (ctx, { params }) => {
      const who = await ctx.caller();
      const { path, environment, owner } = keyLocation(who, params);
      const found = await keyNamesOf(ctx.db, params.project, owner);
      const base = found.environments.find((row) => row.slug === environment && row.owner === null) ?? null;
      const config = base === null ? null : (found.environments.find((row) => row.parentId === base.id && row.owner === who.principal && live(row)) ?? null);
      const { project, here } = resolvedHere({ project: found.project, base, mine: config }, path);
      const environments = new Map(found.environments.map((row) => [row.id, row]));
      if (!lists(who, placeAt(project, here, environments))) throw refusal('no_access', path);
      const below = forksBelow(found.environments, here.id);
      const others = found.environments.filter((row) => row.id !== here.id && live(row) && !below.has(row.id) && row.owner === null);
      const resolved = resolveKeys(found.environments, found.keys, found.dismissed);
      const has = new Set([...found.keys.filter((row) => row.environmentId === here.id).map((row) => row.key), ...resolved.get(here.id)!.keys()]);
      const missing = new Map<string, { in: string[]; folders: Set<string | null> }>();
      for (const other of others) {
        for (const [key, folder] of resolved.get(other.id)!) {
          if (has.has(key)) continue;
          const entry = missing.get(key) ?? { in: [], folders: new Set() };
          entry.in.push(other.slug);
          entry.folders.add(folder);
          missing.set(key, entry);
        }
      }
      const keys = [...missing.entries()]
        .map(([key, entry]) => ({ key, in: entry.in.sort(), folder: entry.folders.size === 1 ? [...entry.folders][0]! : null }))
        .sort((a, b) => (a.key < b.key ? -1 : 1));
      const dismissedBy = new Map(found.dismissed.filter((row) => row.environmentId === here.id).map((row) => [row.key, row]));
      return {
        missing: keys.filter((entry) => !dismissedBy.has(entry.key)),
        dismissed: keys.flatMap((entry) => {
          const row = dismissedBy.get(entry.key);
          return row === undefined ? [] : [{ ...entry, dismissedBy: row.dismissedBy, dismissedAt: row.dismissedAt }];
        }),
      };
    },
  }),

  ...route('GET /projects/:project/:environment/version', {
    run: async (ctx, { params }) => {
      const path = `${params.project}/${params.environment}`;
      const answer = await ctx.vault.peek({ ...ctx.shown, project: params.project, ...environmentOf(params.environment), keys: null, purpose: 'run', upstream: null });
      if ('refused' in answer) throw refusal(answer.refused, path);
      const stop = stopOf(answer.items);
      if (stop !== undefined) throw refusal(stop.refused, `${path}/${stop.key}`);
      return { version: versionOf(answer.items.flatMap((item) => ('refused' in item ? [] : [item]))) };
    },
  }),
};
