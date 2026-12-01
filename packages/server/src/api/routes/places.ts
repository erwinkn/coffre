import type { Called, EnvironmentEdit, EnvironmentEdited, Forked, PlaceDelete, PlaceDeleted, ProjectEdit, ProjectEdited } from '@coffre/core/vault';
import { ownsProject, runsInstance, type Permission } from '@coffre/core/access';
import { displayName, environmentSlug, folderName, personalOf, slug } from '@coffre/core/schemas';
import { z } from 'zod';

import { keyCounts, personalConfigs, places, type PlaceRow } from '../../db/queries/places.ts';
import { can, permissionsAt, placeOf, projectsReached } from '../caller.ts';
import { changed, weighed } from '../change.ts';
import { ApiError, badRequest, refusal } from '../errors.ts';
import type { ApiContext } from '../context.ts';
import { route } from '../route.ts';

/**
 * Projects and environments: their
 * lists, and their changes, each one call to the vault, which decides it.
 * A place goes by its slug: `name`, a label from before 0.6.2 that older
 * CLIs still send, is taken and changes nothing, and every answer gives the
 * slug as one.
 */

/**
 * The one change a patch asks for. A patch names one: each is a change of
 * its own in the vault, and two in one request would leave the first made
 * when the second is refused. A slug it already has is no change.
 */
function oneChange<T>(asked: (T | null)[], noChange: T): T {
  const changes = asked.filter((change) => change !== null);
  if (changes.length > 1) throw badRequest('one change at a time: a new slug, archived, the folder or the protection');
  return changes[0] ?? noChange;
}

/** An environment as an edit answers it. */
export type EnvironmentView = {
  slug: string;
  /** @deprecated A place goes by its slug since 0.6.2; kept for older CLIs, which print it. */
  name: string;
  archivedAt: string | null;
  protected: boolean;
};

const projectView = (left: ProjectEdited) => ({ slug: left.slug, name: left.slug, archivedAt: left.archivedAt, folder: left.folder });
const environmentView = (left: EnvironmentEdited): EnvironmentView => ({ slug: left.slug, name: left.slug, archivedAt: left.archivedAt, protected: left.protected });

/** What deleting a project or an environment takes, or took (`PlaceDeleted` in @coffre/core). */
export type Deletion = PlaceDeleted;
/** A deletion, made or only weighed (`?dryRun=1`). */
export type DeletionResult = { dryRun: boolean; deletion: Deletion };

/** `?dryRun=1` weighs a deletion and makes none. Any other query is refused, not ignored: a mistyped flag must not delete. */
const dryRunFlag = z.object({ dryRun: z.enum(['1', 'true']).optional() }).strict();

/** A deletion, one change of the vault's, or weighed and none made. */
async function deletion(ctx: Parameters<typeof changed>[0], change: PlaceDelete, dryRun: boolean, what: string): Promise<DeletionResult> {
  return { dryRun, deletion: dryRun ? await weighed(ctx, change, what) : await changed(ctx, change, what) };
}


/** Whether the caller reads or uses values at a place: a role that writes or archives there also reads or uses, so this is who lists its keys. */
const lists = (who: Called, place: ReturnType<typeof placeOf>) => can(who, 'secret.read', place) || can(who, 'secret.use', place);

type Environment = PlaceRow['environments'][number];

/** A project made, as 0.14 answered it: `created` always, since one that is there is refused, and never archived. */
type ProjectMade = { project: { slug: string; name: string; archivedAt: string | null }; created: boolean };

function checkProjectSlug(ctx: ApiContext, slug: string) {
  if (ctx.plugins.some((plugin) => plugin.reservedProjectSlugs?.has(slug))) throw badRequest(`project slug "${slug}" is already a configured credential name`);
}

/**
 * An environment made, as 0.14 answered it: `created` always, since one
 * that is there is refused. `forked` says what a fork made: whether it
 * inherits, and for a copy how many keys, how many of them references, and
 * those copied where references were asked for (`Forked` in @coffre/core).
 */
type EnvironmentMade = {
  environment: { slug: string; name: string; archivedAt: string | null; protected: boolean };
  created: boolean;
  forked: null | (Forked & { from: string; inherits: boolean });
};

/** A project's environment as the projects' list shows it: `dev@me` for the caller's own personal config, which only they see. */
type Listed = {
  slug: string;
  /** @deprecated The slug, which older CLIs print. */
  name: string;
  /** Whether the caller may open its keys. */
  accessible: boolean;
  /** The environment it inherits from, by slug, or null. */
  parent: string | null;
  /** Whether it is protected: a personal config as the environment it is a config of is. */
  protected: boolean;
  /** Whether the caller may take its protection off: an Owner of the project, on no credential's scope (R30). False for a personal config. */
  unprotectable: boolean;
  personal: boolean;
  /** Null when the caller may only know it by name; `secretCount`, the keys it resolves to, its own and those it inherits, when they may open it. */
  details: { archivedAt: string | null; secretCount: number | null } | null;
};

type ProjectSummary = {
  slug: string;
  /** @deprecated The slug, which older CLIs print. */
  name: string;
  archivedAt: string | null;
  folder: string | null;
  /** What the caller may do at project scope. */
  permissions: Permission[];
  environments: Listed[];
  /** Distinct live key names across the live environments the caller may open; null when they may open none, or the project is archived. */
  secretCount: number | null;
};

export const placeRoutes = {
  /**
   * The projects the caller can see, and their environments: anything they
   * hold anywhere in one shows it, an environment grant included, which
   * shows the names of its siblings and nothing in them. An archived
   * project, to whoever runs the instance or manages it. One call to the
   * vault and two statements, however many projects, environments and keys
   * there are: the places the caller reaches, then the keys of those they
   * may open.
   */
  ...route('GET /projects', {
    run: async (ctx): Promise<{ projects: ProjectSummary[] }> => {
      const who = await ctx.caller();
      const known = await places(ctx.db, projectsReached(who));
      const runs = runsInstance(who.holds);
      const shown: { project: PlaceRow; environments: Environment[]; manages: boolean; permissions: Permission[] }[] = [];
      for (const project of known) {
        const at = { projectId: project.id };
        // Someone else's personal config is no place of theirs: not listed, and showing the project to nobody.
        const environments = project.environments.filter((environment) => environment.owner === null || environment.owner === who.principal);
        const permissions = permissionsAt(who, at);
        if (permissions.length === 0 && !environments.some((environment) => permissionsAt(who, placeOf(project, environment)).length > 0)) continue;
        if (project.archived && !runs && !permissions.includes('project.manage')) continue;
        shown.push({ project, environments, manages: permissions.includes('environment.manage') || permissions.includes('grant.manage'), permissions });
      }
      // The keys of what the caller may open, archived environments included; the project's names among its live ones only.
      const open = shown.flatMap(({ project, environments }) => environments.filter((environment) => lists(who, placeOf(project, environment))).map((environment) => ({ project, environment })));
      const counted = open.filter(({ project, environment }) => !project.archived && !environment.archived).map(({ environment }) => environment.id);
      const counts = open.length === 0 ? { environments: new Map<string, number>(), projects: new Map<string, number>() } : await keyCounts(ctx.db, open.map(({ environment }) => environment.id), counted);
      const opened = new Set(open.map(({ environment }) => environment.id));
      const projects = shown.map(({ project, environments, manages, permissions }): ProjectSummary => ({
        slug: project.slug,
        name: project.slug,
        archivedAt: project.archivedAt,
        folder: project.folder,
        permissions,
        environments: environments.map((environment): Listed => {
          const personal = environment.owner !== null;
          const listedAs = personal ? `${environment.parent?.slug ?? '?'}@me` : environment.slug;
          const accessible = opened.has(environment.id);
          // A protected environment is one by its row, or by the vault's list.
          const guarded = (row: { id: string; protected: boolean } | null) => row !== null && (row.protected || who.holds.policy.protected.includes(row.id));
          return {
            slug: listedAs,
            name: listedAs,
            accessible,
            parent: environment.parent?.slug ?? null,
            protected: guarded(personal ? environment.parent : environment),
            unprotectable: !personal && ownsProject(who.holds, project.id),
            personal,
            details: !manages && !accessible ? null : { archivedAt: environment.archivedAt, secretCount: accessible ? (counts.environments.get(environment.id) ?? 0) : null },
          };
        }),
        // An archived project's environments are none of `counted`.
        secretCount: environments.some((environment) => counted.includes(environment.id)) ? (counts.projects.get(project.id) ?? 0) : null,
      }));
      return { projects };
    },
  }),

  /**
   * A project's personal configs, for whoever manages its environments:
   * whose, of what, and their keys' names, never a value. One call to the
   * vault and one statement. A project the caller may not list them in is
   * answered as one that is not there. Whose they are names people: theirs
   * to look up signed in as themselves, never on a personal token (0.14.7).
   */
  ...route('GET /personal/:project', {
    run: async (ctx, { params }) => {
      const who = await ctx.caller();
      if (who.credential.kind === 'personal') throw refusal('no_access', params.project);
      const project = await personalConfigs(ctx.db, params.project, projectsReached(who));
      if (project === null || !can(who, 'environment.manage', { projectId: project.id })) throw refusal('no_access', params.project);
      return { configs: project.configs.map(({ of, ...config }) => ({ ...config, of: of ?? '?' })) };
    },
  }),

  /**
   * Make a project: an Admin or Owner of the instance whose scope takes in
   * new projects. One that is there already is refused, `exists`, where 0.14
   * answered it unchanged.
   */
  ...route('PUT /projects/:project', {
    input: z.object({ name: displayName.optional() }),
    run: async (ctx, { params }): Promise<ProjectMade> => {
      checkProjectSlug(ctx, params.project);
      await changed(ctx, { op: 'project.create', project: params.project }, params.project);
      return { project: { slug: params.project, name: params.project, archivedAt: null }, created: true };
    },
  }),

  /**
   * Edit a project, by whoever manages it: a new slug, archived or
   * restored, or filed in a folder, or in none. One of them a request.
   */
  ...route('PATCH /projects/:project', {
    input: z.object({ name: displayName, slug, archived: z.boolean(), folder: folderName.nullable() }).partial().strict(),
    run: async (ctx, { params, input }) => {
      const { project } = params;
      if (input.slug !== undefined && input.slug !== project) checkProjectSlug(ctx, input.slug);
      const edit = oneChange<ProjectEdit>(
        [
          input.slug === undefined || input.slug === project ? null : { op: 'project.update', project, slug: input.slug },
          input.archived === undefined ? null : { op: input.archived ? 'project.archive' : 'project.restore', project },
          input.folder === undefined ? null : { op: 'project.move', project, folder: input.folder },
        ],
        // Nothing to change: its slug, which is so already, says what it is.
        { op: 'project.update', project, slug: project },
      );
      // A new slug that is taken is the new slug's refusal.
      return { project: projectView(await changed(ctx, edit, edit.op === 'project.update' ? edit.slug : project)) };
    },
  }),

  /**
   * Delete an archived project for good, by an Admin or Owner of the whole
   * instance (`PlaceDelete` in @coffre/core): every value in it erased,
   * every grant on it revoked, every reference into it or out of it ended,
   * and its slug free, in one change. Its rows stay under a tombstone's
   * slug, names only, for the log. `?dryRun=1` says what it would take,
   * and changes nothing.
   */
  ...route('DELETE /projects/:project', {
    query: dryRunFlag,
    run: (ctx, { params, query }): Promise<DeletionResult> =>
      deletion(ctx, { op: 'project.delete', project: params.project }, query.dryRun !== undefined, params.project),
  }),

  /**
   * Make an environment, by whoever manages its project's environments; with
   * `from`, a fork of that environment, live, by one who reads it too: with
   * `inherit`, one that inherits from it; otherwise one that holds, made in
   * the same change, a copy of each key it reads now, or with `references`
   * a reference to where each is held where the forker may make one
   * (`EnvironmentCopy` in @coffre/core). `market/dev@me` makes the caller's
   * personal config of dev: a person's, who reads or uses dev. One that is
   * there is refused, `exists`.
   */
  ...route('PUT /projects/:project/:environment', {
    input: z.object({ name: displayName.optional(), from: slug.optional(), references: z.boolean().optional(), inherit: z.boolean().optional() }),
    run: async (ctx, { params, input }): Promise<EnvironmentMade> => {
      const { project } = params;
      const of = personalOf(params.environment);
      const path = `${project}/${params.environment}`;
      if (of !== null) {
        if (input.from !== undefined || input.inherit !== undefined || input.references !== undefined) throw badRequest('a personal config inherits from the environment it is a config of: no `from`');
        const made = await changed(ctx, { op: 'environment.create', project, environment: of, mine: true }, path);
        return { environment: { slug: params.environment, name: params.environment, archivedAt: null, protected: made.protected }, created: true, forked: null };
      }
      const named = environmentSlug.safeParse(params.environment);
      if (!named.success) throw badRequest(named.error.issues[0]?.message ?? `"${params.environment}" is not a valid environment`);
      const { from } = input;
      if (from === undefined && (input.inherit === true || input.references === true)) throw badRequest('a fork names the environment it forks: `from`');
      if (input.inherit === true && input.references === true) throw badRequest('a fork inherits its parent, or holds references to it: not both');
      const copy = from === undefined || input.inherit === true ? undefined : { from, references: input.references === true };
      const made = await changed(ctx, { op: 'environment.create', project, environment: params.environment, mine: false, parent: copy === undefined ? (from ?? null) : null, protected: false, ...(copy === undefined ? {} : { copy }) }, path);
      return {
        environment: { slug: params.environment, name: params.environment, archivedAt: null, protected: made.protected },
        created: true,
        forked: from === undefined ? null : { from, ...(made.forked ?? { keys: 0, references: 0, copied: [] }), inherits: copy === undefined },
      };
    },
  }),

  /**
   * Edit an environment, by whoever manages its project's environments: a
   * new slug, archived or restored, with its personal configs, or protected.
   * Its protection is taken off by an Owner of the project alone. One of
   * them a request; a personal config is edited with its environment.
   */
  ...route('PATCH /projects/:project/:environment', {
    input: z.object({ name: displayName, slug: environmentSlug, archived: z.boolean(), protected: z.boolean() }).partial().strict(),
    run: async (ctx, { params, input }) => {
      const { project, environment } = params;
      if (personalOf(environment) !== null) throw badRequest('a personal config is archived, restored and protected with the environment it is a config of');
      const at = { project, environment };
      const edit = oneChange<EnvironmentEdit>(
        [
          input.slug === undefined || input.slug === environment ? null : { op: 'environment.update', ...at, slug: input.slug },
          input.archived === undefined ? null : { op: input.archived ? 'environment.archive' : 'environment.restore', ...at },
          input.protected === undefined ? null : { op: input.protected ? 'environment.protect' : 'environment.unprotect', ...at },
        ],
        { op: 'environment.update', ...at, slug: environment },
      );
      return { environment: environmentView(await changed(ctx, edit, `${project}/${edit.op === 'environment.update' ? edit.slug : environment}`)) };
    },
  }),

  /**
   * Delete an archived environment for good, with its personal configs, as
   * a project is: refused while a fork inherits from it. A personal config,
   * by its owner or whoever manages the project's environments, archived
   * or not: `dev@me` for the caller's own, or the config's slug, which the
   * list of personal configs shows. `?dryRun=1` says what it would take.
   */
  ...route('DELETE /projects/:project/:environment', {
    query: dryRunFlag,
    run: (ctx, { params, query }): Promise<DeletionResult> => {
      const of = personalOf(params.environment);
      const change: PlaceDelete = { op: 'environment.delete', project: params.project, environment: of ?? params.environment, mine: of !== null };
      return deletion(ctx, change, query.dryRun !== undefined, `${params.project}/${params.environment}`);
    },
  }),

  /**
   * Rename a folder of projects: every project filed there, at once, by
   * whoever manages each of them. A folder is a label, so renaming onto one
   * that is there merges them.
   */
  ...route('PATCH /folders/:folder', {
    input: z.object({ name: folderName }).strict(),
    run: async (ctx, { params, input }) => {
      const { moved } = await changed(ctx, { op: 'folder.refile', folder: params.folder, to: input.name }, params.folder);
      return { folder: input.name, moved };
    },
  }),

  /** Empty a folder of projects: each one stays where it is, in no folder. */
  ...route('DELETE /folders/:folder', {
    run: async (ctx, { params }) => {
      const { moved } = await changed(ctx, { op: 'folder.refile', folder: params.folder, to: null }, params.folder);
      return { folder: null, moved };
    },
  }),
};
