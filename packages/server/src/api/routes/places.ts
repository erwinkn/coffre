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

function oneChange<T>(asked: (T | null)[], noChange: T): T {
  const changes = asked.filter((change) => change !== null);
  if (changes.length > 1) throw badRequest('one change at a time: a new slug, archived, the folder or the protection');
  return changes[0] ?? noChange;
}

export type EnvironmentView = {
  slug: string;
  name: string;
  archivedAt: string | null;
  protected: boolean;
};

const projectView = (left: ProjectEdited) => ({ slug: left.slug, name: left.slug, archivedAt: left.archivedAt, folder: left.folder });
const environmentView = (left: EnvironmentEdited): EnvironmentView => ({ slug: left.slug, name: left.slug, archivedAt: left.archivedAt, protected: left.protected });

export type Deletion = PlaceDeleted;
export type DeletionResult = { dryRun: boolean; deletion: Deletion };

const dryRunFlag = z.object({ dryRun: z.enum(['1', 'true']).optional() }).strict();

async function deletion(ctx: Parameters<typeof changed>[0], change: PlaceDelete, dryRun: boolean, what: string): Promise<DeletionResult> {
  return { dryRun, deletion: dryRun ? await weighed(ctx, change, what) : await changed(ctx, change, what) };
}

const lists = (who: Called, place: ReturnType<typeof placeOf>) => can(who, 'secret.read', place) || can(who, 'secret.use', place);

type Environment = PlaceRow['environments'][number];

type ProjectMade = { project: { slug: string; name: string; archivedAt: string | null }; created: boolean };

function checkProjectSlug(ctx: ApiContext, slug: string) {
  if (ctx.plugins.some((plugin) => plugin.reservedProjectSlugs?.has(slug))) throw badRequest(`project slug "${slug}" is already a configured credential name`);
}

type EnvironmentMade = {
  environment: { slug: string; name: string; archivedAt: string | null; protected: boolean };
  created: boolean;
  forked: null | (Forked & { from: string; inherits: boolean });
};

type Listed = {
  slug: string;
  name: string;
  accessible: boolean;
  parent: string | null;
  protected: boolean;
  unprotectable: boolean;
  personal: boolean;
  details: { archivedAt: string | null; secretCount: number | null } | null;
};

type ProjectSummary = {
  slug: string;
  name: string;
  archivedAt: string | null;
  folder: string | null;
  permissions: Permission[];
  environments: Listed[];
  secretCount: number | null;
};

export const placeRoutes = {
  ...route('GET /projects', {
    run: async (ctx): Promise<{ projects: ProjectSummary[] }> => {
      const who = await ctx.caller();
      const known = await places(ctx.db, projectsReached(who));
      const runs = runsInstance(who.holds);
      const shown: { project: PlaceRow; environments: Environment[]; manages: boolean; permissions: Permission[] }[] = [];
      for (const project of known) {
        const at = { projectId: project.id };
        const environments = project.environments.filter((environment) => environment.owner === null || environment.owner === who.principal);
        const permissions = permissionsAt(who, at);
        if (permissions.length === 0 && !environments.some((environment) => permissionsAt(who, placeOf(project, environment)).length > 0)) continue;
        if (project.archived && !runs && !permissions.includes('project.manage')) continue;
        shown.push({ project, environments, manages: permissions.includes('environment.manage') || permissions.includes('grant.manage'), permissions });
      }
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
        secretCount: environments.some((environment) => counted.includes(environment.id)) ? (counts.projects.get(project.id) ?? 0) : null,
      }));
      return { projects };
    },
  }),

  ...route('GET /personal/:project', {
    run: async (ctx, { params }) => {
      const who = await ctx.caller();
      if (who.credential.kind === 'personal') throw refusal('no_access', params.project);
      const project = await personalConfigs(ctx.db, params.project, projectsReached(who));
      if (project === null || !can(who, 'environment.manage', { projectId: project.id })) throw refusal('no_access', params.project);
      return { configs: project.configs.map(({ of, ...config }) => ({ ...config, of: of ?? '?' })) };
    },
  }),

  ...route('PUT /projects/:project', {
    input: z.object({ name: displayName.optional() }),
    run: async (ctx, { params }): Promise<ProjectMade> => {
      checkProjectSlug(ctx, params.project);
      await changed(ctx, { op: 'project.create', project: params.project }, params.project);
      return { project: { slug: params.project, name: params.project, archivedAt: null }, created: true };
    },
  }),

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
        { op: 'project.update', project, slug: project },
      );
      return { project: projectView(await changed(ctx, edit, edit.op === 'project.update' ? edit.slug : project)) };
    },
  }),

  ...route('DELETE /projects/:project', {
    query: dryRunFlag,
    run: (ctx, { params, query }): Promise<DeletionResult> =>
      deletion(ctx, { op: 'project.delete', project: params.project }, query.dryRun !== undefined, params.project),
  }),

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

  ...route('DELETE /projects/:project/:environment', {
    query: dryRunFlag,
    run: (ctx, { params, query }): Promise<DeletionResult> => {
      const of = personalOf(params.environment);
      const change: PlaceDelete = { op: 'environment.delete', project: params.project, environment: of ?? params.environment, mine: of !== null };
      return deletion(ctx, change, query.dryRun !== undefined, `${params.project}/${params.environment}`);
    },
  }),

  ...route('PATCH /folders/:folder', {
    input: z.object({ name: folderName }).strict(),
    run: async (ctx, { params, input }) => {
      const { moved } = await changed(ctx, { op: 'folder.refile', folder: params.folder, to: input.name }, params.folder);
      return { folder: input.name, moved };
    },
  }),

  ...route('DELETE /folders/:folder', {
    run: async (ctx, { params }) => {
      const { moved } = await changed(ctx, { op: 'folder.refile', folder: params.folder, to: null }, params.folder);
      return { folder: null, moved };
    },
  }),
};
