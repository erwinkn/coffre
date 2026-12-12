import type { JsonObject } from '@coffre/client';
import { runsInstance } from '@coffre/core/access';
import { BindingInvalid, checkFetchUrl, GITLAB_ISSUER, GitHubAppUnavailable, type GitHubAppRepositories } from '@coffre/core/identity';
import { z } from 'zod';

import { placesWithSetup } from '../../db/queries/places.ts';
import { FetchRefused } from '../../workloads/transport.ts';
import { projectsReached, settingOf, setsUpAnywhere } from '../caller.ts';
import type { ApiContext } from '../context.ts';
import { ApiError, badRequest, forbidden, notFound } from '../errors.ts';
import { route } from '../route.ts';
import { workloadsOf } from './bindings.ts';

export const GITHUB_DEADLINE_MS = 20_000;

export type WorkloadIds =
  | { github: string; repositoryId: string; ownerId: string }
  | { github: string; ownerId: string }
  | { gitlab: string; projectId: string; namespaceId: string };

const GITHUB_OWNER = /^[A-Za-z0-9-]{1,39}$/;
const GITHUB_REPOSITORY = /^[A-Za-z0-9-]{1,39}\/(?!\.{1,2}$)[A-Za-z0-9._-]{1,100}$/;
const GITLAB_PROJECT = /^[A-Za-z0-9_.-]+(\/[A-Za-z0-9_.-]+){1,20}$/;

async function setsUp(ctx: ApiContext): Promise<void> {
  if (ctx.crossSite) throw new ApiError('cross_origin', "a workload's repository is looked up on coffre's own page");
  const who = await ctx.caller();
  if (runsInstance(who.holds)) return;
  if (who.principal.startsWith('user:') && who.holds.credentialScope == null) {
    const { places: known, setting, roles } = await placesWithSetup(ctx.db, projectsReached(who), true);
    if (setsUpAnywhere(who, settingOf(setting), roles, known)) return;
  }
  throw forbidden('only those who set up service accounts may trust workloads');
}

export async function asApp<T>(ask: (signal: AbortSignal) => Promise<T>, ms = GITHUB_DEADLINE_MS): Promise<T> {
  const signal = AbortSignal.timeout(ms);
  try {
    return await ask(signal);
  } catch (error) {
    if (!(error instanceof GitHubAppUnavailable)) throw error;
    if (signal.aborted) throw new ApiError('unavailable', `GitHub did not answer within ${ms / 1000} s; type its IDs meanwhile`, 'deadline');
    throw new ApiError('unavailable', `${error.message}; type its IDs meanwhile`);
  }
}

const idOf = (value: unknown) => (typeof value === 'number' && Number.isSafeInteger(value) ? String(value) : null);
const nameOf = (value: unknown, given: string) => (typeof value === 'string' && value.toLowerCase() === given.toLowerCase() ? value : given);
const record = (value: unknown): JsonObject => (typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as JsonObject) : {});

async function askPublic(ctx: ApiContext, url: URL, missing: ApiError = notFound(`${url.hostname} did not find it: for a private one, type its IDs`)): Promise<JsonObject> {
  try {
    return record(await ctx.transport.json(url));
  } catch (error) {
    if (!(error instanceof FetchRefused)) throw error;
    if (error.status === 403 || error.status === 429) {
      throw new ApiError('too_many_requests', `${url.hostname} allows only so many lookups an hour without signing in, and this hour's are spent: try again later, or type the IDs`);
    }
    if (error.status === 404) throw missing;
    throw new ApiError('unavailable', `${url.hostname} did not answer (${error.message}): try again, or type the IDs`);
  }
}

export const workloadRoutes = {
  ...route('GET /workloads/lookup', {
    input: z.object({
      github: z.string().max(200).optional(),
      gitlab: z.string().max(400).optional(),
      gitlabUrl: z.string().max(400).optional(),
    }).strict(),
    run: async (ctx, { input }): Promise<WorkloadIds> => {
      const workloads = workloadsOf(ctx);
      await setsUp(ctx);
      const { github, gitlab } = input;
      if (github !== undefined && GITHUB_OWNER.test(github)) {
        const owner = await askPublic(ctx, new URL(`https://api.github.com/users/${github}`));
        const ownerId = idOf(owner.id);
        if (ownerId === null) throw notFound(`GitHub does not know ${github}`);
        return { github: nameOf(owner.login, github), ownerId };
      }
      if (github !== undefined) {
        if (!GITHUB_REPOSITORY.test(github)) throw badRequest('a GitHub repository is <owner>/<name>, and an owner <owner>');
        const app = workloads.github;
        if (app !== null) {
          const found = await asApp((signal) => app.repository(github, { signal }));
          if (found !== null) return { github: found.github, repositoryId: found.repositoryId, ownerId: found.ownerId };
        }
        const owner = github.split('/')[0]!;
        const repository = await askPublic(
          ctx,
          new URL(`https://api.github.com/repos/${github}`),
          app === null ? undefined : new ApiError('not_found', `GitHub did not find it, and the GitHub App is not installed on it: install it on ${owner}, or type its IDs`, 'not_installed'),
        );
        const [repositoryId, ownerId] = [idOf(repository.id), idOf(record(repository.owner).id)];
        if (repositoryId === null || ownerId === null) throw notFound(`GitHub does not know ${github}`);
        return { github: nameOf(repository.full_name, github), repositoryId, ownerId };
      }
      if (gitlab !== undefined) {
        if (!GITLAB_PROJECT.test(gitlab)) throw badRequest('a GitLab project is <group>/<name>');
        const base = input.gitlabUrl ?? GITLAB_ISSUER;
        try {
          checkFetchUrl(base, 'the GitLab URL', { allowLoopback: workloads.allowLoopback, path: true, query: false });
        } catch (error) {
          if (error instanceof BindingInvalid) throw badRequest(error.message);
          throw error;
        }
        const project = await askPublic(ctx, new URL(`${base.replace(/\/$/, '')}/api/v4/projects/${encodeURIComponent(gitlab)}`));
        const [projectId, namespaceId] = [idOf(project.id), idOf(record(project.namespace).id)];
        if (projectId === null || namespaceId === null) throw notFound(`GitLab does not know ${gitlab}`);
        return { gitlab: nameOf(project.path_with_namespace, gitlab), projectId, namespaceId };
      }
      throw badRequest('look up a GitHub repository or a GitLab project');
    },
  }),

  ...route('GET /workloads/repositories', {
    run: async (ctx): Promise<GitHubAppRepositories | { app: null }> => {
      const app = workloadsOf(ctx).github;
      await setsUp(ctx);
      return app === null ? { app: null } : asApp((signal) => app.repositories({ signal }));
    },
  }),
};
