import { inScope, PROJECT_ONLY_PERMISSIONS, type Permission, type Role, type Scope } from '@coffre/core/access';
import type { RoleView } from '@coffre/client';

import type { ProjectSummary } from '../shared/models';

type Holder = {
  roles: readonly Pick<RoleView, 'id' | 'permissions' | 'assignableToEnvironment'>[];
  projects: readonly ProjectSummary[];
  environments: readonly { project: string; environment: string; permissions: Permission[] }[];
  serviceSetup: Scope | null;
};

export function givable(holder: Holder, project: ProjectSummary, environment: string | null): Role[] {
  const heldIn = (slug: string) => holder.environments.find((entry) => entry.project === project.slug && entry.environment === slug)?.permissions ?? [];
  const held = environment === null ? project.permissions : heldIn(environment);
  const roles = holder.roles.filter((role) => environment === null || role.assignableToEnvironment);
  if (held.includes('grant.manage')) return roles.map((role) => role.id);
  const setting = holder.serviceSetup;
  const place = environment === null
    ? { projectId: project.slug }
    : { projectId: project.slug, environmentId: environment, environmentSlug: environment };
  if (setting === null || !inScope(setting, place)) return [];
  const reached = environment === null ? project.environments.filter((candidate) => candidate.protected && !candidate.personal).map((candidate) => heldIn(candidate.slug)) : [];
  const gives = (permission: Permission) =>
    held.includes(permission) && (PROJECT_ONLY_PERMISSIONS.includes(permission) || reached.every((there) => there.includes(permission)));
  return roles.filter((role) => role.permissions.length > 0 && role.permissions.every(gives)).map((role) => role.id);
}

export function serviceProjects(holder: Holder): ProjectSummary[] {
  return holder.projects.filter((project) =>
    givable(holder, project, null).length > 0 ||
    project.environments.some((environment) => givable(holder, project, environment.slug).length > 0));
}

export function withheldInWords(withheld: readonly string[] | undefined, what: 'token' | 'binding'): string | null {
  if (withheld === undefined || withheld.length === 0) return null;
  const projects = [...new Set(withheld.map((path) => path.split('/')[0] ?? path))];
  const by = projects.length === 1 ? `an Owner of ${projects[0]}` : 'an Owner of their project';
  return `This ${what} will not read the sensitive values of ${withheld.join(', ')}: only one ${by} ${what === 'token' ? 'issues' : 'saves'} does.`;
}
