import type { GrantRow, ProjectSummary } from '../shared/models';

export function projectAccessLabel(
  grant: Pick<GrantRow, 'role' | 'roleName' | 'environmentSlug'>,
): string {
  if (grant.role === 'owner') return grant.roleName;
  return `${grant.roleName}: ${grant.environmentSlug ?? 'all'}`;
}

export type ProjectAccess = { project: ProjectSummary; grants: GrantRow[]; grantsError: string | null };

export type AccessRow =
  | { project: ProjectSummary; grant: GrantRow; error: null }
  | { project: ProjectSummary; grant: null; error: string };

export function accessRows(access: ProjectAccess[]): AccessRow[] {
  return access.flatMap(({ project, grants, grantsError }): AccessRow[] =>
    grantsError === null
      ? grants.map((grant) => ({ project, grant, error: null }))
      : [{ project, grant: null, error: grantsError }],
  );
}
