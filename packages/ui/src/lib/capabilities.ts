import { administers, makesProjects, ownsInstance } from '@coffre/core/access';

import type { Me, Permission, ProjectSummary } from '../shared/models';

export type UiCapabilities = {
  canManageGrants: boolean;
  runsInstance: boolean;
  ownsInstance: boolean;
  setsUpServices: boolean;
  canReadAudit: boolean;
  canCreateProject: boolean;
};

const NONE: UiCapabilities = {
  canManageGrants: false,
  runsInstance: false,
  ownsInstance: false,
  setsUpServices: false,
  canReadAudit: false,
  canCreateProject: false,
};

export function deriveUiCapabilities(
  me: Me | null,
  _projects: readonly ProjectSummary[],
): UiCapabilities {
  if (me === null) return NONE;

  const role = me.instanceRole;

  return {
    canManageGrants: administers(role),
    runsInstance: me.runsInstance,
    ownsInstance: ownsInstance({ role, scope: me.scope }),
    setsUpServices: me.setsUpServices,
    canReadAudit: me.canReadAudit,
    canCreateProject: makesProjects({ role, scope: me.scope, grants: [] }),
  };
}

export function canRevealSecrets(permissions: readonly Permission[]): boolean {
  return permissions.includes('secret.read');
}
