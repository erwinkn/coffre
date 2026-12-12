import {
  createElement,
  Fragment,
  type ReactElement,
  type ReactNode,
} from 'react';
import type { UiCapabilities } from '../lib/capabilities';

type AdministrationItemsProps = {
  capabilities: UiCapabilities;
  users: ReactNode;
  services: ReactNode;
  audit: ReactNode;
};

export function AdministrationItems({
  capabilities,
  users,
  services,
  audit,
}: AdministrationItemsProps): ReactElement {
  return createElement(
    Fragment,
    null,
    ...administrationEntries(capabilities, { users: [users], services: [services], audit: [audit] }),
  );
}

export function administrationEntries<T>(
  capabilities: UiCapabilities,
  { users, services, audit }: { users: T[]; services: T[]; audit: T[] },
): T[] {
  return [
    ...(capabilities.canManageGrants ? users : []),
    ...(capabilities.canManageGrants || capabilities.setsUpServices ? services : []),
    ...(capabilities.canReadAudit ? audit : []),
  ];
}

export function MakesProjectsOnly({
  capabilities,
  children,
}: {
  capabilities: UiCapabilities;
  children: ReactNode;
}): ReactNode {
  return capabilities.canCreateProject ? children : null;
}

export function ProjectEmptyStateCopy({
  capabilities,
  hasArchivedProjects,
}: {
  capabilities: UiCapabilities;
  hasArchivedProjects: boolean;
}): ReactNode {
  if (hasArchivedProjects) {
    return capabilities.canCreateProject
      ? 'No active projects. Start a new one, or restore one from the archive below.'
      : 'No active projects. Your archived projects appear below.';
  }

  if (capabilities.canCreateProject) {
    return 'No projects exist yet. Start the first one with New project.';
  }

  return createElement(
    Fragment,
    null,
    'No project is visible to you. Someone holding ',
    createElement('span', { className: 'mono' }, 'grant.manage'),
    ' on a project can add you.',
  );
}

export function SecretReadOnly({
  canReveal,
  children,
}: {
  canReveal: boolean;
  children: ReactNode;
}): ReactNode {
  return canReveal ? children : null;
}

export function setByDeployment(
  principal: { instanceRole: string; declared?: boolean },
  capabilities: Pick<UiCapabilities, 'ownsInstance'>,
): boolean {
  return principal.declared === true && principal.instanceRole === 'owner' && capabilities.ownsInstance;
}
