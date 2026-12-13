import { useState, type ComponentType, type ReactNode } from 'react';
import { grantId, revokeGrant, type GrantVars } from '../lib/changes';
import { useCoffre } from '../lib/coffre';
import { projectAccessLabel } from '../lib/project-access';
import { keys } from '../lib/queries';
import { useChange, useChangeStatus } from '../lib/use-change';
import type { GrantRow } from '../shared/models';
import { Clock, ShieldCheck } from './icons';
import { ResourceSection, type ResourceColumn } from './resource-section';
import { ActionCell, ResourceRow } from './row-state';
import { ConfirmButton } from './ui';

export type GrantEntry = { project: string; grant: GrantRow; lead: ReactNode };

export function GrantsSection({
  ariaLabel,
  leadLabel,
  leadIcon,
  items,
  project,
  principalType,
  empty,
  renderError,
  tableActions,
  footer,
}: {
  ariaLabel: string;
  leadLabel: string;
  leadIcon: ComponentType<{ size: number }>;
  items: readonly GrantEntry[] | { error: string };
  project?: string;
  principalType?: GrantRow['principalType'];
  empty: { title: string; body?: ReactNode };
  renderError?: (error: string) => ReactNode;
  tableActions?: ReactNode;
  footer?: ReactNode;
}) {
  const columns: ResourceColumn<GrantEntry>[] = [
    { id: 'lead', header: leadLabel, icon: leadIcon, headerClassName: 'col-principal', render: () => null },
    { id: 'permissions', header: 'Permissions', icon: ShieldCheck, render: () => null },
    { id: 'expires', header: 'Expires', icon: Clock, headerClassName: 'col-expires', render: () => null },
  ];

  return (
    <ResourceSection<GrantEntry, GrantVars>
      ariaLabel={ariaLabel}
      items={items}
      idOf={({ grant }) => grantId(grant)}
      queryKey={project === undefined ? undefined : keys.grants(project)}
      tableClassName="dt grants stacks"
      columns={columns}
      numbered
      actions={() => null}
      empty={empty}
      renderError={renderError}
      tableActions={tableActions}
      footer={footer}
      failedAdd={project === undefined ? undefined : {
        filter: ({ vars }) => principalType === undefined || vars.principalType === principalType,
        render: (vars) => `${vars.principalId} was not given ${projectAccessLabel(vars)}.`,
      }}
      renderBody={({ items: rows }) =>
        rows.map((row, index) => (
          <GrantRowView
            key={row.grant.id || grantId(row.grant)}
            number={index + 1}
            project={row.project}
            grant={row.grant}
            lead={row.lead}
            leadLabel={leadLabel}
          />
        ))
      }
    />
  );
}

export function GrantRowView({ number, project, grant, lead, leadLabel }: {
  number: number;
  project: string;
  grant: GrantRow;
  lead: ReactNode;
  leadLabel: string;
}) {
  const revoke = useChange(revokeGrant(useCoffre(), project));
  const { status, dismiss } = useChangeStatus(keys.grants(project));
  const state = status(grantId(grant));
  const byRole = grant.scope === 'instance-role';
  const label = byRole ? grant.roleName : projectAccessLabel(grant);
  const [now] = useState(() => Date.now());
  const expired = grant.expiresAt !== null && new Date(grant.expiresAt).getTime() < now;

  return (
    <ResourceRow status={state} columns={5} dismiss={dismiss}>
      <td className="n">{number}</td>
      <td className="col-lead" data-label={leadLabel}>{lead}</td>
      <td className="col-access" data-label="Permissions">
        <span className={`tag${grant.role === 'owner' ? ' tag-violet' : ''}`}>{label}</span>
        {byRole && (
          <span className="role-scope" title="Their instance role reaches this project. Change it on their page in Users.">
            instance role
          </span>
        )}
      </td>
      <td className={`col-expires cell-mono cell-muted${grant.expiresAt === null ? ' is-never' : ''}`} data-label="Expires">
        {grant.expiresAt === null ? 'Never' : (
          <>
            <span className="narrow-only">Expires </span>
            {grant.expiresAt.slice(0, 10)}
            {expired && <> <span className="tag tag-red">Expired</span></>}
          </>
        )}
      </td>
      <ActionCell status={state}>
        {byRole ? null : (
          <ConfirmButton
            trigger={<button type="button" className="act act-danger">Revoke</button>}
            title={<>Revoke {label} from <span className="mono">{grant.principalId}</span>?</>}
            body={
              <>
                They lose <strong>{label}</strong> on <span className="mono">{project}</span>{' '}
                immediately, including any process using it right now. Other grants they hold still apply.
              </>
            }
            confirmLabel="Revoke access"
            onConfirm={() => revoke(grant)}
          />
        )}
      </ActionCell>
    </ResourceRow>
  );
}
