import type { ReactNode } from 'react';
import type { ConnectedApp } from '@coffre/client';
import { MCP_SCOPE_INFO } from '@coffre/core/mcp';

import type { Change } from '../lib/optimistic';
import { useChange } from '../lib/use-change';
import { Link as LinkIcon } from './icons';
import { AccountCell, col, ResourceSection, timeCol, type ResourceColumn } from './resource-section';
import { ConfirmButton, Timestamp } from './ui';

const COLUMNS: readonly ResourceColumn<ConnectedApp>[] = [
  col('App', (app) => (
    <AccountCell
      icon={<LinkIcon size={15} />}
      title={
        <>
          {app.name}{' '}
          {app.registration === 'dcr' && (
            <span className="tag tag-amber" title="It registered itself: its name is its own claim">Unverified</span>
          )}
        </>
      }
      detail={
        <>
          {app.host === null ? 'no website' : <span className="mono">{app.host}</span>}
          {' · connected '}
          <Timestamp iso={app.createdAt} display="relative" />
        </>
      }
    />
  )),
  col('May', (app) => app.scopes.map((scope) => MCP_SCOPE_INFO[scope].label).join(', '), { cellLabel: 'May' }),
  timeCol('Last used', (app) => app.lastUsedAt, { label: true }),
  timeCol('Expires', (app) => app.expiresAt, { label: true }),
];

export function ConnectedAppsCard<TData>({ apps, change, description, empty }: {
  apps: ConnectedApp[] | { error: string };
  change: Change<TData, ConnectedApp, ConnectedApp, unknown>;
  description: ReactNode;
  empty: ReactNode;
}) {
  const disconnect = useChange(change);
  return (
    <ResourceSection
      id="apps"
      title="Connected apps"
      description={description}
      items={apps}
      idOf={(app) => app.id}
      queryKey={change.list.queryKey}
      tableClassName="dt stacks stacks-inline"
      columns={COLUMNS}
      empty={{ title: 'No connected apps', body: empty }}
      actions={(app) => (
        <ConfirmButton
          trigger="Disconnect"
          title={`Disconnect ${app.name}?`}
          body={
            <>
              {app.name}
              {app.host !== null && <> at <span className="mono">{app.host}</span></>}
              , last used {app.lastUsedAt === null ? 'never' : <Timestamp iso={app.lastUsedAt} display="relative" />},
              will stop working. To use it again, connect it again.
            </>
          }
          confirmLabel="Disconnect"
          onConfirm={() => disconnect(app)}
        />
      )}
    />
  );
}
