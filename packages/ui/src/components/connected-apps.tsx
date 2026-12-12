import { Table } from './table';
import type { ConnectedApp } from '@coffre/client';
import { MCP_SCOPE_INFO } from '@coffre/core/mcp';
import { type ReactNode } from 'react';

import type { Change } from '../lib/optimistic';
import { useChange, useChangeStatus } from '../lib/use-change';
import { Link as LinkIcon } from './icons';
import { Card } from './page';
import { ActionCell, ResourceRow } from './row-state';
import { ConfirmButton, EmptyState, ErrorLine, Timestamp } from './ui';

export function ConnectedAppsCard<TData>({
  apps,
  change,
  description,
  empty,
}: {
  apps: ConnectedApp[] | { error: string };
  change: Change<TData, ConnectedApp, ConnectedApp, unknown>;
  description: ReactNode;
  empty: ReactNode;
}) {
  const disconnect = useChange(change);
  const { status, dismiss } = useChangeStatus(change.list.queryKey);
  return (
    <Card
      labelledBy="apps"
      title="Connected apps"
      description={description}
    >
      {'error' in apps ? (
        <div className="card-body">
          <ErrorLine error={apps.error} />
        </div>
      ) : apps.length === 0 ? (
        <EmptyState title="No connected apps">{empty}</EmptyState>
      ) : (
        <div className="dt-wrap">
          <Table className="dt stacks stacks-inline" actions="Actions" headings={<>
            <th>App</th>
            <th>May</th>
            <th className="col-shrink">Last used</th>
            <th className="col-shrink">Expires</th>
          </>}>
            {apps.map((app) => {
              const state = status(app.id);
              return (
                <ResourceRow key={app.id} status={state} columns={5} dismiss={dismiss}>
                  <td>
                    <span className="cell-account">
                      <LinkIcon size={15} />
                      <span className="cell-stack">
                        <span>
                          {app.name}{' '}
                          {app.registration === 'dcr' && (
                            <span className="tag tag-amber" title="It registered itself: its name is its own claim">
                              Unverified
                            </span>
                          )}
                        </span>
                        <small>
                          {app.host === null ? 'no website' : <span className="mono">{app.host}</span>}
                          {' · connected '}
                          <Timestamp iso={app.createdAt} display="relative" />
                        </small>
                      </span>
                    </span>
                  </td>
                  <td data-label="May">{scopeLabels(app)}</td>
                  <td className="nowrap cell-muted" data-label="Last used">
                    {app.lastUsedAt === null ? 'Never' : <Timestamp iso={app.lastUsedAt} display="relative" />}
                  </td>
                  <td className="nowrap cell-muted" data-label="Expires">
                    <Timestamp iso={app.expiresAt} display="relative" />
                  </td>
                  <ActionCell status={state}>
                    <ConfirmButton
                      trigger="Disconnect"
                      title={`Disconnect ${app.name}?`}
                      body={
                        <>
                          {app.name}
                          {app.host !== null && (
                            <>
                              {' '}at <span className="mono">{app.host}</span>
                            </>
                          )}
                          , last used{' '}
                          {app.lastUsedAt === null ? 'never' : <Timestamp iso={app.lastUsedAt} display="relative" />},
                          will stop working. To use it again, connect it again.
                        </>
                      }
                      confirmLabel="Disconnect"
                      onConfirm={() => disconnect(app)}
                    />
                  </ActionCell>
                </ResourceRow>
              );
            })}
          </Table>
        </div>
      )}
    </Card>
  );
}

function scopeLabels(app: ConnectedApp): string {
  return app.scopes.map((scope) => MCP_SCOPE_INFO[scope].label).join(', ');
}
