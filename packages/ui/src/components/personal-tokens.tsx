import { Table } from './table';
import type { TokenRow } from '@coffre/client';
import { credentialScopeInWords } from '@coffre/core/access';
import { type ReactNode } from 'react';

import type { Change } from '../lib/optimistic';
import { useChange, useChangeStatus } from '../lib/use-change';
import { Key } from './icons';
import { Card } from './page';
import { ActionCell, ResourceRow } from './row-state';
import { ConfirmButton, EmptyState, ErrorLine, Timestamp, ofAll } from './ui';

export function PersonalTokensCard<TData>({
  tokens,
  change,
  description,
  empty,
  emptyActions,
  total = null,
}: {
  tokens: TokenRow[] | { error: string };
  change: Change<TData, TokenRow, TokenRow, unknown>;
  description: ReactNode;
  empty?: ReactNode;
  emptyActions?: ReactNode;
  total?: number | null;
}) {
  return (
    <Card labelledBy="personal-tokens" title={`Personal tokens${'error' in tokens ? '' : ofAll(tokens.length, total)}`} description={description}>
      {'error' in tokens ? (
        <div className="card-body">
          <ErrorLine error={tokens.error} />
        </div>
      ) : tokens.length === 0 ? (
        <EmptyState title="No personal tokens" actions={emptyActions}>
          {empty}
        </EmptyState>
      ) : (
        <TokenTable tokens={tokens} change={change} />
      )}
    </Card>
  );
}

export function TokenTable<TData>({ tokens, change, service = false }: {
  tokens: TokenRow[]; change: Change<TData, TokenRow, TokenRow, unknown>; service?: boolean;
}) {
  const revoke = useChange(change);
  const { status, dismiss } = useChangeStatus(change.list.queryKey);
  return (
    <div className="dt-wrap">
      <Table className={service ? 'dt' : 'dt stacks stacks-inline'} actions="Actions" headings={<>
        <th>Token</th>
        <th>Reaches</th>
        {service && <th className="col-shrink">Issued (UTC)</th>}
        <th className="col-shrink">Last used</th>
        <th className="col-shrink">Expires</th>
      </>}>
        {tokens.map((token) => {
          const state = status(token.id);
          const label = service ? token.label ?? 'Unlabelled' : token.label;
          const hint = <span className="mono">{token.hint}</span>;
          const used = token.lastUsedAt === null ? null : <Timestamp iso={token.lastUsedAt} display="relative" />;
          return (
            <ResourceRow key={token.id} status={state} columns={service ? 6 : 5} dismiss={dismiss}>
              <td>
                <span className="cell-account">
                  <Key size={15} />
                  <span className="cell-stack">
                    <span>{label}</span>
                    {service ? <small className="mono">{token.hint}</small>
                      : <small>{hint} · made <Timestamp iso={token.createdAt} display="relative" /></small>}
                  </span>
                </span>
              </td>
              <td data-label={service ? undefined : 'Reaches'}>
                {service && token.scope === null ? 'All its account holds' : credentialScopeInWords(token.scope ?? {})}
              </td>
              {service && (
                <td className="nowrap">
                  <span className="cell-stack"><Timestamp iso={token.createdAt} /><small>by {token.createdBy}</small></span>
                </td>
              )}
              <td className="nowrap cell-muted" data-label={service ? undefined : 'Last used'}>
                {token.lastUsedAt === null ? (
                  'Never'
                ) : (
                  <span className="cell-stack">
                    {used}
                    {token.lastUsedIp !== null && <small className="mono">{token.lastUsedIp}</small>}
                  </span>
                )}
              </td>
              <td className="nowrap cell-muted" data-label={service ? undefined : 'Expires'}>
                <Timestamp iso={token.expiresAt} display="relative" />
              </td>
              <ActionCell status={state}>
                <ConfirmButton
                  trigger="Revoke"
                  title={service ? <>Revoke {hint}?</> : `Revoke “${label}”?`}
                  body={
                    <>
                      {service ? label : hint}, {service && !used ? 'never used' : <>last used {used ?? 'never'}</>}.
                      Whatever uses it is refused at once.
                      {service && ' Issue a new token first if the service account should keep working.'}
                    </>
                  }
                  confirmLabel="Revoke token"
                  onConfirm={() => revoke(token)}
                />
              </ActionCell>
            </ResourceRow>
          );
        })}
      </Table>
    </div>
  );
}
