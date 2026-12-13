import type { ReactNode } from 'react';
import type { TokenRow } from '@coffre/client';
import { credentialScopeInWords } from '@coffre/core/access';

import type { Change } from '../lib/optimistic';
import { useChange } from '../lib/use-change';
import { Key } from './icons';
import { AccountCell, col, ResourceSection, timeCol, type ResourceColumn } from './resource-section';
import { ConfirmButton, Timestamp, ofAll } from './ui';

export function TokenSection<TData>({ id, title, description, tokens, change, service = false, empty, tableActions }: {
  id: string;
  title: ReactNode;
  description?: ReactNode;
  tokens: TokenRow[] | { error: string };
  change: Change<TData, TokenRow, TokenRow, unknown>;
  service?: boolean;
  empty: { title: string; body?: ReactNode; actions?: ReactNode };
  tableActions?: ReactNode;
}) {
  const revoke = useChange(change);
  const labelOf = (token: TokenRow) => (service ? token.label ?? 'Unlabelled' : token.label);
  const columns: ResourceColumn<TokenRow>[] = [
    col('Token', (token) => (
      <AccountCell
        icon={<Key size={15} />}
        title={labelOf(token)}
        detailClassName={service ? 'mono' : undefined}
        detail={service ? token.hint : <><span className="mono">{token.hint}</span> · made <Timestamp iso={token.createdAt} display="relative" /></>}
      />
    )),
    col('Reaches', (token) => (service && token.scope === null ? 'All its account holds' : credentialScopeInWords(token.scope ?? {})), {
      cellLabel: service ? undefined : 'Reaches',
    }),
    ...(service ? [timeCol<TokenRow>('Issued (UTC)', (t) => t.createdAt, { display: 'absolute', below: (t) => <small>by {t.createdBy}</small> })] : []),
    timeCol('Last used', (t) => t.lastUsedAt, { label: !service, below: (t) => t.lastUsedIp !== null && <small className="mono">{t.lastUsedIp}</small> }),
    timeCol('Expires', (t) => t.expiresAt, { label: !service }),
  ];

  return (
    <ResourceSection
      id={id}
      title={title}
      description={description}
      items={tokens}
      idOf={(token) => token.id}
      queryKey={change.list.queryKey}
      tableClassName={service ? 'dt' : 'dt stacks stacks-inline'}
      columns={columns}
      empty={empty}
      tableActions={tableActions}
      actions={(token) => {
        const label = labelOf(token);
        const hint = <span className="mono">{token.hint}</span>;
        const used = token.lastUsedAt === null ? null : <Timestamp iso={token.lastUsedAt} display="relative" />;
        return (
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
        );
      }}
    />
  );
}

export function PersonalTokensCard<TData>({ tokens, change, description, empty, emptyActions, total = null }: {
  tokens: TokenRow[] | { error: string };
  change: Change<TData, TokenRow, TokenRow, unknown>;
  description: ReactNode;
  empty?: ReactNode;
  emptyActions?: ReactNode;
  total?: number | null;
}) {
  return (
    <TokenSection
      id="personal-tokens"
      title={`Personal tokens${'error' in tokens ? '' : ofAll(tokens.length, total)}`}
      description={description}
      tokens={tokens}
      change={change}
      empty={{ title: 'No personal tokens', body: empty, actions: emptyActions }}
    />
  );
}
