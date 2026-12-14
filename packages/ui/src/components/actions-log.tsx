import type { AuditEntryView } from '@coffre/client';
import { useInfiniteQuery } from '@tanstack/react-query';
import { describe, lines } from '../lib/audit-sentences';
import { uiResult, useCoffre } from '../lib/coffre';
import { keys } from '../lib/queries';
import { Sentence } from './audit-sentence';
import { Activity, Clock, ShieldCheck, SlashCircle } from './icons';
import { ResourceSection, type ResourceColumn } from './resource-section';
import { Notice, Spinner, Timestamp } from './ui';

const PAGE_SIZE = 50;

type Batch = { lead: AuditEntryView; sentence: ReturnType<typeof describe> };

const COLUMNS: readonly ResourceColumn<Batch>[] = [
  {
    id: 'when',
    header: 'When',
    icon: Clock,
    headerClassName: 'col-shrink',
    cellClassName: 'nowrap cell-muted',
    cellTitle: ({ lead }) => lead.occurredAt,
    render: ({ lead }) => <Timestamp iso={lead.occurredAt} display="relative" />,
  },
  {
    id: 'action',
    header: 'Action',
    icon: Activity,
    cellClassName: 'cell-sentence',
    render: ({ sentence }) => <span className="sentence"><Sentence parts={sentence.parts} /></span>,
  },
  {
    id: 'outcome',
    header: 'Outcome',
    icon: ShieldCheck,
    headerClassName: 'col-shrink',
    cellClassName: 'nowrap',
    cellLabel: 'Outcome',
    render: ({ sentence }) =>
      sentence.refused ? (
        <span className="decided decided-refused"><SlashCircle size={13} />Refused</span>
      ) : (
        <span className="cell-muted">Allowed</span>
      ),
  },
];

const INITIAL_PAGE: number | undefined = undefined;

export function ActionsLog({ member }: { member: string }) {
  const client = useCoffre();
  const log = useInfiniteQuery({
    queryKey: [...keys.audit, 'actor', member],
    staleTime: 0,
    initialPageParam: INITIAL_PAGE,
    queryFn: ({ pageParam }) => uiResult(() => client.audit.list({ actor: member, limit: PAGE_SIZE, before: pageParam })),
    getNextPageParam: (page) => {
      const last = page.ok && page.more ? page.entries.at(-1) : undefined;
      return last?.seq;
    },
  });

  if (log.isPending) {
    return <p className="hint"><Spinner size={13} /> Reading the log…</p>;
  }
  const failed = log.data?.pages.find((page) => !page.ok);
  if (failed !== undefined && !failed.ok) return <Notice tone="bad">{failed.error}</Notice>;
  const entries = (log.data?.pages ?? []).flatMap((page) => (page.ok ? page.entries : []));
  const shown: Batch[] = lines(entries).map((batch) => ({ lead: batch[0], sentence: describe(batch) }));

  return (
    <ResourceSection
      ariaLabel="Actions log"
      items={shown}
      idOf={({ lead }) => String(lead.seq)}
      tableClassName="dt actions-log stacks stacks-inline"
      columns={COLUMNS}
      rowClassName={({ sentence }) => (sentence.refused ? 'is-denied' : undefined)}
      empty={{ title: 'Nothing yet' }}
      tableActions={
        log.hasNextPage && (
          <button type="button" className="btn" disabled={log.isFetchingNextPage} onClick={() => void log.fetchNextPage()}>
            {log.isFetchingNextPage && <Spinner />}
            Show older
          </button>
        )
      }
    />
  );
}
