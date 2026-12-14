import { useSyncExternalStore, type ReactNode } from 'react';

import { announcements, serverAnnouncements, subscribeAnnouncements } from '../lib/announce';
import type { ItemStatus } from '../lib/optimistic';
import { Spinner } from './ui';
import { AlertCircle, X } from './icons';

export function rowClass(status: ItemStatus): string {
  if (status.state === 'pending') return status.kind === 'removing' ? 'is-removing' : 'is-saving';
  if (status.state === 'failed') return 'is-failed';
  return '';
}

export function ResourceRow({ status, columns, dismiss, children, link }: {
  status: ItemStatus; columns: number; dismiss: (id: number) => void; children: ReactNode; link?: boolean | undefined;
}) {
  return (
    <>
      <tr className={link ? `row-link ${rowClass(status)}` : rowClass(status)}>{children}</tr>
      {status.state === 'failed' && <RowFailure status={status} columns={columns} onDismiss={() => dismiss(status.mutationId)} />}
    </>
  );
}

export function ActionCell({ status, children }: { status: ItemStatus; children: ReactNode }) {
  return <td className="col-actions">{status.state === 'pending' ? <RowPending status={status} /> : children}</td>;
}

export function RowPending({ status }: { status: ItemStatus }) {
  if (status.state !== 'pending') return null;
  return (
    <span className="row-pending" title={status.words.pending}>
      <Spinner size={13} />
      <span className="row-pending-words">{status.words.pending}</span>
    </span>
  );
}

export function RowFailure({
  status,
  columns,
  onDismiss,
  children,
}: {
  status: ItemStatus;
  columns: number;
  onDismiss: () => void;
  children?: ReactNode;
}) {
  if (status.state !== 'failed') return null;
  return (
    <tr className="row-error row-failure">
      <td colSpan={columns}>
        <ItemFailure status={status} onDismiss={onDismiss}>
          {children}
        </ItemFailure>
      </td>
    </tr>
  );
}

export function ItemFailure({
  status,
  onDismiss,
  children,
}: {
  status: ItemStatus;
  onDismiss: () => void;
  children?: ReactNode;
}) {
  if (status.state !== 'failed') return null;
  return (
    <div className="row-failure-line">
      <p className="error-line">
        <AlertCircle size={14} />
        <span>
          <strong>{children ?? status.words.failed}</strong> {status.error}
        </span>
      </p>
      <button type="button" className="act act-quiet" onClick={onDismiss} aria-label="Dismiss">
        <X size={13} />
      </button>
    </div>
  );
}

export function LiveRegion() {
  const { polite, urgent } = useSyncExternalStore(subscribeAnnouncements, announcements, serverAnnouncements);
  return (
    <>
      <div className="visually-hidden" role="status" aria-live="polite" aria-atomic="true">
        {polite !== null && <span key={polite.id}>{polite.text}</span>}
      </div>
      <div className="visually-hidden" role="alert" aria-live="assertive" aria-atomic="true">
        {urgent !== null && <span key={urgent.id}>{urgent.text}</span>}
      </div>
    </>
  );
}
