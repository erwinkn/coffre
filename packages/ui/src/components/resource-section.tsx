import type { ComponentType, ReactNode } from 'react';
import type { QueryKey } from '@tanstack/react-query';

import type { FailedAdd, ItemStatus } from '../lib/optimistic';
import { useChangeStatus } from '../lib/use-change';
import { Card } from './page';
import { ActionCell, ResourceRow, RowFailure } from './row-state';
import { Column, Table } from './table';
import { EmptyState, ErrorLine, Timestamp } from './ui';

export type ResourceColumn<T> = {
  readonly id: string;
  readonly header: ReactNode;
  readonly icon?: ComponentType<{ size: number }> | undefined;
  readonly headerClassName?: string | undefined;
  readonly headerTitle?: string | undefined;
  readonly cellClassName?: string | ((item: T) => string | undefined) | undefined;
  readonly cellLabel?: string | ((item: T) => string | undefined) | undefined;
  readonly cellTitle?: ((item: T) => string | undefined) | undefined;
  readonly render: (item: T, index: number, status: ItemStatus) => ReactNode;
};

export const col = <T,>(
  header: string,
  render: ResourceColumn<T>['render'],
  opts: Omit<ResourceColumn<T>, 'id' | 'header' | 'render'> & { id?: string } = {},
): ResourceColumn<T> => ({ id: opts.id ?? header, header, render, ...opts });

export function timeCol<T>(
  header: string,
  iso: (item: T) => string | null,
  {
    display = 'relative', muted = display === 'relative', label = false, headerClassName = 'col-shrink',
    cellClassName, never = 'Never', below,
  }: {
    display?: 'relative' | 'absolute'; muted?: boolean; label?: boolean; headerClassName?: string;
    cellClassName?: string; never?: ReactNode; below?: (item: T) => ReactNode;
  } = {},
): ResourceColumn<T> {
  return {
    id: header, header, headerClassName,
    cellClassName: cellClassName ?? (muted ? 'nowrap cell-muted' : 'nowrap'),
    cellLabel: label ? header : undefined,
    render: (item) => {
      const value = iso(item);
      if (value === null) return never;
      const stamp = <Timestamp iso={value} display={display} />;
      const sub = below?.(item);
      return sub === undefined || sub === null || sub === false ? stamp : <span className="cell-stack">{stamp}{sub}</span>;
    },
  };
}

export function AccountCell({ icon, title, detail, detailClassName, extra }: {
  icon: ReactNode; title: ReactNode; detail?: ReactNode; detailClassName?: string | undefined; extra?: ReactNode;
}) {
  return (
    <span className="cell-account">
      {icon}
      <span className="cell-stack">
        <span>{title}</span>
        {detail !== undefined && detail !== null && detail !== false && <small className={detailClassName}>{detail}</small>}
        {extra}
      </span>
    </span>
  );
}

export type ResourceSectionProps<T> = {
  id?: string | undefined; title?: ReactNode; description?: ReactNode; cardActions?: ReactNode;
  ariaLabel?: string | undefined; wide?: boolean | undefined; banner?: ReactNode;
  items: readonly T[] | { error: string }; idOf: (item: T) => string; queryKey?: QueryKey | undefined;
  tableClassName?: string | undefined; columns: readonly ResourceColumn<T>[]; numbered?: boolean | undefined;
  linkRow?: boolean | undefined; rowClassName?: ((item: T, status: ItemStatus) => string | undefined) | undefined;
  actionsLabel?: string | undefined; actions?: ((item: T, status: ItemStatus) => ReactNode) | undefined;
  actionCellClassName?: string | undefined; actionsHidden?: boolean | undefined;
  failedAdd?: ((vars: unknown) => ReactNode) | undefined;
  renderBody?: ((ctx: { items: readonly T[]; status: (id: string) => ItemStatus; dismiss: (mutationId: number) => void; colCount: number }) => ReactNode) | undefined;
  empty?: { title: string; body?: ReactNode; actions?: ReactNode } | undefined;
  renderError?: ((error: string) => ReactNode) | undefined; tableActions?: ReactNode; footer?: ReactNode;
};

const IDLE: ItemStatus = { state: 'idle' };
const idleStatus = (): ItemStatus => IDLE;
const noopDismiss = (): void => {};
type ShownFailure = { mutationId: number; status: FailedAdd['status']; content: ReactNode };

function ResourceTable<T>({ props, items, status, refused, dismiss }: {
  props: ResourceSectionProps<T>; items: readonly T[]; status: (id: string) => ItemStatus;
  refused: readonly ShownFailure[]; dismiss: (mutationId: number) => void;
}) {
  const { actions } = props;
  const colCount = (props.numbered ? 1 : 0) + props.columns.length + (actions !== undefined ? 1 : 0);
  if (items.length === 0 && refused.length === 0 && props.empty !== undefined) {
    return <EmptyState title={props.empty.title} actions={props.empty.actions}>{props.empty.body}</EmptyState>;
  }
  const headings = (
    <>
      {props.numbered && <th className="n">#</th>}
      {props.columns.map((c) => c.icon !== undefined
        ? <Column key={c.id} icon={c.icon} className={c.headerClassName}>{c.header}</Column>
        : <th key={c.id} className={c.headerClassName} title={c.headerTitle}>{c.header}</th>)}
    </>
  );
  const cells = (item: T, index: number, state: ItemStatus) => (
    <>
      {props.numbered && <td className="n">{index + 1}</td>}
      {props.columns.map((c) => (
        <td key={c.id} className={typeof c.cellClassName === 'function' ? c.cellClassName(item) : c.cellClassName}
          data-label={typeof c.cellLabel === 'function' ? c.cellLabel(item) : c.cellLabel} title={c.cellTitle?.(item)}>
          {c.render(item, index, state)}
        </td>
      ))}
      {actions !== undefined && (props.queryKey !== undefined
        ? <ActionCell status={state}>{actions(item, state)}</ActionCell>
        : <td className={props.actionCellClassName ?? 'col-actions'} aria-hidden={props.actionsHidden || undefined}>{actions(item, state)}</td>)}
    </>
  );
  return (
    <div className="dt-wrap">
      <Table className={props.tableClassName} headings={headings} actions={actions !== undefined ? (props.actionsLabel ?? 'Actions') : undefined}>
        {props.renderBody !== undefined ? props.renderBody({ items, status, dismiss, colCount }) : items.map((item, index) => {
          const id = props.idOf(item);
          const state = status(id);
          return props.queryKey !== undefined
            ? <ResourceRow key={id} status={state} columns={colCount} dismiss={dismiss} link={props.linkRow}>{cells(item, index, state)}</ResourceRow>
            : <tr key={id} className={props.rowClassName?.(item, state) ?? (props.linkRow ? 'row-link' : undefined)}>{cells(item, index, state)}</tr>;
        })}
        {refused.map(({ mutationId, status: failed, content }) => (
          <RowFailure key={mutationId} status={failed} columns={colCount} onDismiss={() => dismiss(mutationId)}>{content}</RowFailure>
        ))}
      </Table>
    </div>
  );
}

function TrackedResourceTable<T>({ props, items, queryKey }: { props: ResourceSectionProps<T>; items: readonly T[]; queryKey: QueryKey }) {
  const { status, failedAdds, dismiss } = useChangeStatus(queryKey);
  const { failedAdd } = props;
  const refused: ShownFailure[] = failedAdd === undefined ? [] : failedAdds(items.map(props.idOf)).flatMap(({ mutationId, vars, status: failed }) => {
    const content = failedAdd(vars);
    return content === null || content === undefined || content === false ? [] : [{ mutationId, status: failed, content }];
  });
  return <ResourceTable props={props} items={items} status={status} refused={refused} dismiss={dismiss} />;
}

export function ResourceSection<T>(props: ResourceSectionProps<T>) {
  const body = (
    <>
      {props.banner}
      {'error' in props.items
        ? (props.renderError !== undefined ? props.renderError(props.items.error) : <div className="card-body"><ErrorLine error={props.items.error} /></div>)
        : props.queryKey !== undefined
          ? <TrackedResourceTable props={props} items={props.items} queryKey={props.queryKey} />
          : <ResourceTable props={props} items={props.items} status={idleStatus} refused={[]} dismiss={noopDismiss} />}
    </>
  );
  const card = props.title !== undefined && props.id !== undefined
    ? <Card labelledBy={props.id} title={props.title} description={props.description} actions={props.cardActions} wide={props.wide}>{body}</Card>
    : <section className={props.wide ? 'card card-wide' : 'card'} aria-label={props.ariaLabel}>{body}</section>;
  return (
    <>
      {card}
      {props.tableActions !== undefined && props.tableActions !== null && props.tableActions !== false && <div className="table-actions">{props.tableActions}</div>}
      {props.footer}
    </>
  );
}
