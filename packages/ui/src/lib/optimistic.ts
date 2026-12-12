import type { Mutation, MutationOptions, QueryClient, QueryKey } from '@tanstack/react-query';

import { announce } from './announce.ts';
import { failureMessage } from './coffre.ts';
import { refresh } from './queries.ts';

export type Pending = 'saving' | 'removing';

export type Target = { id: string; kind: Pending };

export type Words = { pending: string; done: string; failed: string };

const WORDS: Record<Pending, Words> = {
  saving: { pending: 'Saving…', done: 'saved', failed: 'Not saved.' },
  removing: { pending: 'Removing…', done: 'removed', failed: 'Not removed.' },
};

export type ListShape<TData, TItem> = {
  queryKey: QueryKey;
  items: (data: TData) => TItem[];
  withItems: (data: TData, items: TItem[]) => TData;
  id: (item: TItem) => string;
};

export type Change<TData, TItem, TVars, TResult> = {
  list: ListShape<TData, TItem>;
  label: (vars: TVars) => string;
  targets: (vars: TVars) => Target[];
  saving?: Words;
  removing?: Words;
  apply?: (items: TItem[], vars: TVars) => TItem[];
  confirmed?: (items: TItem[], vars: TVars, removed: ReadonlySet<string>) => TItem[];
  affects: (vars: TVars, result: TResult | undefined) => QueryKey[];
  run: (vars: TVars) => Promise<TResult>;
};

export type ChangeContext = { previous: unknown; targets: Target[]; words: Record<Pending, Words> };

export const CHANGE = 'change';

export function changeKey(list: QueryKey): QueryKey {
  return [CHANGE, ...list];
}

export function changeOptions<TData, TItem, TVars, TResult>(
  queryClient: QueryClient,
  change: Change<TData, TItem, TVars, TResult>,
): MutationOptions<TResult, unknown, TVars, ChangeContext> {
  const { list } = change;
  const mutationKey = changeKey(list.queryKey);
  return {
    mutationKey,
    mutationFn: change.run,
    onMutate: async (vars) => {
      const targets = change.targets(vars);
      const words = { saving: change.saving ?? WORDS.saving, removing: change.removing ?? WORDS.removing };
      announce(`${change.label(vars)}: ${words[mainKind(targets)].pending}`);
      await queryClient.cancelQueries({ queryKey: list.queryKey });
      const previous = queryClient.getQueryData<TData>(list.queryKey);
      if (change.apply !== undefined && previous !== undefined) {
        const apply = change.apply;
        queryClient.setQueryData<TData>(list.queryKey, (current) =>
          current === undefined ? current : list.withItems(current, apply(list.items(current), vars)),
        );
      }
      return { previous, targets, words };
    },
    onError: (error, vars, context) => {
      if (context === undefined) return;
      announce(
        `${change.label(vars)}: ${context.words[mainKind(context.targets)].failed} ${failureMessage(error)}`,
        { urgent: true },
      );
      if (context.previous === undefined || change.apply === undefined) return;
      const previous = context.previous as TData;
      const saved = context.targets.filter((target) => target.kind === 'saving').map((target) => target.id);
      queryClient.setQueryData<TData>(list.queryKey, (current) =>
        current === undefined ? current : revert(list, current, previous, saved),
      );
    },
    onSuccess: (_result, vars, context) => {
      if (context === undefined) return;
      announce(`${capitalize(change.label(vars))} ${context.words[mainKind(context.targets)].done}`);
      const gone = new Set(
        context.targets.filter((target) => target.kind === 'removing').map((target) => target.id),
      );
      if (gone.size > 0) {
        const confirmed =
          change.confirmed ?? ((items: TItem[]) => items.filter((item) => !gone.has(list.id(item))));
        queryClient.setQueryData<TData>(list.queryKey, (current) =>
          current === undefined ? current : list.withItems(current, confirmed(list.items(current), vars, gone)),
        );
      }
    },
    onSettled: (result, _error, vars) => {
      if (queryClient.isMutating({ mutationKey }) > 1) return;
      void refresh(queryClient, [list.queryKey, ...change.affects(vars, result)]);
    },
  };
}

export function revert<TData, TItem>(
  list: ListShape<TData, TItem>,
  current: TData,
  previous: TData,
  targets: string[],
): TData {
  const before = list.items(previous);
  let items = list.items(current).filter((item) => !targets.includes(list.id(item)));
  for (const id of targets) {
    const index = before.findIndex((item) => list.id(item) === id);
    if (index === -1) continue;
    const after = before
      .slice(0, index)
      .filter((item) => items.some((kept) => list.id(kept) === list.id(item))).length;
    items = [...items.slice(0, after), before[index]!, ...items.slice(after)];
  }
  return list.withItems(current, items);
}

function mainKind(targets: Target[]): Pending {
  return targets.length > 0 && targets.every((target) => target.kind === 'removing') ? 'removing' : 'saving';
}

export type ItemStatus =
  | { state: 'idle' }
  | { state: 'pending'; kind: Pending; words: Words }
  | { state: 'failed'; kind: Pending; words: Words; error: string; mutationId: number };

type Tracked = Pick<Mutation<unknown, unknown, unknown, ChangeContext>, 'mutationId' | 'state'>;

export function itemStatus(changes: readonly Tracked[], id: string): ItemStatus {
  let latest: Tracked | undefined;
  for (const change of changes) {
    if (change.state.context?.targets.some((target) => target.id === id) !== true) continue;
    if (latest === undefined || change.state.submittedAt >= latest.state.submittedAt) latest = change;
  }
  const context = latest?.state.context;
  if (latest === undefined || context === undefined) return { state: 'idle' };
  const kind = context.targets.find((target) => target.id === id)!.kind;
  const words = context.words[kind];
  if (latest.state.status === 'pending') return { state: 'pending', kind, words };
  if (latest.state.status === 'error') {
    const error = failureMessage(latest.state.error);
    return { state: 'failed', kind, words, error, mutationId: latest.mutationId };
  }
  return { state: 'idle' };
}

export type FailedAdd<TVars> = {
  mutationId: number;
  vars: TVars;
  ids: string[];
  status: Extract<ItemStatus, { state: 'failed' }>;
};

export function failedAdds<TVars>(changes: readonly Tracked[], present: readonly string[]): FailedAdd<TVars>[] {
  return changes.flatMap((change) => {
    const context = change.state.context;
    if (change.state.status !== 'error' || context === undefined) return [];
    const added = context.targets.filter((target) => target.kind === 'saving' && !present.includes(target.id));
    if (added.length === 0 || added.length < context.targets.length) return [];
    const status = itemStatus(changes, added[0]!.id);
    if (status.state !== 'failed' || status.mutationId !== change.mutationId) return [];
    const ids = added.map((target) => target.id);
    return [{ mutationId: change.mutationId, vars: change.state.variables as TVars, ids, status }];
  });
}

export function dismiss(queryClient: QueryClient, mutationId: number): void {
  const cache = queryClient.getMutationCache();
  const mutation = cache.getAll().find((entry) => entry.mutationId === mutationId);
  if (mutation !== undefined) cache.remove(mutation);
}

function capitalize(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}
