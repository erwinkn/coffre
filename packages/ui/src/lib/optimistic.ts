import type { Mutation, MutationOptions, QueryClient, QueryKey } from '@tanstack/react-query';

import { announce } from './announce.ts';
import { failureMessage } from './coffre.ts';
import { refresh } from './queries.ts';

export type Pending = 'saving' | 'removing';
export type Target = { id: string; kind: Pending };
export type Words = { pending: string; done: string; failed: string };
export type Failure = { ok: false; error: string };
export type ListResult<K extends string, TItem> = ({ ok: true } & Record<K, TItem[]>) | Failure | null;

export const verb = (ing: string, ed: string): Words => ({ pending: `${ing}…`, done: ed, failed: `Not ${ed}.` });
const WORDS: Record<Pending, Words> = { saving: verb('Saving', 'saved'), removing: verb('Removing', 'removed') };

export type ListShape<TData, TItem> = {
  queryKey: QueryKey;
  items: (data: TData) => TItem[];
  withItems: (data: TData, items: TItem[]) => TData;
  id: (item: TItem) => string;
};

export function fieldList<TItem, K extends string, TData extends ListResult<K, TItem>>(
  queryKey: QueryKey, field: K, id: (item: TItem) => string,
): ListShape<TData, TItem> {
  return {
    queryKey,
    items: (data) => (data?.ok === true ? (data[field] ?? []) : []),
    withItems: (data, items) => (data?.ok === true ? { ...data, [field]: items } : data),
    id,
  };
}

export type Change<TData, TItem, TVars, TResult> = {
  list: ListShape<TData, TItem>;
  label: (vars: TVars) => string;
  targets: (vars: TVars) => Target[];
  saving?: Words;
  removing?: Words;
  apply?: (items: TItem[], vars: TVars) => TItem[];
  confirmed?: (items: TItem[], vars: TVars, removed: ReadonlySet<string>) => TItem[];
  affects: (vars: TVars) => QueryKey[];
  run: (vars: TVars) => Promise<TResult>;
};

export type ChangeContext<TData = unknown> = { previous: TData | undefined; targets: Target[]; words: Record<Pending, Words> };
export const CHANGE = 'change';
export const changeKey = (list: QueryKey): QueryKey => [CHANGE, ...list];
export const saving = (id: string): Target => ({ id, kind: 'saving' });
export const removing = (id: string): Target => ({ id, kind: 'removing' });

type Affected<TVars> = QueryKey[] | ((vars: TVars) => QueryKey[]);
const affectedBy = <TVars>(affects: Affected<TVars>) => (typeof affects === 'function' ? affects : () => affects);

type BaseSpec<TData, TItem, TVars, TResult> = {
  list: ListShape<TData, TItem>;
  label: (vars: NoInfer<TVars>) => string;
  run: (vars: TVars) => Promise<TResult>;
  affects: Affected<NoInfer<TVars>>;
  words?: Words;
};
type AddFields<TItem, TVars> = {
  id: (vars: NoInfer<TVars>) => string;
  create: (vars: NoInfer<TVars>, existing: TItem | undefined, items: TItem[]) => TItem | null;
};
type UpdateFields<TItem, TVars> = {
  id: (vars: NoInfer<TVars>) => string | string[];
  match?: (item: TItem, vars: NoInfer<TVars>) => boolean;
  patch: (item: TItem, vars: NoInfer<TVars>) => TItem | null;
};
type RemoveFields<TData, TItem, TVars, TResult> = {
  confirmed?: Change<TData, TItem, NoInfer<TVars>, TResult>['confirmed'];
};

export function optimisticAdd<TData, TItem, TVars, TResult = unknown>(
  spec: BaseSpec<TData, TItem, TVars, TResult> & AddFields<TItem, TVars>,
): Change<TData, TItem, TVars, TResult> {
  const { list, id, label, create, run, words } = spec;
  return {
    list, label, ...(words === undefined ? {} : { saving: words }), run,
    targets: (vars) => [saving(id(vars))],
    apply: (items, vars) => {
      const target = id(vars);
      const existing = items.find((item) => list.id(item) === target);
      const next = create(vars, existing, items);
      if (next === null) return items;
      return existing === undefined ? [...items, next] : items.map((item) => (list.id(item) === target ? next : item));
    },
    affects: affectedBy(spec.affects),
  };
}

export function optimisticUpdate<TData, TItem, TVars, TResult = unknown>(
  spec: BaseSpec<TData, TItem, TVars, TResult> & UpdateFields<TItem, TVars>,
): Change<TData, TItem, TVars, TResult> {
  const { list, id, match, label, patch, run, words } = spec;
  const ids = (vars: TVars) => { const value = id(vars); return Array.isArray(value) ? value : [value]; };
  return {
    list, label, ...(words === undefined ? {} : { saving: words }), run,
    targets: (vars) => ids(vars).map(saving),
    apply: (items, vars) => {
      const targets = match ? null : new Set(ids(vars));
      return items.flatMap((item) => {
        if (match ? !match(item, vars) : targets !== null && !targets.has(list.id(item))) return [item];
        const next = patch(item, vars);
        return next === null ? [] : [next];
      });
    },
    affects: affectedBy(spec.affects),
  };
}

export function optimisticRemove<TData, TItem, TVars = TItem, TResult = unknown>(
  _spec: BaseSpec<TData, TItem, TVars, TResult> & RemoveFields<TData, TItem, TVars, TResult> & { id: (vars: NoInfer<TVars>) => string },
): Change<TData, TItem, TVars, TResult>;
export function optimisticRemove<TData, TItem, TVars extends TItem = TItem, TResult = unknown>(
  _spec: BaseSpec<TData, TItem, TVars, TResult> & RemoveFields<TData, TItem, TVars, TResult>,
): Change<TData, TItem, TVars, TResult>;
export function optimisticRemove<TData, TItem, TVars extends TItem, TResult>(
  spec: BaseSpec<TData, TItem, TVars, TResult> & RemoveFields<TData, TItem, TVars, TResult> & { id?: (vars: TVars) => string },
): Change<TData, TItem, TVars, TResult> {
  const { list, label, confirmed, run, words } = spec;
  const id = spec.id ?? list.id;
  return {
    list, label, ...(words === undefined ? {} : { removing: words }), ...(confirmed === undefined ? {} : { confirmed }), run,
    targets: (vars) => [removing(id(vars))],
    affects: affectedBy(spec.affects),
  };
}

type Bound<TVars, TResult> = { label: (vars: NoInfer<TVars>) => string; run: (vars: TVars) => Promise<TResult>; affects?: Affected<NoInfer<TVars>>; words?: Words };

export function collection<TData, TItem>(list: ListShape<TData, TItem>, defaultAffects: QueryKey[] = []) {
  const withAffects = <TVars>(affects?: Affected<TVars>): Affected<TVars> => affects ?? defaultAffects;
  function remove<TVars = TItem, TResult = unknown>(spec: Bound<TVars, TResult> & RemoveFields<TData, TItem, TVars, TResult> & { id: (vars: NoInfer<TVars>) => string }): Change<TData, TItem, TVars, TResult>;
  function remove<TVars extends TItem = TItem, TResult = unknown>(spec: Bound<TVars, TResult> & RemoveFields<TData, TItem, TVars, TResult>): Change<TData, TItem, TVars, TResult>;
  function remove<TVars extends TItem, TResult>(spec: Bound<TVars, TResult> & RemoveFields<TData, TItem, TVars, TResult> & { id?: (vars: TVars) => string }) {
    return optimisticRemove({ ...spec, list, affects: withAffects(spec.affects) });
  }
  return {
    list,
    queryKey: list.queryKey,
    add: <TVars, TResult = unknown>(spec: Bound<TVars, TResult> & AddFields<TItem, TVars>) => optimisticAdd({ ...spec, list, affects: withAffects(spec.affects) }),
    update: <TVars, TResult = unknown>(spec: Bound<TVars, TResult> & UpdateFields<TItem, TVars>) => optimisticUpdate({ ...spec, list, affects: withAffects(spec.affects) }),
    remove,
    change: <TVars, TResult = unknown>(spec: Omit<Change<TData, TItem, TVars, TResult>, 'list' | 'affects'> & { affects?: Affected<NoInfer<TVars>> }): Change<TData, TItem, TVars, TResult> =>
      ({ ...spec, list, affects: affectedBy(withAffects(spec.affects)) }),
  };
}

export const fieldCollection = <TItem, K extends string, TData extends ListResult<K, TItem>>(
  queryKey: QueryKey, field: K, id: (item: TItem) => string, defaultAffects: QueryKey[] = [],
) => collection(fieldList<TItem, K, TData>(queryKey, field, id), defaultAffects);

export function changeOptions<TData, TItem, TVars, TResult>(
  queryClient: QueryClient, change: Change<TData, TItem, TVars, TResult>,
): MutationOptions<TResult, unknown, TVars, ChangeContext<TData>> {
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
        const { apply } = change;
        queryClient.setQueryData<TData>(list.queryKey, (current) => (current === undefined ? current : list.withItems(current, apply(list.items(current), vars))));
      }
      return { previous, targets, words };
    },
    onError: (error, vars, context) => {
      if (context === undefined) return;
      announce(`${change.label(vars)}: ${context.words[mainKind(context.targets)].failed} ${failureMessage(error)}`, { urgent: true });
      if (context.previous === undefined || change.apply === undefined) return;
      const { previous } = context;
      const saved = context.targets.filter((target) => target.kind === 'saving').map((target) => target.id);
      queryClient.setQueryData<TData>(list.queryKey, (current) => (current === undefined ? current : revert(list, current, previous, saved)));
    },
    onSuccess: (_result, vars, context) => {
      if (context === undefined) return;
      announce(`${capitalize(change.label(vars))} ${context.words[mainKind(context.targets)].done}`);
      const gone = new Set(context.targets.filter((target) => target.kind === 'removing').map((target) => target.id));
      if (gone.size > 0) {
        const confirmed = change.confirmed ?? ((items: TItem[]) => items.filter((item) => !gone.has(list.id(item))));
        queryClient.setQueryData<TData>(list.queryKey, (current) => (current === undefined ? current : list.withItems(current, confirmed(list.items(current), vars, gone))));
      }
    },
    onSettled: (_result, _error, vars) => {
      if (queryClient.isMutating({ mutationKey }) > 1) return;
      void refresh(queryClient, [list.queryKey, ...change.affects(vars)]);
    },
  };
}

export function revert<TData, TItem>(list: ListShape<TData, TItem>, current: TData, previous: TData, targets: string[]): TData {
  const restore = new Set(targets);
  const kept = list.items(current).filter((item) => !restore.has(list.id(item)));
  const present = new Set(kept.map(list.id));
  const items: TItem[] = [];
  let cursor = 0;
  for (const prior of list.items(previous)) {
    const id = list.id(prior);
    if (restore.has(id)) items.push(prior);
    else if (present.delete(id)) { const next = kept[cursor++]; if (next !== undefined) items.push(next); }
  }
  return list.withItems(current, items.concat(kept.slice(cursor)));
}

const mainKind = (targets: Target[]): Pending => (targets.length > 0 && targets.every((target) => target.kind === 'removing') ? 'removing' : 'saving');

export type ItemStatus =
  | { state: 'idle' }
  | { state: 'pending'; kind: Pending; words: Words }
  | { state: 'failed'; kind: Pending; words: Words; error: string; mutationId: number };

const IDLE: ItemStatus = { state: 'idle' };
type Tracked = { mutationId: number; state: Pick<Mutation['state'], 'status' | 'submittedAt' | 'error' | 'variables' | 'context'> };

const isWords = (v: unknown): v is Words =>
  typeof v === 'object' && v !== null && 'pending' in v && typeof v.pending === 'string' && 'done' in v && typeof v.done === 'string' && 'failed' in v && typeof v.failed === 'string';
const isTarget = (v: unknown): v is Target =>
  typeof v === 'object' && v !== null && 'id' in v && typeof v.id === 'string' && 'kind' in v && (v.kind === 'saving' || v.kind === 'removing');

function changeContextOf(value: unknown): ChangeContext | undefined {
  if (typeof value !== 'object' || value === null || !('targets' in value) || !('words' in value)) return undefined;
  if (!Array.isArray(value.targets) || !value.targets.every(isTarget)) return undefined;
  const w = value.words;
  if (typeof w !== 'object' || w === null || !('saving' in w) || !('removing' in w) || !isWords(w.saving) || !isWords(w.removing)) return undefined;
  return { previous: 'previous' in value ? value.previous : undefined, targets: value.targets, words: { saving: w.saving, removing: w.removing } };
}

export function statusIndex(changes: readonly Tracked[]) {
  const latest = new Map<string, { change: Tracked; context: ChangeContext; kind: Pending }>();
  for (const change of changes) {
    const context = changeContextOf(change.state.context);
    if (context === undefined) continue;
    for (const { id, kind } of context.targets) {
      const prior = latest.get(id)?.change;
      if (!prior || (prior !== change && change.state.submittedAt >= prior.state.submittedAt)) latest.set(id, { change, context, kind });
    }
  }
  const statuses = new Map<string, ItemStatus>();
  for (const [id, { change, context, kind }] of latest) {
    const status = statusOf(change, context, kind);
    if (status.state !== 'idle') statuses.set(id, status);
  }
  return (id: string): ItemStatus => statuses.get(id) ?? IDLE;
}

export const itemStatus = (changes: readonly Tracked[], id: string): ItemStatus => statusIndex(changes)(id);

function statusOf(latest: Tracked, context: ChangeContext, kind: Pending): ItemStatus {
  const text = context.words[kind];
  if (latest.state.status === 'pending') return { state: 'pending', kind, words: text };
  if (latest.state.status === 'error') return { state: 'failed', kind, words: text, error: failureMessage(latest.state.error), mutationId: latest.mutationId };
  return IDLE;
}

export type FailedAdd<TVars = unknown> = { mutationId: number; vars: TVars; ids: string[]; status: Extract<ItemStatus, { state: 'failed' }> };

export function failedAdds(changes: readonly Tracked[], present: readonly string[], lookup = statusIndex(changes)): FailedAdd[] {
  const listed = new Set(present);
  return changes.flatMap((change) => {
    const context = changeContextOf(change.state.context);
    if (change.state.status !== 'error' || context === undefined) return [];
    const added = context.targets.filter((target) => target.kind === 'saving' && !listed.has(target.id));
    const [first] = added;
    if (first === undefined || added.length < context.targets.length) return [];
    const status = lookup(first.id);
    if (status.state !== 'failed' || status.mutationId !== change.mutationId) return [];
    return [{ mutationId: change.mutationId, vars: change.state.variables, ids: added.map((target) => target.id), status }];
  });
}

export function dismiss(queryClient: QueryClient, mutationId: number): void {
  const cache = queryClient.getMutationCache();
  const mutation = cache.getAll().find((entry) => entry.mutationId === mutationId);
  if (mutation !== undefined) cache.remove(mutation);
}

const capitalize = (text: string): string => text.charAt(0).toUpperCase() + text.slice(1);
