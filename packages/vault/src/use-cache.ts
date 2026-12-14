export const DOWN_MS = 2000;
export const DEFAULT_MAX_ENTRIES = 1000;

export type UseCacheEntry<R> = {
  readonly read: R;
  readonly at: number;
  readonly order: number;
  readonly generation: number;
  readonly used: boolean;
};

export type RetiredEntry = {
  readonly at: number;
  readonly order: number;
};

export type UnloggedEntry = {
  readonly at: number;
  readonly uses: number;
};

export type UseCachePhase = 'fresh' | 'outage_spare' | 'expired';

export type UseCacheState<R> = {
  readonly seconds: number;
  readonly outageSeconds: number;
  readonly maxEntries: number;
  readonly generation: number;
  readonly readOrder: number;
  readonly downAt: number;
  readonly entries: ReadonlyMap<string, UseCacheEntry<R>>;
  readonly retired: ReadonlyMap<string, RetiredEntry>;
  readonly unlogged: ReadonlyMap<string, UnloggedEntry>;
};

export type UseCacheEvent<R> =
  | {
      readonly type: 'lookup';
      readonly shape: string;
      readonly purpose: string;
      readonly fresh: boolean;
      readonly routeMatches: (read: R) => boolean;
      readonly isRememberable: (read: R) => boolean;
    }
  | { readonly type: 'begin_read' }
  | {
      readonly type: 'remember';
      readonly shape: string;
      readonly purpose: string;
      readonly entry: UseCacheEntry<R>;
      readonly rememberable: boolean;
    }
  | { readonly type: 'refuse'; readonly shape: string }
  | {
      readonly type: 'mark_down';
      readonly shape: string;
      readonly purpose: string;
      readonly routeMatches: (read: R) => boolean;
    }
  | { readonly type: 'mark_up' }
  | { readonly type: 'record_unlogged'; readonly credentialKey: string }
  | { readonly type: 'clear_unlogged'; readonly credentialKey: string; readonly expected: UnloggedEntry }
  | { readonly type: 'invalidate_all' }
  | { readonly type: 'invalidate_key'; readonly shape: string };

export type UseCacheOutcome<R> =
  | { readonly kind: 'none' }
  | { readonly kind: 'hit'; readonly entry: UseCacheEntry<R> }
  | { readonly kind: 'outage_spare'; readonly entry: UseCacheEntry<R> }
  | { readonly kind: 'miss' }
  | { readonly kind: 'read_token'; readonly generation: number; readonly order: number };

export type UseCacheEffect =
  | { readonly type: 'evict'; readonly shape: string; readonly reason: 'expired' | 'capacity' | 'refused' | 'generation' | 'invalidated' }
  | { readonly type: 'retire'; readonly shape: string; readonly order: number }
  | { readonly type: 'serve_spare'; readonly shape: string }
  | { readonly type: 'record_unlogged'; readonly credentialKey: string; readonly uses: number };

export type UseCacheStep<R> = {
  readonly state: UseCacheState<R>;
  readonly outcome: UseCacheOutcome<R>;
  readonly effects: readonly UseCacheEffect[];
};

export function createUseCacheState<R>(seconds: number, outageSeconds = 0, maxEntries = DEFAULT_MAX_ENTRIES): UseCacheState<R> {
  return {
    seconds,
    outageSeconds,
    maxEntries,
    generation: 0,
    readOrder: 0,
    downAt: -Infinity,
    entries: new Map(),
    retired: new Map(),
    unlogged: new Map(),
  };
}

function withinWindow(at: number, now: number, ms: number): boolean {
  return now >= at && now < at + ms;
}

export function keptMsOf<R>(state: Pick<UseCacheState<R>, 'seconds' | 'outageSeconds'>, used: boolean): number {
  return Math.max(state.seconds, used ? state.outageSeconds : 0) * 1000;
}

export function classifyUseCacheEntry<R>(state: Pick<UseCacheState<R>, 'seconds' | 'outageSeconds'>, entry: UseCacheEntry<R>, now: number): UseCachePhase {
  if (withinWindow(entry.at, now, state.seconds * 1000)) return 'fresh';
  if (entry.used && withinWindow(entry.at, now, state.outageSeconds * 1000)) return 'outage_spare';
  return 'expired';
}

function spareEntry<R>(
  state: UseCacheState<R>,
  shape: string,
  purpose: string,
  routeMatches: (read: R) => boolean,
  now: number,
): UseCacheEntry<R> | undefined {
  if (purpose !== 'use') return undefined;
  const kept = state.entries.get(shape);
  if (kept === undefined || !kept.used) return undefined;
  if (!routeMatches(kept.read) || !withinWindow(kept.at, now, state.outageSeconds * 1000)) return undefined;
  return kept;
}

function keepBounded<V extends { readonly at: number }>(
  source: ReadonlyMap<string, V>,
  key: string,
  value: V,
  since: number,
  maxEntries: number,
): Map<string, V> {
  const next = new Map(source);
  next.delete(key);
  next.set(key, value);
  for (const [old, item] of next) {
    if (item.at < since || next.size > maxEntries) next.delete(old);
  }
  return next;
}

function replaceEntry<R>(
  state: UseCacheState<R>,
  shape: string,
  value: UseCacheEntry<R> | undefined,
  now: number,
  effects: UseCacheEffect[],
): Map<string, UseCacheEntry<R>> {
  const next = new Map(state.entries);
  next.delete(shape);
  if (value !== undefined) next.set(shape, value);
  for (const [old, row] of next) {
    const expired = row.at + keptMsOf(state, row.used) <= now;
    if (next.size > state.maxEntries || expired) {
      next.delete(old);
      effects.push({ type: 'evict', shape: old, reason: expired ? 'expired' : 'capacity' });
    }
  }
  return next;
}

export function stepUseCache<R>(state: UseCacheState<R>, event: UseCacheEvent<R>, now: number): UseCacheStep<R> {
  const effects: UseCacheEffect[] = [];
  switch (event.type) {
    case 'begin_read': {
      const readOrder = state.readOrder + 1;
      return {
        state: { ...state, readOrder },
        outcome: { kind: 'read_token', generation: state.generation, order: readOrder },
        effects,
      };
    }

    case 'lookup': {
      const spare = spareEntry(state, event.shape, event.purpose, event.routeMatches, now);
      if (spare !== undefined && withinWindow(state.downAt, now, DOWN_MS)) {
        effects.push({ type: 'serve_spare', shape: event.shape });
        return { state, outcome: { kind: 'outage_spare', entry: spare }, effects };
      }
      if (event.fresh) return { state, outcome: { kind: 'miss' }, effects };
      const kept = state.entries.get(event.shape);
      if (kept === undefined) return { state, outcome: { kind: 'miss' }, effects };
      if (!withinWindow(kept.at, now, keptMsOf(state, kept.used))) {
        const entries = new Map(state.entries);
        entries.delete(event.shape);
        effects.push({ type: 'evict', shape: event.shape, reason: 'expired' });
        return {
          state: { ...state, generation: state.generation + 1, entries },
          outcome: { kind: 'miss' },
          effects,
        };
      }
      const isFresh = withinWindow(kept.at, now, state.seconds * 1000) && event.routeMatches(kept.read) && event.isRememberable(kept.read);
      return { state, outcome: isFresh ? { kind: 'hit', entry: kept } : { kind: 'miss' }, effects };
    }

    case 'remember': {
      const previous = state.entries.get(event.shape);
      const retiredEntry = state.retired.get(event.shape);
      if ((previous !== undefined && previous.order > event.entry.order) || (retiredEntry !== undefined && retiredEntry.order > event.entry.order)) {
        return { state, outcome: { kind: 'none' }, effects };
      }
      if (event.entry.generation !== state.generation) {
        if (previous !== undefined && previous.order < event.entry.order) {
          const entries = new Map(state.entries);
          entries.delete(event.shape);
          effects.push({ type: 'evict', shape: event.shape, reason: 'generation' });
          return {
            state: { ...state, generation: state.generation + 1, entries },
            outcome: { kind: 'none' },
            effects,
          };
        }
        return { state, outcome: { kind: 'none' }, effects };
      }
      const store = keptMsOf(state, event.entry.used) > 0 && event.rememberable;
      let retired = state.retired;
      if (!store && state.outageSeconds > 0 && (previous !== undefined || event.purpose === 'use')) {
        retired = keepBounded(state.retired, event.shape, { at: now, order: event.entry.order }, now - state.outageSeconds * 1000, state.maxEntries);
        effects.push({ type: 'retire', shape: event.shape, order: event.entry.order });
      }
      const entries = replaceEntry(state, event.shape, store ? event.entry : undefined, now, effects);
      return {
        state: { ...state, entries, retired },
        outcome: { kind: 'none' },
        effects,
      };
    }

    case 'refuse': {
      const entries = new Map(state.entries);
      const deleted = entries.delete(event.shape);
      if (deleted) effects.push({ type: 'evict', shape: event.shape, reason: 'refused' });
      const retired =
        state.outageSeconds > 0
          ? keepBounded(state.retired, event.shape, { at: now, order: state.readOrder }, now - state.outageSeconds * 1000, state.maxEntries)
          : state.retired;
      if (state.outageSeconds > 0) effects.push({ type: 'retire', shape: event.shape, order: state.readOrder });
      return {
        state: { ...state, generation: state.generation + 1, entries, retired },
        outcome: { kind: 'none' },
        effects,
      };
    }

    case 'mark_down': {
      const nextState: UseCacheState<R> = { ...state, downAt: now };
      const spare = spareEntry(nextState, event.shape, event.purpose, event.routeMatches, now);
      if (spare !== undefined) {
        effects.push({ type: 'serve_spare', shape: event.shape });
        return { state: nextState, outcome: { kind: 'outage_spare', entry: spare }, effects };
      }
      return { state: nextState, outcome: { kind: 'miss' }, effects };
    }

    case 'mark_up': {
      return { state: { ...state, downAt: -Infinity }, outcome: { kind: 'none' }, effects };
    }

    case 'record_unlogged': {
      const missed = state.unlogged.get(event.credentialKey);
      const nextEntry: UnloggedEntry = { at: missed?.at ?? now, uses: (missed?.uses ?? 0) + 1 };
      const unlogged = keepBounded(state.unlogged, event.credentialKey, nextEntry, -Infinity, state.maxEntries);
      effects.push({ type: 'record_unlogged', credentialKey: event.credentialKey, uses: nextEntry.uses });
      return { state: { ...state, unlogged }, outcome: { kind: 'none' }, effects };
    }

    case 'clear_unlogged': {
      const current = state.unlogged.get(event.credentialKey);
      if (current === undefined || current.at !== event.expected.at || current.uses !== event.expected.uses) {
        return { state, outcome: { kind: 'none' }, effects };
      }
      const unlogged = new Map(state.unlogged);
      unlogged.delete(event.credentialKey);
      return { state: { ...state, unlogged }, outcome: { kind: 'none' }, effects };
    }

    case 'invalidate_all': {
      for (const shape of state.entries.keys()) {
        effects.push({ type: 'evict', shape, reason: 'invalidated' });
      }
      return {
        state: { ...state, generation: state.generation + 1, entries: new Map() },
        outcome: { kind: 'none' },
        effects,
      };
    }

    case 'invalidate_key': {
      const entries = new Map(state.entries);
      if (entries.delete(event.shape)) effects.push({ type: 'evict', shape: event.shape, reason: 'invalidated' });
      return {
        state: { ...state, generation: state.generation + 1, entries },
        outcome: { kind: 'none' },
        effects,
      };
    }
  }
}
