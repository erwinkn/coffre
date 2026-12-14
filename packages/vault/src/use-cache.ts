export const DOWN_MS = 2000;
export const MOST = 1000;

export type CachedRead = { readonly at: number; readonly order: number; readonly generation: number; readonly used?: boolean };
export type VersionedMap<V> = Map<string, V> & { generation: number };
export type RetiredEntry = { readonly at: number; readonly order: number };
export type UnloggedEntry = { readonly at: number; readonly uses: number };
export type UseCachePhase = 'fresh' | 'outage_spare' | 'expired';

export type UseCache<R extends CachedRead> = {
  seconds: number;
  outageSeconds: number;
  maxEntries: number;
  readOrder: number;
  downAt: number;
  reads: VersionedMap<R>;
  retired: Map<string, RetiredEntry>;
  unlogged: Map<string, UnloggedEntry>;
};

export type UseCacheEvent<R extends CachedRead> =
  | { readonly type: 'lookup'; readonly shape: string; readonly purpose: string; readonly fresh: boolean; readonly routeMatches: (read: R) => boolean; readonly isRememberable: (read: R) => boolean }
  | { readonly type: 'begin_read' }
  | { readonly type: 'remember'; readonly shape: string; readonly purpose: string; readonly read: R; readonly rememberable: boolean }
  | { readonly type: 'refuse'; readonly shape: string }
  | { readonly type: 'mark_down'; readonly shape: string; readonly purpose: string; readonly routeMatches: (read: R) => boolean }
  | { readonly type: 'mark_up' }
  | { readonly type: 'record_unlogged'; readonly credentialKey: string }
  | { readonly type: 'clear_unlogged'; readonly credentialKey: string; readonly expected: UnloggedEntry }
  | { readonly type: 'invalidate_all' }
  | { readonly type: 'invalidate_key'; readonly shape: string };

export type UseCacheOutcome<R extends CachedRead> =
  | { readonly kind: 'none' }
  | { readonly kind: 'hit'; readonly read: R }
  | { readonly kind: 'outage_spare'; readonly read: R }
  | { readonly kind: 'miss' }
  | { readonly kind: 'read_token'; readonly generation: number; readonly order: number };

const within = (at: number, now: number, ms: number) => now >= at && now < at + ms;
export const keptMsOf = <R extends CachedRead>(cache: Pick<UseCache<R>, 'seconds' | 'outageSeconds'>, used: boolean) =>
  Math.max(cache.seconds, used ? cache.outageSeconds : 0) * 1000;
export const classifyUseCacheEntry = <R extends CachedRead>(cache: Pick<UseCache<R>, 'seconds' | 'outageSeconds'>, read: R, now: number): UseCachePhase =>
  within(read.at, now, cache.seconds * 1000) ? 'fresh' : read.used === true && within(read.at, now, cache.outageSeconds * 1000) ? 'outage_spare' : 'expired';
export const createUseCache = <R extends CachedRead>(seconds: number, outageSeconds = 0, maxEntries = MOST, reads?: VersionedMap<R>): UseCache<R> => ({
  seconds, outageSeconds, maxEntries, readOrder: 0, downAt: -Infinity,
  reads: reads ?? Object.assign(new Map<string, R>(), { generation: 0 }), retired: new Map(), unlogged: new Map(),
});

const spareOf = <R extends CachedRead>(cache: UseCache<R>, shape: string, purpose: string, routeMatches: (read: R) => boolean, now: number): R | undefined => {
  if (purpose !== 'use') return undefined;
  const kept = cache.reads.get(shape);
  return kept?.used === true && routeMatches(kept) && within(kept.at, now, cache.outageSeconds * 1000) ? kept : undefined;
};
const keepBounded = <V extends { readonly at: number }>(map: Map<string, V>, key: string, value: V, since: number, max: number): void => {
  map.delete(key);
  map.set(key, value);
  for (const [old, { at }] of map) if (at < since || map.size > max) map.delete(old);
};
const evictKey = <R extends CachedRead>(reads: VersionedMap<R>, shape: string): void => {
  reads.generation += 1;
  Map.prototype.delete.call(reads, shape);
};

export function stepUseCache<R extends CachedRead>(cache: UseCache<R>, event: UseCacheEvent<R>, now: number): UseCacheOutcome<R> {
  switch (event.type) {
    case 'begin_read':
      return { kind: 'read_token', generation: cache.reads.generation, order: ++cache.readOrder };
    case 'lookup': {
      const spare = spareOf(cache, event.shape, event.purpose, event.routeMatches, now);
      if (spare !== undefined && within(cache.downAt, now, DOWN_MS)) return { kind: 'outage_spare', read: spare };
      if (event.fresh) return { kind: 'miss' };
      const kept = cache.reads.get(event.shape);
      if (kept === undefined) return { kind: 'miss' };
      if (!within(kept.at, now, keptMsOf(cache, kept.used === true))) return (evictKey(cache.reads, event.shape), { kind: 'miss' });
      return within(kept.at, now, cache.seconds * 1000) && event.routeMatches(kept) && event.isRememberable(kept) ? { kind: 'hit', read: kept } : { kind: 'miss' };
    }
    case 'remember': {
      const previous = cache.reads.get(event.shape);
      const retired = cache.retired.get(event.shape);
      if ((previous !== undefined && previous.order > event.read.order) || (retired !== undefined && retired.order > event.read.order)) return { kind: 'none' };
      if (event.read.generation !== cache.reads.generation) {
        if (previous !== undefined && previous.order < event.read.order) evictKey(cache.reads, event.shape);
        return { kind: 'none' };
      }
      const store = keptMsOf(cache, event.read.used === true) > 0 && event.rememberable;
      if (!store && cache.outageSeconds > 0 && (previous !== undefined || event.purpose === 'use')) {
        keepBounded(cache.retired, event.shape, { at: now, order: event.read.order }, now - cache.outageSeconds * 1000, cache.maxEntries);
      }
      Map.prototype.delete.call(cache.reads, event.shape);
      if (store) Map.prototype.set.call(cache.reads, event.shape, event.read);
      for (const [old, row] of cache.reads) if (cache.reads.size > cache.maxEntries || row.at + keptMsOf(cache, row.used === true) <= now) evictKey(cache.reads, old);
      return { kind: 'none' };
    }
    case 'refuse':
      evictKey(cache.reads, event.shape);
      if (cache.outageSeconds > 0) keepBounded(cache.retired, event.shape, { at: now, order: cache.readOrder }, now - cache.outageSeconds * 1000, cache.maxEntries);
      return { kind: 'none' };
    case 'mark_down': {
      cache.downAt = now;
      const spare = spareOf(cache, event.shape, event.purpose, event.routeMatches, now);
      return spare === undefined ? { kind: 'miss' } : { kind: 'outage_spare', read: spare };
    }
    case 'mark_up':
      return ((cache.downAt = -Infinity), { kind: 'none' });
    case 'record_unlogged': {
      const missed = cache.unlogged.get(event.credentialKey);
      keepBounded(cache.unlogged, event.credentialKey, { at: missed?.at ?? now, uses: (missed?.uses ?? 0) + 1 }, -Infinity, cache.maxEntries);
      return { kind: 'none' };
    }
    case 'clear_unlogged': {
      const current = cache.unlogged.get(event.credentialKey);
      if (current !== undefined && current.at === event.expected.at && current.uses === event.expected.uses) cache.unlogged.delete(event.credentialKey);
      return { kind: 'none' };
    }
    case 'invalidate_all':
      cache.reads.generation += 1;
      Map.prototype.clear.call(cache.reads);
      return { kind: 'none' };
    case 'invalidate_key':
      return (evictKey(cache.reads, event.shape), { kind: 'none' });
  }
}
