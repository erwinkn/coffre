import { CoffreError } from '@coffre/client';
import { constraintsAllow } from '@coffre/core/identity';
import { canonicalHost, isPublicAddress, isPublicHost } from '@coffre/core/workloads';

import type { Connect, PluginContext, SocketSession, Used } from '../plugins.ts';
import { database, tunnel as tunnelPostgres, type Database } from '../plugins/postgres-tunnel.ts';
import { workersSocket } from '../workers-socket.ts';
import { getKind, readOf, type Network, type Proxy, type Tunnel } from './catalog.ts';
import {
  bearer, failure, nonced, RECHECK_DEADLINE_MS, relayed, sessionToken, WHOLE_HANDLE, WORKLOAD_RECHECK_MS, workloadOf,
  type User,
} from './http.ts';

export type TunnelWatchConfig = {
  readonly every: number;
  readonly bound: number;
  readonly until: number | null;
  readonly route?: string | undefined;
};

export type TunnelWatchState = {
  readonly status: 'open' | 'closed';
  readonly checking: boolean;
  readonly checkStartedAt: number | null;
  readonly changedDuringCheck: boolean;
  readonly deadlineAt: number;
  readonly route: string | undefined;
  readonly members: number;
};

export type TunnelWatchEvent =
  | { readonly kind: 'join'; readonly route?: string | undefined }
  | { readonly kind: 'leave' }
  | { readonly kind: 'tick' }
  | { readonly kind: 'revision_changed' }
  | { readonly kind: 'check_result'; readonly stands: boolean }
  | { readonly kind: 'watchdog' }
  | { readonly kind: 'expired' };

export type TunnelWatchEffect =
  | { readonly kind: 'start_check' }
  | { readonly kind: 'arm_watchdog'; readonly delayMs: number }
  | { readonly kind: 'arm_expiry'; readonly delayMs: number }
  | { readonly kind: 'start_interval'; readonly everyMs: number }
  | { readonly kind: 'close_all' }
  | { readonly kind: 'close_joiner' }
  | { readonly kind: 'clear_timers' };

export type TunnelWatchTransition = {
  readonly state: TunnelWatchState;
  readonly effects: readonly TunnelWatchEffect[];
};

export function createTunnelWatch(config: TunnelWatchConfig, now: number): TunnelWatchTransition {
  const deadlineAt = now + config.bound;
  const state: TunnelWatchState = {
    status: 'open',
    checking: false,
    checkStartedAt: null,
    changedDuringCheck: false,
    deadlineAt,
    route: config.route,
    members: 1,
  };
  const effects: TunnelWatchEffect[] = [
    { kind: 'start_interval', everyMs: config.every },
    { kind: 'arm_watchdog', delayMs: Math.max(0, deadlineAt - now) },
  ];
  if (config.until !== null) {
    effects.push({ kind: 'arm_expiry', delayMs: Math.max(0, config.until - now) });
  }
  return { state, effects };
}

function startCheck(state: TunnelWatchState, now: number): TunnelWatchTransition {
  if (state.status !== 'open' || state.checking) return { state, effects: [] };
  return {
    state: { ...state, checking: true, checkStartedAt: now },
    effects: [{ kind: 'start_check' }],
  };
}

function closeGroup(state: TunnelWatchState): TunnelWatchTransition {
  if (state.status === 'closed') return { state, effects: [] };
  return {
    state: { ...state, status: 'closed', checking: false, checkStartedAt: null, changedDuringCheck: false },
    effects: [{ kind: 'close_all' }],
  };
}

export function stepTunnelWatch(
  state: TunnelWatchState,
  config: TunnelWatchConfig,
  event: TunnelWatchEvent,
  now: number,
): TunnelWatchTransition {
  switch (event.kind) {
    case 'join': {
      if (state.status !== 'open') return { state, effects: [{ kind: 'close_joiner' }] };
      if (event.route !== state.route) {
        const triggered = stepTunnelWatch(state, config, { kind: 'revision_changed' }, now);
        return { state: triggered.state, effects: [...triggered.effects, { kind: 'close_joiner' }] };
      }
      return { state: { ...state, members: state.members + 1 }, effects: [] };
    }
    case 'leave': {
      const members = Math.max(0, state.members - 1);
      if (members > 0) return { state: { ...state, members }, effects: [] };
      return {
        state: { ...state, status: 'closed', checking: false, checkStartedAt: null, changedDuringCheck: false, members: 0 },
        effects: [{ kind: 'clear_timers' }],
      };
    }
    case 'tick':
      return startCheck(state, now);
    case 'revision_changed': {
      if (state.status !== 'open') return { state, effects: [] };
      if (state.checking) return { state: { ...state, changedDuringCheck: true }, effects: [] };
      return startCheck(state, now);
    }
    case 'check_result': {
      if (state.status !== 'open' || !state.checking) return { state, effects: [] };
      if (!event.stands) return closeGroup(state);
      const started = state.checkStartedAt ?? now;
      const deadlineAt = started + config.bound;
      const next: TunnelWatchState = {
        ...state,
        checking: false,
        checkStartedAt: null,
        changedDuringCheck: false,
        deadlineAt,
      };
      const effects: TunnelWatchEffect[] = [{ kind: 'arm_watchdog', delayMs: Math.max(0, deadlineAt - now) }];
      if (state.changedDuringCheck) {
        return {
          state: { ...next, checking: true, checkStartedAt: now },
          effects: [...effects, { kind: 'start_check' }],
        };
      }
      return { state: next, effects };
    }
    case 'watchdog':
    case 'expired':
      return closeGroup(state);
  }
}

export type WatchGroup = {
  readonly stands: () => boolean;
  readonly join: (route: string | undefined, end: () => void) => () => void;
};

type Check = { every: number; run: () => Promise<boolean> };

export function watch(
  proxy: Proxy,
  key: string,
  tunnel: { route?: string; check: Check; bound: number; until: number | null },
  end: () => void,
): () => void {
  const existing = proxy.groups.get(key);
  if (existing !== undefined) return existing.join(tunnel.route, end);

  const config: TunnelWatchConfig = {
    every: tunnel.check.every,
    bound: tunnel.bound,
    until: tunnel.until,
    ...(tunnel.route === undefined ? {} : { route: tunnel.route }),
  };
  const ends = new Set<() => void>([end]);
  let timer: ReturnType<typeof setInterval> | undefined;
  let watchdog: ReturnType<typeof setTimeout> | undefined;
  let expiry: ReturnType<typeof setTimeout> | undefined;
  let state: TunnelWatchState;

  const clearAll = () => {
    clearInterval(timer);
    clearTimeout(watchdog);
    clearTimeout(expiry);
    timer = undefined;
    watchdog = undefined;
    expiry = undefined;
    if (proxy.groups.get(key) === group) proxy.groups.delete(key);
  };

  const apply = (effects: readonly TunnelWatchEffect[]) => {
    for (const effect of effects) {
      switch (effect.kind) {
        case 'start_interval':
          timer = setInterval(() => dispatch({ kind: 'tick' }), effect.everyMs);
          break;
        case 'arm_watchdog':
          clearTimeout(watchdog);
          watchdog = setTimeout(() => dispatch({ kind: 'watchdog' }), effect.delayMs);
          break;
        case 'arm_expiry':
          clearTimeout(expiry);
          expiry = setTimeout(() => dispatch({ kind: 'expired' }), effect.delayMs);
          break;
        case 'start_check':
          void tunnel.check.run().catch(() => false).then((stands) => dispatch({ kind: 'check_result', stands }));
          break;
        case 'close_all':
          for (const ending of Array.from(ends)) ending();
          break;
        case 'close_joiner':
          break;
        case 'clear_timers':
          clearAll();
          break;
      }
    }
  };

  const dispatch = (event: TunnelWatchEvent): readonly TunnelWatchEffect[] => {
    const next = stepTunnelWatch(state, config, event, Date.now());
    state = next.state;
    apply(next.effects);
    return next.effects;
  };

  const unwatchFor = (memberEnd: () => void) => () => {
    if (!ends.delete(memberEnd)) return;
    dispatch({ kind: 'leave' });
  };

  const group: WatchGroup = {
    stands: () => state.status === 'open',
    join: (route, memberEnd) => {
      const effects = dispatch({ kind: 'join', route });
      if (effects.some((effect) => effect.kind === 'close_joiner')) {
        queueMicrotask(memberEnd);
        return () => {};
      }
      ends.add(memberEnd);
      return unwatchFor(memberEnd);
    },
  };

  const init = createTunnelWatch(config, Date.now());
  state = init.state;
  proxy.groups.set(key, group);
  apply(init.effects);
  return unwatchFor(end);
}

const groupKey = (credential: string, path: string, name: string) => `${credential}\0${path}\0${name}`;

function through(network: Network): Connect {
  return async (host, port, signal) => {
    if (signal?.aborted) throw new Error('the session ended');
    return workersSocket(network.connect(`${host.includes(':') ? `[${host}]` : host}:${port}`), signal);
  };
}

function dialled(proxy: Proxy, path: string, name: string, tunnel: Tunnel, url: string): Database | Response {
  let db: Database;
  try {
    db = database(url);
  } catch {
    return failure(409, `${path}'s ${tunnel.key} is no postgres:// URL`);
  }
  if (tunnel.hosts !== undefined && !tunnel.hosts.includes(canonicalHost(db.host))) return failure(403, `${path}'s ${tunnel.key} names a host the tunnel ${name} does not reach`);
  if (tunnel.connect !== undefined) {
    if (db.tls !== 'disable') return failure(409, `${path}'s ${tunnel.key} asks for TLS, which the tunnel ${name}'s network binding does not carry: sslmode=disable, for a database inside that network`);
  } else if (!proxy.insecure && (!isPublicHost(db.host) || db.tls === 'disable')) {
    return failure(403, `${path}'s ${tunnel.key} names a private address or turns TLS off, which only insecureUpstreams, for a local database, or the tunnel's network binding (connect), allows`);
  } else if (!proxy.insecure && tunnel.hosts === undefined && !isPublicAddress(canonicalHost(db.host))) {
    return failure(403, `${path}'s ${tunnel.key} names its host by name, which the tunnel ${name} dials only when its hosts list it: a name may resolve to a private address`);
  }
  return db;
}

function openTunnelSession(
  coffre: PluginContext, proxy: Proxy, tunnel: Tunnel,
  cfg: { path: string; read: string; name: string; who: User; handle: string | null; group: string; url: string; every: number; bound: number; until: number | null },
): Response | SocketSession {
  const db = dialled(proxy, cfg.path, cfg.name, tunnel, cfg.url);
  if (db instanceof Response) return db;
  const stands = () => coffre.stands(cfg.who, { path: cfg.read, keys: [tunnel.key], upstream: cfg.name });
  const network = tunnel.connect;
  const given = {
    handle: cfg.handle,
    group: cfg.group,
    database: db,
    stands: async () => (proxy.groups.get(cfg.group)?.stands() ?? true) && (await stands().catch(() => false)),
    watch: (end: () => void) => {
      const route = proxy.stored?.get(cfg.name)?.digest;
      return watch(proxy, cfg.group, { ...(route === undefined ? {} : { route }), check: { every: cfg.every, run: stands }, bound: cfg.bound, until: cfg.until }, end);
    },
  };
  return (client, connect) => tunnelPostgres(client, { ...given, connect: network === undefined ? connect : through(network) });
}

export async function openTunnel(request: Request, coffre: PluginContext, proxy: Proxy): Promise<Response | SocketSession> {
  const [, prefix, ...raw] = new URL(request.url).pathname.split('/');
  if (prefix !== 'use' || raw.length !== 3) return failure(404, 'a tunnel is /use/<project>/<environment>/<name>');
  let place: string[];
  try {
    place = raw.map(decodeURIComponent);
  } catch {
    return failure(400, 'the path is not valid percent-encoding');
  }
  const [project, environment, name] = place;
  if (project === undefined || environment === undefined || name === undefined) return failure(404, 'a tunnel is /use/<project>/<environment>/<name>');
  const tunnel = getKind(proxy, name, 'tunnel');
  if (tunnel === undefined) return failure(404, `this instance has no tunnel ${JSON.stringify(name)}: its deployment's credentialProxy names them`);
  const path = `${project}/${environment}`;
  const caller = await workloadOf(request, coffre, { place: path });
  if (caller instanceof Response) return caller;
  if (caller !== null) {
    const token = sessionToken(request);
    if (token === null || caller.path === null) return nonced(failure(403, "a tunnel is a session's, which names its environment"), caller);
    let opened: Used;
    try {
      opened = await coffre.use(caller, { path: caller.path, keys: [tunnel.key], purpose: 'use', upstream: { credential: name } });
    } catch (error) {
      if (!(error instanceof CoffreError)) throw error;
      return nonced(relayed(error), caller);
    }
    if (!constraintsAllow(opened.workload?.constraints ?? null, { place: caller.path, credential: name })) return nonced(failure(403, `this narrowed session may not open ${name}`, 'narrowed'), caller);
    const url = opened.values[tunnel.key];
    if (url === undefined) return nonced(failure(409, `${caller.path}'s ${tunnel.key} is no postgres:// URL`), caller);
    const bound = Math.min(proxy.recheckMs, WORKLOAD_RECHECK_MS);
    const result = openTunnelSession(coffre, proxy, tunnel, {
      path: caller.path, read: caller.path, name, who: caller, handle: null,
      group: groupKey(`dpop\n${token}`, caller.path, name), url, every: (bound * 2) / 3, bound, until: null,
    });
    return result instanceof Response ? nonced(result, caller) : result;
  }
  const handle = bearer(request);
  if (handle === null || !WHOLE_HANDLE.test(handle)) return failure(401, 'send the handle `coffre run` made as a bearer token');
  const { expiresAt } = await coffre.handle(handle);
  const read = readOf(proxy, path);
  const opened = await coffre.use(handle, { path: read, keys: [tunnel.key], purpose: 'use', upstream: { credential: name } });
  const url = opened.values[tunnel.key];
  if (url === undefined) return failure(409, `${path}'s ${tunnel.key} is no postgres:// URL`);
  return openTunnelSession(coffre, proxy, tunnel, {
    path, read, name, who: handle, handle, group: groupKey(handle, path, name), url,
    every: proxy.recheckMs, bound: proxy.recheckMs + Math.min(proxy.recheckMs, RECHECK_DEADLINE_MS), until: Date.parse(expiresAt),
  });
}
