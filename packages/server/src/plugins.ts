import { isDeepStrictEqual } from 'node:util';
import { CoffreError, isJsonObject, type CoffreClient, type JsonObject, type JsonValue } from '@coffre/client';
import { hashToken, type BindingPolicy, type Constraints, type GateCount } from '@coffre/core/identity';
import type { Bound, Peeked, Presented, Upstream, VersionSelector, Used as VaultUsed } from '@coffre/core/vault';
import { isUnreachable } from '@coffre/db/dialect';

import { storedProxyRoutes, proxyReader, type ProxyRow } from './db/queries/proxy.ts';
import { ApiError, refusal, toErrorBody } from './api/errors.ts';
import { stopOf } from './api/routes/secrets.ts';
import { routedBinding, routedCredential, routedSession, type RoutedCredential, type RoutedSession } from './db/queries/sessions.ts';
import { exchangeToken } from './exchange.ts';
import { tokenClient } from './fetch-api.ts';
import type { ByteCall, Computed } from './proxy.ts';
import type { CoffreRuntime } from './runtime.ts';
import { boundGated, dpopToken, gated, SessionRefused, sessionProof, sessionStopped, unknown } from './sessions.ts';
import { logout } from './signin.ts';

export type CoffrePlugin = {
  name: string;
  reservedProjectSlugs?: ReadonlySet<string>;
  routes?: {
    prefix: string | readonly string[];
    fetch: (request: Request, coffre: PluginContext) => Promise<Response>;
    socket?: (request: Request, coffre: PluginContext) => Promise<Response | SocketSession>;
  };
};

export type SocketSession = (client: Pipe, connect: Connect) => Promise<void>;

export type Pipe = { readable: ReadableStream<Uint8Array>; writable: WritableStream<Uint8Array>; close(): void; closed: Promise<void> };

export type Socket = Pipe & { startTls(servername: string): Promise<Pipe> };

export type Connect = (host: string, port: number, signal?: AbortSignal) => Promise<Socket>;

export type PluginContext = {
  [proxyReader]?: { scope: readonly CoffrePlugin[]; read(): Promise<ProxyRow[]>; track(work: Promise<unknown>): void };
  publicUrl: string;
  bound: boolean;
  api(token: string): CoffreClient;
  exchange(asked: (body: unknown) => { service: unknown; token: unknown }): Promise<{ token: string; expiresAt: string }>;
  signOut(token: string): Promise<void>;
  use(caller: string | WorkloadUse, asked: UseAsked): Promise<Used>;
  held(caller: string, path: string): Promise<Pick<Peeked, 'personal' | 'items' | 'routes'>>;
  expose(caller: string | WorkloadUse, asked: { path: string; keys: readonly string[] | null }): Promise<Exposed>;
  stands(caller: string | WorkloadUse, asked: { path: string; keys: readonly string[]; upstream: string; route?: string }): Promise<boolean>;
  handle(handle: string): Promise<{ expiresAt: string; paths: readonly (string | null)[] }>;
  workload(request: Request, at: WorkloadAt): Promise<WorkloadUse | null>;
};

export type WorkloadAt = {
  place: string | null;
  body?: string;
  counts?: readonly GateCount[] | ((service: string) => readonly GateCount[]);
};

export type WorkloadUse = { readonly principal: string; readonly hdr: readonly string[] | null; readonly nonce: string | null; readonly path: string | null };

export class WorkloadRefused extends CoffreError {
  readonly response: Response;
  constructor(status: number, code: string, message: string, reason: string | undefined, response: Response) {
    super(status, code, message, reason);
    this.name = 'WorkloadRefused';
    this.response = response;
  }
}

export type UseAsked = { path: string; keys: readonly string[]; purpose: 'use' | 'expose'; route?: string; upstream: Upstream; version?: VersionSelector; includeVersions?: number[] };

export type UsedVersion = { value: string; version: number; currentVersion: number; plain: boolean; secret?: string };

export type Used = {
  values: Record<string, string>;
  plain: string[];
  versions?: Record<string, { version: number; currentVersion: number; secret?: string }>;
  live?: Record<string, UsedVersion[]>;
  expiresAt: string;
  environment: { path: string; personal: boolean };
  workload: { policy: BindingPolicy; constraints: Constraints | null } | null;
};

export type Exposed = { routes?: string; values: Record<string, string>; plain: string[]; refused: Record<string, string>; environment: { path: string; personal: boolean } };

const NAME = /^[a-z][a-z0-9-]{0,31}$/;
const PREFIX = /^(\/[a-z0-9][a-z0-9._-]*)+$/;
const COFFRE_PATHS = ['/api', '/auth', '/mcp', '/.well-known', '/livez', '/readyz'];

const under = (pathname: string, prefix: string) => pathname === prefix || pathname.startsWith(`${prefix}/`);

export function checkPlugins(plugins: readonly CoffrePlugin[]): readonly CoffrePlugin[] {
  if (!Array.isArray(plugins)) throw new Error('plugins is a list, `plugins: [credentialProxy({ … })]`');
  const list: readonly CoffrePlugin[] = plugins;
  const names = new Set<string>();
  const prefixes: string[] = [...COFFRE_PATHS];
  for (const plugin of list) {
    if (typeof plugin.name !== 'string' || !NAME.test(plugin.name)) throw new Error(`a plugin's name is lowercase letters, digits and dashes; got ${JSON.stringify(plugin.name)}`);
    if (names.has(plugin.name)) throw new Error(`two plugins are named ${plugin.name}`);
    names.add(plugin.name);
    if (plugin.routes === undefined) continue;
    const registered = routePrefixes(plugin.routes.prefix);
    if (registered.length === 0) throw new Error(`plugin ${plugin.name}: routes need at least one prefix`);
    for (const prefix of registered) {
      if (!PREFIX.test(prefix)) throw new Error(`plugin ${plugin.name}: its prefix is a path such as /v1, without a trailing slash; got ${JSON.stringify(prefix)}`);
      const taken = prefixes.find((other) => under(prefix, other) || under(other, prefix));
      if (taken !== undefined) throw new Error(`plugin ${plugin.name}: ${prefix} overlaps ${taken}, which ${COFFRE_PATHS.includes(taken) ? 'coffre answers' : 'another plugin takes'}`);
      prefixes.push(prefix);
    }
  }
  return list;
}

const routePrefixes = (prefix: string | readonly string[]) => typeof prefix === 'string' ? [prefix] : prefix;
function routesAt(plugins: readonly CoffrePlugin[], pathname: string) {
  return plugins.find(({ routes }) => routes && routePrefixes(routes.prefix).some((prefix) => under(pathname, prefix)))?.routes;
}

export function pluginRoute(request: Request, runtime: CoffreRuntime, sourceIp: string | null, track: (work: Promise<unknown>) => void = () => {}): Promise<Response> | null {
  const { pathname } = new URL(request.url);
  const routes = routesAt(runtime.plugins, pathname);
  return routes === undefined ? null : routes.fetch(request, context(request, runtime, sourceIp, track).coffre);
}

export function pluginSocket(request: Request, runtime: CoffreRuntime, sourceIp: string | null, track: (work: Promise<unknown>) => void = () => {}): Promise<Response | SocketSession> | null {
  const routes = socketRoutes(request, runtime.plugins);
  return routes?.socket === undefined ? null : routes.socket(request, context(request, runtime, sourceIp, track).coffre);
}

export function takesSocket(request: Request, plugins: readonly CoffrePlugin[]): boolean {
  return socketRoutes(request, plugins) !== undefined;
}

function socketRoutes(request: Request, plugins: readonly CoffrePlugin[]): NonNullable<CoffrePlugin['routes']> | undefined {
  const { pathname } = new URL(request.url);
  const routes = routesAt(plugins, pathname);
  return routes?.socket === undefined ? undefined : routes;
}

function thrown(error: ApiError): CoffreError {
  return new CoffreError(toErrorBody(error).status, error.code, error.message, error.reason);
}

function isJsonValue(value: unknown): value is JsonValue {
  return value === null || typeof value === 'boolean' || typeof value === 'number' || typeof value === 'string' || typeof value === 'object';
}

function errorFields(body: JsonObject): { error?: string; message?: string; reason?: string } {
  return {
    ...(typeof body.error === 'string' ? { error: body.error } : {}),
    ...(typeof body.message === 'string' ? { message: body.message } : {}),
    ...(typeof body.reason === 'string' ? { reason: body.reason } : {}),
  };
}

async function readJsonObject(response: Response): Promise<JsonObject> {
  const raw: unknown = await response.json().catch(() => ({}));
  return isJsonValue(raw) && isJsonObject(raw) ? raw : {};
}

async function workloadRefused(response: Response): Promise<WorkloadRefused> {
  const body = errorFields(await readJsonObject(response.clone()));
  return new WorkloadRefused(response.status, body.error ?? 'error', body.message ?? response.statusText, body.reason, response);
}

async function answered(response: Response): Promise<JsonObject> {
  const json = await readJsonObject(response);
  if (!response.ok) {
    const body = errorFields(json);
    throw new CoffreError(response.status, body.error ?? 'error', body.message ?? response.statusText, body.reason);
  }
  return json;
}

type RouteEntry<T> = { row: T; until: number; warmUntil: number };
type RouteCache<T> = Map<string, RouteEntry<T> | null>;
const UNSEEN = Symbol('no successful read');
type RouteReads = { pending: number; overlapped: boolean; first: unknown; conflict: boolean };
export type Routes = {
  rows: RouteCache<RoutedCredential>;
  sessions?: RouteCache<RoutedSession>;
  bindings: RouteCache<string | null>;
  downUntil: number;
  reading: Map<string, RouteReads>;
  now?: () => number;
  warmMs?: number;
};

const ROUTES_KEPT = 1000;
const ROUTE_MS = 3_600_000;
const ROUTE_WARM_MS = 2000;
const DOWN_MS = 2000;

export async function routed(runtime: CoffreRuntime, tokenHash: Buffer): Promise<RoutedCredential | null> {
  const { routes } = runtime;
  return (await cachedRoute(routes, routes.rows, 'r', tokenHash.toString('hex'), async () => (await routedCredential(runtime.db, tokenHash)) ?? undefined, (row) => row.expiresAt.getTime())) ?? null;
}

async function routedWorkload(runtime: CoffreRuntime, tokenHash: Buffer): Promise<RoutedSession | null> {
  const { routes } = runtime;
  const sessions = (routes.sessions ??= new Map());
  return (await cachedRoute(routes, sessions, 's', tokenHash.toString('hex'), async () => (await routedSession(runtime.db, tokenHash)) ?? undefined, (row) => row.expiresAt.getTime())) ?? null;
}

function bindingPath(runtime: CoffreRuntime, principal: string) {
  const { routes } = runtime;
  return cachedRoute(routes, routes.bindings, 'b', principal, () => routedBinding(runtime.db, principal));
}

async function cachedRoute<T>(routes: Routes, cache: RouteCache<T>, kind: 'r' | 's' | 'b', key: string, read: () => Promise<T | undefined>, expires?: (row: T) => number): Promise<T | undefined> {
  const clock = routes.now ?? Date.now;
  const now = clock();
  const kept = (at: number) => {
    const held = cache.get(key);
    return held != null && held.until > at ? held.row : undefined;
  };
  const existing = cache.get(key);
  if (existing != null) {
    const limit = now < routes.downUntil ? existing.until : existing.warmUntil;
    if (limit > now) {
      cache.delete(key);
      cache.set(key, existing);
      return existing.row;
    }
  }
  const readingKey = `${kind}:${key}`;
  const batch = routes.reading.get(readingKey) ?? { pending: 0, overlapped: false, first: UNSEEN, conflict: false };
  routes.reading.set(readingKey, batch);
  if (++batch.pending > 1) batch.overlapped = true;
  try {
    const row = await read();
    if (batch.first === UNSEEN) batch.first = row;
    else if (!isDeepStrictEqual(batch.first, row)) batch.conflict = true;
    const cold = batch.conflict || (batch.overlapped && cache.get(key) === null);
    const doneAt = clock();
    const end = row === undefined ? -Infinity : (expires?.(row) ?? Infinity);
    const warmMs = routes.warmMs ?? ROUTE_WARM_MS;
    const held: RouteEntry<T> | undefined = row === undefined || end <= doneAt
      ? undefined
      : { row, until: Math.min(doneAt + ROUTE_MS, end), warmUntil: Math.min(doneAt + warmMs, end) };
    const entry = cold ? null : held;
    cache.delete(key);
    if (entry !== undefined) {
      if (cache.size >= ROUTES_KEPT) {
        const oldest = cache.keys().next().value;
        if (oldest !== undefined) cache.delete(oldest);
      }
      cache.set(key, entry);
    }
    return row;
  } catch (error) {
    if (!isUnreachable(error)) throw error;
    const failedAt = clock();
    routes.downUntil = failedAt + DOWN_MS;
    const held = kept(failedAt);
    if (held === undefined) throw error;
    return held;
  } finally {
    if (--batch.pending === 0) routes.reading.delete(readingKey);
  }
}

function placeOf(path: string): { project: string; environment: string; mine: boolean } | null {
  const match = /^([^/@]+)\/([^/@]+)(@me)?$/.exec(path);
  return match?.[1] === undefined || match[2] === undefined ? null : { project: match[1], environment: match[2], mine: match[3] !== undefined };
}

export function bindingRoute(request: Request, runtime: CoffreRuntime, principal: string, track: (work: Promise<unknown>) => void = () => {}): Promise<Response> | null {
  const { pathname } = new URL(request.url);
  const routes = routesAt(runtime.plugins, pathname);
  return routes === undefined ? null : routes.fetch(request, context(request, runtime, null, track, principal).coffre);
}

type Standing = { tokenHash: Buffer; proof: string } | { bound: string };

type Fetch = NonNullable<CoffrePlugin['routes']>['fetch'];
type BoundCompute = (context: PluginContext, caller: (at: WorkloadAt) => Promise<WorkloadUse>, call: ByteCall) => Promise<Computed | Response>;
export const boundComputations = new WeakMap<Fetch, BoundCompute>();

export function bindingCompute(call: ByteCall, runtime: CoffreRuntime, principal: string, track: (work: Promise<unknown>) => void) {
  const routes = routesAt(runtime.plugins, '/compute');
  const compute = routes && boundComputations.get(routes.fetch);
  if (!compute) return null;
  const { coffre, caller } = context(null, runtime, null, track, principal);
  return compute(coffre, caller, call);
}

function context(request: Request | null, runtime: CoffreRuntime, sourceIp: string | null, track: (work: Promise<unknown>) => void, bound: string | null = null) {
  const standings = new WeakMap<WorkloadUse, Standing>();
  let last: { handle: string; hash: Buffer } | undefined;
  function handleHash(handle: string) {
    if (last?.handle !== handle) last = { handle, hash: hashToken(handle) };
    return last.hash;
  }
  const unbound = <A extends unknown[], R>(run: (...args: A) => Promise<R>) => (bound === null ? run : async (..._: A): Promise<R> => {
    throw thrown(new ApiError('forbidden', 'a call over a service binding is the service its props name, and takes no handle or token', 'bound'));
  });
  async function caller(at: WorkloadAt): Promise<WorkloadUse> {
    if (bound === null || runtime.auth.mode !== 'signin' || runtime.auth.signin.workloads === null) throw await workloadRefused(unknown().response);
    try {
      await boundGated(runtime, bound, { ...(at.counts === undefined ? {} : { counts: typeof at.counts === 'function' ? at.counts(bound) : at.counts }), track });
    } catch (error) {
      if (error instanceof SessionRefused) throw await workloadRefused(error.response);
      throw error;
    }
    const path = at.place ?? (await bindingPath(runtime, bound));
    if (path === undefined) throw await workloadRefused(unknown().response);
    const caller: WorkloadUse = { principal: bound, hdr: null, nonce: null, path };
    standings.set(caller, { bound });
    return caller;
  }
  const coffre: PluginContext = {
    [proxyReader]: { scope: runtime.plugins, read: () => storedProxyRoutes(runtime.db), track },
    publicUrl: runtime.publicUrl,
    bound: bound !== null,
    api: (token) => {
      if (bound !== null) throw thrown(new ApiError('forbidden', 'a call over a service binding is the service its props name, and takes no handle or token', 'bound'));
      return tokenClient(token, runtime, sourceIp);
    },
    exchange: unbound(async (asked: Parameters<PluginContext['exchange']>[0]) => {
      if (request === null) throw thrown(new ApiError('bad_request', 'exchange requires an HTTP request'));
      const body = await answered(await exchangeToken(request, runtime, sourceIp, track, asked));
      if (typeof body.token !== 'string' || typeof body.expiresAt !== 'string') throw thrown(new ApiError('internal_error', 'token exchange returned no token'));
      return { token: body.token, expiresAt: body.expiresAt };
    }),
    signOut: unbound(async (token: string) => {
      const ending = new Request(`${runtime.publicUrl}/api/auth/logout`, { method: 'POST', headers: { authorization: `Bearer ${token}` } });
      await answered(await logout(ending, runtime, sourceIp, track, undefined));
      const key = hashToken(token).toString('hex');
      runtime.routes.rows.delete(key);
      runtime.routes.sessions?.delete(key);
    }),
    handle: unbound(async (handle: string) => {
      const row = await routed(runtime, handleHash(handle));
      if (row === null || row.kind !== 'handle') throw thrown(new ApiError('unauthenticated', 'that handle is unknown, expired or revoked'));
      return { expiresAt: row.expiresAt.toISOString(), paths: (row.places ?? []).map((place) => (place === null ? null : `${place.path}${place.personal ? '@me' : ''}`)) };
    }),
    workload: async (asked, at) => {
      if (bound !== null) return caller(at);
      const token = dpopToken(asked);
      if (token === null) return null;
      try {
        const parsed = sessionProof(asked, runtime, token);
        const tokenHash = hashToken(token);
        let session: Pick<RoutedSession, 'id' | 'principal' | 'jkt'>;
        let path: string | null;
        if (at.place !== null) {
          const row = await routedWorkload(runtime, tokenHash);
          if (row === null) throw unknown();
          session = row;
          path = at.place;
        } else {
          const row = await routed(runtime, tokenHash);
          if (row === null || row.kind !== 'workload' || row.jkt === null) throw unknown();
          session = { id: row.id, principal: row.principal, jkt: row.jkt };
          path = row.places?.length === 1 ? row.places[0]?.path ?? null : null;
        }
        const counts = typeof at.counts === 'function' ? at.counts(session.principal) : at.counts;
        const { proven, hdr } = await gated(asked, runtime, tokenHash, parsed, session, {
          ...(at.body === undefined ? {} : { content: { headers: asked.headers, body: at.body } }),
          ...(counts === undefined ? {} : { counts }),
          sourceIp,
          track,
        });
        const caller: WorkloadUse = { principal: session.principal, hdr, nonce: proven.nonce, path };
        standings.set(caller, { tokenHash, proof: proven.proof });
        return caller;
      } catch (error) {
        if (error instanceof SessionRefused) throw await workloadRefused(error.response);
        throw error;
      }
    },
    use: async (caller, asked) => {
      const [place, shown] = askedAs(caller, asked.path);
      const answer = await runtime.vault.use({ ...shown, ...place, keys: [...asked.keys], purpose: asked.purpose, ...(asked.route === undefined ? {} : { route: asked.route }), upstream: asked.upstream, ...(asked.version === undefined ? {} : { version: asked.version }), ...(asked.includeVersions === undefined ? {} : { includeVersions: asked.includeVersions }) });
      const word = wording(caller);
      if ('refused' in answer) {
        if (answer.refused === 'unauthenticated') evictRoute(caller);
        throw word(refusal(answer.refused, asked.path));
      }
      if (asked.route !== undefined && asked.route !== answer.route) throw word(refusal('route_changed'));
      return usedOf(answer, asked, place.mine, word);
    },
    held: async (caller, path) => {
      const [place, shown] = askedAs(caller, path);
      const answer = await runtime.vault.peek({ ...shown, ...place, keys: null, purpose: 'use', upstream: null, fresh: true });
      if ('refused' in answer) {
        if (answer.refused === 'unauthenticated') evictRoute(caller);
        throw wording(caller)(refusal(answer.refused, path));
      }
      return { personal: answer.personal, items: answer.items, ...(answer.routes === undefined ? {} : { routes: answer.routes }) };
    },
    expose: async (caller, asked) => {
      const [place, shown] = askedAs(caller, asked.path);
      const answer = await runtime.vault.use({ ...shown, ...place, keys: asked.keys === null ? null : [...asked.keys], purpose: 'expose', upstream: null, fresh: true });
      if ('refused' in answer) {
        if (answer.refused === 'unauthenticated') evictRoute(caller);
        throw wording(caller)(refusal(answer.refused, asked.path));
      }
      const valueEntries: [string, string][] = [];
      const plain: string[] = [];
      const refusedEntries: [string, string][] = [];
      for (const item of answer.values) {
        if ('refused' in item) refusedEntries.push([item.key, item.refused]);
        else {
          valueEntries.push([item.key, item.value]);
          if (item.nature === 'plain') plain.push(item.key);
        }
      }
      const exposed: Exposed = {
        ...(answer.routes === undefined ? {} : { routes: answer.routes }),
        values: Object.fromEntries(valueEntries),
        plain,
        refused: Object.fromEntries(refusedEntries),
        environment: { path: asked.path.replace(/@me$/, ''), personal: place.mine },
      };
      return exposed;
    },
    stands: async (caller, asked) => {
      const [place, shown] = askedAs(caller, asked.path);
      const answer = await runtime.vault.peek({ ...shown, ...place, keys: [...asked.keys], purpose: 'use', upstream: { credential: asked.upstream }, ...(asked.route === undefined ? {} : { route: asked.route }), fresh: true });
      if ('refused' in answer && answer.refused === 'unauthenticated') evictRoute(caller);
      if ('refused' in answer && answer.refused === 'route_changed') throw thrown(refusal(answer.refused));
      return !('refused' in answer) && asked.keys.every((key) => answer.items.some((item) => item.key === key && !('refused' in item)));
    },
  };

  return { coffre, caller };

  function evictRoute(caller: string | WorkloadUse) {
    const { routes } = runtime;
    if (typeof caller === 'string') {
      routes.rows.delete(handleHash(caller).toString('hex'));
      return;
    }
    const standing = standings.get(caller);
    if (standing === undefined) return;
    if ('bound' in standing) {
      routes.bindings.delete(standing.bound);
      return;
    }
    const key = standing.tokenHash.toString('hex');
    routes.rows.delete(key);
    routes.sessions?.delete(key);
  }

  function askedAs(caller: string | WorkloadUse, path: string): [NonNullable<ReturnType<typeof placeOf>>, Presented | Bound] {
    const place = placeOf(path);
    if (place === null) throw thrown(new ApiError('bad_request', 'an environment is named by its path, project/environment'));
    if (typeof caller === 'string' && bound !== null) throw thrown(new ApiError('forbidden', 'a call over a service binding is the service its props name, and takes no handle or token', 'bound'));
    if (typeof caller === 'string') return [place, { token: handleHash(caller).toString('hex'), proof: null, request: crypto.randomUUID(), ip: sourceIp }];
    const standing = standings.get(caller);
    if (standing === undefined) throw thrown(new ApiError('unauthenticated', 'that workload is no caller coffre authenticated'));
    if ('bound' in standing) return [place, { bound: standing.bound, request: crypto.randomUUID(), ip: null }];
    return [place, { token: standing.tokenHash.toString('hex'), proof: standing.proof, request: crypto.randomUUID(), ip: sourceIp }];
  }

  function wording(caller: string | WorkloadUse): (error: ApiError) => CoffreError {
    return (error) => {
      const stopped = typeof caller === 'string' ? error : sessionStopped(error, sourceIp);
      return stopped instanceof ApiError ? thrown(stopped) : thrown(error);
    };
  }
}

function usedOf(answer: VaultUsed, asked: UseAsked, mine: boolean, word: (error: ApiError) => CoffreError): Used {
  const stop = stopOf(answer.values);
  if (stop !== undefined) throw word(refusal(stop.refused, `${asked.path}/${stop.key}`));
  const values = new Map<string, string>();
  const versions: NonNullable<Used['versions']> = {};
  const live = new Map<string, UsedVersion[]>();
  if (typeof asked.version === 'object') {
    const firstKey = asked.keys[0];
    if (firstKey !== undefined) live.set(firstKey, []);
  }
  const plain: string[] = [];
  const missing: string[] = [];
  for (const item of answer.values) {
    if ('refused' in item) {
      if (item.refused === 'unknown_key' || item.refused === 'no_value') missing.push(item.key);
      else throw word(refusal(item.refused, `${asked.path}/${item.key}`));
      continue;
    }
    const currentVersion = item.currentVersion ?? item.version;
    const isPlain = item.nature === 'plain';
    if (!values.has(item.key)) {
      values.set(item.key, item.value);
      versions[item.key] = { version: item.version, currentVersion, secret: item.secret };
      if (isPlain) plain.push(item.key);
    }
    const entries = live.get(item.key);
    const entry: UsedVersion = { value: item.value, version: item.version, currentVersion, plain: isPlain, secret: item.secret };
    if (entries === undefined) live.set(item.key, [entry]);
    else entries.push(entry);
  }
  if (missing.length > 0) throw thrown(new ApiError('conflict', `${asked.path} holds no ${missing.join(', ')}, which ${asked.upstream.credential} needs`));
  return {
    values: Object.fromEntries(values),
    plain,
    versions,
    live: Object.fromEntries(live),
    expiresAt: answer.expiresAt,
    environment: { path: asked.path.replace(/@me$/, ''), personal: mine },
    workload: answer.workload === null ? null : { policy: answer.workload.policy, constraints: answer.workload.constraints },
  };
}
