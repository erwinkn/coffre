// Plugins: what a deployment adds to coffre in its
// configuration, `plugins: [credentialProxy({ … })]`. A plugin holds no
// authority of its own. It answers paths of its own, and reaches values only
// as whoever a request's credential is, through the vault's `use`: the app
// reads the credential's row to find the place it uses and, for a workload's
// session, its gate, and the vault decides on its own rows.
import { isDeepStrictEqual } from 'node:util';
import { CoffreError, type CoffreClient } from '@coffre/client';
import { hashToken, type BindingPolicy, type Constraints, type GateCount } from '@coffre/core/identity';
import type { Bound, Peeked, Presented, Upstream, Used as VaultUsed } from '@coffre/core/vault';
import { isUnreachable } from '@coffre/db/dialect';

import { storedProxyRoutes, proxyReader, type ProxyRow } from './db/queries/proxy.ts';
import { ApiError, refusal, toErrorBody } from './api/errors.ts';
import { stopOf } from './api/routes/secrets.ts';
import { routedBinding, routedCredential, type RoutedCredential } from './db/queries/sessions.ts';
import { exchangeToken } from './exchange.ts';
import { tokenClient } from './fetch-api.ts';
import type { CoffreRuntime } from './runtime.ts';
import { boundGated, dpopToken, gated, SessionRefused, sessionProof, sessionStopped, unknown } from './sessions.ts';
import { logout } from './signin.ts';

/** One plugin, as its constructor returns it: `credentialProxy({ … })`. */
export type CoffrePlugin = {
  /** What names it in errors: lowercase, `credential-proxy`. Unique among a deployment's plugins. */
  name: string;
  /** Slugs this plugin uses in the same position as a project in its URLs. */
  reservedProjectSlugs?: ReadonlySet<string>;
  /**
   * One or more prefixes. Each takes its own path and everything under it,
   * for every method. Mount a file route for each with `plugin` from
   * `@coffre/server/routes`, e.g. `routes/use.$.ts` and `routes/compute.$.ts`.
   */
  routes?: {
    prefix: string | readonly string[];
    fetch: (request: Request, coffre: PluginContext) => Promise<Response>;
    /**
     * A WebSocket asked for under `prefix`: a refusal, or what carries the
     * connection's bytes once it is open (`SocketSession`). On Workers the
     * Worker sends it to a Durable Object (`cloudflare-sockets.ts`), which
     * paces its bytes by credit: a socket's client is coffre's own, `coffre
     * run`'s listener. A browser's WebSocket can neither ask for that nor
     * count, and is refused before this is asked.
     */
    socket?: (request: Request, coffre: PluginContext) => Promise<Response | SocketSession>;
  };
};

/** What runs a plugin's WebSocket once it is open: its bytes, and TCP out. Ends when the connection does. */
export type SocketSession = (client: Pipe, connect: Connect) => Promise<void>;

/** A connection's bytes both ways, a WebSocket's or a TCP socket's, and when it ends, whichever side ends it. */
export type Pipe = { readable: ReadableStream<Uint8Array>; writable: WritableStream<Uint8Array>; close(): void; closed: Promise<void> };

/** An outbound TCP connection, which can turn to TLS once the protocol on it says it will. */
export type Socket = Pipe & { startTls(servername: string): Promise<Pipe> };

/** TCP out, as the platform opens it; `signal` gives up a dial still under way. */
export type Connect = (host: string, port: number, signal?: AbortSignal) => Promise<Socket>;

/** What a plugin's route answers with: where coffre is, the values a request's credential may use, and the API as a token's holder. */
export type PluginContext = {
  [proxyReader]?: { scope: readonly CoffrePlugin[]; read(): Promise<ProxyRow[]>; track(work: Promise<unknown>): void };
  publicUrl: string;
  /**
   * The request came over a Cloudflare service binding, from another
   * Worker, as the service its `props` name (`bindingRoute`): `workload`
   * answers for that service whatever the request carries, and nothing
   * here takes a handle or a token. False for any other request.
   */
  bound: boolean;
  /**
   * The API as whoever `token` names, which the plugin read from its
   * request: a service, personal or CLI token, sent as a bearer token,
   * never a cookie, which coffre alone reads. In process (`tokenClient`):
   * the vault is asked about the token once, by the first call that needs
   * to know, for all of them; each call costs what the same call over HTTP
   * does. Behind Access, refused as any bearer token is. A refusal, the
   * token's included, throws a `CoffreError`.
   */
  api(token: string): CoffreClient;
  /**
   * The request as a workload's sign-in, `POST /api/auth/oidc` on the
   * plugin's own request, in process (`exchangeToken`): its limits first,
   * then the body, read only to its limit, which `asked` says in the API's
   * words, `{ service, token }`; then the token checked and spent, and a
   * credential of the service for five minutes. A refusal throws a
   * `CoffreError`; a body that does not say what the API's would, 400.
   */
  exchange(asked: (body: unknown) => { service: unknown; token: unknown }): Promise<{ token: string; expiresAt: string }>;
  /** End the credential `token` is, as `POST /api/auth/logout` with it as a bearer token does (`logout`). A refusal throws a `CoffreError`. */
  signOut(token: string): Promise<void>;
  /**
   * Values of the environment `path` names, `market/dev` or `market/dev@me`,
   * for whoever `caller` is: a handle (`coffre_use_…`) the plugin read from
   * its request, or the workload `workload` returned for this request. One
   * call to the vault (`use`), which decides on its own rows and logs the
   * use, naming `upstream`; nothing is kept here, so a revocation stops the
   * next request. Every key asked for, or a `CoffreError`: a refusal of the
   * whole use or of one key, or a key the environment does not hold (409).
   */
  use(caller: string | WorkloadUse, asked: UseAsked): Promise<Used>;
  /**
   * What a handle may use at `path`, with nothing opened and nothing logged
   * (the vault's `peek`, decided as a use through the proxy is): each key
   * the environment holds, by the nature its rows say, or why the handle may
   * not use it. What `coffre run`'s plan chooses the keys it asks `expose`
   * for by, never what it places a value by; and, for what it generates,
   * each key's version id and recipe, whether it is the caller's own, and
   * whether the read found their personal config (`personal`). A
   * `CoffreError` for a refusal of the whole place.
   */
  held(caller: string, path: string): Promise<Pick<Peeked, 'personal' | 'items' | 'routes'>>;
  /**
   * Values handed back to the caller's own app (purpose `expose`): the keys
   * named, or every key with `null`. One call to the vault, which logs what
   * it gives. Both this and `held` read the vault's rows now, never its
   * memory: a plan follows the writes `coffre run` just made. Key by key, the values given, those of them that opened plain,
   * and why each other is not given (`sensitive`, `use_only`, …), which the
   * caller does without. A `CoffreError` for a refusal of the whole use.
   */
  expose(caller: string | WorkloadUse, asked: { path: string; keys: readonly string[] | null }): Promise<Exposed>;
  /**
   * Whether `caller` may still use every key named at `path` for
   * `upstream`, as the vault decides a use (its `peek`): nothing opened,
   * nothing logged, the rows read now. What an open tunnel asks before a
   * login and on its timer, its socket authenticated already, so a
   * workload's asks without a new proof or its gate. False for any refusal,
   * of the place or of a key.
   */
  stands(caller: string | WorkloadUse, asked: { path: string; keys: readonly string[]; upstream: string; route?: string }): Promise<boolean>;
  /**
   * The environments a handle was made for, by path as they are named now
   * (`market/dev@me`), or null where one was deleted, and when it ends: the
   * app's read of its row, unchecked, which only says where a request with
   * no environment in its URL goes. Whether the handle stands is the
   * vault's answer to the use. A `CoffreError` 401 for a token that is no
   * handle's.
   */
  handle(handle: string): Promise<{ expiresAt: string; paths: readonly (string | null)[] }>;
  /**
   * The request as a workload's session (`Authorization: DPoP coffre_wl_…`),
   * held to its proof before the vault is asked, cheapest first: the
   * proof's shape; the session's row, by its token's hash, for its service,
   * its key and its places; the proof, for this request and, with `body`,
   * its headers and content (`hdr`, `req`); then its service's gate, the
   * proof once and `counts` in the same call. No vault call. A refusal
   * throws a `WorkloadRefused`, whose `response` is the answer to forward as
   * it is. Null for a request that carries no session.
   *
   * `place` is an environment's path (`market/prod`); null means the one
   * environment the session was made for (`/use/<credential>`), and the
   * caller's `path` is null when it reaches none or several.
   */
  workload(request: Request, at: WorkloadAt): Promise<WorkloadUse | null>;
};

/** What a workload's request uses (`PluginContext.workload`): where, the body line `req` signs, and the counts its limits take. */
export type WorkloadAt = {
  /** An environment's path, `market/prod`, or null for the one its session was made for. */
  place: string | null;
  /**
   * `bodyDigest(bytes)` of a buffered body, a sigv4 upload's declared
   * digest, or `UNSIGNED_BODY`: for a request whose proof signs its
   * content. A service binding or handle needs no proof.
   */
  body?: string;
  /** The counts, or how to make them for the service, `token:<name>`, which only its row tells (a limit per workload). */
  counts?: readonly GateCount[] | ((service: string) => readonly GateCount[]);
};

/**
 * A workload's session, held to its proof for one request: its service, the
 * headers its proof signs (which alone go on), the gate's nonce to send back
 * (`DPoP-Nonce`), and the environment this request uses, by path, null when
 * the session reaches none or several and the URL named none.
 */
export type WorkloadUse = { readonly principal: string; readonly hdr: readonly string[] | null; readonly nonce: string | null; readonly path: string | null };

/** A workload's request refused: `response` is its answer, the headers RFC 9449 asks for included. */
export class WorkloadRefused extends CoffreError {
  readonly response: Response;
  constructor(status: number, code: string, message: string, reason: string | undefined, response: Response) {
    super(status, code, message, reason);
    this.name = 'WorkloadRefused';
    this.response = response;
  }
}

/** What a plugin opens values for (`PluginContext.use`): the keys by name, why, and what they are used for and where they go, which the log says (`Upstream`). */
export type UseAsked = { path: string; keys: readonly string[]; purpose: 'use' | 'expose'; route?: string; upstream: Upstream; version?: number | 'live'; includeVersions?: number[] };

/** One opened version of a key returned by a versioned or live `use`. */
export type UsedVersion = { value: string; version: number; currentVersion: number; plain: boolean };

/**
 * Values a plugin opened, by key; those that are plain, no secret, which an
 * upstream may echo; each key's opened and current version (and all live
 * versions for `version: 'live'`); the environment they came from; and, for a
 * workload's session, what only the app can hold its request to: its binding's
 * policy (`unsignedUploads`) and a narrowed session's constraints.
 */
export type Used = {
  values: Record<string, string>;
  plain: string[];
  versions?: Record<string, { version: number; currentVersion: number }>;
  live?: Record<string, UsedVersion[]>;
  /** The credential's effective end, the vault's (`Used.expiresAt` in `@coffre/core/vault`): what a presigned URL lasts no longer than. */
  expiresAt: string;
  environment: { path: string; personal: boolean };
  workload: { policy: BindingPolicy; constraints: Constraints | null } | null;
};

/** What `expose` hands back: by key, the values given and those that opened plain, and why the others are not given. */
export type Exposed = { routes?: string; values: Record<string, string>; plain: string[]; refused: Record<string, string>; environment: { path: string; personal: boolean } };

const NAME = /^[a-z][a-z0-9-]{0,31}$/;
const PREFIX = /^(\/[a-z0-9][a-z0-9._-]*)+$/;
/** What coffre answers itself, and no plugin may take. */
const COFFRE_PATHS = ['/api', '/auth', '/mcp', '/.well-known', '/livez', '/readyz'];

/** Whether `pathname` is `prefix` or under it. */
const under = (pathname: string, prefix: string) => pathname === prefix || pathname.startsWith(`${prefix}/`);

/** Check a deployment's plugins, failing on the first problem: a bad name, or paths two would answer. */
export function checkPlugins(plugins: readonly CoffrePlugin[]): readonly CoffrePlugin[] {
  if (!Array.isArray(plugins)) throw new Error('plugins is a list, `plugins: [credentialProxy({ … })]`');
  const names = new Set<string>();
  const prefixes: string[] = [...COFFRE_PATHS];
  for (const plugin of plugins) {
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
  return plugins;
}

const routePrefixes = (prefix: string | readonly string[]) => typeof prefix === 'string' ? [prefix] : prefix;
function routesAt(plugins: readonly CoffrePlugin[], pathname: string) {
  return plugins.find(({ routes }) => routes && routePrefixes(routes.prefix).some((prefix) => under(pathname, prefix)))?.routes;
}

/** The plugin's answer to a request under its prefix; null when no plugin takes the path. */
export function pluginRoute(request: Request, runtime: CoffreRuntime, sourceIp: string | null, track: (work: Promise<unknown>) => void = () => {}): Promise<Response> | null {
  const { pathname } = new URL(request.url);
  const routes = routesAt(runtime.plugins, pathname);
  return routes === undefined ? null : routes.fetch(request, pluginContext(request, runtime, sourceIp, track));
}

/** The plugin's answer to a WebSocket asked for under its prefix; null when no plugin takes it. */
export function pluginSocket(request: Request, runtime: CoffreRuntime, sourceIp: string | null, track: (work: Promise<unknown>) => void = () => {}): Promise<Response | SocketSession> | null {
  const routes = socketRoutes(request, runtime.plugins);
  return routes === undefined ? null : routes.socket!(request, pluginContext(request, runtime, sourceIp, track));
}

/** Whether a plugin takes WebSockets at `request`'s path, deciding nothing about the request itself. */
export function takesSocket(request: Request, plugins: readonly CoffrePlugin[]): boolean {
  return socketRoutes(request, plugins) !== undefined;
}

function socketRoutes(request: Request, plugins: readonly CoffrePlugin[]): NonNullable<CoffrePlugin['routes']> | undefined {
  const { pathname } = new URL(request.url);
  const routes = routesAt(plugins, pathname);
  return routes?.socket === undefined ? undefined : routes;
}

/** A refusal as a plugin throws it: the API's error, its status and words. */
function thrown(error: ApiError): CoffreError {
  return new CoffreError(toErrorBody(error).status, error.code, error.message, error.reason);
}

/** A session's refusal before the vault, as a plugin throws it: its response kept to forward. */
async function workloadRefused(response: Response): Promise<WorkloadRefused> {
  const body = (await response.clone().json()) as { error?: string; message?: string; reason?: string };
  return new WorkloadRefused(response.status, body.error ?? 'error', body.message ?? response.statusText, body.reason, response);
}

/** A route's answer as a plugin takes it: its body, or its refusal thrown, as the client throws the API's. */
async function answered(response: Response): Promise<unknown> {
  const body = (await response.json().catch(() => ({}))) as { error?: string; message?: string; reason?: string };
  if (!response.ok) throw new CoffreError(response.status, body.error ?? 'error', body.message ?? response.statusText, body.reason);
  return body;
}

/**
 * What the proxy last routed each credential by, kept for an outage of the
 * database alone (D238): when the routing read cannot reach it, the row read
 * last for that token still says where the request goes, and the vault,
 * which answers a proxied use from the rows it last read for the same ask
 * (`outageSeconds`), decides as ever. The rows say only where to ask; none
 * decides anything, so one kept past a revocation gives nothing the vault
 * does not. Kept until the credential ends, an hour at most, a thousand at
 * most; a failure is remembered for two seconds, as the vault remembers
 * one, so the requests in them do not each wait for the database to fail.
 */
type RouteCache<T> = Map<string, { row: T; until: number } | null>;
const UNSEEN = Symbol('no successful read');
type RouteReads = { pending: number; overlapped: boolean; first: unknown; conflict: boolean };
export type Routes = {
  rows: RouteCache<RoutedCredential>;
  bindings: RouteCache<string | null>;
  downUntil: number;
  reading: Map<string, RouteReads>;
};

const ROUTES_KEPT = 1000;
const ROUTE_MS = 3_600_000;
const DOWN_MS = 2000;

/** The credential `token` hashes to, as the app routes it (`routedCredential`): read, or through an outage, the row read last. */
export async function routed(runtime: CoffreRuntime, tokenHash: Buffer): Promise<RoutedCredential | null> {
  const { routes } = runtime;
  return (await cachedRoute(routes, routes.rows, tokenHash.toString('hex'), async () => (await routedCredential(runtime.db, tokenHash)) ?? undefined, (row) => row.expiresAt.getTime())) ?? null;
}

function bindingPath(runtime: CoffreRuntime, principal: string) {
  const { routes } = runtime;
  return cachedRoute(routes, routes.bindings, principal, () => routedBinding(runtime.db, principal));
}

async function cachedRoute<T>(routes: Routes, cache: RouteCache<T>, key: string, read: () => Promise<T | undefined>, expires?: (row: T) => number): Promise<T | undefined> {
  const kept = () => {
    const held = cache.get(key);
    return held != null && held.until > Date.now() ? held.row : undefined;
  };
  if (Date.now() < routes.downUntil) {
    const row = kept();
    if (row !== undefined) return row;
  }
  // Database snapshots can arrive in either order. Keep a conflicting
  // key cold (a null entry) until a successful read overlaps no other read of that key.
  const batch = routes.reading.get(key) ?? { pending: 0, overlapped: false, first: UNSEEN, conflict: false };
  routes.reading.set(key, batch);
  if (++batch.pending > 1) batch.overlapped = true;
  try {
    const row = await read();
    if (batch.first === UNSEEN) batch.first = row;
    else if (!isDeepStrictEqual(batch.first, row)) batch.conflict = true;
    const cold = batch.conflict || (batch.overlapped && cache.get(key) === null);
    const held = row === undefined ? undefined : { row, until: Math.min(Date.now() + ROUTE_MS, expires?.(row) ?? Infinity) };
    const entry = cold ? null : held;
    cache.delete(key);
    if (entry !== undefined) {
      if (cache.size >= ROUTES_KEPT) cache.delete(cache.keys().next().value!);
      cache.set(key, entry);
    }
    return row;
  } catch (error) {
    if (!isUnreachable(error)) throw error;
    routes.downUntil = Date.now() + DOWN_MS;
    const held = kept();
    if (held === undefined) throw error;
    return held;
  } finally {
    if (--batch.pending === 0) routes.reading.delete(key);
  }
}

/** Where a path names: `market/dev@me` is `market`, `dev`, its person's own. Null for anything else. */
function placeOf(path: string): { project: string; environment: string; mine: boolean } | null {
  const match = /^([^/@]+)\/([^/@]+)(@me)?$/.exec(path);
  return match === null ? null : { project: match[1]!, environment: match[2]!, mine: match[3] !== undefined };
}

/**
 * A call another Worker made over a Cloudflare service binding, routed to the plugin whose
 * prefix takes its path as `principal`, the service its binding's `props`
 * name: coffre's own entrypoint calls it (cloudflare-workload.ts), and no
 * plugin can. Its context's `workload` answers for that service, from its
 * `cloudflare` bindings, which the vault reads and decides on; it takes no
 * handle, token or session, and no WebSocket. Null when no plugin takes
 * the path.
 */
export function bindingRoute(request: Request, runtime: CoffreRuntime, principal: string, track: (work: Promise<unknown>) => void = () => {}): Promise<Response> | null {
  const { pathname } = new URL(request.url);
  const routes = routesAt(runtime.plugins, pathname);
  return routes === undefined ? null : routes.fetch(request, pluginContext(request, runtime, null, track, principal));
}

/** What a workload caller stands on, kept by the context of the request it was made for: `use` takes back only those. */
type Standing = { tokenHash: Buffer; proof: string } | { bound: string };

/**
 * `track`: work the response must not cut short, a limit's alert (`gated`). `bound`: the service a call over a service
 * binding is, which `bindingRoute` alone passes; null for any other request.
 */
function pluginContext(request: Request, runtime: CoffreRuntime, sourceIp: string | null, track: (work: Promise<unknown>) => void = () => {}, bound: string | null = null): PluginContext {
  // The workload callers this request's context made: the only ones its `use` takes.
  const standings = new WeakMap<WorkloadUse, Standing>();
  // A handle may be presented for routing, a peek and a use. Reuse its digest only for that same handle.
  let last: { handle: string; hash: Buffer } | undefined;
  function handleHash(handle: string) {
    if (last?.handle !== handle) last = { handle, hash: hashToken(handle) };
    return last.hash;
  }
  // What takes a handle or a token, which a call over a service binding never names: it is the service its binding says.
  const unbound = <A extends unknown[], R>(run: (...args: A) => Promise<R>) => (bound === null ? run : async (..._: A): Promise<R> => {
    throw thrown(new ApiError('forbidden', 'a call over a service binding is the service its props name, and takes no handle or token', 'bound'));
  });
  return {
    [proxyReader]: { scope: runtime.plugins, read: () => storedProxyRoutes(runtime.db), track },
    publicUrl: runtime.publicUrl,
    bound: bound !== null,
    api: (token) => {
      if (bound !== null) throw thrown(new ApiError('forbidden', 'a call over a service binding is the service its props name, and takes no handle or token', 'bound'));
      return tokenClient(token, runtime, sourceIp);
    },
    exchange: unbound(async (asked: Parameters<PluginContext['exchange']>[0]) => (await answered(await exchangeToken(request, runtime, sourceIp, track, asked))) as { token: string; expiresAt: string }),
    signOut: unbound(async (token: string) => {
      const ending = new Request(`${runtime.publicUrl}/api/auth/logout`, { method: 'POST', headers: { authorization: `Bearer ${token}` } });
      await answered(await logout(ending, runtime, sourceIp, track, undefined));
    }),
    handle: unbound(async (handle: string) => {
      const row = await routed(runtime, handleHash(handle));
      if (row === null || row.kind !== 'handle') throw thrown(new ApiError('unauthenticated', 'that handle is unknown, expired or revoked'));
      return { expiresAt: row.expiresAt.toISOString(), paths: (row.places ?? []).map((place) => (place === null ? null : `${place.path}${place.personal ? '@me' : ''}`)) };
    }),
    workload: async (asked, at) => {
      if (bound !== null) {
        // The service its binding names, whatever the request carries: a header that says DPoP, a handle, or nothing.
        // A deployment that takes no workloads takes none of these either; the vault decides the rest on its own rows.
        if (runtime.auth.mode !== 'signin' || runtime.auth.signin.workloads === null) throw await workloadRefused(unknown().response);
        try {
          await boundGated(runtime, bound, { ...(at.counts === undefined ? {} : { counts: typeof at.counts === 'function' ? at.counts(bound) : at.counts }), track });
        } catch (error) {
          if (error instanceof SessionRefused) throw await workloadRefused(error.response);
          throw error;
        }
        // Its environment, where the URL names none: the one its bindings name. A service with none is nobody, as the vault would say.
        const path = at.place ?? (await bindingPath(runtime, bound));
        if (path === undefined) throw await workloadRefused(unknown().response);
        const caller: WorkloadUse = { principal: bound, hdr: null, nonce: null, path };
        standings.set(caller, { bound });
        return caller;
      }
      const token = dpopToken(asked);
      if (token === null) return null;
      try {
        const parsed = sessionProof(asked, runtime, token);
        const tokenHash = hashToken(token);
        const row = await routed(runtime, tokenHash);
        if (row === null || row.kind !== 'workload' || row.jkt === null) throw unknown();
        const counts = typeof at.counts === 'function' ? at.counts(row.principal) : at.counts;
        const { proven, hdr } = await gated(asked, runtime, tokenHash, parsed, { id: row.id, principal: row.principal, jkt: row.jkt }, {
          ...(at.body === undefined ? {} : { content: { headers: asked.headers, body: at.body } }),
          ...(counts === undefined ? {} : { counts }),
          sourceIp,
          track,
        });
        const path = at.place ?? (row.places?.length === 1 ? row.places[0]?.path ?? null : null);
        const caller: WorkloadUse = { principal: row.principal, hdr, nonce: proven.nonce, path };
        standings.set(caller, { tokenHash, proof: proven.proof });
        return caller;
      } catch (error) {
        if (error instanceof SessionRefused) throw await workloadRefused(error.response);
        throw error;
      }
    },
    use: async (caller, asked) => {
      const [place, shown] = askedAs(caller, asked.path);
      const answer = await runtime.vault.use({ ...shown, ...place, keys: [...asked.keys], purpose: asked.purpose, route: asked.route, upstream: asked.upstream, ...(asked.version === undefined ? {} : { version: asked.version }), ...(asked.includeVersions === undefined ? {} : { includeVersions: asked.includeVersions }) });
      const word = wording(caller);
      if ('refused' in answer) throw word(refusal(answer.refused, asked.path));
      if (asked.route !== undefined && asked.route !== answer.route) throw word(refusal('route_changed'));
      return usedOf(answer, asked, place.mine, word);
    },
    held: async (caller, path) => {
      const [place, shown] = askedAs(caller, path);
      // Read now: a plan right after `coffre run` wrote the values it generated must see them (`UseInput.fresh`).
      const answer = await runtime.vault.peek({ ...shown, ...place, keys: null, purpose: 'use', upstream: null, fresh: true });
      if ('refused' in answer) throw wording(caller)(refusal(answer.refused, path));
      return { personal: answer.personal, items: answer.items, routes: answer.routes };
    },
    expose: async (caller, asked) => {
      const [place, shown] = askedAs(caller, asked.path);
      const answer = await runtime.vault.use({ ...shown, ...place, keys: asked.keys === null ? null : [...asked.keys], purpose: 'expose', upstream: null, fresh: true });
      if ('refused' in answer) throw wording(caller)(refusal(answer.refused, asked.path));
      const exposed: Exposed = { routes: answer.routes, values: Object.create(null), plain: [], refused: Object.create(null), environment: { path: asked.path.replace(/@me$/, ''), personal: place.mine } };
      for (const item of answer.values) {
        if ('refused' in item) exposed.refused[item.key] = item.refused;
        else {
          exposed.values[item.key] = item.value;
          if (item.nature === 'plain') exposed.plain.push(item.key);
        }
      }
      return exposed;
    },
    stands: async (caller, asked) => {
      const [place, shown] = askedAs(caller, asked.path);
      // Read now: a check that answers from the vault's memory could miss a revocation made within it (`UseInput.fresh`).
      const answer = await runtime.vault.peek({ ...shown, ...place, keys: [...asked.keys], purpose: 'use', upstream: { credential: asked.upstream }, route: asked.route, fresh: true });
      if ('refused' in answer && answer.refused === 'route_changed') throw thrown(refusal(answer.refused));
      return !('refused' in answer) && asked.keys.every((key) => answer.items.some((item) => item.key === key && !('refused' in item)));
    },
  };

  /** Where `path` names and what the request shows the vault: a handle's hash, or a workload caller's this context made, and no other. */
  function askedAs(caller: string | WorkloadUse, path: string): [NonNullable<ReturnType<typeof placeOf>>, Presented | Bound] {
    const place = placeOf(path);
    if (place === null) throw thrown(new ApiError('bad_request', 'an environment is named by its path, project/environment'));
    if (typeof caller === 'string' && bound !== null) throw thrown(new ApiError('forbidden', 'a call over a service binding is the service its props name, and takes no handle or token', 'bound'));
    if (typeof caller === 'string') return [place, { token: handleHash(caller).toString('hex'), proof: null, request: crypto.randomUUID(), ip: sourceIp }];
    // A workload caller `workload` made for this request, and no other: one a plugin built itself is no one.
    const standing = standings.get(caller);
    if (standing === undefined) throw thrown(new ApiError('unauthenticated', 'that workload is no caller coffre authenticated'));
    if ('bound' in standing) return [place, { bound: standing.bound, request: crypto.randomUUID(), ip: null }];
    return [place, { token: standing.tokenHash.toString('hex'), proof: standing.proof, request: crypto.randomUUID(), ip: sourceIp }];
  }

  /** A workload's stop worded as 0.14.7 did (`sessionStopped`); any other refusal as the API words it. */
  function wording(caller: string | WorkloadUse): (error: ApiError) => CoffreError {
    return (error) => thrown((typeof caller === 'string' ? error : sessionStopped(error, sourceIp)) as ApiError);
  }
}

/** The vault's answer as a plugin takes it: every key asked for, or why not. */
function usedOf(answer: VaultUsed, asked: UseAsked, mine: boolean, word: (error: ApiError) => CoffreError): Used {
  const stop = stopOf(answer.values);
  if (stop !== undefined) throw word(refusal(stop.refused, `${asked.path}/${stop.key}`));
  const values: Record<string, string> = Object.create(null);
  const versions: Record<string, { version: number; currentVersion: number }> = Object.create(null);
  const live: Record<string, UsedVersion[]> = Object.create(null);
  const plain: string[] = [];
  const missing: string[] = [];
  for (const item of answer.values) {
    if ('refused' in item) {
      // What a person's read leaves out, a sensitive value handed back included, refuses this one use.
      if (item.refused === 'unknown_key' || item.refused === 'no_value') missing.push(item.key);
      else throw word(refusal(item.refused, `${asked.path}/${item.key}`));
      continue;
    }
    const currentVersion = item.currentVersion ?? item.version;
    const isPlain = item.nature === 'plain';
    if (values[item.key] === undefined) {
      values[item.key] = item.value;
      versions[item.key] = { version: item.version, currentVersion };
      if (isPlain) plain.push(item.key);
    }
    (live[item.key] ??= []).push({ value: item.value, version: item.version, currentVersion, plain: isPlain });
  }
  if (missing.length > 0) throw thrown(new ApiError('conflict', `${asked.path} holds no ${missing.join(', ')}, which ${asked.upstream.credential} needs`));
  return {
    values,
    plain,
    versions,
    live,
    expiresAt: answer.expiresAt,
    environment: { path: asked.path.replace(/@me$/, ''), personal: mine },
    workload: answer.workload === null ? null : { policy: answer.workload.policy, constraints: answer.workload.constraints },
  };
}
