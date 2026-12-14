import { CoffreError } from '@coffre/client';
import { proxyRoutesDigest } from '@coffre/core/vault';
import { measureWireBytes, type ByteCall } from '@coffre/client/workload';

import { proxyReader, type ProxyRow } from './db/queries/proxy.ts';
import { boundComputations, WorkloadRefused, type CoffrePlugin, type PluginContext } from './plugins.ts';
import {
  checkListed, codeDefinitions, definitionOf, getKind, mergeProxyRows, ofKind, proxyOf, registerProxyConfig,
  type CredentialProxyOptions, type Fillable, type Proxy, type ProxyConfig, type ProxyOptions, type Resolved,
} from './proxy/catalog.ts';
import { compute, dispatch, tooLarge, wireLimit, type Computed } from './proxy/compute.ts';
import { forward, handleIn, peekField, plan, workloadForward } from './proxy/forward.ts';
import { answer, bearer, failure, HANDLE, isRaw, relayed } from './proxy/http.ts';
import { openTunnel } from './proxy/tunnel.ts';

const KEY = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
export { KEY as PROXY_KEY };

export type { ByteCall, Computed };
export {
  aesGcm, allow, basic, decide, definitionOf, deny, form, header, hmac, isCredentialProxy, json, jwt,
  mergeProxyRows, path, postgres, prefix, privateKey, proxyConfig, proxyOf, query, sigv4,
} from './proxy/catalog.ts';
export type {
  BodyCheck, Cipher, Credential, CredentialProxyOptions, Egress, Encoding, Hmac, HmacHash, Inject, Limit,
  Limits, Network, Placeholder, ProxyCatalog, ProxyEntry, ProxyOptions, Rule, SigV4, Signer, Tunnel,
} from './proxy/catalog.ts';
export type { Place, ProxyReason } from './proxy/http.ts';
export {
  createTunnelWatch, stepTunnelWatch,
  type TunnelWatchConfig, type TunnelWatchEffect, type TunnelWatchEvent, type TunnelWatchState, type TunnelWatchTransition,
} from './proxy/tunnel.ts';

export function credentialProxy(options: CredentialProxyOptions): CoffrePlugin {
  return proxyRoutes(options);
}

export function proxyRoutes(options: ProxyOptions, rows: readonly unknown[] = []): CoffrePlugin {
  const code = [...codeDefinitions(options), ...rows.map((row) => definitionOf(row, options))];
  const catalog = proxyOf(code);
  if (options.expose !== undefined) {
    throw new Error("credentialProxy: expose is gone in 0.10, as each key says who sees it: a person's app holds as they are the values they may read. Remove expose, and mark sensitive the keys no person may read (coffre mark <env> sensitive)");
  }
  const generate = checkListed('generate', options.generate ?? {});
  const recheckMs = (options.recheckSeconds ?? 60) * 1000;
  if (!(recheckMs > 0 && recheckMs <= 3_600_000)) throw new Error('credentialProxy: recheckSeconds is above 0, an hour at most');
  const cacheMs = (options.cacheSeconds ?? 60) * 1000;
  if (!Number.isFinite(cacheMs) || cacheMs < 0 || cacheMs > 3_600_000) throw new Error('credentialProxy: cacheSeconds is between 0 and 3600');
  const proxy: Proxy = { ...catalog, insecure: options.insecureUpstreams === true, generate, recheckMs, groups: new Map() };
  type Snapshot = { at: number; proxy: Proxy; stored: Map<string, ProxyRow>; digest: string };
  const snapshots = new WeakMap<readonly CoffrePlugin[], { value?: Snapshot; refreshAt: number }>();
  const config: ProxyConfig = { code, compile: (row) => definitionOf(row, options), invalidate: (scope) => snapshots.delete(scope) };
  async function current(coffre: PluginContext) {
    const reader = coffre[proxyReader];
    if (!reader) return { proxy, coffre };
    const { scope } = reader;
    let cache = snapshots.get(scope);
    if (!cache) snapshots.set(scope, (cache = { refreshAt: 0 }));
    const cached = cache.value;
    const slot = cache;
    const read = async () => {
      const storedRows = await reader.read();
      const { maps, stored } = mergeProxyRows(config, storedRows);
      const next = { at: Date.now(), proxy: { ...proxy, ...maps, stored }, stored, digest: proxyRoutesDigest(storedRows) };
      if (slot.value === cached) slot.value = next;
      return next;
    };
    const now = Date.now();
    if (cacheMs > 0 && cached && now - Math.max(cached.at, slot.refreshAt) >= cacheMs) {
      slot.refreshAt = now;
      reader.track(read().catch(() => { console.warn('proxy route refresh failed'); }));
    }
    const snapshot = cacheMs === 0 || !cached ? await read() : cached;
    function confirm(routes: string | undefined) {
      if (routes !== snapshot.digest) {
        config.invalidate(scope);
        throw new CoffreError(503, 'unavailable', 'the proxy routes changed; retry the request', 'route_changed');
      }
    }
    async function checked<T>(res: Promise<T>) {
      try {
        return await res;
      } catch (error) {
        if (error instanceof CoffreError && error.reason === 'route_changed') config.invalidate(scope);
        throw error;
      }
    }
    const confirmed: PluginContext = {
      ...coffre,
      use: (caller, ask) => {
        const route = snapshot.stored.get(ask.upstream.credential)?.digest;
        return checked(coffre.use(caller, { ...ask, ...(route === undefined ? {} : { route }) }));
      },
      stands: (caller, ask) => {
        const route = snapshot.stored.get(ask.upstream)?.digest;
        return checked(coffre.stands(caller, { ...ask, ...(route === undefined ? {} : { route }) }));
      },
      held: async (caller, path) => { const held = await checked(coffre.held(caller, path)); confirm(held.routes); return held; },
      expose: async (caller, ask) => { const exposed = await checked(coffre.expose(caller, ask)); confirm(exposed.routes); return exposed; },
    };
    return { proxy: snapshot.proxy, coffre: confirmed };
  }
  const run = async <R>(coffre: PluginContext, work: (coffre: PluginContext, proxy: Proxy) => Promise<R>): Promise<R | Response> => {
    try {
      const snapshot = await current(coffre);
      return await work(snapshot.coffre, snapshot.proxy);
    } catch (error) {
      if (error instanceof WorkloadRefused) return error.response;
      if (error instanceof CoffreError) return relayed(error);
      throw error;
    }
  };
  const fetchHandler = (request: Request, coffre: PluginContext) => run(coffre, (ctx, p) => serve(request, ctx, p));
  const plugin: CoffrePlugin = {
    name: 'credential-proxy',
    reservedProjectSlugs: new Set(ofKind(catalog, 'credential').map((entry) => entry.name)),
    routes: {
      prefix: ['/use', '/compute'],
      fetch: fetchHandler,
      socket: (request, coffre) => run(coffre, (ctx, p) => openTunnel(request, ctx, p)),
    },
  };
  boundComputations.set(fetchHandler, (context, caller, call) =>
    run(context, (coffre, p) =>
      measureWireBytes(call.operation, call.given) > wireLimit(p)
        ? Promise.resolve(tooLarge(p))
        : dispatch(coffre, p, call.path, call.operation, call.given, { caller })),
  );
  registerProxyConfig(plugin, config);
  return plugin;
}

async function serve(request: Request, coffre: PluginContext, proxy: Proxy): Promise<Response> {
  const url = new URL(request.url);
  const [, prefix, ...raw] = url.pathname.split('/');
  if (prefix === 'compute' && request.method !== 'POST') return failure(405, 'POST only');
  if (raw.length === 0 || (raw.length === 1 && raw[0] === '')) {
    if (request.method === 'GET') return answer({ proxy: 'coffre', credentials: ofKind(proxy, 'credential').map((entry) => entry.name) });
    return request.method === 'POST' ? compute(request, coffre, proxy, null) : failure(405, 'GET only');
  }
  let place: string[];
  try {
    place = raw.slice(0, 3).map(decodeURIComponent);
  } catch {
    return failure(400, 'the path is not valid percent-encoding');
  }
  if (prefix === 'compute') {
    if (place.length !== 2 || place.some((part) => !part || part.includes('/'))) return failure(404, 'name /compute or /compute/<project>/<environment>');
    return compute(request, coffre, proxy, place.join('/'));
  }
  const [first, second, third] = place;
  const stable = first === undefined ? undefined : getKind(proxy, first, 'credential');
  const rawSign = raw.length === 2 && request.method === 'POST' && isRaw(request);
  const named = stable === undefined && raw.length >= 3 && third !== undefined ? getKind(proxy, third, 'credential') : undefined;
  const workloadTarget = stable ?? named;
  if (workloadTarget !== undefined) {
    const used = await workloadForward(request, coffre, stable !== undefined ? null : `${first}/${second}`, workloadTarget, raw.slice(stable !== undefined ? 1 : 3), url.search);
    if (used !== null) return used;
  }
  const peeked = new Map<Resolved, Fillable>();
  if (stable !== undefined) {
    const nested = third === undefined ? undefined : getKind(proxy, third, 'credential');
    let refused: Response | null = null;
    const found = async (credential: Resolved, rest: string[]) => {
      const read = rawSign ? null : await peekField(request, credential);
      if (read instanceof Response) refused = read;
      else if (read !== null) peeked.set(credential, read);
      return handleIn(request, credential, url, `/${rest.join('/')}`, read instanceof Response ? null : (read?.field.value ?? null));
    };
    const handle = (await found(stable, raw.slice(1))) ?? (nested === undefined ? null : await found(nested, raw.slice(3))) ?? HANDLE.exec(bearer(request) ?? '')?.[0] ?? null;
    if (handle === null) return refused ?? failure(401, `send the handle \`coffre run\` gave your app where ${stable.name} takes its key, or as x-coffre-handle`);
    const { paths } = await coffre.handle(handle);
    if (raw.length === 1 || !paths.includes(`${first}/${second}`)) {
      const live = paths.filter((entryPath): entryPath is string => entryPath !== null);
      if (paths.length > 1) {
        const urls = live.map((entryPath) => `${coffre.publicUrl}/use/${entryPath}/${stable.name}`).join(' or ');
        return failure(409, `this handle stands in for ${paths.length} environments, and the stable URL is for a run of one: name it${live.length === 0 ? '' : `, ${urls}`}`);
      }
      const [onlyLive] = live;
      if (onlyLive === undefined) return failure(409, 'the environment this handle was made for is gone');
      return forward(request, coffre, proxy, onlyLive, stable, raw.slice(1), url.search, peeked.get(stable));
    }
  }
  if (raw.length === 2) {
    if (request.method === 'POST') return compute(request, coffre, proxy, `${first}/${second}`);
    if (request.method !== 'GET') return failure(405, 'GET for the plan, POST to presign or sign');
    return plan(request, coffre, proxy, `${first}/${second}`);
  }
  if (raw.length < 3 || third === undefined) return failure(404, 'name /use/<credential>/<path>, or /use/<project>/<environment>/<credential>/<path>');
  const entry = proxy.entries.get(third);
  if (entry === undefined) return failure(404, `this instance has no credential ${JSON.stringify(third)}: its deployment's credentialProxy names them`);
  switch (entry.kind) {
    case 'credential':
      return forward(request, coffre, proxy, `${first}/${second}`, entry.value, raw.slice(3), url.search, peeked.get(entry.value));
    case 'tunnel':
      return failure(426, `${third} is a tunnel, a WebSocket \`coffre run\` opens for the app's database driver`);
    case 'signer':
      return failure(404, `${third} is a signer, which reaches no upstream: credential(${JSON.stringify(third)}).sign(message)`);
    case 'verifier':
      return failure(404, `${third} is a verifier, which reaches no upstream: credential(${JSON.stringify(third)}).verify(message, signature)`);
    case 'cipher':
      return failure(404, `${third} is a cipher, which reaches no upstream: credential(${JSON.stringify(third)}).encrypt(plaintext)`);
  }
}
