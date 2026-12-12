import { keyReference, parseDefinition, type Definition } from './plugins/definition.ts';
import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';

import { CoffreError } from '@coffre/client';
import { bodyDigest, bodyLine, contentDigest, declaredDigest, MAX_DIGESTED_BODY, UNSIGNED_BODY } from '@coffre/client/dpop';
import { canonicalHost, isPublicAddress, isPublicHost } from '@coffre/core/workloads';
import { COFFRE_TOKEN, constraintsAllow } from '@coffre/core/identity';
import { parseRecipe } from '@coffre/core/recipe';
import { MAX_LIVE_VERSIONS, proxyRoutesDigest, type Upstream } from '@coffre/core/vault';

import { proxyReader, type ProxyRow } from './db/queries/proxy.ts';
import { UNAVAILABLE_RETRY_AFTER } from './api/errors.ts';
import { WorkloadRefused, type CoffrePlugin, type Connect, type Exposed, type PluginContext, type SocketSession, type Used, type UsedVersion, type WorkloadAt, type WorkloadUse } from './plugins.ts';
import { deriveHkdfKey, hkdfDeriver, parsePurpose } from './plugins/hkdf.ts';
import { hmacParts, hmacSign, hmacVerify, importHmacKey, keyBytes, type Encoding, type HmacHash } from './plugins/hmac.ts';
import { publicKeyFrom, SignatureFormatError, signWithInfo, SigningKeyError, type SignatureFormat } from './plugins/sign.ts';
import { database, tunnel as tunnelPostgres, type Database } from './plugins/postgres-tunnel.ts';
import { presignV4, signV4 } from './plugins/sigv4.ts';
import { workersSocket, type WorkersSocket } from './workers-socket.ts';

export type Inject =
  | { kind: 'header'; name: string; template: string }
  | { kind: 'query'; name: string; template: string }
  | { kind: 'form' | 'json'; name: string; template: string }
  | { kind: 'path'; template: string }
  | { kind: 'basic'; user: string; password: string }
  | ({ kind: 'sigv4' } & SigV4);

export type SigV4 = { accessKeyId: string; secretAccessKey: string; sessionToken?: string; region: string; service: string };

export function header(name: string, template: string): Inject {
  return { kind: 'header', name: name.toLowerCase(), template };
}

export function query(name: string, template: string): Inject {
  return { kind: 'query', name, template };
}

export function form(name: string, template: string): Inject {
  return { kind: 'form', name, template };
}

export function json(name: string, template: string): Inject {
  return { kind: 'json', name, template };
}

export function path(template: string): Inject {
  return { kind: 'path', template };
}

export function basic(user: string, password: string): Inject {
  return { kind: 'basic', user, password };
}

export function sigv4(keys: SigV4): Inject {
  return { kind: 'sigv4', ...keys };
}

export type Placeholder = { kind: 'jwt'; claims: readonly string[] } | { kind: 'prefix'; prefix: string };

export function jwt(options: { claims?: readonly string[] } = {}): Placeholder {
  return { kind: 'jwt', claims: options.claims ?? [] };
}

export function prefix(prefix: string): Placeholder {
  return { kind: 'prefix', prefix };
}

export type Rule = { verdict: 'allow' | 'deny'; methods: '*' | readonly string[]; path: string; body?: BodyCheck };

export type BodyCheck = (body: unknown, place: Place) => boolean;

export type Place = { project: string; environment: string };

function placeOf(path: string): Place {
  const at = path.indexOf('/');
  return { project: path.slice(0, at), environment: path.slice(at + 1).replace(/@me$/, '') };
}

export function allow(methods: '*' | string | readonly string[], pattern: string, options: { body?: BodyCheck } = {}): Rule {
  return { verdict: 'allow', methods: methods === '*' ? '*' : typeof methods === 'string' ? [methods] : methods, path: pattern, ...(options.body === undefined ? {} : { body: options.body }) };
}

export function deny(methods: '*' | string | readonly string[], pattern: string): Rule {
  return { ...allow(methods, pattern), verdict: 'deny' };
}

export type Egress = { fetch(input: URL, init: RequestInit): Promise<Response> };

export type Credential = {
  upstream: string | Readonly<Record<string, string>>;
  inject: Inject;
  baseUrl?: "gone in 0.9: point the app's own config at <publicUrl>/use/<name>, the proxy's stable URL for this credential";
  standIn?: 'called placeholder in 0.10: rename it';
  identifiers?: 'gone in 0.10: mark each key plain instead, coffre set <env>/<KEY> <value> --plain';
  placeholder?: Placeholder;
  methods?: readonly string[];
  paths?: readonly string[];
  rules?: readonly Rule[];
  egress?: Egress;
  limit?: Limits;
};

export type Limit = { perMinute?: number; perDay?: number };

export type Limits = Limit | ((service: string) => Limit | undefined);

export type Network = { connect(address: string): WorkersSocket | Promise<WorkersSocket> };

export type Tunnel = { kind: 'postgres'; key: string; hosts?: readonly string[]; connect?: Network };

export function postgres(key: string, options: { hosts?: readonly string[]; connect?: Network } = {}): Tunnel {
  return { kind: 'postgres', key, ...options };
}

export type Signer = { kind: 'private-key'; key: string; limit?: Limits } | Hmac;

export function privateKey(key: string, options: { limit?: Limits } = {}): Signer {
  return { kind: 'private-key', key, ...options };
}

export type { Encoding, HmacHash };

export type Hmac = { kind: 'hmac'; key: string; encoding: Encoding; hash?: HmacHash; prefix?: string; keyEncoding?: Encoding; maxBytes?: number; hkdf?: boolean; multiVersion?: boolean; limit?: Limits };

export function hmac(key: string, options: { encoding: Encoding; hash?: HmacHash; prefix?: string; keyEncoding?: Encoding; maxBytes?: number; hkdf?: boolean; multiVersion?: boolean; limit?: Limits }): Hmac {
  return { kind: 'hmac', key, ...options };
}

export type Cipher = { kind: 'aes-gcm'; key: string; keyEncoding: Encoding; maxBytes?: number; hkdf?: boolean; limit?: Limits };

export function aesGcm(key: string, options: { keyEncoding: Encoding; maxBytes?: number; hkdf?: boolean; limit?: Limits }): Cipher {
  return { kind: 'aes-gcm', key, ...options };
}

export type ProxyOptions = {
  credentials?: Record<string, Credential>;
  tunnels?: Record<string, Tunnel>;
  signers?: Record<string, Signer>;
  verifiers?: Record<string, Hmac>;
  ciphers?: Record<string, Cipher>;
  recheckSeconds?: number;
  expose?: 'gone in 0.10: a person\'s app holds the values they may read; mark the rest sensitive, coffre mark <env> sensitive';
  generate?: Record<string, 'all' | readonly string[]>;
  insecureUpstreams?: boolean;
  cacheSeconds?: number;
};

const NAME = /^[a-z][a-z0-9-]{0,31}$/;
const KEY = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
const TEMPLATE_KEY = /\{([A-Za-z_][A-Za-z0-9_]{0,127})\}/g;
const HANDLE = /coffre_use_[A-Za-z0-9_-]{43}/;
const MAX_BODY_BYTES = 16 * 1024 * 1024;
const MAX_FIELD_BODY = 64 * 1024;
const MAX_FIELDS = 256;
const MAX_DEPTH = 32;
const MAX_STREAM_BYTES = 5 * 1024 ** 3;
const HANDLE_LENGTH = 'coffre_use_'.length + 43;
const MESSAGE_BYTES = 64 * 1024;
const MAX_MESSAGE_BYTES = 1024 * 1024;
const MAX_BATCH_ITEMS = 256;
const MAX_RAW_MESSAGE_BYTES = 12 * 1024 * 1024;
const RAW_PART_BYTES = 64 * 1024;
const UTF16 = new TextDecoder('utf-16le');
const UNSIGNED = base64url(new TextEncoder().encode('{"alg":"none","typ":"JWT"}'));
const MIN_REDACTED = 8;
const REDACTED = '[redacted by coffre]';
const DROPPED = new Set([
  'host', 'connection', 'keep-alive', 'proxy-connection', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade',
  'cookie', 'content-length', 'expect', 'x-coffre-handle', 'forwarded', 'x-real-ip', 'cdn-loop', 'true-client-ip',
]);
const DROPPED_ANSWER = new Set(['connection', 'keep-alive', 'transfer-encoding', 'upgrade', 'set-cookie', 'content-length', 'content-encoding', 'trailer']);

export type CredentialProxyOptions = ProxyOptions & { credentials: Record<string, Credential> };

type Resolved = Credential & { name: string; base: URL | Map<string, URL>; keys: string[]; shape?: RegExp; framed?: { before: string; after: string }; ruled?: readonly Ruled[] };

const PATH_TEMPLATE = /^([A-Za-z0-9._~!$&'()*+,=:@-]*)\{([A-Za-z_][A-Za-z0-9_]{0,127})\}([A-Za-z0-9._~!$&'()*+,=:@-]*)$/;

function pathSlot({ before, after }: { before: string; after: string }, relative: string): number {
  const segments = relative.split('/');
  for (let at = 1; at < segments.length; at++) {
    const decoded = bytesOf(segments[at]!);
    if (decoded.length > before.length + after.length && decoded.startsWith(before) && decoded.endsWith(after)) return at;
  }
  return -1;
}

function pathValue(value: string): string | null {
  if (value === '' || /[/\\?#%;\s\u0000-\u001f\u007f]/.test(value) || value.includes('..')) return null;
  try {
    return encodeURIComponent(value).replace(/[!'()*]/g, (char) => `%${char.charCodeAt(0).toString(16).toUpperCase()}`).replaceAll('%3A', ':');
  } catch {
    return null;
  }
}

type CodeOnly = { egress?: Egress; connect?: Network; limit?: Exclude<Limits, Limit>; bodies?: readonly (BodyCheck | undefined)[] };

type Compiled = { definition: Definition } & (
  | { kind: 'credential'; value: Resolved }
  | { kind: 'tunnel'; value: Tunnel }
  | { kind: 'signer'; value: Signer }
  | { kind: 'verifier'; value: Hmac }
  | { kind: 'cipher'; value: Cipher }
);

export function definitionOf(input: unknown, options: Pick<ProxyOptions, 'insecureUpstreams'>, codeOnly?: CodeOnly): Compiled {
  const definition = parseDefinition(input);
  const { name } = definition;
  const insecure = options.insecureUpstreams === true;
  const limit = codeOnly?.limit ? { limit: codeOnly.limit } : {};
  switch (definition.kind) {
    case 'credential': {
      const { inject } = definition;
      if (!codeOnly) {
        if (inject.kind === 'basic' && !keyReference.test(inject.password)) throw new Error('a stored Basic password must be a {KEY} placeholder');
        if (inject.kind === 'sigv4' && !keyReference.test(inject.secretAccessKey)) throw new Error('a stored SigV4 secretAccessKey must be a {KEY} placeholder');
        if (inject.kind === 'sigv4' && inject.sessionToken !== undefined && !keyReference.test(inject.sessionToken)) throw new Error('a stored SigV4 sessionToken must be a {KEY} placeholder');
      }
      const credential: Credential = { ...definition, ...limit };
      if (codeOnly && 'egress' in codeOnly) credential.egress = codeOnly.egress;
      if (codeOnly?.bodies) credential.rules = definition.rules?.map((rule, i) => ({ ...rule, body: codeOnly.bodies?.[i] }));
      return { definition, kind: 'credential', value: resolve(name, credential, insecure) };
    }
    case 'tunnel': {
      const tunnel: Tunnel = { ...definition, kind: 'postgres' };
      if (codeOnly && 'connect' in codeOnly) tunnel.connect = codeOnly.connect;
      return { definition, kind: 'tunnel', value: checkTunnel(name, tunnel, insecure) };
    }
    case 'signer': return { definition, kind: 'signer', value: checkSigner(name, { ...definition.signer, ...limit }, definition.kind) };
    case 'verifier': return { definition, kind: 'verifier', value: checkSigner(name, { ...definition.verifier, ...limit }, definition.kind) };
    case 'cipher': return { definition, kind: 'cipher', value: checkSigner(name, { ...definition.cipher, ...limit }, definition.kind) };
  }
}

function codeDefinitions(options: ProxyOptions): Compiled[] {
  const definitions: Compiled[] = [];
  for (const [name, credential] of Object.entries(options.credentials ?? {})) {
    if (credential.baseUrl !== undefined) {
      throw new Error(`credentialProxy: ${name}'s baseUrl is gone in 0.9, and \`coffre run\` no longer sets ${String(credential.baseUrl)}: point the app's own config at the proxy's stable URL for ${name}, <publicUrl>/use/${name}, the same for every environment`);
    }
    if (credential.standIn !== undefined) throw new Error(`credentialProxy: ${name}'s standIn is called placeholder in 0.10: rename it`);
    if (credential.identifiers !== undefined) {
      throw new Error(`credentialProxy: ${name}'s identifiers are gone in 0.10: mark each key plain instead, coffre set <env>/<KEY> <value> --plain, and remove identifiers`);
    }
    const { egress, rules, limit, ...data } = credential;
    if ('name' in data || 'kind' in data) throw new Error(`credentialProxy: credentials.${name} specifies its name and kind in the deployment map`);
    const code: CodeOnly = 'egress' in credential ? { egress } : {};
    if (typeof limit === 'function') code.limit = limit;
    if (Array.isArray(rules)) code.bodies = rules.map((rule) => rule?.body);
    const serialRules = Array.isArray(rules) ? rules.map((rule) => {
      if (!rule || typeof rule !== 'object' || !('body' in rule)) return rule;
      const { body: _body, ...data } = rule;
      return data;
    }) : rules;
    definitions.push(definitionOf({ ...data, name, kind: 'credential', rules: serialRules, limit: code.limit ? undefined : limit }, options, code));
  }
  for (const [name, tunnel] of Object.entries(options.tunnels ?? {})) {
    const { kind, connect, ...data } = tunnel;
    if ('name' in data) throw new Error(`credentialProxy: tunnels.${name} specifies its name in the deployment map`);
    if (kind !== 'postgres') throw new Error(`credentialProxy: tunnel ${name} is postgres(…), the only kind there is`);
    definitions.push(definitionOf({ ...data, kind: 'tunnel', name }, options, 'connect' in tunnel ? { connect } : {}));
  }
  for (const kind of ['signer', 'verifier', 'cipher'] as const) {
    for (const [name, value] of Object.entries(options[`${kind}s`] ?? {})) {
      const { limit, ...data } = value;
      const code = typeof limit === 'function' ? { limit } : {};
      definitions.push(definitionOf({ kind, name, [kind]: { ...data, limit: code.limit ? undefined : limit } }, options, code));
    }
  }
  return definitions;
}

function collecting() {
  const credentials = new Map<string, Resolved>();
  const tunnels = new Map<string, Tunnel>();
  const signers = new Map<string, Signer>();
  const verifiers = new Map<string, Hmac>();
  const ciphers = new Map<string, Cipher>();
  const names = new Map<string, string>();
  const placeholders = new Map<string, { name: string; shape?: string }>();
  function add(entry: Compiled) {
    const { name } = entry.definition;
    const previous = names.get(name);
    if (previous !== undefined) throw new Error(`credentialProxy: ${name} names a ${previous} and a ${entry.kind}`);
    const keys = entry.kind === 'credential' ? entry.value.keys : entry.kind === 'tunnel' ? [] : [entry.value.key];
    const shape = entry.kind === 'credential' ? JSON.stringify(entry.value.placeholder) : undefined;
    for (const key of keys) {
      const other = placeholders.get(key);
      if (other && other.shape !== shape) throw new Error(`credentialProxy: ${other.name} and ${name} read ${key} with different placeholders, and the app holds one value for it`);
    }
    names.set(name, entry.kind);
    for (const key of keys) placeholders.set(key, { name, shape });
    switch (entry.kind) {
      case 'credential': credentials.set(name, entry.value); break;
      case 'tunnel': tunnels.set(name, entry.value); break;
      case 'signer': signers.set(name, entry.value); break;
      case 'verifier': verifiers.set(name, entry.value); break;
      case 'cipher': ciphers.set(name, entry.value); break;
    }
  }
  function maps() {
    const messageBytes = Math.min(Math.max(...[...signers.values(), ...verifiers.values(), ...ciphers.values()].map(longest), MESSAGE_BYTES), MAX_MESSAGE_BYTES);
    return { credentials, tunnels, signers, verifiers, ciphers, messageBytes };
  }
  return { add, maps };
}

export function proxyOf(definitions: readonly Compiled[]) {
  const set = collecting();
  definitions.forEach(set.add);
  return set.maps();
}

const proxyPlugin = Symbol.for('@coffre/server/credential-proxy');
type ProxyConfig = {
  code: readonly Compiled[];
  compile(input: unknown): Compiled;
  invalidate(scope: readonly CoffrePlugin[]): void;
};

export function proxyConfig(plugins: readonly CoffrePlugin[]): ProxyConfig {
  const plugin = plugins.find(isCredentialProxy);
  if (!plugin) throw new Error('the deployment has no credential proxy');
  return (plugin as CoffrePlugin & { [proxyPlugin]: ProxyConfig })[proxyPlugin];
}

export function mergeProxyRows(config: ProxyConfig, rows: readonly ProxyRow[]) {
  const set = collecting();
  config.code.forEach(set.add);
  const entries = [...config.code];
  const stored = new Map<string, ProxyRow>();
  for (const row of rows) {
    try {
      if (createHash('sha256').update(row.definition).digest('hex') !== row.digest) throw new Error('digest mismatch');
      const entry = config.compile(JSON.parse(row.definition));
      if (entry.definition.name !== row.name) throw new Error('name mismatch');
      set.add(entry);
      entries.push(entry);
      stored.set(row.name, row);
    } catch {
      console.warn('skipping invalid or conflicting stored proxy route', row.name);
    }
  }
  return { entries, stored, maps: set.maps() };
}

export function isCredentialProxy(plugin: CoffrePlugin): boolean {
  return Object.hasOwn(plugin, proxyPlugin);
}

export function credentialProxy(options: CredentialProxyOptions): CoffrePlugin {
  return proxyRoutes(options);
}

export function proxyRoutes(options: ProxyOptions, rows: readonly unknown[] = []): CoffrePlugin {
  const code = [...codeDefinitions(options), ...rows.map((row) => definitionOf(row, options))];
  const maps = proxyOf(code);
  if (options.expose !== undefined) {
    throw new Error("credentialProxy: expose is gone in 0.10, as each key says who sees it: a person's app holds as they are the values they may read. Remove expose, and mark sensitive the keys no person may read (coffre mark <env> sensitive)");
  }
  const generate = checkListed('generate', options.generate ?? {});
  const recheckMs = (options.recheckSeconds ?? 60) * 1000;
  if (!(recheckMs > 0 && recheckMs <= 3_600_000)) throw new Error('credentialProxy: recheckSeconds is above 0, an hour at most');
  const cacheMs = (options.cacheSeconds ?? 60) * 1000;
  if (!Number.isFinite(cacheMs) || cacheMs < 0 || cacheMs > 3_600_000) throw new Error('credentialProxy: cacheSeconds is between 0 and 3600');
  const proxy: Proxy = { ...maps, insecure: options.insecureUpstreams === true, generate, recheckMs, groups: new Map() };
  type Snapshot = { at: number; proxy: Proxy; stored: Map<string, ProxyRow>; digest: string };
  const snapshots = new WeakMap<readonly CoffrePlugin[], { value?: Snapshot; refreshAt: number }>();
  const config: ProxyConfig = { code, compile: (row) => definitionOf(row, options), invalidate: (scope) => snapshots.delete(scope) };
  async function current(coffre: PluginContext) {
    const reader = coffre[proxyReader];
    if (!reader) return { proxy, coffre };
    const { scope } = reader;
    let cache = snapshots.get(scope);
    if (!cache) snapshots.set(scope, cache = { refreshAt: 0 });
    const cached = cache.value;
    const slot = cache;
    const read = async () => {
      const rows = await reader.read();
      const { maps, stored } = mergeProxyRows(config, rows);
      const next = { at: Date.now(), proxy: { ...proxy, ...maps, stored }, stored, digest: proxyRoutesDigest(rows) };
      if (slot.value === cached) slot.value = next;
      return next;
    };
    const now = Date.now();
    if (cached && now - Math.max(cached.at, slot.refreshAt) >= 5000) {
      slot.refreshAt = now;
      reader.track(read().catch(() => { console.warn('proxy route refresh failed'); }));
    }
    const snapshot = cached ?? await read();
    function confirm(routes: string | undefined) {
      if (routes !== snapshot.digest) {
        config.invalidate(scope);
        throw new CoffreError(503, 'unavailable', 'the proxy routes changed; retry the request', 'route_changed');
      }
    }
    async function checked<T>(answer: Promise<T>) {
      try { return await answer; } catch (error) {
        if (error instanceof CoffreError && error.reason === 'route_changed') config.invalidate(scope);
        throw error;
      }
    }
    const confirmed: PluginContext = {
      ...coffre,
      use: (caller, ask) => checked(coffre.use(caller, { ...ask, route: snapshot.stored.get(ask.upstream.credential)?.digest })),
      stands: (caller, ask) => checked(coffre.stands(caller, { ...ask, route: snapshot.stored.get(ask.upstream)?.digest })),
      held: async (caller, path) => { const held = await checked(coffre.held(caller, path)); confirm(held.routes); return held; },
      expose: async (caller, ask) => { const exposed = await checked(coffre.expose(caller, ask)); confirm(exposed.routes); return exposed; },
    };
    return { proxy: snapshot.proxy, coffre: confirmed };
  }
  const plugin: CoffrePlugin = {
    name: 'credential-proxy',
    reservedProjectSlugs: new Set(maps.credentials.keys()),
    routes: {
      prefix: ['/use', '/compute'],
      fetch: async (request, coffre) => {
        try {
          const snapshot = await current(coffre);
          return await serve(request, snapshot.coffre, snapshot.proxy);
        } catch (error) {
          if (error instanceof CoffreError) return relayed(error);
          throw error;
        }
      },
      socket: async (request, coffre) => {
        try {
          const snapshot = await current(coffre);
          return await open(request, snapshot.coffre, snapshot.proxy);
        } catch (error) {
          if (error instanceof CoffreError) return relayed(error);
          throw error;
        }
      },
    },
  };
  return Object.assign(plugin, { [proxyPlugin]: config });
}

type Proxy = ReturnType<typeof proxyOf> & {
  stored?: Map<string, ProxyRow>;
  insecure: boolean;
  generate: Map<string, 'all' | readonly string[]>;
  recheckMs: number;
  groups: Map<string, Group>;
};

type Opened = { values: Record<string, string>; plain: readonly string[] };

async function serve(request: Request, coffre: PluginContext, proxy: Proxy): Promise<Response> {
  const url = new URL(request.url);
  const [, prefix, ...raw] = url.pathname.split('/');
  if (prefix === 'compute' && request.method !== 'POST') return failure(405, 'POST only');
  if (raw.length === 0 || (raw.length === 1 && raw[0] === '')) {
    if (request.method === 'GET') return answer({ proxy: 'coffre', credentials: [...proxy.credentials.keys()] });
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
  const stable = proxy.credentials.get(place[0]!);
  const rawSign = raw.length === 2 && request.method === 'POST' && isRaw(request);
  const named = stable === undefined && raw.length >= 3 ? proxy.credentials.get(place[2]!) : undefined;
  if (stable !== undefined || named !== undefined) {
    const used = await workloadForward(request, coffre, proxy, stable !== undefined ? null : `${place[0]}/${place[1]}`, (stable ?? named)!, raw.slice(stable !== undefined ? 1 : 3), url.search);
    if (used !== null) return used;
  }
  const peeked = new Map<Resolved, Fillable>();
  if (stable !== undefined) {
    const named = place[2] === undefined ? undefined : proxy.credentials.get(place[2]);
    let refused: Response | null = null;
    const found = async (credential: Resolved, rest: string[]) => {
      const read = rawSign ? null : await peekField(request, credential);
      if (read instanceof Response) refused = read;
      else if (read !== null) peeked.set(credential, read);
      return handleIn(request, credential, url, `/${rest.join('/')}`, read instanceof Response ? null : (read?.field.value ?? null));
    };
    const handle = (await found(stable, raw.slice(1))) ?? (named === undefined ? null : await found(named, raw.slice(3))) ?? HANDLE.exec(bearer(request) ?? '')?.[0] ?? null;
    if (handle === null) return refused ?? failure(401, `send the handle \`coffre run\` gave your app where ${stable.name} takes its key, or as x-coffre-handle`);
    const { paths } = await coffre.handle(handle);
    if (raw.length === 1 || !paths.includes(`${place[0]}/${place[1]}`)) {
      const live = paths.filter((path) => path !== null);
      if (paths.length > 1) {
        const urls = live.map((path) => `${coffre.publicUrl}/use/${path}/${stable.name}`).join(' or ');
        return failure(409, `this handle stands in for ${paths.length} environments, and the stable URL is for a run of one: name it${live.length === 0 ? '' : `, ${urls}`}`);
      }
      if (live.length === 0) return failure(409, 'the environment this handle was made for is gone');
      return forward(request, coffre, proxy, live[0]!, stable, raw.slice(1), url.search, peeked.get(stable));
    }
  }
  if (raw.length === 2) {
    if (request.method === 'POST') return compute(request, coffre, proxy, `${place[0]}/${place[1]}`);
    if (request.method !== 'GET') return failure(405, 'GET for the plan, POST to presign or sign');
    return plan(request, coffre, proxy, `${place[0]}/${place[1]}`);
  }
  if (raw.length < 3) return failure(404, 'name /use/<credential>/<path>, or /use/<project>/<environment>/<credential>/<path>');
  const credential = proxy.credentials.get(place[2]!);
  if (credential === undefined && proxy.tunnels.has(place[2]!)) return failure(426, `${place[2]} is a tunnel, a WebSocket \`coffre run\` opens for the app's database driver`);
  if (credential === undefined && proxy.signers.has(place[2]!)) return failure(404, `${place[2]} is a signer, which reaches no upstream: credential(${JSON.stringify(place[2])}).sign(message)`);
  if (credential === undefined && proxy.verifiers.has(place[2]!)) return failure(404, `${place[2]} is a verifier, which reaches no upstream: credential(${JSON.stringify(place[2])}).verify(message, signature)`);
  if (credential === undefined && proxy.ciphers.has(place[2]!)) return failure(404, `${place[2]} is a cipher, which reaches no upstream: credential(${JSON.stringify(place[2])}).encrypt(plaintext)`);
  if (credential === undefined) return failure(404, `this instance has no credential ${JSON.stringify(place[2])}: its deployment's credentialProxy names them`);
  return forward(request, coffre, proxy, `${place[0]}/${place[1]}`, credential, raw.slice(3), url.search, peeked.get(credential));
}

const WHOLE_HANDLE = new RegExp(`^${HANDLE.source}$`);

async function plan(request: Request, coffre: PluginContext, proxy: Proxy, path: string): Promise<Response> {
  const caller = await workloadOf(request, coffre, { place: path, body: await bodyDigest(new Uint8Array(0)) });
  if (caller instanceof Response) return caller;
  if (caller !== null && coffre.bound) return failure(403, 'a call over a service binding uses credentials through coffre and is handed no values: it has no plan', 'bound');
  if (caller !== null) return answering(caller, () => workloadPlan(coffre, proxy, caller, caller.path ?? path));
  const handle = bearer(request);
  if (handle === null || !WHOLE_HANDLE.test(handle)) return failure(401, 'send the handle `coffre run` made as a bearer token');
  const read = readOf(proxy, path);
  const { personal, items: held } = await coffre.held(handle, read);
  const usable = new Map(held.flatMap((item) => ('refused' in item ? [] : [[item.key, item.nature] as const])));
  const holds = (key: string) => usable.has(key);
  const using = [...proxy.credentials.values()].filter((credential) => credential.keys.every(holds));
  const signers = keyed(proxy).filter(([, signer]) => holds(signer.key));
  const tunnels = [...proxy.tunnels].filter(([, tunnel]) => holds(tunnel.key));
  const covered = new Set([...using.flatMap((credential) => credential.keys), ...signers.map(([, signer]) => signer.key), ...tunnels.map(([, tunnel]) => tunnel.key)]);
  const plain = new Set([...usable].filter(([, nature]) => nature === 'plain').map(([key]) => key));
  const filled = new Set([...signers.map(([, signer]) => signer.key), ...tunnels.map(([, tunnel]) => tunnel.key), ...using.filter((credential) => !carriesHandle(credential.inject, plain)).flatMap((credential) => credential.keys)]);
  const asked = [...usable].filter(([key, nature]) => (nature === 'plain' && !filled.has(key)) || (nature !== 'sensitive' && !covered.has(key))).map(([key]) => key);
  const exposed = asked.length === 0 ? null : await coffre.expose(handle, { path: read, keys: asked });
  const env: Record<string, string> = Object.create(null);
  const credentials: Record<string, string> = {};
  const placed = new Set<string>();
  for (const credential of using) {
    credentials[credential.name] = `${coffre.publicUrl}/use/${path}/${credential.name}`;
    const placeholder = credential.placeholder === undefined ? handle : await shaped(coffre, credential, handle, read);
    const reaches = !(forEnvironment(credential, read) instanceof Response);
    for (const key of credential.keys) {
      if (!reaches && placed.has(key)) continue;
      env[key] = placeholder;
      placed.add(key);
    }
  }
  for (const [key, value] of Object.entries(exposed?.values ?? {})) {
    if (filled.has(key) || (covered.has(key) && !exposed!.plain.includes(key))) continue;
    env[key] = value;
    placed.add(key);
  }
  for (const [name, signer] of signers) {
    credentials[name] = `${coffre.publicUrl}/use/${path}/${name}`;
    env[signer.key] = handle;
    placed.add(signer.key);
  }
  const listeners: Record<string, { key: string; url: string }> = {};
  for (const [name, tunnel] of tunnels) {
    listeners[name] = { key: tunnel.key, url: `${coffre.publicUrl.replace(/^http/, 'ws')}/use/${path}/${name}` };
    delete env[tunnel.key];
    placed.add(tunnel.key);
  }
  const making = proxy.generate.get(path.replace(/@me$/, ''));
  const generate: Record<string, { recipe: string; replaces: string; sensitivity: 'secret' }> = {};
  const generates = (key: string) => making === 'all' || making?.includes(key) === true;
  for (const item of held) {
    if ('refused' in item || !generates(item.key) || placed.has(item.key) || item.recipe === null || !makesOne(item.recipe)) continue;
    if (item.own && item.nature === 'sensitive') continue;
    generate[item.key] = { recipe: item.recipe, replaces: item.versionId, sensitivity: 'secret' };
  }
  return answer({
    environment: personal ? `${path.replace(/@me$/, '')}@me` : path,
    env: { ...env },
    credentials,
    tunnels: listeners,
    left: held.map((item) => item.key).filter((key) => !placed.has(key)),
    ...(making === undefined ? {} : { generate }),
  });
}

function makesOne(recipe: string): boolean {
  try {
    return parseRecipe(recipe).kind !== 'pair';
  } catch {
    return false;
  }
}

async function workloadPlan(coffre: PluginContext, proxy: Proxy, caller: WorkloadUse, path: string): Promise<Response> {
  const exposed: Exposed = await coffre.expose(caller, { path, keys: null });
  const keys = [...Object.keys(exposed.values), ...Object.keys(exposed.refused)].sort();
  const holds = (wanted: readonly string[]) => wanted.every((key) => keys.includes(key));
  return answer({
    environment: path,
    values: { ...exposed.values },
    credentials: [...[...proxy.credentials.values()].filter((credential) => holds(credential.keys)).map((credential) => credential.name), ...keyed(proxy).filter(([, signer]) => holds([signer.key])).map(([name]) => name)],
    tunnels: Object.fromEntries([...proxy.tunnels].filter(([, tunnel]) => holds([tunnel.key])).map(([name, tunnel]) => [name, { key: tunnel.key, url: `${coffre.publicUrl.replace(/^http/, 'ws')}/use/${path}/${name}` }])),
    useOnly: keys.filter((key) => !Object.hasOwn(exposed.values, key)),
  });
}

async function shaped(coffre: PluginContext, credential: Resolved, handle: string, path: string): Promise<string> {
  const placeholder = credential.placeholder!;
  if (placeholder.kind === 'prefix') return `${placeholder.prefix}${handle}`;
  if (forEnvironment(credential, path) instanceof Response) return handle;
  const key = credential.keys[0]!;
  const used = await coffre.use(handle, { path, keys: [key], purpose: 'use', upstream: { credential: credential.name } });
  const real = claimsOf(used.values[key]);
  if (real === null) throw new CoffreError(409, 'conflict', `${path}'s ${key} is no JWT, which ${credential.name}'s placeholder copies its claims from`);
  const { expiresAt } = await coffre.handle(handle);
  const claims = Object.fromEntries(placeholder.claims.filter((claim) => Object.hasOwn(real, claim)).map((claim) => [claim, real[claim]]));
  return `${UNSIGNED}.${base64url(new TextEncoder().encode(JSON.stringify({ ...claims, exp: Math.floor(Date.parse(expiresAt) / 1000) })))}.${handle}`;
}

function claimsOf(token: string | undefined): Record<string, unknown> | null {
  const parts = token?.split('.') ?? [];
  if (parts.length !== 3) return null;
  try {
    const claims: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Uint8Array.from(atob(parts[1]!.replace(/-/g, '+').replace(/_/g, '/')), (char) => char.charCodeAt(0))));
    return typeof claims === 'object' && claims !== null && !Array.isArray(claims) ? (claims as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

function keyed(proxy: Proxy): [string, Signer | Cipher][] {
  return [...proxy.signers, ...proxy.verifiers, ...proxy.ciphers];
}

function carriesHandle(inject: Inject, plain: ReadonlySet<string>): boolean {
  const slots = inject.kind === 'basic' ? [inject.user, inject.password] : inject.kind === 'sigv4' ? [inject.accessKeyId] : [inject.template];
  return slots.some((slot) => [...slot.matchAll(TEMPLATE_KEY)].some((match) => !plain.has(match[1]!)));
}

function base64url(bytes: Uint8Array): string {
  return btoa(binary(bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function readOf(proxy: Proxy, path: string): string {
  return proxy.generate.has(path) ? `${path}@me` : path;
}

function longest(signer: Signer | Cipher): number {
  return signer.kind === 'private-key' ? MESSAGE_BYTES : (signer.maxBytes ?? MESSAGE_BYTES);
}

const sized = (bytes: number) => (bytes % 1024 ** 2 === 0 ? `${bytes / 1024 ** 2} MiB` : bytes % 1024 === 0 ? `${bytes / 1024} KiB` : `${bytes} bytes`);

type Located = Resolved & { base: URL };
type Aim = { target: URL; under: string; relative: string; slot: number; checks: BodyCheck | null };

function climbs(segment: string): boolean {
  const read = bytesOf(segment);
  return /[/\\\x00-\x1f\x7f\xc0\xc1]/.test(read) || /^\.{1,2}[ \t]*$/.test(read.split(';')[0]!) || (read !== segment && climbs(read));
}

function targetOf(base: URL, checked: Omit<Aim, 'target' | 'under'>, hasPath: boolean, search: string): Aim | Response {
  const under = base.pathname.replace(/\/$/, '');
  const pathname = hasPath ? under + checked.relative : base.pathname;
  const target = new URL(base);
  target.pathname = pathname;
  target.search = search;
  if (target.pathname !== pathname) return failure(400, 'the request path changes when appended to the upstream');
  return { ...checked, target, under };
}

function forEnvironment(credential: Resolved, path: string): Located | Response {
  if (credential.base instanceof URL) return { ...credential, base: credential.base };
  const { environment } = placeOf(path);
  const base = credential.base.get(environment);
  if (base === undefined) return failure(403, `${credential.name} has no upstream for ${environment}, only for ${[...credential.base.keys()].join(', ')}: the deployment's credentialProxy names each environment's`, 'no_upstream');
  return { ...credential, base };
}

type Ruled = { verdict: 'allow' | 'deny'; methods: ReadonlySet<string> | null; segments: readonly string[]; rest: boolean; said: string; body?: BodyCheck };

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

const segmentMatches = (pattern: string, segment: string) => (pattern === '*' ? segment !== '' : pattern === '{uuid}' ? UUID.test(segment) : pattern === segment);

function ruledOut(credential: Resolved, method: string, relative: string): Response | Ruled | null {
  if (credential.ruled === undefined) return null;
  const rule = deciding(credential.ruled, method, relative);
  if (rule?.verdict === 'allow') return rule;
  const asked = `${method.toUpperCase()} ${relative}`;
  return failure(403, rule === undefined ? `${credential.name} has no rule that allows ${asked}` : `${credential.name} refuses ${asked}: ${rule.said}`, 'rule');
}

function checkedBody(request: Request, credential: Resolved, relative: string, checks: BodyCheck, body: Uint8Array | undefined, path: string): Uint8Array<ArrayBuffer> | Response {
  const asked = `${request.method.toUpperCase()} ${relative}`;
  if (body === undefined || body.length === 0 || parseContentType(request) !== JSON_TYPE) {
    return failure(403, `${credential.name} allows ${asked} with a JSON body it checks: application/json, UTF-8 and not compressed`, 'rule');
  }
  let value: unknown;
  let text: string;
  try {
    value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body));
    text = JSON.stringify(value);
  } catch {
    return failure(403, `${credential.name} allows ${asked} with a JSON body it checks, and this one is no JSON`, 'rule');
  }
  const normalize = (n: number) => Number.isFinite(n) ? n || 0 : null;
  if (typeof value === 'number') value = normalize(value);
  else if (value !== null && typeof value === 'object') {
    const pending = [value as Record<string, unknown>];
    while (pending.length > 0) {
      const parent = pending.pop()!;
      for (const [key, child] of Object.entries(parent)) {
        if (typeof child === 'number') parent[key] = normalize(child);
        else if (child !== null && typeof child === 'object') pending.push(child as Record<string, unknown>);
      }
    }
  }
  return passes(checks, value, placeOf(path)) ? new TextEncoder().encode(text) : failure(403, `${credential.name} refuses ${asked}: its body is none its allow takes`, 'rule');
}

function parseContentType(request: Request): string | null {
  if (!/^(identity)?$/i.test(request.headers.get('content-encoding') ?? '')) return null;
  const type = request.headers.get('content-type') ?? '';
  const end = type.indexOf(';');
  if (end === -1) return type.trim().toLowerCase();
  const parameter = /;((?:[^";]|"(?:[^"\\]|\\.)*")*)(?=;|$)/y;
  parameter.lastIndex = end;
  while (parameter.lastIndex < type.length) {
    const match = parameter.exec(type);
    if (!match) return null;
    const part = match[1]!;
    if (/^\s*charset\s*(?:=|$)/i.test(part) && !/^\s*charset\s*=\s*(?:utf-8|"utf-8")\s*$/i.test(part)) return null;
  }
  return type.slice(0, end).trim().toLowerCase();
}

const JSON_TYPE = 'application/json';

function passes(checks: BodyCheck, value: unknown, place: Place): boolean {
  try {
    return checks(value, place) === true;
  } catch {
    return false;
  }
}

function deciding(ruled: readonly Ruled[], method: string, relative: string): Ruled | undefined {
  const asked = method.toUpperCase();
  const segments = relative.split('/').slice(1);
  return ruled.find((each) => (each.methods === null || each.methods.has(asked))
    && (each.rest ? segments.length >= each.segments.length : segments.length === each.segments.length)
    && each.segments.every((pattern, at) => segmentMatches(pattern, segments[at]!)));
}

export function decide(rules: readonly Rule[], method: string, path: string, sent?: { body: unknown; place: string }): { allowed: boolean; rule: string | null } {
  const rule = deciding(rulesOf('rules', rules), method, path);
  const text = sent === undefined ? undefined : JSON.stringify(sent.body);
  const allowed = rule?.verdict === 'allow' && (rule.body === undefined || (text !== undefined && passes(rule.body, JSON.parse(text), placeOf(sent!.place))));
  return { allowed, rule: rule?.said ?? null };
}

function rulesOf(name: string, rules: unknown): Ruled[] {
  if (!Array.isArray(rules) || rules.length === 0) throw new Error(`credentialProxy: ${name}'s rules are a list of allow(…) and deny(…), at least one: with none it would be used for nothing`);
  return rules.map((rule: unknown) => {
    const { verdict, methods, path, body } = (typeof rule === 'object' && rule !== null ? rule : {}) as Partial<Rule>;
    const listed = methods === '*' ? null
      : Array.isArray(methods) && methods.length > 0 && methods.every((method) => typeof method === 'string' && /^[A-Za-z]+$/.test(method)) ? new Set(methods.map((method: string) => method.toUpperCase()))
      : undefined;
    if ((verdict !== 'allow' && verdict !== 'deny') || listed === undefined || typeof path !== 'string') {
      throw new Error(`credentialProxy: ${name}'s rules are each allow(methods, pattern) or deny(methods, pattern), methods 'GET', ['PATCH', 'DELETE'] or '*'; got ${JSON.stringify(rule)}`);
    }
    const said = `${verdict}(${listed === null ? '*' : [...listed].join(', ')}, ${path}${body === undefined ? '' : ', { body }'})`;
    if (body !== undefined && (verdict !== 'allow' || typeof body !== 'function')) throw new Error(`credentialProxy: ${name}'s ${said}: body is an allow's, a function of the parsed JSON body that answers true to let it go`);
    if (!path.startsWith('/')) throw new Error(`credentialProxy: ${name}'s ${said} is for a path under the upstream: it starts with /`);
    const segments = path.split('/').slice(1);
    const rest = segments.at(-1) === '**';
    if (rest) segments.pop();
    for (const segment of segments) {
      if (segment === '*' || segment === '{uuid}') continue;
      if (!/^[A-Za-z0-9._~!$&'()+,;=:@%-]*$/.test(segment) || /^\.{1,2}$/.test(segment)) {
        throw new Error(`credentialProxy: ${name}'s ${said}: a segment is one as the app sends it, *, {uuid}, or ** last; got ${JSON.stringify(segment)}`);
      }
    }
    return { verdict, methods: listed, segments, rest, said, ...(body === undefined ? {} : { body }) };
  });
}

function aim(request: Request, credential: Resolved, rest: string[], search: string): Omit<Aim, 'target' | 'under'> | Response {
  if (rest.some(climbs)) return failure(400, 'the path may not climb out of the credential\'s upstream');
  const relative = `/${rest.join('/')}`;
  if (credential.methods !== undefined && !credential.methods.includes(request.method)) return failure(405, `${credential.name} takes ${credential.methods.join(', ')}`);
  if (credential.paths !== undefined && !credential.paths.some((prefix) => relative === prefix || relative.startsWith(prefix.endsWith('/') ? prefix : `${prefix}/`))) {
    return failure(403, `${credential.name} is not for ${relative}`);
  }
  const ruled = ruledOut(credential, request.method, relative);
  if (ruled instanceof Response) return ruled;
  const slot = credential.framed === undefined ? -1 : pathSlot(credential.framed, relative);
  if (credential.framed !== undefined && slot === -1) return failure(400, `${credential.name} takes its key in a segment of the path, and this path has none`);
  if (credential.inject.kind === 'sigv4') {
    const query = new URLSearchParams(search);
    if (query.has('X-Amz-Signature') || query.has('X-Amz-Credential')) return failure(400, `a presigned URL signs with the real key: ${credential.name} takes requests the SDK signs in their headers`);
    const hash = request.headers.get('x-amz-content-sha256') ?? '';
    if (hash.startsWith('STREAMING-') || /aws-chunked/i.test(request.headers.get('content-encoding') ?? '')) {
      return failure(400, `aws-chunked uploads chain their chunks' signatures from the real key: set requestChecksumCalculation: 'WHEN_REQUIRED' in the SDK, for UNSIGNED-PAYLOAD or a literal hash`);
    }
    if (hash !== '' && hash !== 'UNSIGNED-PAYLOAD' && !/^[0-9a-f]{64}$/.test(hash)) return failure(400, 'x-amz-content-sha256 is a SHA-256, hex, or UNSIGNED-PAYLOAD');
  }
  return { relative, slot, checks: ruled?.body ?? null };
}

type Carried = { body: Uint8Array<ArrayBuffer> | undefined; streamed: boolean; declared: string; digest: string | null };

async function carried(request: Request, credential: Resolved, checks: BodyCheck | null): Promise<Carried | Response> {
  const declared = request.headers.get('content-length') ?? '';
  const field = inBody(credential.inject) || checks !== null;
  const amz = credential.inject.kind === 'sigv4' && request.headers.has('x-amz-content-sha256');
  let digest: string | null = null;
  try {
    digest = amz ? null : declaredDigest(request.headers.get('content-digest') ?? '');
  } catch (error) {
    return failure(400, (error as Error).message);
  }
  const streamed = !field && (amz || (digest !== null && Number(declared) > 0)) && request.body !== null && /^\d+$/.test(declared);
  if (streamed && amz && Number(declared) > MAX_STREAM_BYTES) return failure(413, `an upload through the proxy carries at most ${MAX_STREAM_BYTES / 1024 ** 3} GiB: send a larger one in parts`);
  if (streamed && !amz && Number(declared) > MAX_DIGESTED_BODY) {
    return failure(413, `a body that declares its digest streams through the proxy up to ${MAX_DIGESTED_BODY / 1024 / 1024} MiB, under the 100 MB a Cloudflare zone takes: send a larger one in parts`);
  }
  const body = request.method === 'GET' || request.method === 'HEAD' || streamed ? undefined : await boundedBody(request, field ? MAX_FIELD_BODY : MAX_BODY_BYTES);
  if (body === null && field) return failure(413, `${credential.name} ${checks === null ? 'fills a field of' : 'checks'} a body read whole, ${MAX_FIELD_BODY / 1024} KiB at most`);
  if (body === null) {
    return failure(413, `a request through the proxy carries at most ${MAX_BODY_BYTES / 1024 / 1024} MiB read whole; one that says its length and declares its SHA-256 streams, up to ${MAX_DIGESTED_BODY / 1024 / 1024} MiB: Content-Digest: sha-256=:<base64>:, as coffre serve and @coffre/client/workload send it, or x-amz-content-sha256 through an AWS-signed credential`);
  }
  if (digest !== null && !streamed && (await bodyDigest(body ?? new Uint8Array(0))) !== digest) return failure(400, 'the body is not what its Content-Digest says');
  return { body, streamed, declared: streamed ? String(Number(declared)) : declared, digest };
}

async function forward(request: Request, coffre: PluginContext, proxy: Proxy, path: string, named: Resolved, rest: string[], search: string, peeked?: Fillable): Promise<Response> {
  const credential = forEnvironment(named, path);
  if (credential instanceof Response) return credential;
  const checked = aim(request, credential, rest, search);
  if (checked instanceof Response) return checked;
  const aimed = targetOf(credential.base, checked, rest.length !== 0, search);
  if (aimed instanceof Response) return aimed;
  const headers = outbound(request, null);
  const override = overrideRefused(methodLimit(credential), credential.name, headers, aimed.target.search);
  if (override !== null) return override;
  const { target, relative } = aimed;
  const inject = credential.inject;
  const early = peeked ?? (inBody(inject) ? await fillable(request, credential, inject) : null);
  if (early instanceof Response) return early;
  const field = early?.field ?? null;
  const handle = handleIn(request, credential, target, relative, field?.value ?? null);
  if (handle === null) return failure(401, `send what \`coffre run\` gave your app for its key where ${credential.name} takes it, or the handle as x-coffre-handle`);
  if (field !== null && handleOf(credential, field.value) !== handle) return failure(400, `the handle is not in the field where ${credential.name} takes its key`);
  if (inject.kind === 'path' && handleOf(credential, appSegment(credential, relative) ?? '') !== handle) {
    return failure(400, `the handle is not in the segment of the path where ${credential.name} takes its key`);
  }
  const given = inject.kind === 'query' ? target.searchParams.get(inject.name) : null;
  const back = inject.kind !== 'query' ? null : given !== null && handleOf(credential, given) === handle ? given
    : credential.placeholder === undefined ? handle : render(inject.template, { [credential.keys[0]!]: credential.placeholder.kind === 'prefix' ? `${credential.placeholder.prefix}${handle}` : `${UNSIGNED}.e30.${handle}` });
  const carrying = early?.content ?? (await carried(request, credential, aimed.checks));
  if (carrying instanceof Response) return carrying;
  const body = aimed.checks === null ? carrying.body : checkedBody(request, credential, relative, aimed.checks, carrying.body, path);
  if (body instanceof Response) return body;
  if (aimed.checks !== null) headers.set('content-type', JSON_TYPE);
  const content = { ...carrying, body };
  const opened = await valuesFor(coffre, proxy, handle, path, credential, target);
  return send(request, credential, { ...aimed, ...content, opened, headers, proxied: `${coffre.publicUrl}/use/${path}/${credential.name}`, back, field, secret: { pattern: HANDLE, length: HANDLE_LENGTH, what: 'the handle' } });
}

const sent = (name: string) => !DROPPED.has(name) && !name.startsWith('cf-') && !name.startsWith('x-forwarded-');

function outbound(request: Request, signed: readonly string[] | null): Headers {
  const headers = new Headers();
  for (const [name, value] of request.headers) if ((signed === null || signed.includes(name)) && sent(name)) headers.set(name, value);
  return headers;
}

const OVERRIDE_HEADERS = new Set(['x-http-method-override', 'x-http-method', 'x-method-override', 'x-dw-http-method-override']);
const OVERRIDE_KEYS = new Set([...OVERRIDE_HEADERS, '-method', '-httpmethod', '$httpmethod']);

const overrideIn = (names: Iterable<string>, overrides: ReadonlySet<string>) => [...names].find((name) => overrides.has(name.trim().toLowerCase().replace(/[_.]/g, '-')));

function overrideRefused(limit: string | undefined, who: string, headers: Headers, search: string, narrowed = false): Response | null {
  if (limit === undefined) return null;
  const named = overrideIn(headers.keys(), OVERRIDE_HEADERS) ?? overrideIn([...search.slice(1).matchAll(/[^&;]+/g)].map(([pair]) => bytesOf(pair.split('=', 1)[0]!.replace(/\+/g, ' '))), OVERRIDE_KEYS);
  if (named === undefined) return null;
  const said = `${who} ${limit}, and this request names a method in \`${named}\`, which an upstream may act on instead of its own`;
  return narrowed ? failure(403, said, 'narrowed') : failure(405, said);
}

const takes = (methods: readonly string[] | undefined) => (methods === undefined ? undefined : `takes ${methods.join(', ')} alone`);

const methodLimit = (credential: Resolved) => takes(credential.methods) ?? (credential.ruled === undefined ? undefined : 'holds each method to its rules');

function sessionToken(request: Request): string | null {
  return SESSION.exec(request.headers.get('authorization') ?? '')?.[1] ?? null;
}

const SESSION = /^DPoP\s+(coffre_wl_\S+)$/i;

async function workloadOf(request: Request, coffre: PluginContext, at: WorkloadAt): Promise<WorkloadUse | Response | null> {
  return refused(coffre.workload(request, at));
}

function nonced(response: Response, caller: WorkloadUse | null): Response {
  if (caller === null || caller.nonce === null) return response;
  const headers = new Headers(response.headers);
  headers.set('dpop-nonce', caller.nonce);
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

async function refused<T>(asking: Promise<T>): Promise<T | Response> {
  try {
    return await asking;
  } catch (error) {
    if (error instanceof WorkloadRefused) return error.response;
    throw error;
  }
}

async function workloadForward(request: Request, coffre: PluginContext, proxy: Proxy, path: string | null, credential: Resolved, rest: string[], search: string): Promise<Response | null> {
  if (!coffre.bound && sessionToken(request) === null) return null;
  const checked = aim(request, credential, rest, search);
  if (checked instanceof Response) return checked;
  const queried = overrideRefused(methodLimit(credential), credential.name, new Headers(), search);
  if (queried !== null) return queried;
  const content = await carried(request, credential, checked.checks);
  if (content instanceof Response) return content;
  const amz = content.digest === null && credential.inject.kind === 'sigv4' ? request.headers.get('x-amz-content-sha256') : null;
  const declared = content.digest ?? amz;
  const length = content.streamed ? Number(content.declared) : (content.body?.byteLength ?? 0);
  const declaring = declared === null || length === 0 ? null : content.digest !== null ? 'content-digest' : 'x-amz-content-sha256';
  const body = coffre.bound && credential.inject.kind !== 'sigv4' ? undefined : await bodyLine({ declared, length, bytes: content.body ?? null });
  if (amz !== null && length !== 0 && !content.streamed && body !== UNSIGNED_BODY && body !== (await bodyDigest(content.body!))) return failure(400, 'the body is not what its x-amz-content-sha256 says');
  const caller = await workloadOf(request, coffre, { place: path, body, ...countsOf(credential.name, credential.limit) });
  if (caller === null || caller instanceof Response) return caller;
  return answering(caller, async () => {
    if (declaring !== null && caller.hdr !== null && !caller.hdr.includes(declaring)) {
      return failure(400, `${declaring} says what binds the body, so the proof signs it: name it in hdr`);
    }
    if (caller.path === null) return failure(409, `name the environment, ${coffre.publicUrl}/use/<project>/<environment>/${credential.name}: this session was made for none, several, or one since deleted`);
    const bound = forEnvironment(credential, caller.path);
    if (bound instanceof Response) return bound;
    const aimed = targetOf(bound.base, checked, rest.length !== 0, search);
    if (aimed instanceof Response) return aimed;
    const going = aimed.checks === null ? content.body : checkedBody(request, credential, aimed.relative, aimed.checks, content.body, caller.path);
    if (going instanceof Response) return going;
    const field = inBody(credential.inject) ? fieldIn(request, content.body, credential.name, credential.inject) : null;
    if (field instanceof Response) return field;
    const headers = outbound(request, caller.hdr);
    if (aimed.checks !== null) headers.set('content-type', JSON_TYPE);
    const override = overrideRefused(methodLimit(credential), credential.name, headers, aimed.target.search);
    if (override !== null) return override;
    const used = await coffre.use(caller, { path: caller.path, keys: credential.keys, purpose: 'use', upstream: sentTo(bound, aimed.target) });
    const constraints = used.workload?.constraints ?? null;
    if (!constraintsAllow(constraints, { place: caller.path, credential: credential.name, request: { method: request.method, url: aimed.target } })) {
      return failure(403, `this narrowed session may not ${request.method} ${aimed.relative} through ${credential.name}`, 'narrowed');
    }
    const narrowed = overrideRefused(takes(constraints?.methods), 'this narrowed session', headers, aimed.target.search, true);
    if (narrowed !== null) return narrowed;
    if (!coffre.bound && body === UNSIGNED_BODY && used.workload?.policy.unsignedUploads !== true) {
      return failure(403, "an unsigned upload (UNSIGNED-PAYLOAD) binds no body to its proof, and this workload's binding does not say unsignedUploads: send x-amz-content-sha256 as the body's SHA-256", 'unsigned_upload');
    }
    const proxied = `${coffre.publicUrl}/use/${path === null ? '' : `${path}/`}${credential.name}`;
    const token = coffre.bound ? null : sessionToken(request)!;
    const secret = token === null
      ? { pattern: COFFRE_TOKEN, length: HANDLE_LENGTH, what: 'a coffre token' }
      : { pattern: new RegExp(token.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')), length: token.length, what: 'the session token' };
    return send(request, bound, { ...aimed, ...content, body: going, opened: { values: used.values, plain: used.plain }, headers, proxied, back: null, field, secret, payload: body });
  });
}

async function answering(caller: WorkloadUse, work: () => Promise<Response>): Promise<Response> {
  try {
    return nonced(await work(), caller);
  } catch (error) {
    if (!(error instanceof CoffreError)) throw error;
    return nonced(relayed(error), caller);
  }
}

async function compute(request: Request, coffre: PluginContext, proxy: Proxy, path: string | null): Promise<Response> {
  if (isRaw(request)) return signRaw(request, coffre, proxy, path);
  const raw = await boundedBody(request, Math.ceil(proxy.messageBytes / 3) * 4 + MAX_BATCH_ITEMS * 576);
  if (raw === null) return failure(413, `a message to sign or verify is at most ${sized(proxy.messageBytes)} here as JSON; a longer one to an hmac() signer whose maxBytes takes it goes raw, its bytes as the body: POST ?sign=<signer>, Content-Type: application/octet-stream, as @coffre/client sends it; a cipher's encrypt and decrypt have no raw form`);
  type Asked = Partial<Record<Operation, Record<string, unknown>>>;
  let asked: Asked | null = null;
  try {
    const parsed: unknown = JSON.parse(new TextDecoder().decode(raw ?? new Uint8Array(0)));
    if (typeof parsed === 'object' && parsed !== null) asked = parsed as Asked;
  } catch {
    asked = null;
  }
  const operation = OPERATIONS.find((one) => asked?.[one] !== undefined);
  if (asked === null || operation === undefined) {
    return failure(400, 'send { presign: { credential, path, method, expiresIn } }, { sign: { credential, message, purpose?, format? } }, { verify: { credential, message, signature, version?, purpose? } }, { encrypt: { credential, plaintext, aad?, purpose? } }, { decrypt: { credential, iv, ciphertext, tag, aad?, version?, purpose? } }, { rewrap: { credential, iv, ciphertext, tag, version, aad?, purpose? } } or { jwks: { credential } } as JSON');
  }
  if ((asked.sign?.items !== undefined || asked.verify?.items !== undefined) && Object.keys(asked).length !== 1) {
    return failure(400, 'send a single sign or verify operation in a batch request');
  }
  const given = asked[operation] ?? {};
  const name = typeof given.credential === 'string' ? given.credential : '';
  const signer = operation === 'sign' || operation === 'jwks' ? proxy.signers.get(name) : operation === 'verify' ? (proxy.verifiers.get(name) ?? proxy.signers.get(name)) : undefined;
  const credential = operation === 'presign' ? proxy.credentials.get(name) : undefined;
  const cipher = operation === 'encrypt' || operation === 'decrypt' || operation === 'rewrap' ? proxy.ciphers.get(name) : undefined;
  if (operation === 'sign' && signer === undefined) return failure(404, `sign names a signer of this instance's: its deployment's credentialProxy names them, signers: { … }${heldAs(proxy, name)}`);
  if (operation === 'jwks' && signer?.kind !== 'private-key') return failure(404, `jwks names a privateKey() signer of this instance's: its deployment's credentialProxy names them, signers: { … }${signer?.kind === 'hmac' ? `; ${name} is an hmac() signer, which has no public key` : heldAs(proxy, name)}`);
  if (operation === 'verify' && signer?.kind !== 'hmac') return failure(404, `verify names a verifier of this instance's, or a signer of its that is hmac(…): its deployment's credentialProxy names them, verifiers: { … }${proxy.ciphers.has(name) ? heldAs(proxy, name) : ''}`);
  if ((operation === 'encrypt' || operation === 'decrypt' || operation === 'rewrap') && cipher === undefined) return failure(404, `${operation} names a cipher of this instance's: its deployment's credentialProxy names them, ciphers: { … }${heldAs(proxy, name)}`);
  if (operation === 'presign' && credential?.inject.kind !== 'sigv4') return failure(404, 'presign names a credential of this instance\'s that signs with sigv4()');
  const run = (who: User, at: string) =>
    operation === 'presign' ? presign(coffre, proxy, at, who, credential!, given)
      : operation === 'sign' ? sign(coffre, proxy, at, who, name, signer!, given)
        : operation === 'jwks' ? jwks(coffre, proxy, at, who, name, signer as Extract<Signer, { kind: 'private-key' }>, given)
          : operation === 'verify' ? verify(coffre, proxy, at, who, name, signer as Hmac, given)
            : crypt(coffre, proxy, at, who, name, cipher!, operation, given);
  const proof = coffre.bound || WHOLE_HANDLE.test(bearer(request) ?? '') ? {} : { body: await bodyDigest(raw ?? new Uint8Array(0)) };
  return asCaller(request, coffre, path, { place: path, ...proof, ...countsOf(name, (signer ?? cipher ?? credential!).limit) }, run);
}

const OPERATIONS = ['presign', 'sign', 'verify', 'encrypt', 'decrypt', 'rewrap', 'jwks'] as const;
type Operation = (typeof OPERATIONS)[number];

type User = string | WorkloadUse;

async function asCaller(request: Request, coffre: PluginContext, path: string | null, at: WorkloadAt, run: (who: User, at: string) => Promise<Response>): Promise<Response> {
  const caller = await workloadOf(request, coffre, at);
  if (caller instanceof Response) return caller;
  if (caller !== null) return answering(caller, async () => (caller.path === null ? failure(409, 'name the environment, POST /compute/<project>/<environment>: this session reaches none, or several, or one gone') : run(caller, caller.path)));
  const handle = bearer(request);
  if (handle === null || !WHOLE_HANDLE.test(handle)) return failure(401, 'send the handle `coffre run` made as a bearer token');
  if (path !== null) return run(handle, path);
  const { paths } = await coffre.handle(handle);
  if (paths.length !== 1 || !paths[0]) return failure(409, 'name the environment, POST /compute/<project>/<environment>');
  return run(handle, paths[0]);
}

async function used(coffre: PluginContext, proxy: Proxy, path: string, who: User, name: string, keys: string[], request?: { method: string; url: URL }, version?: number | 'live', includeVersions?: number[]): Promise<Used> {
  const upstream = { credential: name, ...(request === undefined ? {} : { host: request.url.hostname }) };
  const opened = await coffre.use(who, { path: typeof who === 'string' ? readOf(proxy, path) : path, keys, purpose: 'use', upstream, ...(version === undefined ? {} : { version }), ...(includeVersions === undefined ? {} : { includeVersions }) });
  if (!constraintsAllow(opened.workload?.constraints ?? null, { place: path, credential: name, ...(request === undefined ? {} : { request }) })) {
    throw new CoffreError(403, 'forbidden', `this narrowed session may not ${request === undefined ? 'use' : `${request.method} ${request.url.pathname} through`} ${name}`, 'narrowed');
  }
  return opened;
}

const MOST_VERSION = 2 ** 31 - 1;

function parseVersion(given: unknown): number | undefined | null {
  if (given === undefined) return undefined;
  return typeof given === 'number' && Number.isSafeInteger(given) && given >= 1 && given <= MOST_VERSION ? given : null;
}

function explicitVersions(items: readonly { version: number | undefined }[]): number[] {
  return [...new Set(items.flatMap(item => item.version === undefined ? [] : [item.version]))].sort((a, b) => a - b);
}

function checkedPurpose(hkdf: boolean | undefined, given: unknown, name: string): { ok: true; purpose: string | undefined } | { ok: false; response: Response } {
  if (hkdf === true) {
    const purpose = parsePurpose(given);
    if (purpose === null) return { ok: false, response: failure(400, `${name} derives keys with HKDF: send a non-empty printable ASCII purpose (1 to 128 characters)`) };
    return { ok: true, purpose };
  }
  if (given !== undefined) return { ok: false, response: failure(400, `${name} does not derive keys with HKDF: omit purpose, or enable hkdf: true on ${name}`) };
  return { ok: true, purpose: undefined };
}

function liveEntries(opened: Used, key: string): UsedVersion[] {
  return opened.live?.[key] ?? [{
    value: opened.values[key]!,
    version: opened.versions?.[key]?.version ?? 1,
    currentVersion: opened.versions?.[key]?.currentVersion ?? 1,
    plain: opened.plain.includes(key),
  }];
}

async function sign(coffre: PluginContext, proxy: Proxy, path: string, who: User, name: string, signer: Signer, asked: Record<string, unknown>): Promise<Response> {
  if (asked.items !== undefined) {
    if (signer.kind !== 'hmac') return failure(400, 'batch sign is only available for HMAC signers');
    return hmacBatch(coffre, proxy, path, who, name, signer, 'sign', asked);
  }
  if (asked.version !== undefined) return failure(400, 'sign always uses the current version: omit version');
  if (asked.format !== undefined && asked.format !== 'der' && asked.format !== 'p1363') {
    return failure(400, "sign format must be 'der' or 'p1363'");
  }
  const format = asked.format as SignatureFormat | undefined;
  const message = messageOf(asked.message);
  if (message === null) return failure(400, 'sign a message given as base64url');
  if (message.byteLength > MAX_MESSAGE_BYTES) return failure(413, `a message to sign as JSON is ${sized(MAX_MESSAGE_BYTES)} at most; a longer one to an hmac() signer whose maxBytes takes it goes raw, its bytes as the body: POST ?sign=${name}, Content-Type: application/octet-stream`);
  if (message.byteLength > longest(signer)) return failure(413, `${name} signs a message of ${sized(longest(signer))} at most${signer.kind === 'hmac' ? ': its hmac()\'s maxBytes takes a longer one' : ''}`);
  if (signer.kind === 'hmac') {
    if (format !== undefined) return failure(400, `${name} signs with HMAC and does not take format`);
    const purpose = checkedPurpose(signer.hkdf, asked.purpose, name);
    if (!purpose.ok) return purpose.response;
    const { secret, version } = await hmacSecret(coffre, proxy, path, who, name, signer, purpose.purpose);
    return answer({
      signature: await hmacSign(await importHmacKey(secret, 'sign', signer.hash), message, { encoding: signer.encoding, prefix: signer.prefix ?? '', hash: signer.hash }),
      version,
      alg: signer.hash === 'sha512' ? 'hs512' : 'hs256',
    });
  }
  if (asked.purpose !== undefined) return failure(400, `${name} signs with a private key and does not take purpose`);
  const opened = await used(coffre, proxy, path, who, name, [signer.key]);
  const version = opened.versions?.[signer.key]?.version ?? 1;
  try {
    const { signature, alg, kid } = await signWithInfo(opened.values[signer.key]!, version, message, format);
    return answer({ signature: base64url(signature), version, alg, kid });
  } catch (error) {
    if (error instanceof SignatureFormatError) return failure(400, `${name}: ${error.message}`);
    return failure(409, `${opened.environment.path}'s ${signer.key} ${error instanceof SigningKeyError ? error.message : 'signs nothing'}`);
  }
}

async function jwks(
  coffre: PluginContext,
  proxy: Proxy,
  path: string,
  who: User,
  name: string,
  signer: Extract<Signer, { kind: 'private-key' }>,
  asked: { version?: unknown; purpose?: unknown },
): Promise<Response> {
  if (asked.version !== undefined || asked.purpose !== undefined) return failure(400, 'jwks takes only { credential }');
  const opened = await used(coffre, proxy, path, who, name, [signer.key], undefined, 'live');
  const entries = liveEntries(opened, signer.key);
  const keys = [];
  for (const entry of entries) {
    try {
      const info = await publicKeyFrom(entry.value, entry.version);
      keys.push({ ...info.jwk, alg: info.alg, kid: info.kid, use: 'sig' as const, version: entry.version, active: entry.version === entry.currentVersion });
    } catch (error) {
      if (entry.version !== entry.currentVersion && error instanceof SigningKeyError) continue;
      return failure(409, `${opened.environment.path}'s ${signer.key} ${error instanceof SigningKeyError ? error.message : 'signs nothing'}`);
    }
  }
  return answer({ keys });
}

async function verify(coffre: PluginContext, proxy: Proxy, path: string, who: User, name: string, verifier: Hmac, asked: Record<string, unknown>): Promise<Response> {
  if (asked.items !== undefined) return hmacBatch(coffre, proxy, path, who, name, verifier, 'verify', asked);
  const message = messageOf(asked.message);
  if (message === null) return failure(400, 'verify a message given as base64url: the body as it came, byte for byte');
  const most = Math.min(longest(verifier), MAX_MESSAGE_BYTES);
  if (message.byteLength > most) return failure(413, `${name} checks a message of ${sized(most)} at most${most < MAX_MESSAGE_BYTES ? ": its hmac()'s maxBytes takes a longer one" : ''}`);
  if (typeof asked.signature !== 'string') return failure(400, 'verify a signature given as a string, as its header carried it');
  const version = parseVersion(asked.version);
  if (version === null) return failure(400, 'version must be a positive integer');
  const purpose = checkedPurpose(verifier.hkdf, asked.purpose, name);
  if (!purpose.ok) return purpose.response;
  let opened: Used;
  try {
    opened = await used(coffre, proxy, path, who, name, [verifier.key], undefined, version ?? (verifier.multiVersion ? 'live' : undefined));
  } catch (error) {
    if (version !== undefined && error instanceof CoffreError && error.reason === 'unknown_version') return answer({ valid: false });
    throw error;
  }
  const check = hmacChecker(opened, path, name, verifier);
  return answer(await check({ message, signature: asked.signature, version, purpose: purpose.purpose }));
}

type HmacMessage = { message: Uint8Array<ArrayBuffer>; purpose: string | undefined };
type HmacCheck = HmacMessage & { signature: string; version: number | undefined };

function hmacKeys(opened: Used, path: string, name: string, hmac: Hmac, usage: 'sign' | 'verify') {
  const derive = hmac.hkdf === true ? hkdfDeriver(placeOf(opened.environment.path), name) : undefined;
  const raw = new Map<number, Uint8Array<ArrayBuffer> | CoffreError>();
  const keys = new Map<string, CryptoKey>();
  return async (entry: UsedVersion, purpose: string | undefined) => {
    const id = `${entry.version}\0${purpose ?? ''}`;
    let key = keys.get(id);
    if (key !== undefined) return key;
    let bytes = raw.get(entry.version);
    if (bytes === undefined) {
      bytes = decodeHmacSecret(entry.value, path, name, hmac);
      raw.set(entry.version, bytes);
    }
    if (bytes instanceof CoffreError) throw bytes;
    const material = derive ? await derive(entry.version, bytes, purpose!) : bytes;
    key = await importHmacKey(material, usage, hmac.hash);
    keys.set(id, key);
    return key;
  };
}

function hmacChecker(opened: Used, path: string, name: string, verifier: Hmac) {
  const entries = liveEntries(opened, verifier.key);
  const byVersion = new Map(entries.map(entry => [entry.version, entry]));
  const newest = entries.slice(0, MAX_LIVE_VERSIONS);
  const current = entries.find(entry => entry.version === entry.currentVersion);
  const keyFor = hmacKeys(opened, path, name, verifier, 'verify');
  const scheme = { ...verifier, prefix: verifier.prefix ?? '' };
  return async ({ message, signature, version, purpose }: HmacCheck) => {
    const all = version === undefined && verifier.multiVersion === true;
    const selected = version === undefined ? current : byVersion.get(version);
    let matched: UsedVersion | undefined;
    for (const entry of all ? newest : selected ? [selected] : []) {
      let key: CryptoKey;
      try {
        key = await keyFor(entry, purpose);
      } catch (error) {
        if (all && entry.version !== entry.currentVersion && error instanceof CoffreError && error.status === 409) continue;
        throw error;
      }
      const valid = await hmacVerify(key, message, signature, scheme);
      if (valid && (!matched || entry.version > matched.version)) matched = entry;
    }
    return matched ? { valid: true, version: matched.version, stale: matched.version !== matched.currentVersion } : { valid: false };
  };
}

async function hmacBatch(coffre: PluginContext, proxy: Proxy, path: string, who: User, name: string, hmac: Hmac, operation: 'sign' | 'verify', asked: Record<string, unknown>): Promise<Response> {
  if (!Array.isArray(asked.items) || asked.items.length < 1 || asked.items.length > MAX_BATCH_ITEMS) {
    return failure(400, `${operation} items must be an array of 1 to ${MAX_BATCH_ITEMS} items`);
  }
  const signing = operation === 'sign';
  for (const field of Object.keys(asked)) {
    if (!['credential', 'items', 'purpose'].includes(field)) return failure(400, `${operation} with items must not include top-level ${JSON.stringify(field)}`);
  }
  if (asked.purpose !== undefined) {
    const top = checkedPurpose(hmac.hkdf, asked.purpose, name);
    if (!top.ok) return top.response;
  }
  const allowed = signing ? ['message', 'purpose'] : ['message', 'purpose', 'signature', 'version'];
  const messages: HmacMessage[] = [];
  const checks: HmacCheck[] = [];
  let totalBytes = 0;
  for (const [i, raw] of asked.items.entries()) {
    if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return failure(400, `${operation} items[${i}] must be an object`);
    const item = raw as Record<string, unknown>;
    for (const field of Object.keys(item)) {
      if (!allowed.includes(field)) return failure(400, `${operation} items[${i}] has unrecognized field ${JSON.stringify(field)}`);
    }
    const purpose = checkedPurpose(hmac.hkdf, item.purpose === undefined ? asked.purpose : item.purpose, name);
    if (!purpose.ok) return purpose.response;
    const message = messageOf(item.message);
    if (message === null) return failure(400, `${operation} items[${i}].message must be base64url`);
    totalBytes += message.byteLength;
    if (signing) {
      messages.push({ message, purpose: purpose.purpose });
    } else {
      const version = parseVersion(item.version);
      if (version === null) return failure(400, `verify items[${i}].version must be a positive integer`);
      if (typeof item.signature !== 'string') return failure(400, `verify items[${i}].signature must be a string`);
      checks.push({ message, purpose: purpose.purpose, signature: item.signature, version });
    }
  }
  const most = Math.min(longest(hmac), MAX_MESSAGE_BYTES);
  if (totalBytes > most) return failure(413, `${name} accepts at most ${sized(most)} of messages per batch`);
  const pins = explicitVersions(checks);
  const live = !signing && (hmac.multiVersion || pins.length > 0);
  const opened = await used(coffre, proxy, path, who, name, [hmac.key], undefined, live ? 'live' : undefined, pins.length ? pins : undefined);
  const items = [];
  if (signing) {
    const entry = liveEntries(opened, hmac.key)[0]!;
    const keyFor = hmacKeys(opened, path, name, hmac, 'sign');
    const scheme = { ...hmac, prefix: hmac.prefix ?? '' };
    for (const { message, purpose } of messages) {
      const signature = await hmacSign(await keyFor(entry, purpose), message, scheme);
      items.push({ signature, version: entry.version, alg: hmac.hash === 'sha512' ? 'hs512' : 'hs256' });
    }
  } else {
    const check = hmacChecker(opened, path, name, hmac);
    for (const item of checks) items.push(await check(item));
  }
  return answer({ items });
}

const IV_BYTES = 12;
const TAG_BYTES = 16;
const SINGLE_CIPHER_FIELDS = ['plaintext', 'ciphertext', 'iv', 'tag', 'aad', 'version'] as const;
const BATCH_ITEM_FIELDS = {
  encrypt: new Set(['plaintext', 'aad', 'purpose']),
  decrypt: new Set(['iv', 'ciphertext', 'tag', 'version', 'aad', 'purpose']),
  rewrap: new Set(['iv', 'ciphertext', 'tag', 'version', 'aad', 'purpose']),
} as const;

type AesOperation = 'encrypt' | 'decrypt' | 'rewrap';
type AesItem = {
  text: Uint8Array<ArrayBuffer>;
  aad: Uint8Array<ArrayBuffer>;
  iv: Uint8Array<ArrayBuffer>;
  tag: Uint8Array<ArrayBuffer>;
  version: number | undefined;
  purpose: string | undefined;
};

async function crypt(
  coffre: PluginContext,
  proxy: Proxy,
  path: string,
  who: User,
  name: string,
  cipher: Cipher,
  operation: AesOperation,
  asked: Record<string, unknown>,
): Promise<Response> {
  const batch = asked.items !== undefined;
  const items = batch ? aesBatch(cipher, name, operation, asked) : aesScalar(cipher, name, operation, asked);
  if (items instanceof Response) return items;

  const live = operation === 'rewrap' || (batch && operation === 'decrypt');
  const pins = live ? explicitVersions(items) : [];
  const version = live ? 'live' : items[0]!.version;
  let opened: Used;
  try {
    opened = await used(coffre, proxy, path, who, name, [cipher.key], undefined, version, pins.length ? pins : undefined);
  } catch (error) {
    if (!batch && operation === 'decrypt' && error instanceof CoffreError && error.reason === 'unknown_version') return answer({ plaintext: null });
    throw error;
  }
  return executeAes(opened, path, name, cipher, operation, items, batch);
}

function aesScalar(cipher: Cipher, name: string, operation: AesOperation, asked: Record<string, unknown>): AesItem[] | Response {
  const sealing = operation === 'encrypt';
  const rewrapping = operation === 'rewrap';
  if (sealing && asked.iv !== undefined) return failure(400, 'encrypt draws its own IV for each plaintext: send none');
  if (sealing && asked.version !== undefined) return failure(400, 'encrypt always uses the current version: omit version');
  const version = sealing ? undefined : parseVersion(asked.version);
  if (version === null || (rewrapping && typeof version !== 'number')) {
    return failure(400, rewrapping ? 'rewrap requires a positive integer version' : 'version must be a positive integer');
  }
  const purpose = checkedPurpose(cipher.hkdf, asked.purpose, name);
  if (!purpose.ok) return purpose.response;
  const text = messageOf(sealing ? asked.plaintext : asked.ciphertext);
  const aad = asked.aad === undefined ? new Uint8Array(0) : messageOf(asked.aad);
  const iv = sealing ? crypto.getRandomValues(new Uint8Array(IV_BYTES)) : messageOf(asked.iv);
  const tag = sealing ? new Uint8Array(TAG_BYTES) : messageOf(asked.tag);
  if (text === null || aad === null || iv?.byteLength !== IV_BYTES || tag?.byteLength !== TAG_BYTES) {
    return failure(400, sealing ? 'encrypt a plaintext, and an aad if any, given as base64url' : `${operation} an iv of 12 bytes, a ciphertext and a tag of 16, and an aad if any, each base64url`);
  }
  if (text.byteLength + aad.byteLength > longest(cipher)) return failure(413, `${name} ${operation}s ${sized(longest(cipher))} at most, with its AAD: its aesGcm()'s maxBytes takes more`);
  return [{ text, aad, iv, tag, version, purpose: purpose.purpose }];
}

function aesBatch(cipher: Cipher, name: string, operation: AesOperation, asked: Record<string, unknown>): AesItem[] | Response {
  if (!Array.isArray(asked.items) || asked.items.length < 1 || asked.items.length > MAX_BATCH_ITEMS) {
    return failure(400, `${operation} items must be an array of 1 to ${MAX_BATCH_ITEMS} items`);
  }
  if (SINGLE_CIPHER_FIELDS.some((field) => asked[field] !== undefined)) {
    return failure(400, `${operation} with items must not include top-level plaintext, ciphertext, iv, tag, aad, or version`);
  }
  if (asked.purpose !== undefined) {
    const topPurpose = checkedPurpose(cipher.hkdf, asked.purpose, name);
    if (!topPurpose.ok) return topPurpose.response;
  }
  const allowed = BATCH_ITEM_FIELDS[operation];
  const sealing = operation === 'encrypt';
  const rewrapping = operation === 'rewrap';
  const items: AesItem[] = [];
  let totalBytes = 0;
  for (let i = 0; i < asked.items.length; i += 1) {
    const rawItem: unknown = asked.items[i];
    if (typeof rawItem !== 'object' || rawItem === null || Array.isArray(rawItem)) {
      return failure(400, `${operation} items[${i}] must be an object`);
    }
    const item = rawItem as Record<string, unknown>;
    for (const key of Object.keys(item)) {
      if (!allowed.has(key)) return failure(400, `${operation} items[${i}] has unrecognized field ${JSON.stringify(key)}`);
    }
    const version = sealing ? undefined : parseVersion(item.version);
    if (version === null || (rewrapping && typeof version !== 'number')) {
      return failure(400, rewrapping ? `${operation} items[${i}] requires a positive integer version` : `${operation} items[${i}].version must be a positive integer`);
    }
    const purpose = checkedPurpose(cipher.hkdf, item.purpose !== undefined ? item.purpose : asked.purpose, name);
    if (!purpose.ok) return purpose.response;
    const text = messageOf(sealing ? item.plaintext : item.ciphertext);
    const aad = item.aad === undefined ? new Uint8Array(0) : messageOf(item.aad);
    const iv = sealing ? new Uint8Array(IV_BYTES) : messageOf(item.iv);
    const tag = sealing ? new Uint8Array(TAG_BYTES) : messageOf(item.tag);
    if (text === null || aad === null || iv?.byteLength !== IV_BYTES || tag?.byteLength !== TAG_BYTES) {
      return failure(400, sealing ? `${operation} items[${i}] requires plaintext, and aad if any, as base64url` : `${operation} items[${i}] requires iv of 12 bytes, ciphertext, tag of 16 bytes, and aad if any, as base64url`);
    }
    totalBytes += text.byteLength + aad.byteLength;
    items.push({ text, aad, iv, tag, version, purpose: purpose.purpose });
  }
  if (totalBytes > longest(cipher)) {
    return failure(413, `${name} ${operation}s ${sized(longest(cipher))} at most, with its AAD: its aesGcm()'s maxBytes takes more`);
  }
  return items;
}

function aesKeyBytes(value: string, cipher: Cipher): Uint8Array<ArrayBuffer> | null {
  const bytes = keyBytes(value, cipher.keyEncoding);
  return bytes?.byteLength === 32 ? bytes : null;
}

function invalidAesKey(path: string, cipher: Cipher, name: string): Response {
  return failure(409, `${path}'s ${cipher.key} is no AES-256 key, which ${name} reads as exactly 32 bytes written in ${cipher.keyEncoding}`);
}

async function sealAesGcm(
  key: CryptoKey,
  plaintext: BufferSource,
  aad: Uint8Array<ArrayBuffer>,
  version: number,
  iv = crypto.getRandomValues(new Uint8Array(IV_BYTES)),
): Promise<{ iv: string; ciphertext: string; tag: string; version: number; alg: 'a256gcm' }> {
  const sealed = Buffer.from(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: TAG_BYTES * 8 }, key, plaintext));
  return {
    iv: Buffer.from(iv).toString('base64url'),
    ciphertext: sealed.subarray(0, -TAG_BYTES).toString('base64url'),
    tag: sealed.subarray(-TAG_BYTES).toString('base64url'),
    version,
    alg: 'a256gcm',
  };
}

async function executeAes(opened: Used, path: string, name: string, cipher: Cipher, operation: AesOperation, items: AesItem[], batch: boolean): Promise<Response> {
  const entries = liveEntries(opened, cipher.key);
  const byVersion = new Map(entries.map(entry => [entry.version, entry]));
  const current = byVersion.get(entries[0]?.currentVersion ?? 1);
  const derive = cipher.hkdf === true ? hkdfDeriver(placeOf(opened.environment.path), name) : undefined;
  const raw = new Map<number, Uint8Array<ArrayBuffer>>();
  const keys = new Map<string, CryptoKey>();

  if (operation !== 'decrypt') {
    if (current === undefined) return invalidAesKey(path, cipher, name);
    const bytes = aesKeyBytes(current.value, cipher);
    if (bytes === null) return invalidAesKey(path, cipher, name);
    raw.set(current.version, bytes);
  }

  const usages: KeyUsage[] = operation === 'rewrap' ? ['encrypt', 'decrypt'] : [operation];
  const keyFor = async (entry: UsedVersion, purpose: string | undefined, usage = usages) => {
    const id = `${entry.version}\0${purpose ?? ''}`;
    let key = keys.get(id);
    if (key !== undefined) return key;
    let bytes = raw.get(entry.version);
    if (bytes === undefined) {
      const decoded = aesKeyBytes(entry.value, cipher);
      if (decoded === null) return null;
      bytes = decoded;
      raw.set(entry.version, bytes);
    }
    const material = derive ? await derive(entry.version, bytes, purpose!) : bytes;
    key = await crypto.subtle.importKey('raw', material, 'AES-GCM', false, usage);
    keys.set(id, key);
    return key;
  };

  const results = [];
  const failed = operation === 'rewrap' ? { ciphertext: null } : { plaintext: null };
  for (const item of items) {
    const entry = item.version === undefined ? current : byVersion.get(item.version);
    if (entry === undefined) {
      results.push(failed);
      continue;
    }
    const key = await keyFor(entry, item.purpose);
    if (key === null) return invalidAesKey(path, cipher, name);
    if (operation === 'encrypt') {
      results.push(await sealAesGcm(key, item.text, item.aad, entry.version, batch ? undefined : item.iv));
      continue;
    }

    const sealed = Buffer.concat([item.text, item.tag]);
    let plain: ArrayBuffer;
    try {
      plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: item.iv, additionalData: item.aad, tagLength: TAG_BYTES * 8 }, key, sealed);
    } catch {
      results.push(failed);
      continue;
    }
    if (operation === 'decrypt') {
      results.push({ plaintext: Buffer.from(plain).toString('base64url'), version: entry.version, stale: entry.version !== entry.currentVersion });
    } else {
      const destination = await keyFor(current!, item.purpose, batch ? usages : ['encrypt']);
      if (destination === null) return invalidAesKey(path, cipher, name);
      results.push(await sealAesGcm(destination, plain, item.aad, current!.version));
    }
  }
  return answer(batch ? { items: results } : results[0]);
}

const RAW_LATE_MS = 60_000;

async function signRaw(request: Request, coffre: PluginContext, proxy: Proxy, path: string | null): Promise<Response> {
  const url = new URL(request.url);
  const name = url.searchParams.get('sign') ?? '';
  const signer = proxy.signers.get(name);
  if (signer?.kind === 'private-key') return failure(415, `${name} signs with a private key, whose message goes as JSON, ${sized(MESSAGE_BYTES)} at most: { sign: { credential, message } }`);
  if (signer === undefined) return failure(404, `?sign= names the hmac() signer of a raw message: its deployment's credentialProxy names them, signers: { … }${heldAs(proxy, name)}`);
  if (url.searchParams.has('version')) return failure(400, 'sign always uses the current version: omit version');
  if (url.searchParams.has('format')) return failure(400, `${name} signs with HMAC and does not take format`);
  const purposes = url.searchParams.getAll('purpose');
  if (purposes.length > 1) return failure(400, 'send at most one purpose query parameter');
  const purpose = checkedPurpose(signer.hkdf, purposes.length === 1 ? purposes[0] : undefined, name);
  if (!purpose.ok) return purpose.response;
  const said = request.headers.get('content-length');
  if (said === null || !/^\d+$/.test(said)) return failure(411, 'a raw message says its length before a byte of it is read: send its Content-Length');
  const length = Number(said);
  if (length > longest(signer)) return failure(413, `${name} signs a message of ${sized(longest(signer))} at most: its hmac()'s maxBytes takes a longer one, up to ${sized(MAX_RAW_MESSAGE_BYTES)}`);
  let digest: string | null;
  try {
    digest = declaredDigest(request.headers.get('content-digest') ?? '');
  } catch (error) {
    return failure(400, (error as Error).message);
  }
  const session = sessionToken(request) !== null;
  if (session && digest === null && length > 0) {
    return failure(400, "a workload's raw message declares its SHA-256, which its proof signs: Content-Digest: sha-256=:<base64>:, as @coffre/client/workload and coffre serve send it");
  }
  const body = session ? { body: await bodyLine({ declared: digest, length }) } : {};
  return asCaller(request, coffre, path, { place: path, ...body, ...countsOf(name, signer.limit) }, async (who, at) => {
    if (typeof who !== 'string' && digest !== null && length > 0 && who.hdr !== null && !who.hdr.includes('content-digest')) return failure(400, 'content-digest says what binds the body, so the proof signs it: name it in hdr');
    const { secret, expiresAt, version } = await hmacSecret(coffre, proxy, at, who, name, signer, purpose.purpose);
    const by = Math.min(Date.now() + RAW_LATE_MS, Date.parse(expiresAt));
    const mac = hmacParts(secret, { encoding: signer.encoding, prefix: signer.prefix ?? '', hash: signer.hash });
    const refused = await fed(request.body, length, digest, (part) => mac.update(part));
    if (refused !== null) return failure(400, refused);
    if (Date.now() >= by) return failure(503, `${name}: the message came after its values may be used; send it again`, 'late');
    return answer({ signature: mac.signature(), version, alg: signer.hash === 'sha512' ? 'hs512' : 'hs256' });
  });
}

function isRaw(request: Request): boolean {
  return (request.headers.get('content-type') ?? '').split(';')[0]!.trim().toLowerCase() === 'application/octet-stream';
}

async function fed(body: ReadableStream<Uint8Array> | null, length: number, digest: string | null, feed: (part: Uint8Array) => void): Promise<string | null> {
  const declared = declaredBody(length, digest);
  if (body === null) return declared.end();
  const parts = partsOf(body);
  for (;;) {
    let read: ReadableStreamReadResult<Uint8Array>;
    try {
      read = await parts.read();
    } catch {
      parts.cancel();
      return 'the body broke off before its end';
    }
    const { done, value } = read;
    const refused = value === undefined || value.length === 0 ? null : declared.take(value);
    if (refused !== null) {
      parts.cancel();
      return refused;
    }
    if (value !== undefined && value.length > 0) feed(value);
    if (done) return declared.end();
  }
}

type AtLeast = ReadableStreamBYOBReader & { readAtLeast?(min: number, view: Uint8Array<ArrayBuffer>): Promise<ReadableStreamReadResult<Uint8Array<ArrayBuffer>>> };

function partsOf(body: ReadableStream<Uint8Array>): { read(): Promise<ReadableStreamReadResult<Uint8Array>>; cancel(): void } {
  let byob: AtLeast | null = null;
  try {
    byob = body.getReader({ mode: 'byob' }) as AtLeast;
  } catch {
  }
  const fill = byob?.readAtLeast?.bind(byob);
  if (byob === null || fill === undefined) {
    byob?.releaseLock();
    const reader = body.getReader();
    return { read: () => reader.read(), cancel: () => void reader.cancel().catch(() => undefined) };
  }
  const own = byob;
  let buffer = new ArrayBuffer(RAW_PART_BYTES);
  return {
    read: async () => {
      const read = await fill(RAW_PART_BYTES, new Uint8Array(buffer));
      if (read.value !== undefined) buffer = read.value.buffer;
      return read;
    },
    cancel: () => void own.cancel().catch(() => undefined),
  };
}

function messageOf(given: unknown): Uint8Array<ArrayBuffer> | null {
  if (typeof given !== 'string' || !/^[A-Za-z0-9_-]*$/.test(given) || given.length % 4 === 1) return null;
  return Buffer.from(given, 'base64url');
}

function decodeHmacSecret(value: string, path: string, name: string, hmac: Hmac): Uint8Array<ArrayBuffer> | CoffreError {
  if (value === '') return new CoffreError(409, 'conflict', `${path}'s ${hmac.key} is empty, and ${name} signs and checks nothing with an empty secret`);
  const secret = keyBytes(value, hmac.keyEncoding);
  if (secret === null) return new CoffreError(409, 'conflict', `${path}'s ${hmac.key} is no ${hmac.keyEncoding} key, which ${name} reads it as: ${hmac.keyEncoding === 'hex' ? 'an even number of hex digits' : `${hmac.keyEncoding}'s alphabet alone, its padding right, no prefix or space`}`);
  return secret;
}

async function hmacMaterial(secret: Uint8Array<ArrayBuffer>, openedPath: string, name: string, hmac: Hmac, purpose?: string): Promise<Uint8Array<ArrayBuffer>> {
  const place = placeOf(openedPath);
  return hmac.hkdf === true ? deriveHkdfKey(secret, place.project, place.environment, name, purpose!) : secret;
}

async function hmacSecret(
  coffre: PluginContext,
  proxy: Proxy,
  path: string,
  who: User,
  name: string,
  hmac: Hmac,
  purpose?: string,
): Promise<{ secret: Uint8Array<ArrayBuffer>; expiresAt: string; version: number }> {
  const opened = await used(coffre, proxy, path, who, name, [hmac.key]);
  const raw = decodeHmacSecret(opened.values[hmac.key]!, path, name, hmac);
  if (raw instanceof CoffreError) throw raw;
  const secret = await hmacMaterial(raw, opened.environment.path, name, hmac, purpose);
  return { secret, expiresAt: opened.expiresAt, version: opened.versions?.[hmac.key]?.version ?? 1 };
}

async function presign(coffre: PluginContext, proxy: Proxy, path: string, who: User, named: Resolved, asked: { path?: unknown; method?: unknown; query?: unknown; expiresIn?: unknown }): Promise<Response> {
  const credential = forEnvironment(named, path);
  if (credential instanceof Response) return credential;
  const inject = credential.inject as { kind: 'sigv4' } & SigV4;
  const method = asked.method ?? 'GET';
  if (method !== 'GET' && method !== 'HEAD') return failure(400, 'a presigned URL is for GET or HEAD: an upload goes through the proxy');
  if (credential.methods !== undefined && !credential.methods.includes(method)) return failure(405, `${credential.name} takes ${credential.methods.join(', ')}`);
  const expiresIn = asked.expiresIn ?? 900;
  if (typeof expiresIn !== 'number' || !Number.isInteger(expiresIn) || expiresIn < 1 || expiresIn > 3600) return failure(400, 'a presigned URL lasts between a second and an hour: expiresIn, in seconds');
  if (typeof asked.path !== 'string' || !asked.path.startsWith('/') || /[?#\u0000-\u001F\u007F]/.test(asked.path)) return failure(400, 'presign a path under the credential as a URL has it, /bucket/key, each segment encoded: the query goes in query');
  const query = asked.query ?? {};
  if (typeof query !== 'object' || query === null || Object.values(query).some((value) => typeof value !== 'string')) return failure(400, 'query is a map of strings, response-content-disposition and the like');
  if (asked.path.split('/').some(climbs)) return failure(400, 'the path may not climb out of the credential\'s upstream');
  const target = new URL(`${credential.base.href.replace(/\/$/, '')}${asked.path}`);
  for (const [name, value] of Object.entries(query as Record<string, string>)) {
    if (name.toLowerCase().startsWith('x-amz-')) return failure(400, 'the X-Amz- parameters are the signature\'s own');
    target.searchParams.set(name, value);
  }
  const under = credential.base.pathname.replace(/\/$/, '');
  if (target.origin !== credential.base.origin || (target.pathname !== under && !target.pathname.startsWith(`${under}/`))) return failure(400, `${credential.name} reaches ${credential.base.href} only`);
  if (target.pathname.split('/').some(climbs)) return failure(400, 'the path may not climb out of the credential\'s upstream');
  const relative = target.pathname.slice(under.length) || '/';
  if (credential.paths !== undefined && !credential.paths.some((prefix) => relative === prefix || relative.startsWith(prefix.endsWith('/') ? prefix : `${prefix}/`))) {
    return failure(403, `${credential.name} is not for ${relative}`);
  }
  const ruled = ruledOut(credential, method, relative);
  if (ruled instanceof Response) return ruled;
  if (HANDLE.test(bytesOf(target.href)) || HANDLE.test(target.href)) return failure(400, 'the handle goes in no presigned URL');
  const override = overrideRefused(methodLimit(credential), credential.name, new Headers(), target.search);
  if (override !== null) return override;
  const { values, expiresAt, workload } = await used(coffre, proxy, path, who, credential.name, credential.keys, { method, url: target });
  const narrowed = overrideRefused(takes(workload?.constraints?.methods), 'this narrowed session', new Headers(), target.search, true);
  if (narrowed !== null) return narrowed;
  const now = Date.now();
  const signedAt = new Date(Math.floor(now / 1000) * 1000);
  const lasts = Math.min(expiresIn, Math.floor((Date.parse(expiresAt) - now) / 1000));
  if (lasts < 1) return failure(401, typeof who === 'string' ? 'the handle ends now: run the app with `coffre run` again' : 'the session ends now: renew it');
  let url: URL;
  try {
    url = await presignV4(method, target, {
      accessKeyId: render(inject.accessKeyId, values),
      secretAccessKey: render(inject.secretAccessKey, values),
      ...(inject.sessionToken === undefined ? {} : { sessionToken: render(inject.sessionToken, values) }),
    }, inject, lasts, signedAt);
  } catch {
    return failure(409, `${credential.name}'s values sign no URL`);
  }
  return answer({ url: url.href, expiresAt: new Date(signedAt.getTime() + lasts * 1000).toISOString() });
}

function heldAs(proxy: Proxy, name: string): string {
  if (proxy.verifiers.has(name)) return `; ${name} is a verifier, which checks signatures and makes none`;
  if (proxy.ciphers.has(name)) return `; ${name} is a cipher, which encrypts and decrypts: credential(${JSON.stringify(name)}).encrypt(plaintext)`;
  return proxy.signers.has(name) ? `; ${name} is a signer: credential(${JSON.stringify(name)}).sign(message)` : '';
}

type Sending = Aim & Carried & {
  opened: Opened;
  headers: Headers;
  proxied: string;
  back: string | null;
  field: Field | null;
  secret: { pattern: RegExp; length: number; what: string } | null;
  payload?: string;
};

async function send(request: Request, credential: Located, out: Sending): Promise<Response> {
  const { target, under, slot, streamed, declared, digest, headers, opened: { values, plain }, secret } = out;
  let { body } = out;
  const inject = credential.inject;
  const asSent = new URL(target.href);
  let swap: { sent: string; encoded: string; app: string } | null = null;
  if (inject.kind === 'path') {
    const key = credential.keys[0]!;
    const encoded = pathValue(values[key]!);
    const segment = encoded === null ? null : `${credential.framed!.before}${encoded}${credential.framed!.after}`;
    if (segment === null || climbs(segment) || /^\.+$/.test(segment)) return failure(409, `${credential.name}'s ${key} is no segment of a path: empty, or with a /, \\, ?, #, %, ;, .., a space or a control character in it`);
    const segments = target.pathname.slice(under.length).split('/');
    const app = segments[slot]!;
    segments[slot] = segment;
    const pathname = `${under}${segments.join('/')}`;
    target.pathname = pathname;
    if (target.pathname !== pathname) return failure(409, `${credential.name}'s ${key} is no segment of a path`);
    swap = { sent: segment, encoded: encoded!, app };
  }
  if (streamed) headers.set('content-length', declared);
  try {
    if (inject.kind === 'header') headers.set(inject.name, render(inject.template, values));
    if (inject.kind === 'basic') headers.set('authorization', `Basic ${btoa(binary(new TextEncoder().encode(`${render(inject.user, values)}:${render(inject.password, values)}`)))}`);
    if (inject.kind === 'query') target.searchParams.set(inject.name, render(inject.template, values));
    if (inject.kind === 'form' || inject.kind === 'json') body = out.field!.fill(render(inject.template, values));
    if (inject.kind === 'sigv4') {
      for (const name of ['authorization', 'x-amz-date', 'x-amz-security-token']) headers.delete(name);
      const given = out.payload ?? (streamed ? request.headers.get('x-amz-content-sha256') : headers.get('x-amz-content-sha256')) ?? digest;
      const payload = given ?? hex(await crypto.subtle.digest('SHA-256', body ?? new Uint8Array(0)));
      await signV4(request.method, target, headers, payload, {
        accessKeyId: render(inject.accessKeyId, values),
        secretAccessKey: render(inject.secretAccessKey, values),
        ...(inject.sessionToken === undefined ? {} : { sessionToken: render(inject.sessionToken, values) }),
      }, inject);
    }
  } catch {
    return failure(409, `${credential.name}'s value is no valid ${inject.kind === 'query' ? 'query parameter' : 'header value'}: a line break in it, say`);
  }
  if (out.field !== null || out.checks !== null) {
    for (const name of ['repr-digest', 'digest', 'content-md5']) headers.delete(name);
    if (headers.has('content-digest')) headers.set('content-digest', contentDigest(await bodyDigest(body!)));
  }
  if (secret !== null) {
    const leaked = [...headers].find(([, value]) => carries(value, secret.pattern)) ?? (carries(bytesOf(target.href), secret.pattern) ? ['URL'] : undefined)
      ?? ((body !== undefined && secret.pattern.test(LATIN1.decode(body))) || (out.field !== null && secret.pattern.test(out.field.rest)) ? ['body'] : undefined);
    if (leaked !== undefined) {
      return failure(400, `${secret.what} is somewhere ${credential.name} does not take its key: ${leaked[0] === 'URL' || leaked[0] === 'body' ? `the ${leaked[0]}` : `the ${leaked[0]} header`}`);
    }
  }

  const injected = inject.kind === 'header' ? [headers.get(inject.name)!] : inject.kind === 'form' || inject.kind === 'json' ? [render(inject.template, values)]
    : inject.kind === 'basic' ? [headers.get('authorization')!.slice('Basic '.length)]
    : inject.kind === 'sigv4' ? [headers.get('authorization')!] : inject.kind === 'path' ? [swap!.sent, swap!.encoded] : [target.searchParams.get(inject.name)!];
  const secrets = Object.entries(values).filter(([key]) => !plain.includes(key)).map(([, value]) => value);
  const made = credential.keys.some((key) => !plain.includes(key)) ? injected : [];
  const known = [...secrets.flatMap((value) => [value, value.trim()]), ...made];
  const redact = redactor(known.flatMap(echoed));

  const upload = streamed ? scanned(request.body!, Number(declared), secret, digest) : null;
  let upstream: Response;
  try {
    upstream = await (credential.egress ?? globalThis).fetch(target, {
      method: request.method,
      headers,
      body: upload?.body ?? body,
      redirect: 'manual',
      ...(streamed ? { duplex: 'half' } : {}),
    } as RequestInit);
  } catch (error) {
    const refused = upload?.refused() ?? null;
    if (refused !== null) return failure(400, refused);
    const said = binary(new TextEncoder().encode(error instanceof Error ? error.message : String(error)));
    const message = new TextDecoder().decode(Uint8Array.from(redact.whole(said), (char) => char.charCodeAt(0)));
    return failure(502, `${target.host} did not answer${credential.egress === undefined ? '' : ` through ${credential.name}'s egress`}: ${message}`);
  }
  const raw = upstream.headers.get('location');
  const location = raw === null ? null : swap === null ? redact.whole(raw) : raw.replace(/[\u0080-\u00ff]/g, (char) => `%${char.charCodeAt(0).toString(16).toUpperCase()}`);
  let at: string | null = null;
  if (location !== null) {
    const to = URL.canParse(location, asSent) ? new URL(location, asSent) : null;
    const inside = to !== null && to.origin === credential.base.origin && (to.pathname === under || to.pathname.startsWith(`${under}/`));
    if (inside) {
      const moved = new URL(`${out.proxied}${swap === null ? to.pathname.slice(under.length) : swappedBack(to.pathname.slice(under.length), swap)}${to.search}`);
      if (inject.kind === 'query' && out.back !== null) moved.searchParams.set(inject.name, out.back);
      at = swap === null ? moved.href : redact.whole(moved.href);
    } else if (upstream.status >= 300 && upstream.status < 400) {
      await upstream.body?.cancel();
      return failure(502, `the upstream redirected outside ${credential.name}'s, where its key does not go`);
    } else at = redact.whole(raw!);
    if (swap !== null && at !== null) {
      const read = readAsURL(at);
      if (redactor(known.flatMap(echoed).flatMap((form) => [form, readAsURL(form)])).whole(read) !== read) {
        await upstream.body?.cancel();
        return failure(502, `the upstream's Location quoted what ${credential.name} sent, in a form coffre does not mask`);
      }
    }
  }
  const refused = upload?.refused() ?? null;
  if (refused !== null) {
    await upstream.body?.cancel();
    return failure(400, refused);
  }
  return redacted(upstream, redact, at);
}

function readAsURL(text: string): string {
  return bytesOf(text).replace(/[\t\n\r]/g, '').replaceAll('\\', '/');
}

function swappedBack(path: string, { sent, app }: { sent: string; app: string }): string {
  const value = bytesOf(sent);
  return path
    .split('/')
    .map((segment) => (bytesOf(segment) === value ? app : segment))
    .join('/');
}

function echoed(value: string): string[] {
  const js = JSON.stringify(value).slice(1, -1);
  const go = js.replace(/[<>&]/g, (char) => `\\u00${char.charCodeAt(0).toString(16)}`);
  const python = js.replace(/[\u0080-\uffff]/g, (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, '0')}`);
  const entities = (text: string, quote: string) => text.replace(/[&<>"']/g, (char) => (char === "'" ? quote : `&${{ '&': 'amp', '<': 'lt', '>': 'gt', '"': 'quot' }[char]};`));
  return [
    value,
    encodeURIComponent(value),
    new URLSearchParams({ v: value }).toString().slice(2),
    entities(value, '&#39;'),
    entities(value, '&apos;'),
    entities(value, '&#x27;'),
    ...[js, go, python].flatMap((json) => [json, json.replaceAll('/', '\\/')]),
  ];
}

function binary(bytes: Uint8Array): string {
  return UTF16.decode(Uint16Array.from(bytes));
}

const LATIN1 = new TextDecoder('latin1');

function binaryBytes(text: string): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(text.length);
  for (let at = 0; at < text.length; at++) bytes[at] = text.charCodeAt(at);
  return bytes;
}

const hex = (bytes: ArrayBuffer) => [...new Uint8Array(bytes)].map((byte) => byte.toString(16).padStart(2, '0')).join('');

function scanned(body: ReadableStream<Uint8Array>, length: number, secret: Sending['secret'], digest: string | null): { body: ReadableStream<Uint8Array>; refused: () => string | null } {
  let held = new Uint8Array(0);
  const declared = declaredBody(length, digest);
  let refusal: string | null = null;
  const refuse = (why: string): never => {
    refusal = why;
    throw new Error(why);
  };
  const keep = Math.max(1, (secret?.length ?? 0) - 1);
  const checked = body.pipeThrough(
    new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, out) {
        const past = declared.take(chunk);
        if (past !== null) refuse(past);
        const window = new Uint8Array(held.length + chunk.length);
        window.set(held);
        window.set(chunk, held.length);
        if (secret?.pattern.test(LATIN1.decode(window))) refuse(`${secret.what} is in the body`);
        const kept = Math.min(window.length, keep);
        if (window.length > kept) out.enqueue(window.slice(0, window.length - kept));
        held = window.slice(window.length - kept);
      },
      flush(out) {
        const ended = declared.end();
        if (ended !== null) refuse(ended);
        if (held.length > 0) out.enqueue(held);
      },
    }),
  );
  const Fixed = (globalThis as { FixedLengthStream?: new (length: number) => TransformStream<Uint8Array, Uint8Array> }).FixedLengthStream;
  return { body: Fixed === undefined ? checked : checked.pipeThrough(new Fixed(length)), refused: () => refusal };
}

function declaredBody(length: number, digest: string | null): { take(part: Uint8Array): string | null; end(): string | null } {
  let seen = 0;
  const hash = digest === null ? null : createHash('sha256');
  return {
    take: (part) => {
      seen += part.length;
      if (seen > length) return 'the body ran past the length it declared';
      hash?.update(part);
      return null;
    },
    end: () => (seen !== length ? 'the body ended short of the length it declared' : hash !== null && hash.digest('hex') !== digest ? 'the body is not what its Content-Digest says' : null),
  };
}

function carries(value: string, pattern: RegExp = HANDLE): boolean {
  if (pattern.test(value)) return true;
  const basic = /^Basic\s+(\S+)$/i.exec(value);
  if (basic === null) return false;
  try {
    return pattern.test(atob(basic[1]!));
  } catch {
    return false;
  }
}

function bytesOf(text: string): string {
  return text.replace(/%([0-9a-f]{2})/gi, (_, byte: string) => String.fromCharCode(parseInt(byte, 16)));
}

function sentTo(credential: Resolved, target: URL): Upstream {
  return { credential: credential.name, host: target.hostname, ...(credential.egress === undefined ? {} : { egress: true }) };
}

async function valuesFor(coffre: PluginContext, proxy: Proxy, handle: string, path: string, credential: Resolved, target: URL): Promise<Opened> {
  const used = await coffre.use(handle, { path: readOf(proxy, path), keys: credential.keys, purpose: 'use', upstream: sentTo(credential, target) });
  return { values: used.values, plain: used.plain };
}

function handleIn(request: Request, credential: Resolved, target: URL, relative: string | null, field: string | null = null): string | null {
  const explicit = request.headers.get('x-coffre-handle');
  if (explicit !== null) return HANDLE.exec(explicit)?.[0] ?? null;
  const inject = credential.inject;
  let slot: string | null = null;
  if (inject.kind === 'header') slot = request.headers.get(inject.name);
  if (inject.kind === 'query') slot = target.searchParams.get(inject.name);
  if (inject.kind === 'form' || inject.kind === 'json') slot = field;
  if (inject.kind === 'path') slot = relative === null ? null : appSegment(credential, relative);
  if (inject.kind === 'sigv4') slot = /Credential=([^/,\s]+)\//.exec(request.headers.get('authorization') ?? '')?.[1] ?? null;
  if (inject.kind === 'basic') {
    const basic = /^Basic\s+(\S+)$/i.exec(request.headers.get('authorization') ?? '');
    try {
      slot = basic === null ? null : atob(basic[1]!);
    } catch {
      slot = null;
    }
  }
  return slot === null ? null : handleOf(credential, slot);
}

function handleOf(credential: Resolved, slot: string): string | null {
  return credential.shape === undefined ? (HANDLE.exec(slot)?.[0] ?? null) : (credential.shape.exec(slot)?.[1] ?? null);
}

function appSegment(credential: Resolved, relative: string): string | null {
  const at = credential.framed === undefined ? -1 : pathSlot(credential.framed, relative);
  return at === -1 ? null : bytesOf(relative.split('/')[at]!);
}

function bearer(request: Request): string | null {
  return /^Bearer\s+(\S+)$/i.exec(request.headers.get('authorization') ?? '')?.[1] ?? null;
}

type BodyRule = Extract<Inject, { kind: 'form' | 'json' }>;

function inBody(inject: Inject): inject is BodyRule {
  return inject.kind === 'form' || inject.kind === 'json';
}

type Field = { value: string; rest: string; fill: (value: string) => Uint8Array<ArrayBuffer> };

function fieldIn(request: Request, body: Uint8Array | undefined, name: string, inject: BodyRule): Field | Response {
  const type = inject.kind === 'form' ? 'application/x-www-form-urlencoded' : 'application/json';
  if (body === undefined || body.length === 0) return failure(400, `${name} takes its key in the ${inject.name} field of the body: send one, ${type}, with a POST or the like`);
  if (parseContentType(request) !== type) {
    return failure(415, `${name} takes its key in the ${inject.name} field of an ${type} body, UTF-8 and not compressed`);
  }
  const found = (inject.kind === 'form' ? formField : jsonField)(body, inject.name);
  return typeof found === 'string' ? failure(400, `the body ${found}, where ${name} takes its key`) : found;
}

function alike(name: string): string {
  return name.split('[', 1)[0]!.toUpperCase().toLowerCase().replace(/[^a-z0-9]/g, '');
}

function formField(bytes: Uint8Array, name: string): Field | string {
  const pairs = binary(bytes).split('&', MAX_FIELDS + 1);
  if (pairs.length > MAX_FIELDS) return `has more than ${MAX_FIELDS} fields`;
  const decoded = (part: string) => bytesOf(part.replace(/\+/g, ' '));
  const names = pairs.map((pair) => {
    const equals = pair.indexOf('=');
    const key = equals === -1 ? pair : pair.slice(0, equals);
    return /[%+]/.test(key) ? decoded(key) : key;
  });
  const at = names.flatMap((key, index) => (key === name ? [index] : []));
  if (at.length === 0) return `has no ${name} field`;
  const as = alike(name);
  if (at.length > 1) return `has the ${name} field more than once`;
  if (names.filter((key) => alike(key) === as).length > 1) return `has a name alike ${name}, which some upstreams read as it`;
  const index = at[0]!;
  const pair = pairs[index]!;
  const equals = pair.indexOf('=');
  const written = equals === -1 ? pair : pair.slice(0, equals);
  const value = new TextDecoder().decode(binaryBytes(decoded(equals === -1 ? '' : pair.slice(equals + 1))));
  return {
    value,
    rest: decoded(pairs.filter((_, other) => other !== index).join('\n')),
    fill: (filled) => binaryBytes(pairs.map((other, at) => (at === index ? `${written}=${new URLSearchParams([['', filled]]).toString().slice(1)}` : other)).join('&')),
  };
}

function jsonField(bytes: Uint8Array, name: string): Field | string {
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return 'is no JSON';
  }
  let depth = 0;
  let from = 0;
  let fields = 0;
  let named = false;
  let found: { start: number; end: number; value: string } | null = null;
  const rest: string[] = [];
  const as = alike(name);
  const colon = /\s*:/y;
  const deeper = (gap: string): boolean => {
    for (const char of gap) {
      depth += char === '{' || char === '[' ? 1 : char === '}' || char === ']' ? -1 : 0;
      if (depth > MAX_DEPTH) return true;
    }
    return false;
  };
  let parsed: unknown;
  try {
    for (const match of text.matchAll(/"[^"\\]*(?:\\.[^"\\]*)*"/g)) {
      const gap = text.slice(from, match.index);
      if (deeper(gap)) return `nests deeper than ${MAX_DEPTH}`;
      from = match.index + match[0].length;
      const string = match[0].includes('\\') ? (JSON.parse(match[0]) as string) : match[0].slice(1, -1);
      if (named) {
        if (!/^\s*:\s*$/.test(gap)) return `gives ${name} as no string`;
        found = { start: match.index, end: from, value: string };
        named = false;
      } else if (depth === 1 && ((colon.lastIndex = from), colon.test(text))) {
        if (++fields > MAX_FIELDS) return `has more than ${MAX_FIELDS} fields`;
        if (string === name && found === null) named = true;
        else if (alike(string) === as) return string === name ? `has the ${name} field more than once` : `has a name alike ${name}, which some upstreams read as it`;
        else rest.push(string);
      } else rest.push(string);
    }
    if (deeper(text.slice(from))) return `nests deeper than ${MAX_DEPTH}`;
    parsed = JSON.parse(text.replace(/^\uFEFF/, ''));
  } catch {
    return 'is no JSON';
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return 'is no JSON object';
  if (named) return `gives ${name} as no string`;
  if (found === null) return `has no ${name} field at its top`;
  const { start, end, value } = found;
  return { value, rest: rest.join('\n'), fill: (filled) => new TextEncoder().encode(`${text.slice(0, start)}${JSON.stringify(filled)}${text.slice(end)}`) };
}

type Fillable = { content: Carried; field: Field };

async function fillable(request: Request, credential: Resolved, inject: BodyRule): Promise<Fillable | Response> {
  const content = await carried(request, credential, null);
  if (content instanceof Response) return content;
  const field = fieldIn(request, content.body, credential.name, inject);
  return field instanceof Response ? field : { content, field };
}

async function peekField(request: Request, credential: Resolved): Promise<Fillable | Response | null> {
  const inject = credential.inject;
  if (!inBody(inject)) return null;
  const copy = request.clone();
  try {
    return await fillable(copy, credential, inject);
  } finally {
    if (!copy.bodyUsed) void copy.body?.cancel().catch(() => undefined);
  }
}

async function boundedBody(request: Request, max = MAX_BODY_BYTES): Promise<Uint8Array<ArrayBuffer> | undefined | null> {
  if (Number(request.headers.get('content-length') ?? '0') > max) return null;
  if (request.body === null) return undefined;
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) {
      void reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
  const body = new Uint8Array(size);
  let at = 0;
  for (const chunk of chunks) {
    body.set(chunk, at);
    at += chunk.byteLength;
  }
  return body;
}

function render(template: string, values: Record<string, string>): string {
  return template.replace(TEMPLATE_KEY, (_, key: string) => values[key]!);
}

type Redactor = { scrub: (text: string, final: boolean) => { done: string; rest: string }; whole: (text: string) => string; any: boolean };

function redactor(values: string[]): Redactor {
  const forms = values.filter((value) => value.length >= MIN_REDACTED).flatMap((value) => {
    const utf8 = binary(new TextEncoder().encode(value));
    return /^[\u0000-\u00ff]*$/.test(value) && value !== utf8 ? [utf8, value] : [utf8];
  });
  const secrets = [...new Set(forms)].sort((a, b) => b.length - a.length);
  const pattern = secrets.length === 0 ? null : new RegExp(secrets.map((secret) => secret.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|'), 'g');
  const longest = secrets[0]?.length ?? 0;
  const scrub = (text: string, final: boolean): { done: string; rest: string } => {
    if (pattern === null) return { done: text, rest: '' };
    const settled = final ? text.length : Math.max(0, text.length - longest + 1);
    let done = '';
    let from = 0;
    pattern.lastIndex = 0;
    for (let match = pattern.exec(text); match !== null && match.index < settled; match = pattern.exec(text)) {
      done += text.slice(from, match.index) + REDACTED;
      from = match.index + match[0].length;
    }
    const cut = Math.max(from, settled);
    if (final) return { done: done + text.slice(from), rest: '' };
    let hold = cut;
    while (hold < text.length && !secrets.some((secret) => secret.startsWith(text.slice(hold)) || text.startsWith(secret, hold))) hold += 1;
    return { done: done + text.slice(from, hold), rest: text.slice(hold) };
  };
  return { scrub, whole: (text) => scrub(text, true).done, any: pattern !== null };
}

function redacted(upstream: Response, { scrub, whole, any }: Redactor, location: string | null): Response {
  const headers = new Headers();
  for (const [name, value] of upstream.headers) if (!DROPPED_ANSWER.has(name)) headers.set(name, whole(value));
  if (location !== null) headers.set('location', location);
  for (const name of ['expires', 'pragma', 'age', 'surrogate-control', 'cdn-cache-control', 'cloudflare-cdn-cache-control']) headers.delete(name);
  headers.set('cache-control', 'no-store');
  headers.set('content-security-policy', "sandbox; default-src 'none'; frame-ancestors 'none'");
  headers.set('x-content-type-options', 'nosniff');
  const init = { status: upstream.status, statusText: whole(upstream.statusText), headers };
  const type = upstream.headers.get('content-type') ?? '';
  const text = /^text\/|json|xml|javascript|x-www-form-urlencoded|event-stream/i.test(type);
  if (upstream.body === null || !text || !any) return new Response(upstream.body, init);
  let carry = '';
  const body = upstream.body.pipeThrough(
    new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, out) {
        const { done, rest } = scrub(carry + binary(chunk), false);
        carry = rest;
        if (done.length > 0) out.enqueue(binaryBytes(done));
      },
      flush(out) {
        const last = whole(carry);
        if (last.length > 0) out.enqueue(binaryBytes(last));
      },
    }),
  );
  return new Response(body, init);
}

function resolve(name: string, credential: Credential, insecure: boolean): Resolved {
  if (!NAME.test(name)) throw new Error(`credentialProxy: a credential's name is lowercase letters, digits and dashes; got ${JSON.stringify(name)}`);
  let base: Resolved['base'];
  if (typeof credential.upstream === 'string') base = upstreamOf(`${name}'s`, credential.upstream, insecure);
  else {
    const listed = typeof credential.upstream === 'object' && credential.upstream !== null ? Object.entries(credential.upstream) : [];
    if (listed.length === 0) throw new Error(`credentialProxy: ${name}'s upstream is a URL, or one for each environment, { prod: 'https://api.example.com/v1', dev: 'https://sandbox.example.com/v1' }`);
    base = new Map(listed.map(([environment, url]) => {
      if (!ENVIRONMENT.test(environment)) throw new Error(`credentialProxy: ${name}'s upstreams are each for an environment by its name, prod or dev; got ${JSON.stringify(environment)}`);
      return [environment, upstreamOf(`${name}'s ${environment}`, url, insecure)];
    }));
  }
  const inject = credential.inject;
  const templates = inject.kind === 'basic' ? [inject.user, inject.password]
    : inject.kind === 'sigv4' ? [inject.accessKeyId, inject.secretAccessKey, ...(inject.sessionToken === undefined ? [] : [inject.sessionToken])]
    : [inject.template];
  if ((inject.kind === 'header' || inject.kind === 'query') && !/^[!#$%&'*+.^_`|~0-9a-z-]+$/i.test(inject.name)) throw new Error(`credentialProxy: ${name} injects into ${JSON.stringify(inject.name)}, which is no header or parameter name`);
  if (inBody(inject) && !/^(?=.*[A-Za-z0-9])[A-Za-z0-9_.-]{1,128}$/.test(inject.name)) throw new Error(`credentialProxy: ${name} fills the field ${JSON.stringify(inject.name)}, which is no field name: letters, digits and _.-, a letter or digit among them, at the top of the body`);
  const framed = inject.kind === 'path' ? (typeof inject.template === 'string' ? PATH_TEMPLATE.exec(inject.template) : null) : undefined;
  if (framed === null) throw new Error(`credentialProxy: ${name}'s path() is one segment naming one key once, path('bot{TELEGRAM_BOT_TOKEN}'), the text around it letters, digits and -._~!$&'()*+,=:@; got ${JSON.stringify((inject as { template: unknown }).template)}`);
  if (framed !== undefined && credential.placeholder?.kind === 'prefix' && credential.placeholder.prefix.includes('/')) throw new Error(`credentialProxy: ${name}'s prefix() has a /, and its path() rule takes the placeholder in one segment`);
  if (inject.kind === 'sigv4' && (!/^[a-z0-9-]{1,32}$/.test(inject.region) || !/^[a-z0-9-]{1,32}$/.test(inject.service))) throw new Error(`credentialProxy: ${name} signs for a region and a service, eu-west-3 and s3`);
  const keys = [...new Set(templates.flatMap((template) => [...template.matchAll(TEMPLATE_KEY)].map((match) => match[1]!)))];
  if (keys.length === 0) throw new Error(`credentialProxy: ${name}'s rule names no key: write it as {KEY}, as header('x-api-key', '{SCHUMANN_API_KEY}')`);
  if ('egress' in credential && typeof credential.egress?.fetch !== 'function') {
    throw new Error(credential.egress === undefined
      ? `credentialProxy: ${name}'s egress is undefined, as a Worker's binding is when wrangler.jsonc lacks it: add the binding, or remove egress. ${name}'s requests never leave without it`
      : `credentialProxy: ${name}'s egress has no fetch method: give it a VPC Service binding, a service binding, or { fetch(url, init) }`);
  }
  if (credential.paths !== undefined && credential.paths.some((path) => !path.startsWith('/'))) throw new Error(`credentialProxy: ${name}'s paths start with /`);
  const ruled = credential.rules === undefined ? undefined : rulesOf(name, credential.rules);
  if (ruled?.some((rule) => rule.body !== undefined) && (inBody(inject) || inject.kind === 'sigv4')) {
    throw new Error(`credentialProxy: ${name}'s rules check a body, which a ${inject.kind} rule's key would change or sign as the app sent it: check bodies on a credential whose key goes in a header, the query, the path or Basic`);
  }
  const shape = credential.placeholder === undefined && framed === undefined ? undefined : placeholderShape(name, credential.placeholder, inject);
  limited(name, credential.limit);
  return { ...credential, ...(ruled === undefined ? {} : { ruled }), ...(shape === undefined ? {} : { shape }), ...(framed === undefined ? {} : { framed: { before: framed[1]!, after: framed[3]! } }), name, base, keys };
}

const ENVIRONMENT = /^[a-z0-9][a-z0-9-]{0,62}$/;

function upstreamOf(what: string, upstream: unknown, insecure: boolean): URL {
  let base: URL;
  try {
    if (typeof upstream !== 'string') throw new TypeError('no string');
    base = new URL(upstream);
  } catch {
    throw new Error(`credentialProxy: ${what} upstream is a URL, https://api.example.com/v1; got ${JSON.stringify(upstream)}`);
  }
  if (/[?#]/.test(base.href) || base.username !== '' || base.password !== '') throw new Error(`credentialProxy: ${what} upstream is an origin and a path, with no query, fragment or user`);
  if (base.protocol !== 'https:' && !(insecure && base.protocol === 'http:')) {
    throw new Error(`credentialProxy: ${what} upstream is HTTPS${insecure ? ' or HTTP' : ': plain HTTP only with insecureUpstreams, for a local fake'}`);
  }
  if (!insecure && !isPublicHost(base.hostname)) throw new Error(`credentialProxy: ${what} upstream ${base.hostname} is a private address, which only insecureUpstreams, for a local fake, reaches`);
  return base;
}

function placeholderShape(name: string, placeholder: Placeholder | undefined, inject: Inject): RegExp {
  if (inject.kind === 'basic' || inject.kind === 'sigv4' || [...inject.template.matchAll(TEMPLATE_KEY)].length !== 1) {
    throw new Error(`credentialProxy: ${name}'s placeholder shapes the one key a header, query, form, JSON or path rule carries, header('authorization', 'Bearer {TOKEN}'), not a ${inject.kind === 'basic' || inject.kind === 'sigv4' ? `${inject.kind}() rule` : 'template with several keys, or one twice'}`);
  }
  if (placeholder?.kind === 'jwt' && (!Array.isArray(placeholder.claims) || placeholder.claims.some((claim) => typeof claim !== 'string' || claim === '' || claim === 'exp'))) {
    throw new Error(`credentialProxy: ${name}'s jwt() names the claims it copies from the real token, each a string; exp is the handle's end, never copied`);
  }
  if (placeholder?.kind === 'prefix' && !/^[A-Za-z0-9._~+/:=-]{1,64}$/.test(placeholder.prefix)) throw new Error(`credentialProxy: ${name}'s prefix() is up to 64 letters, digits and ._~+/:=-, sk_test_; got ${JSON.stringify(placeholder.prefix)}`);
  const escape = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const handle = `(${HANDLE.source})`;
  const token = placeholder === undefined ? handle : placeholder.kind === 'jwt' ? `[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.${handle}` : `${escape(placeholder.prefix)}${handle}`;
  const [before, after] = inject.template.split(TEMPLATE_KEY).filter((_, at) => at % 2 === 0);
  return new RegExp(`^${escape(before!)}${token}${escape(after!)}$`);
}

async function open(request: Request, coffre: PluginContext, proxy: Proxy): Promise<Response | SocketSession> {
  const [, prefix, ...raw] = new URL(request.url).pathname.split('/');
  if (prefix !== 'use' || raw.length !== 3) return failure(404, 'a tunnel is /use/<project>/<environment>/<name>');
  let place: string[];
  try {
    place = raw.map(decodeURIComponent);
  } catch {
    return failure(400, 'the path is not valid percent-encoding');
  }
  const name = place[2]!;
  const tunnel = proxy.tunnels.get(name);
  if (tunnel === undefined) return failure(404, `this instance has no tunnel ${JSON.stringify(name)}: its deployment's credentialProxy names them`);
  const path = `${place[0]}/${place[1]}`;
  const caller = await workloadOf(request, coffre, { place: path });
  if (caller instanceof Response) return caller;
  if (caller !== null) return workloadTunnel(request, coffre, proxy, caller, name, tunnel);
  const handle = bearer(request);
  if (handle === null || !WHOLE_HANDLE.test(handle)) return failure(401, 'send the handle `coffre run` made as a bearer token');
  const { expiresAt } = await coffre.handle(handle);
  const read = readOf(proxy, path);
  const used = await coffre.use(handle, { path: read, keys: [tunnel.key], purpose: 'use', upstream: { credential: name } });
  const db = dialled(proxy, path, name, tunnel, used.values[tunnel.key]!);
  if (db instanceof Response) return db;
  const key = groupKey(handle, path, name);
  const stands = () => coffre.stands(handle, { path: read, keys: [tunnel.key], upstream: name });
  return session(tunnel, {
    handle,
    group: key,
    database: db,
    stands: async () => (proxy.groups.get(key)?.stands ?? true) && (await stands().catch(() => false)),
    watch: (end) => watch(proxy, key, { route: proxy.stored?.get(name)?.digest, check: { every: proxy.recheckMs, run: stands }, bound: proxy.recheckMs + Math.min(proxy.recheckMs, RECHECK_DEADLINE_MS), until: Date.parse(expiresAt) }, end),
  });
}

async function workloadTunnel(request: Request, coffre: PluginContext, proxy: Proxy, caller: WorkloadUse, name: string, tunnel: Tunnel): Promise<Response | SocketSession> {
  const token = sessionToken(request);
  if (token === null || caller.path === null) return nonced(failure(403, "a tunnel is a session's, which names its environment"), caller);
  const path = caller.path;
  let used;
  try {
    used = await coffre.use(caller, { path, keys: [tunnel.key], purpose: 'use', upstream: { credential: name } });
  } catch (error) {
    if (!(error instanceof CoffreError)) throw error;
    return nonced(relayed(error), caller);
  }
  if (!constraintsAllow(used.workload?.constraints ?? null, { place: path, credential: name })) return nonced(failure(403, `this narrowed session may not open ${name}`, 'narrowed'), caller);
  const db = dialled(proxy, path, name, tunnel, used.values[tunnel.key]!);
  if (db instanceof Response) return nonced(db, caller);
  const key = groupKey(`dpop\n${token}`, path, name);
  const bound = Math.min(proxy.recheckMs, WORKLOAD_RECHECK_MS);
  const stands = () => coffre.stands(caller, { path, keys: [tunnel.key], upstream: name });
  return session(tunnel, {
    handle: null,
    group: key,
    database: db,
    stands: async () => (proxy.groups.get(key)?.stands ?? true) && (await stands().catch(() => false)),
    watch: (end) => watch(proxy, key, { route: proxy.stored?.get(name)?.digest, check: { every: (bound * 2) / 3, run: stands }, bound, until: null }, end),
  });
}

const groupKey = (credential: string, path: string, name: string) => `${credential}\0${path}\0${name}`;

const RECHECK_DEADLINE_MS = 10_000;
const WORKLOAD_RECHECK_MS = 15_000;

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

function session(tunnel: Tunnel, given: Omit<Parameters<typeof tunnelPostgres>[1], 'connect'>): SocketSession {
  const network = tunnel.connect;
  return (client, connect) => tunnelPostgres(client, { ...given, connect: network === undefined ? connect : through(network) });
}

function through(network: Network): Connect {
  return async (host, port, signal) => {
    if (signal?.aborted) throw new Error('the session ended');
    return workersSocket(network.connect(`${host.includes(':') ? `[${host}]` : host}:${port}`), signal);
  };
}

type Group = {
  revisionChanged(): void;
  route?: string;
  ends: Set<() => void>;
  stands: boolean;
  timer: ReturnType<typeof setInterval> | undefined;
  watchdog: ReturnType<typeof setTimeout> | undefined;
  expiry: ReturnType<typeof setTimeout> | undefined;
};

type Check = { every: number; run: () => Promise<boolean> };

function watch(proxy: Proxy, key: string, tunnel: { route?: string; check: Check; bound: number; until: number | null }, end: () => void): () => void {
  let group = proxy.groups.get(key);
  if (group && group.route !== tunnel.route) {
    group.revisionChanged();
    queueMicrotask(end);
    return () => {};
  }
  if (group === undefined) {
    const made: Group = { revisionChanged, route: tunnel.route, ends: new Set(), stands: true, timer: undefined, watchdog: undefined, expiry: undefined };
    const close = () => {
      made.stands = false;
      for (const ending of [...made.ends]) ending();
    };
    const arm = (from: number) => {
      clearTimeout(made.watchdog);
      made.watchdog = setTimeout(close, Math.max(0, from + tunnel.bound - Date.now()));
    };
    const { check } = tunnel;
    let checking = false;
    let changedDuringCheck = false;
    function revisionChanged() {
      if (checking) changedDuringCheck = true;
      else void recheck();
    }
    async function recheck() {
      if (checking || !made.stands) return;
      checking = true;
      const started = Date.now();
      const stands = await check.run().catch(() => false);
      checking = false;
      if (!made.stands) return;
      if (!stands) return close();
      arm(started);
      if (changedDuringCheck) {
        changedDuringCheck = false;
        void recheck();
      }
    }
    made.timer = setInterval(() => void recheck(), check.every);
    arm(Date.now());
    if (tunnel.until !== null) made.expiry = setTimeout(close, Math.max(0, tunnel.until - Date.now()));
    group = made;
    proxy.groups.set(key, group);
  }
  const mine = group;
  mine.ends.add(end);
  return () => {
    mine.ends.delete(end);
    if (mine.ends.size > 0) return;
    mine.stands = false;
    clearInterval(mine.timer);
    clearTimeout(mine.watchdog);
    clearTimeout(mine.expiry);
    if (proxy.groups.get(key) === mine) proxy.groups.delete(key);
  };
}

function checkTunnel(name: string, tunnel: Tunnel, insecure: boolean): Tunnel {
  if (!NAME.test(name)) throw new Error(`credentialProxy: a tunnel's name is lowercase letters, digits and dashes; got ${JSON.stringify(name)}`);
  if (!KEY.test(tunnel.key)) throw new Error(`credentialProxy: tunnel ${name} names the key that holds its URL, DATABASE_URL`);
  if ('connect' in tunnel && typeof tunnel.connect?.connect !== 'function') {
    throw new Error(tunnel.connect === undefined
      ? `credentialProxy: tunnel ${name}'s connect is undefined, as a Worker's binding is when wrangler.jsonc lacks it: add the binding, or remove connect. ${name} never dials without it`
      : `credentialProxy: tunnel ${name}'s connect has no connect method: give it a VPC Network binding`);
  }
  if (tunnel.connect !== undefined && (tunnel.hosts ?? []).length === 0) throw new Error(`credentialProxy: tunnel ${name} dials through a network binding, and names the hosts it reaches there: hosts: ['10.0.1.5']`);
  const hosts = tunnel.hosts?.map((host) => canonicalHost(new URL(`http://${host.includes(':') && !host.startsWith('[') ? `[${host}]` : host}`).hostname));
  if (!insecure && tunnel.connect === undefined && hosts?.some((host) => !isPublicHost(host))) throw new Error(`credentialProxy: tunnel ${name} names a private host, which only insecureUpstreams, or a network binding (connect), reaches`);
  return { ...tunnel, ...(hosts === undefined ? {} : { hosts }) };
}

function checkSigner<T extends Signer | Cipher>(name: string, signer: T, what: 'signer' | 'verifier' | 'cipher'): T {
  if (!NAME.test(name)) throw new Error(`credentialProxy: a ${what}'s name is lowercase letters, digits and dashes; got ${JSON.stringify(name)}`);
  if (!KEY.test(signer.key)) throw new Error(`credentialProxy: ${what} ${name} names the key that holds its ${{ hmac: 'secret, YOUSIGN_WEBHOOK_SECRET', 'private-key': 'private key, DFNS_PRIVATE_KEY', 'aes-gcm': 'key, BILLING_TOKEN_KEY' }[signer.kind]}`);
  if (signer.kind === 'aes-gcm') {
    if (signer.maxBytes !== undefined && !(Number.isInteger(signer.maxBytes) && signer.maxBytes >= 1 && signer.maxBytes <= MAX_MESSAGE_BYTES)) throw new Error(`credentialProxy: cipher ${name}'s maxBytes is a whole number of bytes, ${sized(MAX_MESSAGE_BYTES)} at most`);
  }
  if (signer.kind === 'hmac') {
    const most = what === 'signer' ? MAX_RAW_MESSAGE_BYTES : MAX_MESSAGE_BYTES;
    if (signer.maxBytes !== undefined && !(Number.isInteger(signer.maxBytes) && signer.maxBytes >= 1 && signer.maxBytes <= most)) throw new Error(`credentialProxy: ${what} ${name}'s maxBytes is a whole number of bytes, ${sized(most)} at most`);
    if (signer.prefix !== undefined && (typeof signer.prefix !== 'string' || !/^[\x21-\x7e]{1,32}$/.test(signer.prefix))) throw new Error(`credentialProxy: ${what} ${name}'s prefix is up to 32 printable characters, sha256=`);
  }
  limited(name, signer.limit);
  return signer;
}

function checkListed(option: 'generate', listed: Record<string, 'all' | readonly string[]>): Map<string, 'all' | readonly string[]> {
  for (const [path, keys] of Object.entries(listed)) {
    if (!/^[a-z0-9][a-z0-9-]*\/[a-z0-9][a-z0-9-]*$/.test(path)) throw new Error(`credentialProxy: ${option} names environments by path, market/local; got ${JSON.stringify(path)}`);
    if (keys !== 'all' && (!Array.isArray(keys) || keys.some((key) => !KEY.test(key)))) throw new Error(`credentialProxy: ${option}['${path}'] is 'all' or a list of keys`);
  }
  return new Map(Object.entries(listed));
}

function answer(body: unknown): Response {
  return new Response(JSON.stringify(body), { headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });
}

export type ProxyReason = 'bound' | 'late' | 'narrowed' | 'no_upstream' | 'rule' | 'unsigned_upload';

function failure(status: number, message: string, reason?: ProxyReason): Response {
  return proxyRefusal(status, message, reason);
}

function relayed(error: CoffreError): Response {
  return proxyRefusal(error.status, error.message, error.reason ?? error.code);
}

function proxyRefusal(status: number, message: string, reason?: string): Response {
  return new Response(JSON.stringify({ error: 'credential_proxy', message, ...(reason === undefined ? {} : { reason }) }), {
    status,
    headers: {
      'content-type': 'application/json', 'cache-control': 'no-store', 'coffre-proxy': 'refused',
      ...(status === 503 && (reason === 'unavailable' || reason === 'route_changed') ? { 'retry-after': UNAVAILABLE_RETRY_AFTER } : {}),
    },
  });
}

function countsOf(name: string, limit: Limits | undefined): Pick<WorkloadAt, 'counts'> {
  if (limit === undefined) return {};
  const counts = (given: Limit | undefined) => {
    const checked = checkLimit(name, given);
    return [
      ...(checked.perMinute === undefined ? [] : [{ key: `${name} per minute`, windowMs: 60_000, most: checked.perMinute }]),
      ...(checked.perDay === undefined ? [] : [{ key: `${name} per day`, windowMs: 86_400_000, most: checked.perDay }]),
    ];
  };
  return { counts: typeof limit === 'function' ? (service: string) => counts(limit(service)) : counts(limit) };
}

function checkLimit(name: string, limit: Limit | undefined): Limit {
  if (limit === undefined) return {};
  const whole = (value: unknown) => value === undefined || (typeof value === 'number' && Number.isInteger(value) && value >= 1);
  if (typeof limit !== 'object' || limit === null || Object.keys(limit).some((key) => key !== 'perMinute' && key !== 'perDay') || !whole(limit.perMinute) || !whole(limit.perDay)) {
    throw new Error(`credentialProxy: ${name}'s limit is { perMinute?, perDay? }, each a whole number of uses, at least 1`);
  }
  return limit;
}

function limited(name: string, limit: Limits | undefined): void {
  if (typeof limit !== 'function') checkLimit(name, limit);
}
