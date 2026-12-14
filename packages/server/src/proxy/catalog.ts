import { createHash } from 'node:crypto';

import { parseJson } from '@coffre/client';
import { canonicalHost, isPublicHost } from '@coffre/core/workloads';

import type { ProxyRow } from '../db/queries/proxy.ts';
import type { CoffrePlugin, WorkloadAt } from '../plugins.ts';
import { keyReference, parseDefinition, type CipherDefinition, type Definition, type HmacDefinition } from '../plugins/definition.ts';
import type { Encoding, HmacHash } from '../plugins/hmac.ts';
import { signV4 } from '../plugins/sigv4.ts';
import type { WorkersSocket } from '../workers-socket.ts';
import {
  binary, bytesOf, climbs, ENCODER, ENVIRONMENT, failure, FIELD_NAME, HANDLE, HEADER_NAME, hex, KEY,
  MAX_MESSAGE_BYTES, MAX_RAW_MESSAGE_BYTES, MESSAGE_BYTES, NAME, PATH_TEMPLATE, placeOf, render, sized,
  TEMPLATE_KEY, UUID, type Place,
} from './http.ts';
import type { WatchGroup } from './tunnel.ts';

export type { Encoding, HmacHash };

export type Inject =
  | { kind: 'header'; name: string; template: string }
  | { kind: 'query'; name: string; template: string }
  | { kind: 'form' | 'json'; name: string; template: string }
  | { kind: 'path'; template: string }
  | { kind: 'basic'; user: string; password: string }
  | ({ kind: 'sigv4' } & SigV4);

export type SigV4 = { accessKeyId: string; secretAccessKey: string; sessionToken?: string | undefined; region: string; service: string };

export const header = (name: string, template: string): Inject => ({ kind: 'header', name: name.toLowerCase(), template });
export const query = (name: string, template: string): Inject => ({ kind: 'query', name, template });
export const form = (name: string, template: string): Inject => ({ kind: 'form', name, template });
export const json = (name: string, template: string): Inject => ({ kind: 'json', name, template });
export const path = (template: string): Inject => ({ kind: 'path', template });
export const basic = (user: string, password: string): Inject => ({ kind: 'basic', user, password });
export const sigv4 = (keys: SigV4): Inject => ({ kind: 'sigv4', ...keys });

export type Placeholder = { kind: 'jwt'; claims: readonly string[] } | { kind: 'prefix'; prefix: string };
export const jwt = (options: { claims?: readonly string[] } = {}): Placeholder => ({ kind: 'jwt', claims: options.claims ?? [] });
export const prefix = (prefix: string): Placeholder => ({ kind: 'prefix', prefix });

export type Rule = { verdict: 'allow' | 'deny'; methods: '*' | readonly string[]; path: string; body?: BodyCheck | undefined };
export type BodyCheck = (body: unknown, place: Place) => boolean;

export function allow(methods: '*' | string | readonly string[], pattern: string, options: { body?: BodyCheck } = {}): Rule {
  return { verdict: 'allow', methods: methods === '*' ? '*' : typeof methods === 'string' ? [methods] : methods, path: pattern, ...(options.body === undefined ? {} : { body: options.body }) };
}

export function deny(methods: '*' | string | readonly string[], pattern: string): Rule {
  return { ...allow(methods, pattern), verdict: 'deny' };
}

export type Egress = { fetch(input: URL, init: RequestInit): Promise<Response> };
export type Limit = { perMinute?: number | undefined; perDay?: number | undefined };
export type Limits = Limit | ((service: string) => Limit | undefined);
export type Network = { connect(address: string): WorkersSocket | Promise<WorkersSocket> };

export type Credential = {
  upstream: string | Readonly<Record<string, string>>;
  inject: Inject;
  baseUrl?: "gone in 0.9: point the app's own config at <publicUrl>/use/<name>, the proxy's stable URL for this credential";
  standIn?: 'called placeholder in 0.10: rename it';
  identifiers?: 'gone in 0.10: mark each key plain instead, coffre set <env>/<KEY> <value> --plain';
  placeholder?: Placeholder | undefined;
  methods?: readonly string[] | undefined;
  paths?: readonly string[] | undefined;
  rules?: readonly Rule[] | undefined;
  egress?: Egress | undefined;
  limit?: Limits | undefined;
};

export type Tunnel = { kind: 'postgres'; key: string; hosts?: readonly string[] | undefined; connect?: Network | undefined };
export const postgres = (key: string, options: { hosts?: readonly string[]; connect?: Network | undefined } = {}): Tunnel => ({ kind: 'postgres', key, ...options });

export type Signer = { kind: 'private-key'; key: string; limit?: Limits | undefined } | Hmac;
export const privateKey = (key: string, options: { limit?: Limits } = {}): Signer => ({ kind: 'private-key', key, ...options });

export type Hmac = Omit<HmacDefinition, 'limit'> & { limit?: Limits | undefined };
export const hmac = (key: string, options: Omit<Hmac, 'kind' | 'key'>): Hmac => ({ kind: 'hmac', key, ...options });

export type Cipher = Omit<CipherDefinition, 'limit'> & { limit?: Limits | undefined };
export const aesGcm = (key: string, options: Omit<Cipher, 'kind' | 'key'>): Cipher => ({ kind: 'aes-gcm', key, ...options });

export type ProxyOptions = {
  credentials?: Record<string, Credential>;
  tunnels?: Record<string, Tunnel>;
  signers?: Record<string, Signer>;
  verifiers?: Record<string, Hmac>;
  ciphers?: Record<string, Cipher>;
  recheckSeconds?: number;
  expose?: "gone in 0.10: a person's app holds the values they may read; mark the rest sensitive, coffre mark <env> sensitive";
  generate?: Record<string, 'all' | readonly string[]>;
  insecureUpstreams?: boolean;
  cacheSeconds?: number;
};

export type CredentialProxyOptions = ProxyOptions & { credentials: Record<string, Credential> };

export type Ruled = { verdict: 'allow' | 'deny'; methods: ReadonlySet<string> | null; segments: readonly string[]; rest: boolean; said: string; body?: BodyCheck };
export type Resolved = Credential & { name: string; base: URL | Map<string, URL>; keys: string[]; shape?: RegExp; framed?: { before: string; after: string }; ruled?: readonly Ruled[] };
export type Located = Resolved & { base: URL };
export type Aim = { target: URL; under: string; relative: string; slot: number; checks: BodyCheck | null };
export type Carried = { body: Uint8Array<ArrayBuffer> | undefined; streamed: boolean; declared: string; digest: string | null };
export type Field = { value: string; rest: string; fill: (value: string) => Uint8Array<ArrayBuffer> };
export type Fillable = { content: Carried; field: Field };
export type Swap = { sent: string; encoded: string; app: string };
export type Opened = { values: Record<string, string>; plain: readonly string[] };
export type BodyRule = Extract<Inject, { kind: 'form' | 'json' }>;
export type CodeOnly = { egress?: Egress | undefined; connect?: Network | undefined; limit?: Exclude<Limits, Limit>; bodies?: readonly (BodyCheck | undefined)[] };

export type Sending = Aim & Carried & {
  opened: Opened;
  headers: Headers;
  proxied: string;
  back: string | null;
  field: Field | null;
  secret: { pattern: RegExp; length: number; what: string } | null;
  payload?: string;
};

export type Applied = {
  body: Uint8Array<ArrayBuffer> | undefined;
  injected: string[];
  swap: Swap | null;
};

export type ProxyEntry =
  | { kind: 'credential'; name: string; value: Resolved; keys: readonly string[] }
  | { kind: 'tunnel'; name: string; value: Tunnel; keys: readonly [string] }
  | { kind: 'signer'; name: string; value: Signer; keys: readonly [string] }
  | { kind: 'verifier'; name: string; value: Hmac; keys: readonly [string] }
  | { kind: 'cipher'; name: string; value: Cipher; keys: readonly [string] };

export type Compiled = ProxyEntry & { definition: Definition };
export type ProxyCatalog = { entries: Map<string, ProxyEntry>; messageBytes: number };

export type Proxy = ProxyCatalog & {
  stored?: Map<string, ProxyRow>;
  insecure: boolean;
  generate: Map<string, 'all' | readonly string[]>;
  recheckMs: number;
  groups: Map<string, WatchGroup>;
};

export type ProxyConfig = {
  code: readonly Compiled[];
  compile(input: unknown): Compiled;
  invalidate(scope: readonly CoffrePlugin[]): void;
};

const PROXY_CONFIGS = new WeakMap<CoffrePlugin, ProxyConfig>();

export function registerProxyConfig(plugin: CoffrePlugin, config: ProxyConfig): void {
  PROXY_CONFIGS.set(plugin, config);
}

export function isCredentialProxy(plugin: CoffrePlugin): boolean {
  return PROXY_CONFIGS.has(plugin);
}

export function proxyConfig(plugins: readonly CoffrePlugin[]): ProxyConfig {
  const plugin = plugins.find(isCredentialProxy);
  const config = plugin === undefined ? undefined : PROXY_CONFIGS.get(plugin);
  if (config === undefined) throw new Error('the deployment has no credential proxy');
  return config;
}

export const inBody = (inject: Inject): inject is BodyRule => inject.kind === 'form' || inject.kind === 'json';
export const readOf = (proxy: Proxy, path: string): string => (proxy.generate.has(path) ? `${path}@me` : path);
export const longest = (signer: Signer | Cipher): number => (signer.kind === 'private-key' ? MESSAGE_BYTES : (signer.maxBytes ?? MESSAGE_BYTES));

export function pathSlot({ before, after }: { before: string; after: string }, relative: string): number {
  const segments = relative.split('/');
  for (let at = 1; at < segments.length; at++) {
    const raw = segments[at];
    if (raw === undefined) continue;
    const decoded = bytesOf(raw);
    if (decoded.length > before.length + after.length && decoded.startsWith(before) && decoded.endsWith(after)) return at;
  }
  return -1;
}

export function appSegment(credential: Resolved, relative: string): string | null {
  const at = credential.framed === undefined ? -1 : pathSlot(credential.framed, relative);
  if (at === -1) return null;
  const segment = relative.split('/')[at];
  return segment === undefined ? null : bytesOf(segment);
}

function pathValue(value: string): string | null {
  if (value === '' || /[/\\?#%;\s\u0000-\u001f\u007f]/.test(value) || value.includes('..')) return null;
  try {
    return encodeURIComponent(value).replace(/[!'()*]/g, (char) => `%${char.charCodeAt(0).toString(16).toUpperCase()}`).replaceAll('%3A', ':');
  } catch {
    return null;
  }
}

export function injectTemplates(inject: Inject): string[] {
  switch (inject.kind) {
    case 'header':
    case 'query':
    case 'form':
    case 'json':
    case 'path':
      return [inject.template];
    case 'basic':
      return [inject.user, inject.password];
    case 'sigv4':
      return [inject.accessKeyId, inject.secretAccessKey, ...(inject.sessionToken === undefined ? [] : [inject.sessionToken])];
  }
}

export function carriesHandle(inject: Inject, plain: ReadonlySet<string>): boolean {
  const slots = inject.kind === 'sigv4' ? [inject.accessKeyId] : injectTemplates(inject);
  return slots.some((slot) => [...slot.matchAll(TEMPLATE_KEY)].some((match) => match[1] !== undefined && !plain.has(match[1])));
}

function checkStoredInject(inject: Inject): void {
  if (inject.kind === 'basic') {
    if (!keyReference.test(inject.password)) throw new Error('a stored Basic password must be a {KEY} placeholder');
  } else if (inject.kind === 'sigv4') {
    if (!keyReference.test(inject.secretAccessKey)) throw new Error('a stored SigV4 secretAccessKey must be a {KEY} placeholder');
    if (inject.sessionToken !== undefined && !keyReference.test(inject.sessionToken)) throw new Error('a stored SigV4 sessionToken must be a {KEY} placeholder');
  }
}

function validateInject(name: string, inject: Inject, credential: Credential): { framed?: { before: string; after: string } } {
  switch (inject.kind) {
    case 'form':
    case 'json':
      if (!FIELD_NAME.test(inject.name)) throw new Error(`credentialProxy: ${name} fills the field ${JSON.stringify(inject.name)}, which is no field name: letters, digits and _.-, a letter or digit among them, at the top of the body`);
      return {};
    case 'header':
    case 'query':
      if (!HEADER_NAME.test(inject.name)) throw new Error(`credentialProxy: ${name} injects into ${JSON.stringify(inject.name)}, which is no header or parameter name`);
      return {};
    case 'path': {
      const framed = typeof inject.template === 'string' ? PATH_TEMPLATE.exec(inject.template) : null;
      if (framed === null || framed[1] === undefined || framed[3] === undefined) {
        throw new Error(`credentialProxy: ${name}'s path() is one segment naming one key once, path('bot{TELEGRAM_BOT_TOKEN}'), the text around it letters, digits and -._~!$&'()*+,=:@; got ${JSON.stringify(inject.template)}`);
      }
      if (credential.placeholder?.kind === 'prefix' && credential.placeholder.prefix.includes('/')) throw new Error(`credentialProxy: ${name}'s prefix() has a /, and its path() rule takes the placeholder in one segment`);
      return { framed: { before: framed[1], after: framed[3] } };
    }
    case 'basic':
      return {};
    case 'sigv4':
      if (!/^[a-z0-9-]{1,32}$/.test(inject.region) || !/^[a-z0-9-]{1,32}$/.test(inject.service)) throw new Error(`credentialProxy: ${name} signs for a region and a service, eu-west-3 and s3`);
      return {};
  }
}

export function aimInject(request: Request, credential: Resolved, search: string): Response | null {
  if (credential.inject.kind !== 'sigv4') return null;
  const params = new URLSearchParams(search);
  if (params.has('X-Amz-Signature') || params.has('X-Amz-Credential')) return failure(400, `a presigned URL signs with the real key: ${credential.name} takes requests the SDK signs in their headers`);
  const hash = request.headers.get('x-amz-content-sha256') ?? '';
  if (hash.startsWith('STREAMING-') || /aws-chunked/i.test(request.headers.get('content-encoding') ?? '')) {
    return failure(400, "aws-chunked uploads chain their chunks' signatures from the real key: set requestChecksumCalculation: 'WHEN_REQUIRED' in the SDK, for UNSIGNED-PAYLOAD or a literal hash");
  }
  if (hash !== '' && hash !== 'UNSIGNED-PAYLOAD' && !/^[0-9a-f]{64}$/.test(hash)) return failure(400, 'x-amz-content-sha256 is a SHA-256, hex, or UNSIGNED-PAYLOAD');
  return null;
}

export function extractInject(request: Request, target: URL, credential: Resolved, relative: string | null, field: string | null): string | null {
  const { inject } = credential;
  switch (inject.kind) {
    case 'header':
      return request.headers.get(inject.name);
    case 'query':
      return target.searchParams.get(inject.name);
    case 'form':
    case 'json':
      return field;
    case 'path':
      return relative === null ? null : appSegment(credential, relative);
    case 'basic': {
      const match = /^Basic\s+(\S+)$/i.exec(request.headers.get('authorization') ?? '');
      if (match?.[1] === undefined) return null;
      try {
        return atob(match[1]);
      } catch {
        return null;
      }
    }
    case 'sigv4':
      return /Credential=([^/,\s]+)\//.exec(request.headers.get('authorization') ?? '')?.[1] ?? null;
  }
}

export async function applyInject(
  request: Request,
  credential: Located,
  out: Sending,
  values: Record<string, string>,
  body: Uint8Array<ArrayBuffer> | undefined,
): Promise<Applied | Response> {
  const { inject } = credential;
  switch (inject.kind) {
    case 'header': {
      const rendered = render(inject.template, values);
      out.headers.set(inject.name, rendered);
      const set = out.headers.get(inject.name) ?? rendered;
      return { body, injected: [set], swap: null };
    }
    case 'query': {
      const rendered = render(inject.template, values);
      out.target.searchParams.set(inject.name, rendered);
      const set = out.target.searchParams.get(inject.name) ?? rendered;
      return { body, injected: [set], swap: null };
    }
    case 'form':
    case 'json': {
      const rendered = render(inject.template, values);
      if (out.field === null) return failure(400, `the body has no ${inject.name} field, where ${credential.name} takes its key`);
      return { body: out.field.fill(rendered), injected: [rendered], swap: null };
    }
    case 'path': {
      const [key] = credential.keys;
      const rawValue = key === undefined ? undefined : values[key];
      const encoded = rawValue === undefined ? null : pathValue(rawValue);
      const segment = encoded === null || credential.framed === undefined ? null : `${credential.framed.before}${encoded}${credential.framed.after}`;
      if (segment === null || encoded === null || climbs(segment) || /^\.+$/.test(segment)) {
        return failure(409, `${credential.name}'s ${key ?? ''} is no segment of a path: empty, or with a /, \\, ?, #, %, ;, .., a space or a control character in it`);
      }
      const segments = out.target.pathname.slice(out.under.length).split('/');
      const app = segments[out.slot] ?? '';
      segments[out.slot] = segment;
      const pathname = `${out.under}${segments.join('/')}`;
      out.target.pathname = pathname;
      if (out.target.pathname !== pathname) return failure(409, `${credential.name}'s ${key ?? ''} is no segment of a path`);
      const swap = { sent: segment, encoded, app };
      return { body, injected: [swap.sent, swap.encoded], swap };
    }
    case 'basic': {
      const encoded = btoa(binary(ENCODER.encode(`${render(inject.user, values)}:${render(inject.password, values)}`)));
      out.headers.set('authorization', `Basic ${encoded}`);
      const set = out.headers.get('authorization') ?? `Basic ${encoded}`;
      return { body, injected: [set.slice('Basic '.length)], swap: null };
    }
    case 'sigv4': {
      for (const name of ['authorization', 'x-amz-date', 'x-amz-security-token']) out.headers.delete(name);
      const given = out.payload ?? (out.streamed ? request.headers.get('x-amz-content-sha256') : out.headers.get('x-amz-content-sha256')) ?? out.digest;
      const payload = given ?? hex(await crypto.subtle.digest('SHA-256', body ?? new Uint8Array(0)));
      await signV4(request.method, out.target, out.headers, payload, {
        accessKeyId: render(inject.accessKeyId, values),
        secretAccessKey: render(inject.secretAccessKey, values),
        ...(inject.sessionToken === undefined ? {} : { sessionToken: render(inject.sessionToken, values) }),
      }, inject);
      const auth = out.headers.get('authorization');
      return { body, injected: auth === null ? [] : [auth], swap: null };
    }
  }
}

export function rewriteRedirectInject(moved: URL, back: string | null, inject: Inject): void {
  if (inject.kind === 'query' && back !== null) moved.searchParams.set(inject.name, back);
}

export function ofKind(catalog: ProxyCatalog, kind: 'credential'): Extract<ProxyEntry, { kind: 'credential' }>[];
export function ofKind(catalog: ProxyCatalog, kind: 'tunnel'): Extract<ProxyEntry, { kind: 'tunnel' }>[];
export function ofKind(catalog: ProxyCatalog, kind: 'signer'): Extract<ProxyEntry, { kind: 'signer' }>[];
export function ofKind(catalog: ProxyCatalog, kind: 'verifier'): Extract<ProxyEntry, { kind: 'verifier' }>[];
export function ofKind(catalog: ProxyCatalog, kind: 'cipher'): Extract<ProxyEntry, { kind: 'cipher' }>[];
export function ofKind(catalog: ProxyCatalog, kind: ProxyEntry['kind']): ProxyEntry[] {
  const found: ProxyEntry[] = [];
  for (const entry of catalog.entries.values()) {
    if (entry.kind === kind) found.push(entry);
  }
  return found;
}

export function getKind(catalog: ProxyCatalog, name: string, kind: 'credential'): Resolved | undefined;
export function getKind(catalog: ProxyCatalog, name: string, kind: 'tunnel'): Tunnel | undefined;
export function getKind(catalog: ProxyCatalog, name: string, kind: 'signer'): Signer | undefined;
export function getKind(catalog: ProxyCatalog, name: string, kind: 'verifier'): Hmac | undefined;
export function getKind(catalog: ProxyCatalog, name: string, kind: 'cipher'): Cipher | undefined;
export function getKind(catalog: ProxyCatalog, name: string, kind: ProxyEntry['kind']): Resolved | Tunnel | Signer | Hmac | Cipher | undefined {
  const entry = catalog.entries.get(name);
  return entry?.kind === kind ? entry.value : undefined;
}

export function keyedEntries(catalog: ProxyCatalog): Extract<ProxyEntry, { kind: 'signer' | 'verifier' | 'cipher' }>[] {
  const found: Extract<ProxyEntry, { kind: 'signer' | 'verifier' | 'cipher' }>[] = [];
  for (const entry of catalog.entries.values()) {
    if (entry.kind === 'signer' || entry.kind === 'verifier' || entry.kind === 'cipher') found.push(entry);
  }
  return found;
}

export function heldAs(entry: ProxyEntry | undefined, name: string): string {
  if (entry === undefined) return '';
  switch (entry.kind) {
    case 'verifier': return `; ${name} is a verifier, which checks signatures and makes none`;
    case 'cipher': return `; ${name} is a cipher, which encrypts and decrypts: credential(${JSON.stringify(name)}).encrypt(plaintext)`;
    case 'signer': return `; ${name} is a signer: credential(${JSON.stringify(name)}).sign(message)`;
    case 'credential':
    case 'tunnel':
      return '';
  }
}

export function forEnvironment(credential: Resolved, path: string): Located | Response {
  if (credential.base instanceof URL) return { ...credential, base: credential.base };
  const { environment } = placeOf(path);
  const base = credential.base.get(environment);
  if (base === undefined) return failure(403, `${credential.name} has no upstream for ${environment}, only for ${[...credential.base.keys()].join(', ')}: the deployment's credentialProxy names each environment's`, 'no_upstream');
  return { ...credential, base };
}

const segmentMatches = (pattern: string, segment: string): boolean => (pattern === '*' ? segment !== '' : pattern === '{uuid}' ? UUID.test(segment) : pattern === segment);

export function deciding(ruled: readonly Ruled[], method: string, relative: string): Ruled | undefined {
  const asked = method.toUpperCase();
  const segments = relative.split('/').slice(1);
  return ruled.find((each) => (each.methods === null || each.methods.has(asked))
    && (each.rest ? segments.length >= each.segments.length : segments.length === each.segments.length)
    && each.segments.every((pattern, at) => {
      const seg = segments[at];
      return seg !== undefined && segmentMatches(pattern, seg);
    }));
}

export function ruledOut(credential: Resolved, method: string, relative: string): Response | Ruled | null {
  if (credential.ruled === undefined) return null;
  const rule = deciding(credential.ruled, method, relative);
  if (rule?.verdict === 'allow') return rule;
  const asked = `${method.toUpperCase()} ${relative}`;
  return failure(403, rule === undefined ? `${credential.name} has no rule that allows ${asked}` : `${credential.name} refuses ${asked}: ${rule.said}`, 'rule');
}

export function passes(checks: BodyCheck, value: unknown, place: Place): boolean {
  try {
    return checks(value, place) === true;
  } catch {
    return false;
  }
}

export function decide(rules: readonly Rule[], method: string, path: string, sent?: { body: unknown; place: string }): { allowed: boolean; rule: string | null } {
  const rule = deciding(rulesOf('rules', rules), method, path);
  const text = sent === undefined ? undefined : JSON.stringify(sent.body);
  const allowed = rule?.verdict === 'allow' && (rule.body === undefined || (sent !== undefined && text !== undefined && passes(rule.body, parseJson(text), placeOf(sent.place))));
  return { allowed, rule: rule?.said ?? null };
}

function isBodyCheck(value: unknown): value is BodyCheck {
  return typeof value === 'function';
}

function rulesOf(name: string, rules: unknown): Ruled[] {
  if (!Array.isArray(rules) || rules.length === 0) throw new Error(`credentialProxy: ${name}'s rules are a list of allow(…) and deny(…), at least one: with none it would be used for nothing`);
  return rules.map((rule: unknown) => {
    const verdict = typeof rule === 'object' && rule !== null && 'verdict' in rule ? rule.verdict : undefined;
    const methods = typeof rule === 'object' && rule !== null && 'methods' in rule ? rule.methods : undefined;
    const pattern = typeof rule === 'object' && rule !== null && 'path' in rule ? rule.path : undefined;
    const body = typeof rule === 'object' && rule !== null && 'body' in rule ? rule.body : undefined;
    const listed = methods === '*'
      ? null
      : Array.isArray(methods) && methods.length > 0 && methods.every((method): method is string => typeof method === 'string' && /^[A-Za-z]+$/.test(method))
        ? new Set(methods.map((method) => method.toUpperCase()))
        : undefined;
    if ((verdict !== 'allow' && verdict !== 'deny') || listed === undefined || typeof pattern !== 'string') {
      throw new Error(`credentialProxy: ${name}'s rules are each allow(methods, pattern) or deny(methods, pattern), methods 'GET', ['PATCH', 'DELETE'] or '*'; got ${JSON.stringify(rule)}`);
    }
    const said = `${verdict}(${listed === null ? '*' : [...listed].join(', ')}, ${pattern}${body === undefined ? '' : ', { body }'})`;
    if (body !== undefined && (verdict !== 'allow' || !isBodyCheck(body))) {
      throw new Error(`credentialProxy: ${name}'s ${said}: body is an allow's, a function of the parsed JSON body that answers true to let it go`);
    }
    if (!pattern.startsWith('/')) throw new Error(`credentialProxy: ${name}'s ${said} is for a path under the upstream: it starts with /`);
    const segments = pattern.split('/').slice(1);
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
  const [before = '', after = ''] = inject.template.split(TEMPLATE_KEY).filter((_, at) => at % 2 === 0);
  return new RegExp(`^${escape(before)}${token}${escape(after)}$`);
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
  const { framed } = validateInject(name, inject, credential);
  const keys = [...new Set(injectTemplates(inject).flatMap((template) => [...template.matchAll(TEMPLATE_KEY)].flatMap((match) => (match[1] === undefined ? [] : [match[1]]))))];
  if (keys.length === 0) throw new Error(`credentialProxy: ${name}'s rule names no key: write it as {KEY}, as header('x-api-key', '{SCHUMANN_API_KEY}')`);
  if ('egress' in credential && typeof credential.egress?.fetch !== 'function') {
    throw new Error(credential.egress === undefined
      ? `credentialProxy: ${name}'s egress is undefined, as a Worker's binding is when wrangler.jsonc lacks it: add the binding, or remove egress. ${name}'s requests never leave without it`
      : `credentialProxy: ${name}'s egress has no fetch method: give it a VPC Service binding, a service binding, or { fetch(url, init) }`);
  }
  if (credential.paths !== undefined && credential.paths.some((p) => !p.startsWith('/'))) throw new Error(`credentialProxy: ${name}'s paths start with /`);
  const ruled = credential.rules === undefined ? undefined : rulesOf(name, credential.rules);
  const forbidsBodyCheck = inBody(inject) || inject.kind === 'sigv4';
  if (ruled?.some((rule) => rule.body !== undefined) && forbidsBodyCheck) {
    throw new Error(`credentialProxy: ${name}'s rules check a body, which a ${inject.kind} rule's key would change or sign as the app sent it: check bodies on a credential whose key goes in a header, the query, the path or Basic`);
  }
  const shape = credential.placeholder === undefined && framed === undefined ? undefined : placeholderShape(name, credential.placeholder, inject);
  limited(name, credential.limit);
  return { ...credential, ...(ruled === undefined ? {} : { ruled }), ...(shape === undefined ? {} : { shape }), ...(framed === undefined ? {} : { framed }), name, base, keys };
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
  if (signer.kind === 'aes-gcm' && signer.maxBytes !== undefined && !(Number.isInteger(signer.maxBytes) && signer.maxBytes >= 1 && signer.maxBytes <= MAX_MESSAGE_BYTES)) {
    throw new Error(`credentialProxy: cipher ${name}'s maxBytes is a whole number of bytes, ${sized(MAX_MESSAGE_BYTES)} at most`);
  }
  if (signer.kind === 'hmac') {
    const most = what === 'signer' ? MAX_RAW_MESSAGE_BYTES : MAX_MESSAGE_BYTES;
    if (signer.maxBytes !== undefined && !(Number.isInteger(signer.maxBytes) && signer.maxBytes >= 1 && signer.maxBytes <= most)) throw new Error(`credentialProxy: ${what} ${name}'s maxBytes is a whole number of bytes, ${sized(most)} at most`);
    if (signer.prefix !== undefined && (typeof signer.prefix !== 'string' || !/^[\x21-\x7e]{1,32}$/.test(signer.prefix))) throw new Error(`credentialProxy: ${what} ${name}'s prefix is up to 32 printable characters, sha256=`);
  }
  limited(name, signer.limit);
  return signer;
}

export function checkListed(option: 'generate', listed: Record<string, 'all' | readonly string[]>): Map<string, 'all' | readonly string[]> {
  for (const [entryPath, keys] of Object.entries(listed)) {
    if (!/^[a-z0-9][a-z0-9-]*\/[a-z0-9][a-z0-9-]*$/.test(entryPath)) throw new Error(`credentialProxy: ${option} names environments by path, market/local; got ${JSON.stringify(entryPath)}`);
    if (keys !== 'all' && (!Array.isArray(keys) || keys.some((key: unknown) => typeof key !== 'string' || !KEY.test(key)))) throw new Error(`credentialProxy: ${option}['${entryPath}'] is 'all' or a list of keys`);
  }
  return new Map(Object.entries(listed));
}

export function definitionOf(input: unknown, options: Pick<ProxyOptions, 'insecureUpstreams'>, codeOnly?: CodeOnly): Compiled {
  const definition = parseDefinition(input);
  const { name } = definition;
  const insecure = options.insecureUpstreams === true;
  const limit = codeOnly?.limit ? { limit: codeOnly.limit } : {};
  switch (definition.kind) {
    case 'credential': {
      if (!codeOnly) checkStoredInject(definition.inject);
      const credential: Credential = { ...definition, ...limit };
      if (codeOnly && 'egress' in codeOnly) credential.egress = codeOnly.egress;
      if (codeOnly?.bodies) credential.rules = definition.rules?.map((rule, i) => ({ ...rule, body: codeOnly.bodies?.[i] }));
      const value = resolve(name, credential, insecure);
      return { definition, kind: 'credential', name, value, keys: value.keys };
    }
    case 'tunnel': {
      const tunnel: Tunnel = { ...definition, kind: 'postgres' };
      if (codeOnly && 'connect' in codeOnly) tunnel.connect = codeOnly.connect;
      const value = checkTunnel(name, tunnel, insecure);
      return { definition, kind: 'tunnel', name, value, keys: [value.key] };
    }
    case 'signer': {
      const value = checkSigner(name, { ...definition.signer, ...limit }, 'signer');
      return { definition, kind: 'signer', name, value, keys: [value.key] };
    }
    case 'verifier': {
      const value = checkSigner(name, { ...definition.verifier, ...limit }, 'verifier');
      return { definition, kind: 'verifier', name, value, keys: [value.key] };
    }
    case 'cipher': {
      const value = checkSigner(name, { ...definition.cipher, ...limit }, 'cipher');
      return { definition, kind: 'cipher', name, value, keys: [value.key] };
    }
  }
}

export function codeDefinitions(options: ProxyOptions): Compiled[] {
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
    const ruleList: readonly Rule[] | undefined = Array.isArray(rules) ? rules : undefined;
    if (ruleList !== undefined) code.bodies = ruleList.map((rule) => rule?.body);
    const serialRules = ruleList === undefined ? rules : ruleList.map((rule) => {
      if (!rule || typeof rule !== 'object' || !('body' in rule)) return rule;
      const { body: _body, ...rest } = rule;
      return rest;
    });
    definitions.push(definitionOf({ ...data, name, kind: 'credential', rules: serialRules, limit: code.limit ? undefined : limit }, options, code));
  }
  for (const [name, tunnel] of Object.entries(options.tunnels ?? {})) {
    const { kind, connect, ...data } = tunnel;
    if ('name' in data) throw new Error(`credentialProxy: tunnels.${name} specifies its name in the deployment map`);
    if (kind !== 'postgres') throw new Error(`credentialProxy: tunnel ${name} is postgres(…), the only kind there is`);
    definitions.push(definitionOf({ ...data, kind: 'tunnel', name }, options, 'connect' in tunnel ? { connect } : {}));
  }
  const addKeyed = <T extends { limit?: Limits | undefined }>(kind: 'signer' | 'verifier' | 'cipher', map: Record<string, T> | undefined) => {
    for (const [name, value] of Object.entries(map ?? {})) {
      const { limit, ...data } = value;
      const code: CodeOnly = typeof limit === 'function' ? { limit } : {};
      definitions.push(definitionOf({ kind, name, [kind]: { ...data, limit: code.limit ? undefined : limit } }, options, code));
    }
  };
  addKeyed('signer', options.signers);
  addKeyed('verifier', options.verifiers);
  addKeyed('cipher', options.ciphers);
  return definitions;
}

function catalogBuilder() {
  const entries = new Map<string, ProxyEntry>();
  const placeholders = new Map<string, { name: string; shape?: string }>();
  let maxMessage = MESSAGE_BYTES;
  function add(entry: ProxyEntry) {
    const previous = entries.get(entry.name);
    if (previous !== undefined) throw new Error(`credentialProxy: ${entry.name} names a ${previous.kind} and a ${entry.kind}`);
    const checkedKeys = entry.kind === 'tunnel' ? [] : entry.keys;
    const shape = entry.kind === 'credential' ? JSON.stringify(entry.value.placeholder) : undefined;
    for (const key of checkedKeys) {
      const other = placeholders.get(key);
      if (other && other.shape !== shape) throw new Error(`credentialProxy: ${other.name} and ${entry.name} read ${key} with different placeholders, and the app holds one value for it`);
    }
    entries.set(entry.name, entry);
    for (const key of checkedKeys) placeholders.set(key, { name: entry.name, ...(shape === undefined ? {} : { shape }) });
    if (entry.kind === 'signer' || entry.kind === 'verifier' || entry.kind === 'cipher') {
      maxMessage = Math.max(maxMessage, longest(entry.value));
    }
  }
  return { add, catalog: (): ProxyCatalog => ({ entries, messageBytes: Math.min(maxMessage, MAX_MESSAGE_BYTES) }) };
}

export function proxyOf(definitions: readonly Compiled[]): ProxyCatalog {
  const built = catalogBuilder();
  definitions.forEach(built.add);
  return built.catalog();
}

export function mergeProxyRows(config: ProxyConfig, rows: readonly ProxyRow[]) {
  const built = catalogBuilder();
  config.code.forEach(built.add);
  const entries = [...config.code];
  const stored = new Map<string, ProxyRow>();
  for (const row of rows) {
    try {
      if (createHash('sha256').update(row.definition).digest('hex') !== row.digest) throw new Error('digest mismatch');
      const entry = config.compile(parseJson(row.definition));
      if (entry.name !== row.name) throw new Error('name mismatch');
      built.add(entry);
      entries.push(entry);
      stored.set(row.name, row);
    } catch {
      console.warn('skipping invalid or conflicting stored proxy route', row.name);
    }
  }
  return { entries, stored, maps: built.catalog() };
}

export function countsOf(name: string, limit: Limits | undefined): Pick<WorkloadAt, 'counts'> {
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

const limited = (name: string, limit: Limits | undefined) => {
  if (typeof limit !== 'function') checkLimit(name, limit);
};
