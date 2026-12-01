import { CoffreError, type CoffreClient, type RouteInput, type RouteOutput } from '@coffre/client';

import { failureMessage, Refusal } from './coffre.ts';

/**
 * Settings › Proxy routes, as data: a stored route's definition as the form
 * edits it (`Draft`), back again as the API takes it (`definitionOf`), and
 * each in words for the list and the read-only view. The form only edits
 * strings and lists; this file decides what they mean, so the tests hold it
 * without a browser.
 */

export type ProxyListing = RouteOutput<'GET /proxy'>;
export type ProxyRoute = ProxyListing['routes'][number];
export type Definition = RouteInput<'PUT /proxy/:name'>['definition'];
export type Kind = Definition['kind'];
type Credential = Extract<Definition, { kind: 'credential' }>;
export type InjectKind = Credential['inject']['kind'];
export type Encoding = 'hex' | 'base64' | 'base64url';
type Limit = { perMinute?: number; perDay?: number };

export const KINDS: readonly Kind[] = ['credential', 'tunnel', 'signer', 'verifier', 'cipher'];

export const KIND_LABEL: Record<Kind, string> = {
  credential: 'HTTP credential',
  tunnel: 'Postgres tunnel',
  signer: 'Signer',
  verifier: 'Verifier',
  cipher: 'Cipher',
};

/** What each kind does, in a sentence, under the kind's picker. */
export const KIND_HINT: Record<Kind, string> = {
  credential: 'Forwards an app’s requests to an upstream API at /use/<name>, adding the key on the way out.',
  tunnel: 'Gives coffre run a local Postgres URL; coffre logs in to the real database with the URL the key holds.',
  signer: 'Signs messages at /compute with a key the app never holds: HMAC-SHA256 or a private key.',
  verifier: 'Checks an inbound webhook’s HMAC-SHA256 signature at /compute with a secret the app never holds.',
  cipher: 'Encrypts and decrypts at /compute with an AES-256-GCM key the app never holds.',
};

export const INJECT_LABEL: Record<InjectKind, string> = {
  header: 'Header',
  basic: 'Basic auth',
  form: 'Form field',
  json: 'JSON field',
  query: 'Query parameter',
  path: 'Path segment',
  sigv4: 'AWS SigV4',
};

export const INJECTS: readonly InjectKind[] = ['header', 'basic', 'form', 'json', 'query', 'path', 'sigv4'];
export const ENCODINGS: readonly Encoding[] = ['hex', 'base64', 'base64url'];
export const HTTP_METHODS: readonly string[] = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'];

/** A route's name, as `/use/<name>` says it: the server's `CREDENTIAL_NAME`. */
const NAME = /^[a-z][a-z0-9-]{0,31}$/;
/** A secret's key, as the environment names it: `STRIPE_API_KEY`. */
const KEY = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
/** A key named in a template, `{STRIPE_API_KEY}`. */
const TEMPLATE_KEY = /\{[A-Za-z_][A-Za-z0-9_]{0,127}\}/;
/** A template that is one key and nothing else, as a stored Basic password or SigV4 secret must be. */
const KEY_REFERENCE = /^\{[A-Za-z_][A-Za-z0-9_]{0,127}\}$/;
/** An environment's name, as a per-environment upstream lists it. */
const ENVIRONMENT = /^[a-z0-9][a-z0-9-]{0,62}$/;

export type RuleDraft = { verdict: 'allow' | 'deny'; methods: string; path: string };
export type UpstreamDraft = { environment: string; url: string };

/** A route as the form holds it: every field a string or a list, whichever kind is chosen, so switching kinds loses nothing typed. */
export type Draft = {
  kind: Kind;
  name: string;
  upstreamMode: 'single' | 'environments';
  upstream: string;
  upstreams: UpstreamDraft[];
  inject: InjectKind;
  /** The header, field or parameter's name. */
  field: string;
  template: string;
  user: string;
  password: string;
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken: string;
  region: string;
  service: string;
  placeholder: 'none' | 'prefix' | 'jwt';
  prefix: string;
  /** JWT claims, comma-separated. */
  claims: string;
  methods: string[];
  /** Path prefixes, one per line. */
  paths: string;
  rules: RuleDraft[];
  perMinute: string;
  perDay: string;
  key: string;
  /** A tunnel's hosts, one per line. */
  hosts: string;
  signer: 'hmac' | 'private-key';
  encoding: Encoding;
  /** An HMAC key's encoding; empty for its UTF-8 bytes. */
  keyEncoding: Encoding | '';
  cipherEncoding: Encoding;
  signaturePrefix: string;
  maxBytes: string;
};

export const EMPTY_DRAFT: Draft = {
  kind: 'credential',
  name: '',
  upstreamMode: 'single',
  upstream: '',
  upstreams: [
    { environment: 'prod', url: '' },
    { environment: 'dev', url: '' },
  ],
  inject: 'header',
  field: '',
  template: '',
  user: '',
  password: '',
  accessKeyId: '',
  secretAccessKey: '',
  sessionToken: '',
  region: '',
  service: '',
  placeholder: 'none',
  prefix: '',
  claims: '',
  methods: [],
  paths: '',
  rules: [],
  perMinute: '',
  perDay: '',
  key: '',
  hosts: '',
  signer: 'hmac',
  encoding: 'hex',
  keyEncoding: '',
  cipherEncoding: 'hex',
  signaturePrefix: '',
  maxBytes: '',
};

const text = (value: number | undefined) => (value === undefined ? '' : String(value));
const limitDraft = (limit: Limit | undefined) => ({ perMinute: text(limit?.perMinute), perDay: text(limit?.perDay) });

/** A stored route's definition, as the form opens it. */
export function draftOf(definition: Definition): Draft {
  const draft: Draft = { ...EMPTY_DRAFT, kind: definition.kind, name: definition.name };
  switch (definition.kind) {
    case 'credential': {
      const { upstream, inject, placeholder } = definition;
      if (typeof upstream === 'string') Object.assign(draft, { upstreamMode: 'single', upstream });
      else Object.assign(draft, { upstreamMode: 'environments', upstreams: Object.entries(upstream).map(([environment, url]) => ({ environment, url })) });
      draft.inject = inject.kind;
      if (inject.kind === 'basic') Object.assign(draft, { user: inject.user, password: inject.password });
      else if (inject.kind === 'sigv4') {
        const { accessKeyId, secretAccessKey, sessionToken = '', region, service } = inject;
        Object.assign(draft, { accessKeyId, secretAccessKey, sessionToken, region, service });
      } else Object.assign(draft, { field: 'name' in inject ? inject.name : '', template: inject.template });
      if (placeholder?.kind === 'prefix') Object.assign(draft, { placeholder: 'prefix', prefix: placeholder.prefix });
      if (placeholder?.kind === 'jwt') Object.assign(draft, { placeholder: 'jwt', claims: placeholder.claims.join(', ') });
      return {
        ...draft,
        methods: definition.methods ?? [],
        paths: (definition.paths ?? []).join('\n'),
        rules: (definition.rules ?? []).map(({ verdict, methods, path }) => ({ verdict, methods: methods === '*' ? '*' : methods.join(', '), path })),
        ...limitDraft(definition.limit),
      };
    }
    case 'tunnel':
      return { ...draft, key: definition.key, hosts: (definition.hosts ?? []).join('\n') };
    case 'signer':
    case 'verifier': {
      const signer = definition.kind === 'signer' ? definition.signer : definition.verifier;
      Object.assign(draft, { key: signer.key, signer: signer.kind, ...limitDraft(signer.limit) });
      if (signer.kind === 'hmac') {
        Object.assign(draft, { encoding: signer.encoding, keyEncoding: signer.keyEncoding ?? '', signaturePrefix: signer.prefix ?? '', maxBytes: text(signer.maxBytes) });
      }
      return draft;
    }
    case 'cipher': {
      const { key, keyEncoding, maxBytes, limit } = definition.cipher;
      return { ...draft, key, cipherEncoding: keyEncoding, maxBytes: text(maxBytes), ...limitDraft(limit) };
    }
  }
}

/** Whether a route sets anything the form keeps folded away: the folded part then opens with it. */
export function hasOptions(draft: Draft): boolean {
  if (draft.kind === 'tunnel') return false;
  const limits = draft.perMinute !== '' || draft.perDay !== '';
  if (draft.kind === 'credential') return limits || draft.placeholder !== 'none' || draft.methods.length > 0 || draft.paths.trim() !== '' || draft.rules.length > 0;
  if (draft.kind === 'cipher') return limits || draft.maxBytes !== '';
  return limits || (draft.signer === 'hmac' && (draft.keyEncoding !== '' || draft.signaturePrefix.trim() !== '' || draft.maxBytes !== ''));
}

/** What the form says is wrong, by the field's label: the first problem only, as the server would. */
class Problem extends Error {}

/** A field's entries, one per line, or also split on commas where none can hold one (methods, hosts, claims; not paths). */
const entries = (value: string, separator: RegExp) =>
  value
    .split(separator)
    .map((entry) => entry.trim())
    .filter((entry) => entry !== '');
const lines = (value: string) => entries(value, /\n/);
const list = (value: string) => entries(value, /[\n,]/);

function required(label: string, value: string): string {
  const trimmed = value.trim();
  if (trimmed === '') throw new Problem(`${label} is required.`);
  return trimmed;
}

function keyName(label: string, value: string): string {
  const key = required(label, value).replace(/^\{(.*)\}$/, '$1');
  if (!KEY.test(key)) throw new Problem(`${label} is a secret’s key, as the environment names it: STRIPE_API_KEY.`);
  return key;
}

function template(label: string, value: string): string {
  const written = required(label, value);
  if (!TEMPLATE_KEY.test(written)) throw new Problem(`${label} names no key: write it in braces, as Bearer {STRIPE_API_KEY}.`);
  return written;
}

function keyReference(label: string, value: string): string {
  const written = required(label, value);
  if (!KEY_REFERENCE.test(written)) throw new Problem(`${label} is one key in braces and nothing else, as {AWS_SECRET_ACCESS_KEY}: a value typed here would be stored in the clear.`);
  return written;
}

function url(label: string, value: string): string {
  const written = required(label, value);
  let parsed: URL;
  try {
    parsed = new URL(written);
  } catch {
    throw new Problem(`${label} is a URL, as https://api.example.com/v1.`);
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') throw new Problem(`${label} is an https:// URL.`);
  return written;
}

function whole(label: string, value: string): number | undefined {
  const trimmed = value.trim();
  if (trimmed === '') return undefined;
  const number = Number(trimmed);
  if (!/^\d+$/.test(trimmed) || !Number.isSafeInteger(number) || number < 1) throw new Problem(`${label} is a whole number, at least 1.`);
  return number;
}

function limitOf(draft: Draft): { limit?: Limit } {
  const perMinute = whole('Uses per minute', draft.perMinute);
  const perDay = whole('Uses per day', draft.perDay);
  if (perMinute === undefined && perDay === undefined) return {};
  return { limit: { ...(perMinute === undefined ? {} : { perMinute }), ...(perDay === undefined ? {} : { perDay }) } };
}

function path(label: string, value: string): string {
  if (!value.startsWith('/')) throw new Problem(`${label} starts with /, as /v1/charges.`);
  return value;
}

function credentialOf(draft: Draft, name: string): Credential {
  let upstream: Credential['upstream'];
  if (draft.upstreamMode === 'single') upstream = url('Upstream URL', draft.upstream);
  else {
    const rows = draft.upstreams.filter((row) => row.environment.trim() !== '' || row.url.trim() !== '');
    if (rows.length === 0) throw new Problem('Add an upstream URL for at least one environment.');
    upstream = {};
    for (const row of rows) {
      const environment = required('Each upstream’s environment', row.environment);
      if (!ENVIRONMENT.test(environment)) throw new Problem(`${environment} is no environment name: lowercase letters, digits and dashes, as prod or dev.`);
      if (Object.hasOwn(upstream, environment)) throw new Problem(`${environment} has two upstreams: keep one.`);
      upstream[environment] = url(`${environment}’s upstream URL`, row.url);
    }
  }

  let inject: Credential['inject'];
  switch (draft.inject) {
    case 'header':
      inject = { kind: 'header', name: required('Header name', draft.field), template: template('Header value', draft.template) };
      break;
    case 'form':
    case 'json':
    case 'query':
      inject = {
        kind: draft.inject,
        name: required(draft.inject === 'query' ? 'Parameter name' : 'Field name', draft.field),
        template: template('Value', draft.template),
      };
      break;
    case 'path':
      inject = { kind: 'path', template: template('Path segment', draft.template) };
      break;
    case 'basic':
      inject = { kind: 'basic', user: draft.user.trim(), password: keyReference('Password', draft.password) };
      break;
    case 'sigv4': {
      const sessionToken = draft.sessionToken.trim();
      inject = {
        kind: 'sigv4',
        accessKeyId: required('Access key ID', draft.accessKeyId),
        secretAccessKey: keyReference('Secret access key', draft.secretAccessKey),
        ...(sessionToken === '' ? {} : { sessionToken: keyReference('Session token', sessionToken) }),
        region: required('Region', draft.region),
        service: required('Service', draft.service),
      };
      break;
    }
  }

  const placeholder: Pick<Credential, 'placeholder'> =
    draft.placeholder === 'prefix'
      ? { placeholder: { kind: 'prefix', prefix: required('Placeholder prefix', draft.prefix) } }
      : draft.placeholder === 'jwt'
        ? { placeholder: { kind: 'jwt', claims: list(draft.claims) } }
        : {};
  const paths = lines(draft.paths).map((each) => path('Each allowed path', each));
  const rules = draft.rules.map((rule, index): NonNullable<Credential['rules']>[number] => {
    const methods = rule.methods.trim() === '*' ? '*' : list(rule.methods).map((method) => method.toUpperCase());
    if (methods !== '*' && methods.length === 0) throw new Problem(`Rule ${index + 1} names no method: GET, or * for any.`);
    return { verdict: rule.verdict, methods, path: path(`Rule ${index + 1}’s path`, rule.path.trim()) };
  });
  return {
    kind: 'credential',
    name,
    upstream,
    inject,
    ...placeholder,
    ...(draft.methods.length === 0 ? {} : { methods: draft.methods }),
    ...(paths.length === 0 ? {} : { paths }),
    ...(rules.length === 0 ? {} : { rules }),
    ...limitOf(draft),
  };
}

function hmacOf(draft: Draft) {
  const prefix = draft.signaturePrefix.trim();
  const maxBytes = whole('Largest message (bytes)', draft.maxBytes);
  return {
    kind: 'hmac' as const,
    key: keyName('Secret key', draft.key),
    encoding: draft.encoding,
    ...(draft.keyEncoding === '' ? {} : { keyEncoding: draft.keyEncoding }),
    ...(prefix === '' ? {} : { prefix }),
    ...(maxBytes === undefined ? {} : { maxBytes }),
    ...limitOf(draft),
  };
}

/** The definition the form describes, as `PUT /proxy/:name` takes it, or the first thing wrong with it. */
export function definitionOf(draft: Draft): { ok: true; definition: Definition } | { ok: false; problem: string } {
  try {
    const name = draft.name.trim();
    if (!NAME.test(name)) throw new Problem('Name is lowercase letters, digits and dashes, starting with a letter, 32 at most: stripe or yousign-prod.');
    switch (draft.kind) {
      case 'credential':
        return { ok: true, definition: credentialOf(draft, name) };
      case 'tunnel': {
        const hosts = list(draft.hosts);
        return { ok: true, definition: { kind: 'tunnel', name, key: keyName('Database URL key', draft.key), ...(hosts.length === 0 ? {} : { hosts }) } };
      }
      case 'signer':
        return {
          ok: true,
          definition: {
            kind: 'signer',
            name,
            signer: draft.signer === 'hmac' ? hmacOf(draft) : { kind: 'private-key', key: keyName('Private key', draft.key), ...limitOf(draft) },
          },
        };
      case 'verifier':
        return { ok: true, definition: { kind: 'verifier', name, verifier: hmacOf(draft) } };
      case 'cipher': {
        const maxBytes = whole('Largest message (bytes)', draft.maxBytes);
        return {
          ok: true,
          definition: {
            kind: 'cipher',
            name,
            cipher: { kind: 'aes-gcm', key: keyName('Key', draft.key), keyEncoding: draft.cipherEncoding, ...(maxBytes === undefined ? {} : { maxBytes }), ...limitOf(draft) },
          },
        };
      }
    }
  } catch (problem) {
    if (problem instanceof Problem) return { ok: false, problem: problem.message };
    throw problem;
  }
}

/** A URL without its scheme: what a reader scans for. */
function host(link: string): string {
  return link.replace(/^https?:\/\//, '').replace(/\/$/, '');
}

function injectInWords(inject: Credential['inject']): string {
  switch (inject.kind) {
    case 'header':
      return `${inject.name}: ${inject.template}`;
    case 'query':
      return `?${inject.name}=${inject.template}`;
    case 'form':
    case 'json':
      return `${inject.kind === 'form' ? 'form' : 'JSON'} ${inject.name}: ${inject.template}`;
    case 'path':
      return `path /${inject.template}`;
    case 'basic':
      return inject.user === '' ? 'Basic, password only' : `Basic ${inject.user}`;
    case 'sigv4':
      return `SigV4 ${inject.service} in ${inject.region}`;
  }
}

function limitInWords(limit: Limit | undefined): string[] {
  if (limit === undefined) return [];
  return [
    ...(limit.perMinute === undefined ? [] : [`${limit.perMinute.toLocaleString('en-US')}/min`]),
    ...(limit.perDay === undefined ? [] : [`${limit.perDay.toLocaleString('en-US')}/day`]),
  ];
}

function hmacInWords(signer: { encoding: Encoding; prefix?: string }): string {
  return `HMAC, ${signer.encoding}${signer.prefix === undefined ? '' : ` after ${signer.prefix}`}`;
}

/**
 * A route in one line for its row: where it goes or which key it holds, then
 * how, then what holds it back. `stripe`: `api.stripe.com/v1 · authorization:
 * Bearer {STRIPE_API_KEY} · GET only · 120/min`.
 */
export function summaryOf(definition: Definition): string {
  const parts: string[] = [];
  switch (definition.kind) {
    case 'credential': {
      const { upstream } = definition;
      const environments = typeof upstream === 'string' ? [] : Object.keys(upstream);
      parts.push(
        typeof upstream === 'string'
          ? host(upstream)
          : `${environments.length} environment${environments.length === 1 ? '' : 's'}${environments.length <= 3 ? `: ${environments.join(', ')}` : ''}`,
      );
      parts.push(injectInWords(definition.inject));
      if (definition.methods !== undefined) parts.push(`${definition.methods.join(', ')} only`);
      if (definition.paths !== undefined) parts.push(definition.paths.length === 1 ? `under ${definition.paths[0]}` : `${definition.paths.length} paths`);
      if (definition.rules !== undefined) parts.push(`${definition.rules.length} rule${definition.rules.length === 1 ? '' : 's'}`);
      parts.push(...limitInWords(definition.limit));
      break;
    }
    case 'tunnel':
      parts.push(definition.key);
      parts.push(definition.hosts === undefined ? 'any public host, by address' : definition.hosts.join(', '));
      break;
    case 'signer':
    case 'verifier': {
      const signer = definition.kind === 'signer' ? definition.signer : definition.verifier;
      parts.push(signer.key, signer.kind === 'hmac' ? hmacInWords(signer) : 'private key');
      parts.push(...limitInWords(signer.limit));
      break;
    }
    case 'cipher':
      parts.push(definition.cipher.key, `AES-256-GCM, ${definition.cipher.keyEncoding} key`);
      parts.push(...limitInWords(definition.cipher.limit));
      break;
  }
  return parts.join(' · ');
}

/** One labelled line of the read-only view: `mono` for what is typed as code. */
export type RouteFact = { label: string; value: string; mono?: boolean };

/** Everything a route says, line by line, for the read-only view of one configured in code. */
export function factsOf(definition: Definition): RouteFact[] {
  const facts: RouteFact[] = [{ label: 'Kind', value: KIND_LABEL[definition.kind] }];
  const limit = (value: Limit | undefined) => {
    const words = limitInWords(value);
    if (words.length > 0) facts.push({ label: 'Rate limit', value: `${words.join(', ')} per workload` });
  };
  switch (definition.kind) {
    case 'credential': {
      const { upstream, inject } = definition;
      if (typeof upstream === 'string') facts.push({ label: 'Upstream', value: upstream, mono: true });
      else for (const [environment, link] of Object.entries(upstream)) facts.push({ label: `Upstream in ${environment}`, value: link, mono: true });
      facts.push({ label: 'Key goes in', value: INJECT_LABEL[inject.kind] });
      switch (inject.kind) {
        case 'header':
        case 'form':
        case 'json':
        case 'query':
          facts.push({ label: inject.kind === 'header' ? 'Header' : inject.kind === 'query' ? 'Parameter' : 'Field', value: inject.name, mono: true });
          facts.push({ label: 'Value', value: inject.template, mono: true });
          break;
        case 'path':
          facts.push({ label: 'Path segment', value: inject.template, mono: true });
          break;
        case 'basic':
          facts.push(
            inject.user === '' ? { label: 'Username', value: 'None (password only)' } : { label: 'Username', value: inject.user, mono: true },
            { label: 'Password', value: inject.password, mono: true },
          );
          break;
        case 'sigv4':
          facts.push(
            { label: 'Access key ID', value: inject.accessKeyId, mono: true },
            { label: 'Secret access key', value: inject.secretAccessKey, mono: true },
            ...(inject.sessionToken === undefined ? [] : [{ label: 'Session token', value: inject.sessionToken, mono: true }]),
            { label: 'Region', value: inject.region, mono: true },
            { label: 'Service', value: inject.service, mono: true },
          );
          break;
      }
      if (definition.placeholder?.kind === 'prefix') facts.push({ label: 'Placeholder', value: `starts with ${definition.placeholder.prefix}` });
      if (definition.placeholder?.kind === 'jwt') {
        facts.push({ label: 'Placeholder', value: definition.placeholder.claims.length === 0 ? 'a JWT' : `a JWT with ${definition.placeholder.claims.join(', ')}` });
      }
      if (definition.methods !== undefined) facts.push({ label: 'Methods', value: definition.methods.join(', '), mono: true });
      if (definition.paths !== undefined) facts.push({ label: 'Paths', value: definition.paths.join(', '), mono: true });
      for (const [index, rule] of (definition.rules ?? []).entries()) {
        facts.push({ label: `Rule ${index + 1}`, value: `${rule.verdict} ${rule.methods === '*' ? '*' : rule.methods.join(', ')} ${rule.path}`, mono: true });
      }
      limit(definition.limit);
      break;
    }
    case 'tunnel':
      facts.push({ label: 'Database URL key', value: definition.key, mono: true });
      facts.push(definition.hosts === undefined ? { label: 'Hosts', value: 'Any public host, named by address' } : { label: 'Hosts', value: definition.hosts.join(', '), mono: true });
      break;
    case 'signer':
    case 'verifier': {
      const signer = definition.kind === 'signer' ? definition.signer : definition.verifier;
      facts.push({ label: 'Type', value: signer.kind === 'hmac' ? 'HMAC-SHA256' : 'Private key' }, { label: 'Secret key', value: signer.key, mono: true });
      if (signer.kind === 'hmac') {
        facts.push({ label: 'Signature encoding', value: signer.encoding, mono: true });
        facts.push({ label: 'Key encoding', value: signer.keyEncoding ?? 'UTF-8 text', mono: signer.keyEncoding !== undefined });
        if (signer.prefix !== undefined) facts.push({ label: 'Signature prefix', value: signer.prefix, mono: true });
        if (signer.maxBytes !== undefined) facts.push({ label: 'Largest message', value: `${signer.maxBytes.toLocaleString('en-US')} bytes` });
      }
      limit(signer.limit);
      break;
    }
    case 'cipher': {
      const { key, keyEncoding, maxBytes } = definition.cipher;
      facts.push({ label: 'Key', value: key, mono: true }, { label: 'Key encoding', value: keyEncoding, mono: true });
      if (maxBytes !== undefined) facts.push({ label: 'Largest message', value: `${maxBytes.toLocaleString('en-US')} bytes` });
      limit(definition.cipher.limit);
      break;
    }
  }
  return facts;
}

/** Who saved a stored route, as people name them: the email, without `user:`. */
export function savedByInWords(savedBy: string | null): string | null {
  return savedBy === null ? null : savedBy.replace(/^user:/, '');
}

/** Why a save or a delete failed, and whether the list moved under it, which a reload fixes. */
export function changeFailure(error: unknown): { message: string; stale: boolean } {
  if (error instanceof CoffreError && error.reason === 'stale') {
    return { message: 'Someone changed the proxy routes after this list was read. Nothing was written.', stale: true };
  }
  // The server words a definition's problem as a deployment's code would read it: the route is enough here.
  return { message: failureMessage(error).replace(/^credentialProxy: /, ''), stale: false };
}

/** Save a route as the form describes it, against the list it was read with; refused before sending when the form is wrong. */
export async function saveRoute(client: CoffreClient, draft: Draft, digest: string) {
  const checked = definitionOf(draft);
  if (!checked.ok) throw new Refusal(checked.problem);
  return client.proxy.save(checked.definition.name, { definition: checked.definition, digest });
}
