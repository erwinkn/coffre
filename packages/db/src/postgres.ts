import { readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import * as tls from 'node:tls';
import { checkServerIdentity, createSecureContext, type ConnectionOptions } from 'node:tls';

import postgres, { type Options, type Sql } from './postgres-js/index.ts';

export type PostgresClient = Sql;

export type ClientOptions = Pick<Options, 'max' | 'idle_timeout' | 'connect_timeout' | 'max_lifetime' | 'onnotice' | 'debug' | 'onclose' | 'onconnect'> & {
  socket?: Options['socket'];
  application_name?: string;
  connection?: Record<string, string | number | boolean>;
};

export function postgresClient(url: string, options: ClientOptions = {}): PostgresClient {
  const { application_name, connection, ...rest } = options;
  const target = postgresOptions(url);
  return asPgSends(arrayTypes(postgres({
    onnotice: () => {},
    max_lifetime: null,
    ...target,
    ...rest,
    connection: {
      ...target.connection,
      ...(application_name === undefined ? {} : { application_name }),
      ...connection,
    },
  })));
}

export class SessionLost extends Error {
  constructor() {
    super('the database session was lost: its connection closed, and with it its transaction, locks and settings');
    this.name = 'SessionLost';
  }
}

export const asksDatabase = (key: PropertyKey) => key === 'unsafe' || key === 'begin' || key === 'reserve';

type TransactionGuard = (key: PropertyKey, args: unknown[]) => Promise<never> | undefined;

export function guarded<T extends object>(client: T, guard: TransactionGuard): T {
  return new Proxy(client, {
    get(target, key) {
      const value: unknown = target[key as keyof T];
      if (typeof value !== 'function' || !asksDatabase(key)) return value;
      return (...args: unknown[]) => guard(key, args) ?? value.apply(target, args);
    },
  });
}

export function* causes(error: unknown): Generator<{ cause?: unknown; code?: unknown; message?: unknown }> {
  const seen = new Set<object>();
  while (typeof error === 'object' && error !== null && !seen.has(error)) {
    seen.add(error);
    yield error;
    error = 'cause' in error ? error.cause : undefined;
  }
}

export function postgresSession(url: string, options: Omit<ClientOptions, 'max'> = {}): PostgresClient {
  let lost = false;
  const client = postgresClient(url, { ...options, max: 1, onclose: (id) => ((lost = true), options.onclose?.(id)) });
  return guarded(client, () => {
    if (!lost) return undefined;
    const answer = Promise.reject(new SessionLost());
    void Promise.allSettled([answer]);
    return Object.assign(answer, { values: () => answer, execute: () => answer });
  });
}

function asPgSends<T extends object>(client: T): T {
  return new Proxy(client, {
    get(target, key) {
      const value: unknown = target[key as keyof typeof target];
      if (typeof value !== 'function') return value;
      if (key === 'unsafe') {
        return (text: string, values?: unknown[], ...rest: unknown[]) =>
          value.call(target, text, Array.isArray(values) ? values.map(sent) : values, ...rest);
      }
      if (key === 'group') {
        return (statements: { query: string; parameters?: unknown[]; arrays?: boolean }[]) =>
          value.call(target, statements.map((statement) => ({ ...statement, parameters: statement.parameters?.map(sent) })));
      }
      if (key === 'begin' || key === 'savepoint' || key === 'reserve') {
        return (...args: unknown[]) => {
          const work = args.at(-1);
          if (typeof work !== 'function') return (value as (...args: unknown[]) => Promise<object>).apply(target, args).then(asPgSends);
          return value.apply(target, [...args.slice(0, -1), (tx: object) => work(asPgSends(tx))]);
        };
      }
      return value;
    },
  });
}

function sent<T>(value: T): T | string | Uint8Array | null {
  if (value === undefined) return null;
  if (Array.isArray(value)) return arrayText(value);
  return scalar(value) ?? (plain(value) ? JSON.stringify(value) : value);
}

function scalar(value: unknown): string | Uint8Array | null {
  if (value instanceof Date) return value.toISOString();
  return bytesOf(value);
}

function plain(value: unknown): value is object {
  if (typeof value !== 'object' || value === null) return false;
  const prototype: unknown = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function bytesOf(value: unknown): Uint8Array | null {
  if (value instanceof Uint8Array) return value;
  if (ArrayBuffer.isView(value)) return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  if (value instanceof ArrayBuffer) return Buffer.from(value);
  return null;
}

function arrayText(values: unknown[]): string {
  return `{${values.map((value) => {
    if (value === null || value === undefined) return 'NULL';
    if (Array.isArray(value)) return arrayText(value);
    const item = scalar(value);
    if (item instanceof Uint8Array) return `\\\\x${Buffer.from(item).toString('hex')}`;
    const text =
      item ??
      (typeof value === 'string'
        ? value
        : typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint'
          ? String(value)
          : JSON.stringify(value));
    return `"${text.replaceAll('\\', '\\\\').replaceAll('"', '\\"')}"`;
  }).join(',')}}`;
}

const ARRAYS = [
  [16, 1000], [17, 1001], [18, 1002], [19, 1003], [20, 1016], [21, 1005], [23, 1007], [25, 1009], [26, 1028],
  [114, 199], [650, 651], [700, 1021], [701, 1022], [829, 1040], [869, 1041], [1042, 1014], [1043, 1015],
  [1082, 1182], [1083, 1183], [1114, 1115], [1184, 1185], [1186, 1187], [1266, 1270], [1700, 1231], [2950, 2951],
  [3802, 3807],
] as const;

function arrayTypes(client: PostgresClient): PostgresClient {
  const parsers = client.options.parsers;
  for (const [element, array] of ARRAYS) {
    const parse = parsers[element];
    parsers[array] = (text: string) => arrayOf(text, parse);
  }
  return client;
}

export function arrayOf<T>(text: string, parse?: (text: string) => T): unknown[] {
  let at = text.startsWith('[') ? text.indexOf('=') + 1 : 0;
  const list = (): unknown[] => {
    const values: unknown[] = [];
    at += 1;
    if (text[at] === '}') {
      at += 1;
      return values;
    }
    for (;;) {
      if (text[at] === '{') {
        values.push(list());
      } else if (text[at] === '"') {
        let element = '';
        for (at += 1; text[at] !== '"'; at += 1) element += text[text[at] === '\\' ? ++at : at];
        at += 1;
        values.push(parse ? parse(element) : element);
      } else {
        const start = at;
        while (text[at] !== ',' && text[at] !== '}') at += 1;
        const element = text.slice(start, at);
        values.push(element === 'NULL' ? null : parse ? parse(element) : element);
      }
      if (text[at++] === '}') return values;
    }
  };
  return list();
}

const TEXT_TYPES = [1184, 1082, 1083, 1114, 1182, 1185, 1115, 1231];

export function textTypes(client: PostgresClient): PostgresClient {
  const identity = (value: unknown) => value;
  for (const type of TEXT_TYPES) {
    client.options.parsers[type] = identity;
    client.options.serializers[type] = identity;
  }
  client.options.serializers[114] = identity;
  client.options.serializers[3802] = identity;
  return client;
}

export function postgresOptions(url: string): Partial<Options> & { connection: Record<string, string> } {
  const hostless = /^[a-z]+:\/\/([^/?#@]*@)?\//i.test(url);
  if (/^[a-z]+:\/\/([^/?#@]*@)?[^/?#]*,/i.test(url)) throw new Error('a Postgres URL names one host: several, as libpq takes them, are not supported');
  let read: { query: Map<string, string>; host: string; port: number; user: string; pass: string; database: string | undefined };
  try {
    const parsed = new URL(hostless ? url.replace(/^([a-z]+:\/\/([^/?#@]*@)?)/i, '$1localhost') : url);
    const query = new Map([...parsed.searchParams].filter(([, value]) => value !== ''));
    const port = query.get('port') ?? (parsed.port || '5432');
    if (!/^\d{1,5}$/.test(port) || Number(port) === 0 || Number(port) > 65535) throw new Error('no port');
    read = {
      query,
      host: query.get('host') ?? decodeURIComponent(parsed.hostname.replace(/^\[(.*)\]$/, '$1')),
      port: Number(port),
      user: query.get('user') ?? decodeURIComponent(parsed.username),
      pass: query.get('password') ?? decodeURIComponent(parsed.password),
      database: decodeURIComponent(parsed.pathname.slice(1)) || undefined,
    };
  } catch {
    throw new Error('invalid Postgres URL');
  }
  const { query, host, port, user, pass, database } = read;
  if (user === '') throw new Error('a Postgres URL names its user: postgresql://<user>@<host>/<database>');
  if (host.includes(',')) throw new Error('a Postgres URL names one host: several, as libpq takes them, are not supported');
  if (query.has('query_timeout')) throw new Error("a Postgres URL's query_timeout is not supported: statement_timeout bounds a statement in the server");
  const connectTimeout = query.get('connect_timeout');
  if (connectTimeout !== undefined && !/^\d+$/.test(connectTimeout)) throw new Error('invalid Postgres URL');
  const mode = query.get('sslmode');
  if (mode !== undefined && !['disable', 'allow', 'prefer', 'require', 'verify-ca', 'verify-full', 'no-verify'].includes(mode)) {
    throw new Error(`a Postgres URL's sslmode is one of libpq's, not ${mode}`);
  }
  if (!['postgres', 'direct', undefined].includes(query.get('sslnegotiation'))) throw new Error("a Postgres URL's sslnegotiation is postgres or direct");
  if (query.get('channel_binding') === 'require') throw new Error("a Postgres URL's channel_binding=require is not supported: SCRAM goes without channel binding");
  const connection: Record<string, string> = {};
  for (const name of ['application_name', 'fallback_application_name', 'options', 'statement_timeout', 'lock_timeout', 'idle_in_transaction_session_timeout'] as const) {
    const value = query.get(name);
    if (value !== undefined) connection[name] = value;
  }
  const sslnegotiation = query.get('sslnegotiation') === 'direct' ? 'direct' : undefined;
  return {
    ...(host.startsWith('/') ? { path: `${host}/.s.PGSQL.${port}` } : { host }),
    port,
    user,
    pass,
    database,
    ssl: tlsFor(query, host, sslnegotiation !== undefined),
    ...(sslnegotiation === undefined ? {} : { sslnegotiation }),
    ...(connectTimeout === undefined ? {} : { connect_timeout: Number(connectTimeout) }),
    connection,
  } as Partial<Options> & { connection: Record<string, string> };
}

function tlsFor(query: Map<string, string>, host: string, direct: boolean): false | ConnectionOptions {
  if (query.has('sslcrldir')) throw new Error("a Postgres URL's sslcrldir is not supported: name the revocation list's file in sslcrl");
  const mode = query.get('sslmode');
  let rootcert = query.get('sslrootcert');
  if (rootcert === 'system') {
    if (mode !== undefined && mode !== 'verify-full') throw new Error('sslrootcert=system requires sslmode=verify-full');
    if (!host || host.startsWith('/')) throw new Error('sslrootcert=system requires a Postgres hostname');
    rootcert = undefined;
  }
  const files = { cert: query.get('sslcert'), key: query.get('sslkey'), ca: rootcert };
  const system = query.get('sslrootcert') === 'system' ? systemRoots() : undefined;
  const flag = query.get('ssl');
  const crl = query.get('sslcrl');
  const wanted = mode !== undefined || crl !== undefined || Object.values(files).some((file) => file !== undefined) || query.get('sslrootcert') === 'system'
    || flag === 'true' || flag === '1' || direct;
  if (!wanted || mode === 'disable') return false;

  const tls: ConnectionOptions = system === undefined ? {} : { ca: system };
  if (crl !== undefined) tls.crl = revocationLists(readFileSync(crl).toString());
  for (const [name, file] of Object.entries(files)) {
    if (file !== undefined) tls[name as keyof typeof files] = readFileSync(file).toString();
  }
  const passphrase = query.get('sslpassword');
  if (passphrase !== undefined) tls.passphrase = passphrase;
  const libpq = query.get('uselibpqcompat') === 'true';
  const verify = !libpq
    ? mode === 'no-verify' ? 'none' : 'full'
    : mode === 'prefer' || (mode === 'require' && tls.ca === undefined) ? 'none' : mode === 'require' || mode === 'verify-ca' ? 'chain' : 'full';
  if (libpq && mode === 'verify-ca' && tls.ca === undefined) {
    throw new Error('sslmode=verify-ca requires a CA in sslrootcert: with a public CA, it lets anyone with a certificate from it pass as the database. Use sslmode=verify-full');
  }
  if (verify === 'none') return { ...tls, rejectUnauthorized: false };
  return {
    ...tls,
    rejectUnauthorized: true,
    checkServerIdentity: verify === 'chain' ? () => undefined : (_hostname, certificate) => checkServerIdentity(host, certificate),
    ...(isIP(host) === 0 ? { servername: host } : {}),
  };
}

function revocationLists(text: string): string[] {
  const block = /-----BEGIN X509 CRL-----\r?\n[A-Za-z0-9+/=\s]+-----END X509 CRL-----/g;
  const lists = text.match(block) ?? [];
  if (lists.length === 0) throw new Error("a Postgres URL's sslcrl holds no revocation list: name a file of PEM X509 CRLs");
  if (text.replace(block, '').trim()) throw new Error("a Postgres URL's sslcrl holds data outside a complete PEM X509 CRL");
  for (const list of lists) {
    try {
      createSecureContext({ crl: list });
    } catch {
      throw new Error("a Postgres URL's sslcrl holds a revocation list that cannot be read");
    }
  }
  return lists;
}

function systemRoots(): string[] | undefined {
  const read = (tls as { getCACertificates?: typeof tls.getCACertificates }).getCACertificates;
  if (typeof read !== 'function') return undefined;
  return [...read('system'), ...read('extra')];
}

export function quoteIdentifier(name: string): string {
  return `"${name.replaceAll('"', '""')}"`;
}

export function quoteLiteral(text: string): string {
  const quoted = `'${text.replaceAll("'", "''").replaceAll('\\', '\\\\')}'`;
  return text.includes('\\') ? ` E${quoted}` : quoted;
}
