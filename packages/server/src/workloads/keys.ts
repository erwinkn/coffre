import { MAX_KEYS, verifyWorkloadToken, WorkloadTokenRefused, type JSONWebKeySet } from '@coffre/core/identity';

import { FetchRefused, type WorkloadTransport } from './transport.ts';

type Entry = {
  keys: JSONWebKeySet | null;
  fetchedAt: number;
  keptUntil: number;
  failed: Failure | null;
  kidUntil: number;
};

type Failure = { until: number; message: string; standIn: boolean };

type Clock = () => number;

export const KEYS_FRESH_MS = 10 * 60 * 1000;
export const KEYS_KEPT_MS = 60 * 60 * 1000;
export const KEYS_COOLDOWN_MS = 60 * 1000;
export const KEYS_UNREACHED_MS = 10 * 1000;
export const MAX_KEY_SETS = 64;

const entries = new Map<string, Entry>();

export class IssuerUnavailable extends Error {
  readonly retryAfter: number;
  readonly transient: boolean;
  constructor(why: string, retryAfter: number, options?: { cause?: unknown; transient?: boolean }) {
    super(`${why}; try again in ${retryAfter} s`, options);
    this.name = 'IssuerUnavailable';
    this.retryAfter = retryAfter;
    this.transient = options?.transient ?? false;
  }
}

export function forgetKeys(): void {
  entries.clear();
}

export function keptFor(cacheControl: string | null): number {
  if (cacheControl === null) return KEYS_KEPT_MS;
  const said = directives(cacheControl);
  if (said === null || said.some(([name]) => name === 'no-store' || name === 'no-cache')) return KEYS_FRESH_MS;
  const maxAges = said.filter(([name]) => name === 'max-age');
  const firstMaxAge = maxAges[0];
  if (firstMaxAge === undefined) return KEYS_KEPT_MS;
  const seconds = firstMaxAge[1];
  if (maxAges.length > 1 || seconds === null || !/^\d+$/.test(seconds)) return KEYS_FRESH_MS;
  return Math.max(KEYS_FRESH_MS, Math.min(KEYS_KEPT_MS, Number(seconds) * 1000));
}

const TOKEN = "[!#$%&'*+.^_`|~0-9A-Za-z-]+";
const DIRECTIVE = new RegExp(`[ \\t]*(?:(${TOKEN})[ \\t]*(?:=[ \\t]*(?:"((?:[^"\\\\]|\\\\.)*)"|(${TOKEN})))?[ \\t]*)?(?:,|$)`, 'y');

function directives(header: string): Array<[name: string, value: string | null]> | null {
  const found: Array<[string, string | null]> = [];
  DIRECTIVE.lastIndex = 0;
  while (DIRECTIVE.lastIndex < header.length) {
    const at = DIRECTIVE.lastIndex;
    const match = DIRECTIVE.exec(header);
    if (match === null || DIRECTIVE.lastIndex === at) return null;
    if (match[1] !== undefined) found.push([match[1].toLowerCase(), match[2]?.replace(/\\(.)/g, '$1') ?? match[3] ?? null]);
  }
  return found;
}

async function fetchKeys(
  transport: WorkloadTransport,
  url: string,
  issuer: string,
  clock: Clock,
  { retry, kid }: { retry: boolean; kid: number | null },
): Promise<JSONWebKeySet> {
  const before = entries.get(url)?.keys ?? null;
  for (let attempt = 1; ; attempt++) {
    let cacheControl: string | null = null;
    try {
      const document = await transport.json(new URL(url), (value) => (cacheControl = value));
      const keys = (document as { keys?: unknown } | null)?.keys;
      if (!Array.isArray(keys) || keys.length === 0) throw new FetchRefused(new URL(url), 'holds no keys');
      if (keys.length > MAX_KEYS) throw new FetchRefused(new URL(url), `holds more than ${MAX_KEYS} keys`);
      const set = { keys: keys.filter((key) => typeof key === 'object' && key !== null && (key as { use?: unknown }).use !== 'enc') } as JSONWebKeySet;
      const at = clock();
      remember(url, { keys: set, fetchedAt: at, keptUntil: at + keptFor(cacheControl), failed: null, kidUntil: entries.get(url)?.kidUntil ?? 0 });
      return set;
    } catch (error) {
      const transient = error instanceof FetchRefused && error.transient;
      const at = clock();
      const entry = entries.get(url);
      const meanwhile = entry?.keys != null && entry.keys !== before;
      const standing = failure(url, at);
      const retrying = transient && retry && attempt === 1 && !meanwhile && standing === null && (error as FetchRefused).status !== 429;
      console.error({ event: 'workload_keys_unfetched', url, attempt, transient, retrying, error: (error as Error).message }, "coffre could not fetch an issuer's signing keys");
      if (retrying) continue;
      const keptUntil = entry?.keys == null ? 0 : transient ? entry.keptUntil : Math.min(entry.keptUntil, entry.fetchedAt + KEYS_FRESH_MS);
      const base = { keys: entry?.keys ?? null, fetchedAt: entry?.fetchedAt ?? 0, kidUntil: entry?.kidUntil ?? 0, keptUntil };
      if (meanwhile) {
        remember(url, { ...base, failed: entry.failed });
        return entry.keys!;
      }
      const own: Failure = { until: at + (transient ? KEYS_UNREACHED_MS : KEYS_COOLDOWN_MS), message: (error as Error).message, standIn: transient };
      const failed = standing !== null && !(standing.standIn && !own.standIn) ? standing : own;
      remember(url, { ...base, failed, kidUntil: kid !== null && base.kidUntil === kid ? 0 : base.kidUntil });
      throw unavailable(url, issuer, at, { kid: false, cause: error });
    }
  }
}

function remember(url: string, entry: Entry): void {
  entries.delete(url);
  entries.set(url, entry);
  while (entries.size > MAX_KEY_SETS) entries.delete(entries.keys().next().value!);
}

function failure(url: string, at: number): Failure | null {
  const failed = entries.get(url)?.failed ?? null;
  return failed !== null && at < failed.until ? failed : null;
}

function kept(url: string, at: number): JSONWebKeySet | null {
  const entry = entries.get(url);
  return entry?.keys != null && at < entry.keptUntil ? entry.keys : null;
}

function unavailable(url: string, issuer: string, at: number, { kid, cause }: { kid: boolean; cause?: unknown }): IssuerUnavailable {
  const entry = entries.get(url);
  const failed = failure(url, at);
  const until = Math.max(failed?.until ?? 0, kid ? (entry?.kidUntil ?? 0) : 0);
  const why =
    failed !== null
      ? `coffre could not fetch the signing keys of the issuer ${issuer} (${failed.message}): ` +
        'its own request to the issuer failed, not the token or the job that sent it'
      : `the token's key is not among the signing keys ${issuer} publishes, which coffre fetched from ${url} a moment ago`;
  return new IssuerUnavailable(why, Math.max(1, Math.ceil((until - at) / 1000)), { cause, transient: failed?.standIn ?? false });
}

function pauseKids(url: string, at: number): number {
  const kidUntil = at + KEYS_COOLDOWN_MS;
  remember(url, { ...(entries.get(url) ?? { keys: null, fetchedAt: 0, keptUntil: 0, failed: null }), kidUntil });
  return kidUntil;
}

export async function verifyWithKeys(
  transport: WorkloadTransport,
  url: string,
  token: string,
  expected: { issuer: string; audience: string; now: Date; maxAge?: number | null },
): ReturnType<typeof verifyWorkloadToken> {
  const now = expected.now.getTime();
  const started = performance.now();
  const clock: Clock = () => now + Math.round(performance.now() - started);
  const entry = entries.get(url);
  const fresh = entry?.keys != null && now - entry.fetchedAt < KEYS_FRESH_MS;
  let standIn: IssuerUnavailable | null = null;
  let fetched = false;
  let keys: JSONWebKeySet;
  if (fresh) {
    keys = entry.keys!;
  } else if (failure(url, now) !== null) {
    standIn = unavailable(url, expected.issuer, now, { kid: false });
    const set = standIn.transient ? kept(url, now) : null;
    if (set === null) throw standIn;
    keys = set;
  } else {
    try {
      keys = await fetchKeys(transport, url, expected.issuer, clock, { retry: kept(url, now) === null, kid: null });
      fetched = true;
    } catch (error) {
      const set = error instanceof IssuerUnavailable && error.transient ? kept(url, clock()) : null;
      if (set === null) throw error;
      standIn = error as IssuerUnavailable;
      keys = set;
    }
  }
  try {
    return await verifyWorkloadToken(token, keys, expected);
  } catch (error) {
    if (!absentKey(error)) throw error;
    if (standIn !== null) throw standIn;
    if (fetched) {
      pauseKids(url, clock());
      throw unavailable(url, expected.issuer, clock(), { kid: true });
    }
    if (failure(url, clock()) !== null || clock() < (entries.get(url)?.kidUntil ?? 0)) throw unavailable(url, expected.issuer, clock(), { kid: true });
  }
  const paused = pauseKids(url, clock());
  const rotated = await fetchKeys(transport, url, expected.issuer, clock, { retry: true, kid: paused });
  try {
    return await verifyWorkloadToken(token, rotated, expected);
  } catch (error) {
    if (absentKey(error)) throw unavailable(url, expected.issuer, clock(), { kid: true });
    throw error;
  }
}

function absentKey(error: unknown): boolean {
  return error instanceof WorkloadTokenRefused && error.reason === 'unknown_key';
}
