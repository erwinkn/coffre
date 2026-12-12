import type { PasskeyPolicy } from '@coffre/core/passkeys';
import { MAX_LIVE_VERSIONS, proxyRoutesDigest, type Nature, type Peeked, type Upstream } from '@coffre/core/vault';
import { allows, readsSensitive, useOnly, withinCredential, type Place } from '@coffre/core/access';
import { open } from '@coffre/core/envelope';
import { KekUnavailableError } from '@coffre/core/kek';
import { isUnreachable, rowsOf } from '@coffre/db/dialect';
import type { BindingPolicy, Constraints } from '@coffre/core/identity';
import { bindings, credentials, dismissedKeys, environments, grants, identities, policy, principals, projects, proxyRoutes, roles, secrets, secretVersions } from '@coffre/db/schema';
import { sql, type SQL } from 'drizzle-orm';

import { databaseNow, endOf, hasEnrollment, type DatabaseTime } from './credential-time.ts';
import { boundCallerOf, callerOf, ID, live, touch, touched, touching, type BoundCaller, type Caller, type CallerRead, type Workloads } from './caller.ts';
import { bounded, keep, MOST, type Refusal, type Running } from './change.ts';
import { pending } from './entry.ts';
import { fromWire, sealedBy, type Row, type Sealed, type Wire } from './rows.ts';
import { contextOf, natureOf } from './value.ts';

/**
 * A use: anything that opens a value. A
 * reveal, `coffre run`, an export, a proxied request, a signature.
 *
 * 1. One read: the caller's rows, the environment and its parents, the keys
 *    asked for and what they refer to, each one's current version. A row
 *    whose MAC is not the vault's is not a row.
 * 2. The decision, one function of those rows.
 * 3. The values, opened.
 * 4. One write, for the keys this credential was not logged reading in the
 *    last minute: who has seen which key, the log entry, and the bulk cap,
 *    which refuses it all; and, every five minutes, the credential's last
 *    use. With none of those keys, the last use alone, when it is due.
 *
 * It takes no lock and waits on no change: its write touches `exposures`
 * and the log's pending entries, which no change writes and which point at
 * no other table, and a credential's last use, whose row it skips while a
 * change holds it. Within the vault's short memory a repeat is no database
 * call at all: the rows are remembered from when they were read, and
 * decided on again as of now. Not a person's own read: what they read,
 * they may just have written, and they read it again (`remembered`).
 *
 * While the database cannot be reached, a proxied use, and no other, is
 * answered from the rows it was last answered from, for as long as the
 * deployment says (`outageSeconds`, never unless set): `use`, below.
 */

export type Ask = {
  /** The SHA-256 of the token the caller presented; null for a call over a service binding, which presents none. */
  token: Buffer | null;
  /** For a call over a Cloudflare service binding, the service its `props` name, `token:<name>` (`Bound` in `@coffre/core/vault`); null for any other. */
  bound: string | null;
  /** The place, by its slugs. */
  project: string;
  environment: string;
  /** The caller's personal config of that environment, `@me`, where they have one. */
  mine: boolean;
  /** The keys asked for, by name, 1,000 at most: null is every key the environment has. */
  keys: readonly string[] | null;
  /** `use`: the value is used for the caller, by the credential proxy, and never handed back. Any other, `reveal` or `run`, hands it back. */
  purpose: string;
  /** What the values are used for (`Upstream`): a freeze names its credential, and a narrowed session's limits; its entry says where they went. Null for none. */
  upstream: Upstream | null;
  /** The thumbprint of the key that signed the request's proof, which the app held to the request: a workload's session is its key's alone. Null with no proof. */
  proof: string | null;
  /** The app's request, for the log, and the address it came from, which a workload's binding may name. */
  request: string | null;
  ip: string | null;
  /** Read now, never from the memory: an answer that must see a change just made (`UseInput.fresh`). Remembered all the same. */
  fresh?: boolean;
  /** Historical version (`>= 1`) or `'live'` (newest 32 versions `>= min_version`). Only for `purpose: 'use'`, `upstream !== null`, single key. */
  version?: number | 'live';
  includeVersions?: number[];
  route?: string;
  /** A proxy plan reads every route with its keys. */
  allRoutes?: boolean;
};

/** One key's value, or why this caller is not given it. `secret` is where the value is held: a reference's source. */
export type Value = { key: string; secret: string; version: number; currentVersion?: number; nature: Nature; value: Buffer } | { key: string; refused: string };

export type Answer = {
  route?: string;
  routes?: string;
  principal: string;
  credential: string;
  /** The effective end of the credential, ISO 8601 (`endOf`): not `Called.credential.expiresAt`, its own row's. */
  expiresAt: string;
  values: Value[];
  /** For a workload's session, what only the app can hold its request to: an unsigned upload its binding must allow, a narrowed session's methods and paths. */
  workload: { binding: string; profile: string; policy: BindingPolicy; constraints: Constraints | null } | null;
};

/** What a use needs of the vault as it runs, past a change's. */
export type Serving = Running & {
  /** The bulk cap: how many distinct keys one principal is given within the window. */
  cap: { count: number; windowMs: number };
  passkeys: PasskeyPolicy;
  workloads: Workloads;
  memory: Memory;
};

/** What a read finds, by table. */
const READ = { credential: credentials, principal: principals, identity: identities, grant: grants, role: roles, binding: bindings, ancestor: credentials, policy, project: projects, environment: environments, secret: secrets, dismissed: dismissedKeys, version: secretVersions };
type Seen = { [K in keyof typeof READ]: Row<(typeof READ)[K]>[] };

/**
 * Rows as one read found them, when it began, and the values opened from
 * them since. The memory keeps the newest read of an ask, in place of any
 * older one. `used`: a proxied use was answered from them, and logged, so
 * an outage may be answered from them too; a reveal's or a peek's answers
 * none. A null digest means a requested row was missing or had an invalid MAC.
 */
export type Read = { generation: number; order: number; databaseTime?: DatabaseTime; route?: string | null; routes?: string | null; at: number; seen: Seen; opened: Map<string, Buffer>; used?: boolean };

/**
 * Eviction also invalidates reads still in flight, even when the key is
 * absent. Keep just a counter here, never another request's pending work.
 */
class Settled<V> extends Map<string, V> {
  generation = 0;

  override clear(): void {
    this.generation++;
    super.clear();
  }

  override delete(key: string): boolean {
    this.generation++;
    return super.delete(key);
  }

  /** Replace the previous result without invalidating concurrent refreshes. Sweep even when the new result is uncached. */
  replace(key: string, value: V | undefined, expired: (row: V) => boolean): void {
    super.delete(key);
    if (value !== undefined) this.set(key, value);
    for (const [old, row] of this) if (this.size > MOST || expired(row)) this.delete(old);
  }
}

/**
 * What one isolate remembers between calls. Never across a change of what it
 * read: `reads`, a use's rows, and `callers`, the rows of who a request is,
 * for `seconds` (2 by default, 0 for never), counted from the read, not the
 * answer; `logged`, what it wrote a log entry for in the last minute;
 * `touched`, the credentials whose last use it moved on.
 *
 * For an outage of the database (`use`): `outageSeconds`, how long the rows
 * a proxied use was answered from are kept, values and all, to answer it
 * while the database cannot be reached (0 for never); `downAt`, when it last
 * could not be; `retired`, the last refusal or read that superseded an
 * outage entry without supplying one; `unlogged`, the proxied uses answered then
 * that were due a log entry, which its next proxied use's entry says.
 */
export type Memory = {
  seconds: number;
  /** Order reads even when they start in the same millisecond. */
  readOrder: number;
  reads: Settled<Read>;
  callers: Settled<CallerRead>;
  logged: Map<string, { at: number }>;
  touched: Map<string, { at: number }>;
  outageSeconds: number;
  downAt: number;
  retired: Map<string, { at: number; order: number }>;
  unlogged: Map<string, { at: number; uses: number }>;
};

export const memoryOf = (seconds: number, outageSeconds = 0): Memory => ({ seconds, readOrder: 0, reads: new Settled(), callers: new Settled(), logged: new Map(), touched: new Map(), outageSeconds, downAt: -Infinity, retired: new Map(), unlogged: new Map() });

/** A credential given the same version of a key for the same purpose within the last minute writes no second log entry, wherever it asked. */
const LOGGED_MS = 60_000;
/**
 * How long the database is taken to be out of reach after a use found it
 * so, before one asks it again (`use`): its own length, not the memory's,
 * since a lost connection with the database there has proxied uses
 * answered from their older rows for as long.
 */
const DOWN_MS = 2000;
/** Parents an environment may have above it, as in 0.14. */
const MAX_PARENTS = 3;
/** Largest Postgres integer version number. */
const MOST_VERSION = 2 ** 31 - 1;
const asksRoutes = (ask: Ask) => ask.allRoutes === true || ask.purpose === 'expose';
const matchesRoute = (ask: Ask, read: Read) => ask.route === undefined || read.route === ask.route;
const shapeOfAsk = (ask: Ask) => JSON.stringify([ask.token?.toString('hex') ?? `bound:${ask.bound}`, ask.project, ask.environment, ask.mine, ask.keys, ask.route === undefined ? null : ask.upstream?.credential, asksRoutes(ask), ask.version ?? null, ask.includeVersions ?? null]);

const isVersion = (value: unknown) => typeof value === 'number' && Number.isSafeInteger(value) && value >= 1 && value <= MOST_VERSION;

export function checkVersion(ask: Ask): void {
  if (ask.includeVersions !== undefined && (ask.version !== 'live' || !Array.isArray(ask.includeVersions) || ask.includeVersions.length > 256 || ![...ask.includeVersions].every(isVersion))) {
    throw new TypeError("only a live use can include up to 256 explicit positive integer versions");
  }
  if (ask.version === undefined) return;
  const validVersion = ask.version === 'live' || isVersion(ask.version);
  if (!validVersion || ask.purpose !== 'use' || ask.upstream === null || !Array.isArray(ask.keys) || ask.keys.length !== 1) {
    throw new TypeError("versioned use requires purpose 'use', an upstream, exactly one key, and a positive integer version or 'live'");
  }
}

/**
 * What a call over a service binding says it lasts, which no row ends: an
 * hour, as long as a presigned URL may last (`Used.expiresAt`). Each call
 * is decided on its own; nothing keeps it.
 */
const BOUND_MS = 3_600_000;

/** Whether `now` is within `ms` of a read, from it on: a clock set back makes nothing fresher. */
const within = (read: Read, now: number, ms: number) => now >= read.at && now < read.at + ms;

/** How long a read's rows are kept, in milliseconds: the memory's length, or an outage's for those a proxied use was answered from. */
const keptMs = (memory: Memory, read: Read) => Math.max(memory.seconds, read.used === true ? memory.outageSeconds : 0) * 1000;

/** The rows an outage may answer this ask from, as of `now`: those a proxied use of it was last answered from, for the outage's length from their read. */
function spareOf(memory: Memory, ask: Ask, shape: string, now: number): Read | undefined {
  if (ask.purpose !== 'use') return undefined;
  const kept = memory.reads.get(shape);
  return kept?.used === true && matchesRoute(ask, kept) && within(kept, now, memory.outageSeconds * 1000) ? kept : undefined;
}

/** The rows this ask read within the vault's memory, if any. */
export function recall(vault: Serving, ask: Ask, shape = shapeOfAsk(ask)): Read | undefined {
  const { memory } = vault;
  const read = memory.reads.get(shape);
  if (read === undefined) return undefined;
  const now = vault.now();
  // Past all they are kept for, the rows go now, with the values opened from them, not when the next read happens to push them out.
  if (!within(read, now, keptMs(memory, read))) memory.reads.delete(shape);
  // Fresh for the memory's length alone: what is kept longer answers an outage, and nothing while the database does (`use`).
  // And for an ask they may answer: a person's proxied use keeps its rows, which their reveal of the same keys may not read back.
  return within(read, now, memory.seconds * 1000) && matchesRoute(ask, read) && remembered(ask, read) ? read : undefined;
}

/**
 * Whether a read's rows may answer its ask again: a proxied use's (`use`),
 * a handle's or a session's through the credential proxy, and a service's
 * or a workload's; never a person's own read. A person reads back what they
 * just wrote (`coffre get` after `coffre set`, Reveal after Save), and the
 * memory, which no change clears, would hand them the value before it. A
 * service's lag is the memory's length (D218): CI's token sets K, and its
 * `coffre get K` within two seconds may print the value before. What it
 * costs a person is a read again where they repeat an ask within that
 * length, and nothing else.
 */
function remembered(ask: Ask, found: Read): boolean {
  if (ask.purpose === 'use') return true;
  const [credential] = found.seen.credential;
  return credential !== undefined && !credential.principal.startsWith('user:');
}

/**
 * The newest rows read for an ask take the place of older ones, and are
 * kept while they may answer (`keptMs`). A slow use does not put its older
 * rows back over newer ones, nor rows read before the ask was last refused
 * (`refused`). What has outlasted its own length goes, and past `MOST`
 * reads the ones that came first.
 */
function remember(memory: Memory, ask: Ask, shape: string, found: Read, at: number): void {
  const previous = memory.reads.get(shape);
  if ((previous?.order ?? 0) > found.order || (memory.retired.get(shape)?.order ?? 0) > found.order) return;
  if (found.generation !== memory.reads.generation) {
    // An unrelated eviction can interrupt a refresh. Its predecessor must no longer answer an outage.
    if (previous && previous.order < found.order) memory.reads.delete(shape);
    return;
  }
  const store = keptMs(memory, found) > 0 && remembered(ask, found);
  if (!store && memory.outageSeconds > 0 && (previous || ask.purpose === 'use')) {
    // With only outage memory, replace the previous rows with just the read order until
    // this use has logged. An older use finishing meanwhile cannot restore its rows.
    keep(memory.retired, shape, { at, order: found.order }, at - memory.outageSeconds * 1000);
  }
  memory.reads.replace(shape, store ? found : undefined, (read) => read.at + keptMs(memory, read) <= at);
}

/**
 * A refusal is not remembered: the ask's rows go, and the next use reads
 * again, and is given what has changed since. Where an outage may be
 * answered from memory, when it was refused is kept, for as long: a use
 * that read before then and answers after would otherwise put its rows
 * back, and an outage be answered from them. Whatever was refused, a token
 * that is no credential's too: a credential's row may be what is gone.
 */
function refused(memory: Memory, shape: string, at: number): void {
  memory.reads.delete(shape);
  if (memory.outageSeconds > 0) keep(memory.retired, shape, { at, order: memory.readOrder }, at - memory.outageSeconds * 1000);
}

/** A use's one read. */
export async function read(vault: Serving, ask: Ask): Promise<Read> {
  if ((ask.token === null) === (ask.bound === null) || (ask.token !== null && ask.token.length !== 32) || (ask.keys?.length ?? 0) > 1000) throw new Error('a use names a token by its SHA-256, or the service a binding names, and 1,000 keys at most');
  checkVersion(ask);
  const generation = vault.memory.reads.generation;
  const order = ++vault.memory.readOrder;
  const at = vault.now();
  const keyed = (key: SQL) => (ask.keys === null ? sql`true` : sql`${key} = ANY(${sql.param(ask.keys)}::text[])`);
  // The database's clock is read with the rows so that no pooler answers from a cache: Hyperdrive caches no
  // statement that reads it. Its caching is off in every deployment besides (docs/deploy.md); this holds if one forgets.
  // Prepared, as the read every use makes: Postgres planned it at each use, unnamed, in several times what it took to
  // run. Its text varies by the keys and routes asked for and whether the caller is a service binding, which has no
  // credential: its service's rows by its name, its `cloudflare` bindings and the instance's policy, and nothing that
  // hangs off a credential. Every other value is a parameter.
  const service = ask.bound;
  const of = (table: string, column: string) => (service === null ? sql`${sql.raw(table)} t, c WHERE t.${sql.raw(column)} = c.principal` : sql`${sql.raw(table)} t WHERE t.${sql.raw(column)} = ${service}`);
  const routeRows = sql`UNION ALL SELECT 'route', to_jsonb(t) FROM proxy_routes t`;
  const routePart = asksRoutes(ask) ? routeRows : ask.route === undefined ? sql`` : sql`${routeRows} WHERE t.name = ${ask.upstream!.credential}`;
  const include = ask.includeVersions === undefined ? sql`` : sql`UNION
    SELECT v.* FROM secret_versions v WHERE v.secret_id = held.id AND v.version = ANY(${sql.param(ask.includeVersions)}::integer[])
      AND v.version BETWEEN coalesce(held.min_version, 1) AND held.current_version`;
  const versionPart = ask.version === undefined
    ? sql`SELECT 'version', to_jsonb(t) FROM secret_versions t JOIN held ON t.secret_id = held.id AND t.version = held.current_version`
    : typeof ask.version === 'number'
      ? sql`SELECT 'version', to_jsonb(t) FROM secret_versions t JOIN held ON t.secret_id = held.id AND t.version = ${ask.version}`
      : sql`SELECT 'version', to_jsonb(t) FROM held CROSS JOIN LATERAL ((SELECT v.* FROM secret_versions v WHERE v.secret_id = held.id AND held.current_version IS NOT NULL AND v.version >= coalesce(held.min_version, 1) AND v.version <= held.current_version ORDER BY v.version DESC LIMIT ${sql.raw(String(MAX_LIVE_VERSIONS))}) ${include}) t`;
  const started = performance.now();
  const found = await rowsOf<{ part: keyof Seen | 'route'; row: Wire; read_at: number }>(vault.db, sql`
    WITH RECURSIVE
      c AS (SELECT * FROM credentials WHERE ${ask.token === null ? sql`false` : sql`token_hash = decode(${ask.token.toString('hex')}, 'hex')`}),
      caller_grants AS (SELECT t.* FROM ${of('grants', 'principal')}),
      p AS (SELECT * FROM projects WHERE slug = ${ask.project}),
      base AS (SELECT e.* FROM environments e, p WHERE e.project_id = p.id AND e.slug = ${ask.environment}),
      mine AS (SELECT e.* FROM environments e, base, c WHERE ${ask.mine} AND e.parent_id = base.id AND e.owner = c.principal AND strpos(e.slug, '~') = 0),
      -- UNION, not UNION ALL: a loop someone wrote around the vault ends where it closes.
      chain AS (SELECT * FROM base UNION SELECT * FROM mine UNION SELECT e.* FROM environments e JOIN chain ON e.id = chain.parent_id),
      -- By the project too: the index on secrets leads with it, and an environment's parents are its project's.
      keyed AS (SELECT s.* FROM secrets s WHERE s.project_id = (SELECT id FROM p) AND s.environment_id IN (SELECT id FROM chain) AND ${keyed(sql`s.key`)}),
      held AS (SELECT * FROM keyed UNION SELECT s.* FROM secrets s WHERE s.id IN (SELECT source_id FROM keyed)),
      -- A narrowed session's sessions above it, an MCP token's connection and a handle's maker: an array the statement works out once, so each id is one lookup by the key.
      -- Read before its MAC is checked, so only what is shaped like ids is cast: a row someone else wrote is no row, not an error.
      lineage AS (SELECT t.* FROM credentials t WHERE t.id = ANY(ARRAY(SELECT above.id::uuid FROM c, jsonb_array_elements_text(CASE WHEN c.kind IN ('workload', 'mcp', 'handle') AND c.ancestors ~ '^[[]("${ID}"(,"${ID}")*)?[]]$' THEN c.ancestors::jsonb END) AS above(id))))
    SELECT part, row, (extract(epoch FROM clock_timestamp()) * 1000)::float8 AS read_at FROM (
    SELECT 'credential' AS part, to_jsonb(c) AS row FROM c
    UNION ALL SELECT 'principal', to_jsonb(t) FROM ${of('principals', 'id')}
    UNION ALL SELECT 'identity', to_jsonb(t) FROM identities t WHERE t.id IN (SELECT identity_id FROM c UNION ALL SELECT identity_id FROM lineage)
    ${routePart}
    UNION ALL SELECT 'grant', to_jsonb(t) FROM caller_grants t
    -- Scopes carry their issued permissions. Only grants need current project roles, including grants at a reference's source.
    UNION ALL SELECT 'role', to_jsonb(t) FROM roles t WHERE t.instance OR t.id IN (SELECT role FROM caller_grants)
    -- What a trust binding issued names it, by its id, and only for a row that has one: cast only when shaped like one, as above.
    UNION ALL SELECT 'binding', to_jsonb(t) FROM ${service === null ? sql`bindings t, c WHERE t.id = CASE WHEN c.created_by ~ '^binding:${ID}$' THEN substr(c.created_by, 9)::uuid END` : sql`bindings t WHERE t.principal = ${service} AND t.profile = 'cloudflare' AND t.revoked_at IS NULL`}
    UNION ALL SELECT 'ancestor', to_jsonb(t) FROM lineage t
    UNION ALL SELECT 'policy', to_jsonb(t) FROM ${service === null ? sql`policy t, c WHERE c.kind = 'workload'` : sql`policy t`}
    UNION ALL SELECT 'project', to_jsonb(t) FROM projects t WHERE t.id IN (SELECT project_id FROM held UNION ALL SELECT id FROM p)
    UNION ALL SELECT 'environment', to_jsonb(t) FROM environments t WHERE t.id IN (SELECT environment_id FROM held UNION ALL SELECT id FROM chain)
    UNION ALL SELECT 'secret', to_jsonb(t) FROM held t
    UNION ALL SELECT 'dismissed', to_jsonb(t) FROM dismissed_keys t WHERE t.environment_id IN (SELECT id FROM chain) AND t.restored_at IS NULL AND ${keyed(sql`t.key`)}
    UNION ALL ${versionPart}) parts`, { prepare: true });
  const seen = Object.fromEntries(Object.keys(READ).map((part) => [part, []])) as unknown as Seen;
  const routes: { name: string; digest: string }[] = [];
  let invalidRoute = false;
  for (const { part, row: wire } of found) {
    if (part === 'route') {
      const row = fromWire(proxyRoutes, wire);
      if (sealedBy(vault.keys, proxyRoutes, row)) routes.push({ name: row.name, digest: row.digest });
      else invalidRoute = true;
      continue;
    }
    const table = READ[part];
    const row = fromWire(table, wire);
    // A version carries no MAC: its encryption names what it is.
    if (!('mac' in table) || sealedBy(vault.keys, table as Sealed, row as Row<Sealed>) !== undefined) (seen[part] as object[]).push(row);
  }
  return { generation, order, at, seen, opened: new Map(),
    ...(hasEnrollment(seen.credential, seen.ancestor) && { databaseTime: { timestamp: Number(found[0]!.read_at), started } }),
    ...(asksRoutes(ask) ? { routes: invalidRoute ? null : proxyRoutesDigest(routes) } : {}),
    ...(ask.route === undefined ? {} : { route: routes[0]?.digest ?? null }),
  };
}

/** A key the caller is given: the secret that holds its value, the one asked for when that is a reference to it, and the version. */
type Given = { key: string; held: Row<typeof secrets>; asked: Row<typeof secrets>; version: Row<typeof secretVersions>; owner: string | null };
type Decided = { caller: Caller | BoundCaller; project: Row<typeof projects>; environment: Row<typeof environments>; items: (Given | { key: string; refused: string })[] };

/**
 * The same answer whether the place does not exist, is archived, or is one
 * the caller holds nothing in: none says which.
 */
const NO_ACCESS: Refusal = { refused: 'no_access' };

/**
 * A use's decision, from the rows read and the time, and nothing else.
 * Refused as a whole for who asks or where; key by key past that, so that
 * a `coffre run` is told which keys it is not given, and why.
 */
function decide(found: Read, ask: Ask, vault: Serving, at: number): Decided | Refusal {
  checkVersion(ask);
  const { seen } = found;
  const rows = { credential: seen.credential, principal: seen.principal, identity: seen.identity, grants: seen.grant, roles: seen.role, environments: seen.environment, binding: seen.binding, ancestors: seen.ancestor, policy: seen.policy };
  const caller = ask.bound === null ? callerOf(rows, ask, vault, at) : boundCallerOf(rows, ask.bound, vault.workloads, at);
  if (caller === null) return { refused: 'unauthenticated' };
  // A call over a service binding is stopped as a session is, and uses values, never handed one, nor in a personal config: a service has none.
  if ('refused' in caller) return caller;
  if (caller.credential === null && ask.purpose !== 'use') return { refused: 'use_only' };
  if (caller.credential === null && ask.mine) return NO_ACCESS;
  // An MCP client is handed values only if its person let it, at consent: reading names and history is all `read` holds.
  if (caller.mcp !== null && !caller.mcp.scopes.includes('reveal')) return { refused: 'mcp_no_reveal' };
  const handed = ask.purpose !== 'use';
  const { workload } = caller;
  // A session that stands and is stopped is told why, before anything about the place: lifting it restores service.
  if (workload?.stop != null) return { refused: workload.stop };
  // A narrowed session uses values, within the places and credentials it was narrowed to, and is handed none.
  const within = (list: readonly string[] | undefined, name: string | null) => list === undefined || (name !== null && list.includes(name));
  if (workload?.narrowed === true && (handed || !within(workload.constraints?.places, `${ask.project}/${ask.environment}${ask.mine ? '@me' : ''}`) || !within(workload.constraints?.credentials, ask.upstream?.credential ?? null))) return { refused: 'narrowed' };
  if (!matchesRoute(ask, found) || found.routes === null) return { refused: 'route_changed' };
  const environment = new Map(seen.environment.map((row) => [row.id, row]));
  const place = (row: Row<typeof environments>): Place => ({ projectId: row.projectId, environmentId: row.id, environmentSlug: row.slug });

  // One decision only, even when the rows themselves came from memory. A layer we inherit no keys from needs no check.
  const layerOf = (row: Row<typeof environments>) => {
    const { id, owner } = row;
    let admitted: boolean | undefined;
    // In a personal config the owner alone reads and uses, while they read or use its parent within their credential's scope.
    if (owner !== null) {
      const own = () => {
        const parent = row.parentId === null ? undefined : environment.get(row.parentId);
        if (owner !== caller.principal || parent === undefined || !live(parent)) return false;
        const there = place(parent);
        return (allows(caller.holds, 'secret.use', there) || allows(caller.holds, 'secret.read', there)) && withinCredential(caller.holds, 'secret.use', there);
      };
      const admits = () => admitted ??= own();
      return { id, owner, admits, reads: admits };
    }
    const here = place(row);
    let readable: boolean | undefined;
    const reads = () => readable ??= allows(caller.holds, 'secret.read', here);
    if (handed && ask.purpose !== 'expose') return { id, owner, admits: reads, reads };
    // For their own app (expose), whoever uses the place may ask. Only plain values can be handed back without read.
    const admits = () => admitted ??= (allows(caller.holds, 'secret.use', here) || (ask.purpose === 'expose' && reads()));
    return { id, owner, admits, reads };
  };

  const project = seen.project.find((row) => row.slug === ask.project && live(row));
  const base = project && seen.environment.find((row) => row.projectId === project.id && row.slug === ask.environment && live(row));
  if (project === undefined || base === undefined) return NO_ACCESS;
  // `@me` with no config of one's own is the environment itself.
  const first = (ask.mine ? seen.environment.find((row) => row.parentId === base.id && row.owner === caller.principal && live(row)) : undefined) ?? base;
  const layers = [layerOf(first)];
  if (!layers[0]!.admits()) return NO_ACCESS;
  // An upstream credential frozen in this environment is used by nobody, until an Owner of the project lifts it.
  if (ask.upstream !== null && base.frozenCredentials.includes(ask.upstream.credential)) return { refused: 'frozen' };

  // The environment, then what it inherits from, nearest first: a key is the nearest one's.
  for (let last = first; last.parentId !== null; layers.push(layerOf(last))) {
    const parent = environment.get(last.parentId);
    if (parent === undefined || !live(parent) || parent.projectId !== project.id || layers.length > MAX_PARENTS + (first === base ? 0 : 1)) return { refused: 'broken_chain' };
    last = parent;
  }

  // By id, and the live ones by where they are: a batch is a thousand keys, decided again at every use from memory.
  const projectsById = new Map(seen.project.map((row) => [row.id, row]));
  const secret = new Map(seen.secret.map((row) => [row.id, row]));
  const keyed = new Map(seen.secret.filter((row) => row.archivedAt === null).map((row) => [`${row.environmentId} ${row.key}`, row]));
  const versions = new Map(seen.version.map((row) => [`${row.secretId} ${row.version}`, row]));
  const dismissed = new Set(seen.dismissed.filter((row) => row.restoredAt === null).map((row) => `${row.environmentId} ${row.key}`));
  const given = (key: string, asked: Row<typeof secrets>, layer: ReturnType<typeof layerOf>): Decided['items'] => {
    // An inherited key is read where it is: the fork's reader reads its parent too, or is not given it.
    if (!layer.admits()) return [{ key, refused: 'parent_unreadable' }];
    let held = asked;
    if (asked.sourceId !== null) {
      // A reference takes its value and nature from its source, and its permissions from where it lives. Never through
      // another reference, nor into or out of a personal config, whose values are their owner's alone.
      const source = secret.get(asked.sourceId);
      const where = source && environment.get(source.environmentId);
      const whose = source && projectsById.get(source.projectId);
      if (source === undefined || source.archivedAt !== null || source.sourceId !== null || layer.owner !== null) return [{ key, refused: 'unreadable' }];
      if (where === undefined || !live(where) || where.owner !== null || whose === undefined || !live(whose)) return [{ key, refused: 'unreadable' }];
      held = source;
    }
    if (held.currentVersion === null) return [{ key, refused: held === asked ? 'no_value' : 'unreadable' }];
    const owner = asked === held ? layer.owner : null;
    if (typeof ask.version === 'number') {
      const floor = held.minVersion ?? 1;
      if (ask.version < floor || ask.version > held.currentVersion) return [{ key, refused: 'unknown_version' }];
      const version = versions.get(`${held.id} ${ask.version}`);
      if (version === undefined) return [{ key, refused: 'unreadable' }];
      if (version.version === held.currentVersion && natureOf(version) !== held.nature) return [{ key, refused: 'unreadable' }];
      return [{ key, held, asked, version, owner }];
    }
    if (ask.version === 'live') {
      const floor = held.minVersion ?? 1;
      const liveVersions = seen.version
        .filter((row) => row.secretId === held.id && row.version >= floor && row.version <= held.currentVersion!)
        .sort((a, b) => b.version - a.version)
        .filter((row, i) => i < MAX_LIVE_VERSIONS || ask.includeVersions?.includes(row.version));
      if (liveVersions.length === 0) return [{ key, refused: 'unreadable' }];
      return liveVersions.map((version) => (version.version === held.currentVersion && natureOf(version) !== held.nature
        ? { key, refused: 'unreadable' }
        : { key, held, asked, version, owner }));
    }
    const version = versions.get(`${held.id} ${held.currentVersion}`);
    // A version labelled other than its secret's row says is no value of it: it may open as its label says, but is not given.
    if (version === undefined || natureOf(version) !== held.nature) return [{ key, refused: 'unreadable' }];
    // A value no plain one is handed only to who reads it where its key lives: their role there (an inherited key's
    // parent, a reference's own environment), and for a workload, its credential's listing where the value is held.
    // A person is handed no sensitive value, ever; a service account one, on a credential an Owner of the key's project
    // issued (creating a cross-project reference to a sensitive value already took an Owner of its source project).
    // A plain value is no secret, use-only to nobody: and it opens as plain, or not at all (`answer`).
    const reads = () => layer.reads() && !useOnly(caller.holds, { projectId: held.projectId, environmentId: held.environmentId, secretId: held.id });
    if (handed && version.plaintext === null && !reads()) return [{ key, refused: 'use_only' }];
    if (handed && version.sensitive && caller.holds.service !== true) return [{ key, refused: 'sensitive' }];
    if (handed && version.sensitive && !readsSensitive(caller.holds, asked.projectId)) return [{ key, refused: 'not_owner_issued' }];
    // A value held in a personal config is read there alone: a reference's source is in none.
    return [{ key, held, asked, version, owner }];
  };
  const resolve = (key: string): Decided['items'] => {
    for (const layer of layers) {
      const asked = keyed.get(`${layer.id} ${key}`);
      if (asked !== undefined) return given(key, asked, layer);
      // A fork that dismissed a key has none, whatever its parents hold.
      if (dismissed.has(`${layer.id} ${key}`)) break;
    }
    return [{ key, refused: 'unknown_key' }];
  };
  const every = () => [...new Set(seen.secret.filter((row) => row.archivedAt === null && layers.some((layer) => layer.id === row.environmentId)).map((row) => row.key))].sort();
  const items = ask.keys === null ? every().flatMap(resolve).filter((item) => !('refused' in item) || item.refused !== 'unknown_key') : ask.keys.flatMap(resolve);
  return { caller, project, environment: first, items };
}

/**
 * A use's answer from rows read: the decision as of now, the values, and
 * the one write. A refusal writes nothing, the log included. `down`, the
 * database cannot be reached (`use`): the same decision and values, and no
 * write; a use that was due a log entry is counted instead (`unlogged`),
 * each one, where the log would say one a minute.
 */
export async function answer(vault: Serving, ask: Ask, found: Read, shape = shapeOfAsk(ask), down = false): Promise<Answer | Refusal> {
  const at = vault.now();
  const { memory } = vault;
  const decided = decide(found, ask, vault, found.databaseTime ? databaseNow(found.databaseTime) : at);
  if ('refused' in decided) {
    refused(memory, shape, at);
    return decided;
  }
  const { caller, project, environment } = decided;

  const values: Value[] = [];
  const read: Given[] = [];
  for (const item of decided.items) {
    if ('refused' in item) {
      values.push(item);
      continue;
    }
    const { held, version } = item;
    let value = found.opened.get(version.id);
    try {
      // As its rows say it is: a version relabelled, plain or not sensitive, to be handed to someone else, does not open.
      value ??= await open(version, contextOf(held, version, item.owner), vault.keks);
    } catch (error) {
      // A key service that cannot answer is an outage. Anything else is a row that is not what it says: moved, relabelled, erased.
      if (error instanceof KekUnavailableError) throw error;
      values.push({ key: item.key, refused: 'unreadable' });
      continue;
    }
    found.opened.set(version.id, value);
    // A copy: the caller may wipe what it is given, and the memory answers the next use from its own.
    values.push({ key: item.key, secret: held.id, version: version.version, ...(ask.version === undefined ? {} : { currentVersion: held.currentVersion! }), nature: natureOf(version), value: Buffer.from(value) });
    read.push(item);
  }

  // What this credential has not been logged reading in the last minute, for this upstream credential, host and egress: an entry stands for every use it marks.
  // What names the caller: its credential, or for a call over a service binding the binding it stands on.
  const as = caller.credential === null ? `binding:${caller.workload.binding.id}` : caller.credential.id;
  const mark = ({ held, version }: Given) => JSON.stringify([as, ask.purpose, held.id, version.version, ask.upstream?.credential ?? null, ask.upstream?.host ?? null, ask.upstream?.egress === true]);
  const fresh = read.filter((item) => (memory.logged.get(mark(item))?.at ?? -Infinity) + LOGGED_MS <= at);
  const { workload } = caller;
  // An access token's use is its connection's, which Connected apps lists: the token is gone within the hour. A call over a
  // service binding has no credential's last use to move on.
  const used = caller.mcp?.connection ?? caller.credential;
  const ends = caller.credential === null ? at + BOUND_MS : endOf(caller.credential, found.seen.ancestor);
  const answered: Answer = { ...(found.route ? { route: found.route } : {}), ...(found.routes ? { routes: found.routes } : {}), principal: caller.principal, credential: as, expiresAt: new Date(ends).toISOString(), values, workload: workload && { binding: workload.binding.id, profile: workload.binding.profile, policy: workload.policy, constraints: workload.constraints } };
  if (down) {
    // Nowhere to write it: counted from the first one, for the entry this credential's next proxied use writes.
    const missed = memory.unlogged.get(as);
    if (fresh.length > 0) keep(memory.unlogged, as, { at: missed?.at ?? at, uses: (missed?.uses ?? 0) + 1 }, -Infinity);
    return answered;
  }
  if (fresh.length > 0) {
    const ids = [...new Set(fresh.map((item) => item.held.id))];
    // Dated now, as its write is sent, not when the use was decided: opening its values, through a key service, takes as long as it takes.
    const loggedAt = vault.now();
    const written = found.databaseTime ? databaseNow(found.databaseTime) : loggedAt;
    const unlogged = ask.purpose === 'use' ? memory.unlogged.get(as) : undefined;
    // Each key as the entry's place calls it: the holder's by the reference's key, a source's by its own.
    const said = (objects: string[], items: readonly Given[], name: (item: Given) => string, more: Record<string, unknown> = {}) => pending(vault.keys[0]!, {
      kept: false,
      action: 'secret.read',
      actor: caller.principal,
      credential: caller.credential?.id ?? null,
      request: ask.request,
      ip: ask.ip,
      objects: [...new Set(objects)],
      detail: { purpose: ask.purpose, ...more, keys: items.map((item) => ({ key: name(item), secret: item.held.id, version: item.version.version, ...(item.asked === item.held ? {} : { through: item.asked.id }) })) },
    }, written, [], found.databaseTime !== undefined);
    const who = [`principal:${caller.principal}`, ...(caller.credential === null ? caller.bindings.map((row) => `binding:${row.id}`) : [`credential:${caller.credential.id}`])];
    const entry = said([`project:${project.id}`, `environment:${environment.id}`, ...who, ...fresh.flatMap((item) => [`secret:${item.held.id}`, `secret:${item.asked.id}`])], fresh, (item) => item.key,
      // The upstream it was used for, the holder's alone to know of; after an outage, this credential's proxied uses
      // that no entry says: since when, and how many (`use`).
      { ...ask.upstream, ...(unlogged === undefined ? {} : { unlogged: { since: new Date(unlogged.at).toISOString(), uses: unlogged.uses } }) });
    // A read through a reference is its source's to know of too, as 0.14.7 logged it: an entry in each source
    // environment, which whoever reads that environment's log reads, whatever they read of the holder's. It names
    // the source and the reference alone: not the holder's places, nor the upstream the holder used it for.
    const sources = new Map<string, Given[]>();
    for (const item of fresh) {
      if (item.asked === item.held || item.held.environmentId === environment.id) continue;
      const bucket = sources.get(item.held.environmentId);
      if (bucket === undefined) sources.set(item.held.environmentId, [item]);
      else bucket.push(item);
    }
    const entries = [entry, ...[...sources.values()].map((items) => said([`project:${items[0]!.held.projectId}`, `environment:${items[0]!.held.environmentId}`, ...who, ...items.map((item) => `secret:${item.held.id}`)], items, (item) => item.held.key))];
    // Exposure timestamps use the vault clock for every credential, as do the bulk cutoff and offboarding report.
    const time = sql`${new Date(loggedAt).toISOString()}::timestamptz`;
    const since = sql`${new Date(loggedAt - vault.cap.windowMs).toISOString()}::timestamptz`;
    // The credential's last use, when it is due, moves on in the same statement, and only if the use is answered: no
    // round trip of its own. It waits on nothing, a row a change holds being skipped. Written ahead of the other writes,
    // which Postgres runs the last-written first, it runs after them, and holds its row until the commit alone; in any
    // order, a change would wait on it no longer than this write's own waits, and it on no change.
    const moved = used === null ? undefined : touching(memory, used, ask.ip, at, sql`(SELECT ok FROM cap)`);
    // The cap counts the keys this principal was given in the window, these among them. Uses side by side each count
    // without the other's, so it can be overshot by what is in flight (D217). The rows are written in one order,
    // `ORDER BY id`, by every use: two that write the same ones wait in line, never on each other.
    const [{ ok }] = await bounded<{ ok: boolean }>(vault.db, sql`
      WITH ids AS (SELECT id FROM unnest(${sql.param(ids)}::uuid[]) AS id),
        cap AS (SELECT (SELECT count(*) FROM exposures WHERE principal = ${caller.principal} AND seen_at > ${since} AND secret_id NOT IN (SELECT id FROM ids)) + ${ids.length} <= ${vault.cap.count} AS ok),${moved === undefined ? sql`` : sql`
        used AS (${moved}),`}
        seen AS (INSERT INTO exposures (principal, secret_id, seen_at) SELECT ${caller.principal}, id, ${time} FROM ids, cap WHERE cap.ok ORDER BY id ON CONFLICT (principal, secret_id) DO UPDATE SET seen_at = greatest(exposures.seen_at, excluded.seen_at)),
        entry AS (INSERT INTO log_pending (kept, body, mac) SELECT ${entry.kept}, body, decode(mac, 'hex') FROM unnest(${sql.param(entries.map((each) => each.body))}::text[], ${sql.param(entries.map((each) => each.mac.toString('hex')))}::text[]) WITH ORDINALITY AS e(body, mac, n), cap WHERE cap.ok ORDER BY n)
      SELECT ok FROM cap`) as [{ ok: boolean }];
    if (!ok) {
      // Kept for the next use, as before, but no longer what an outage may be answered from: it would be refused too.
      found.used = false;
      return { refused: 'bulk_limit' };
    }
    for (const each of entries) vault.wake(each.hash);
    // Said, unless more were counted while it was being written, by a use that found no database: the next entry says them all.
    if (unlogged !== undefined && memory.unlogged.get(as) === unlogged) memory.unlogged.delete(as);
    // The local deduplication window starts when the entry was written.
    for (const item of fresh) memory.logged.set(mark(item), { at: loggedAt });
    keep(memory.logged, mark(fresh[0]!), { at: loggedAt }, at - LOGGED_MS);
    if (moved !== undefined) touched(memory, used!, at);
  } else if (used !== null) await touch(vault, used, ask.ip, at);
  // Answered and logged as a proxied use: what an outage may be answered from.
  if (ask.purpose === 'use') found.used = true;
  remember(memory, ask, shape, found, at);
  return answered;
}

/**
 * What a use would be given, as of now, without it: each key's secret,
 * version and nature, or why it is refused, as `answer` would say. It opens nothing and writes nothing: no log entry, no exposure,
 * no credential's last use. Its rows are remembered as a use's are, so a
 * reveal just after reads nothing again. A value whose row says it is
 * there but does not open is the one thing it cannot tell: the use refuses
 * it `unreadable`.
 */
export async function peek(vault: Serving, ask: Ask): Promise<Peeked | Refusal> {
  if (ask.version !== undefined) throw new TypeError('peek does not support versioned reads');
  if (ask.purpose === 'use' && ask.upstream === null) ask = { ...ask, allRoutes: true };
  const shape = shapeOfAsk(ask);
  const found = (ask.fresh === true ? undefined : recall(vault, ask, shape)) ?? (await read(vault, ask));
  const at = vault.now();
  const decided = decide(found, ask, vault, found.databaseTime ? databaseNow(found.databaseTime) : at);
  if ('refused' in decided) {
    refused(vault.memory, shape, at);
    return decided;
  }
  remember(vault.memory, ask, shape, found, at);
  const items = decided.items.map((item) => ('refused' in item ? item : {
    key: item.key, secret: item.held.id, version: item.version.version, nature: natureOf(item.version),
    // A reference's own row has no recipe: its source's is no value written here.
    versionId: item.version.id, recipe: item.asked.recipe, own: item.owner !== null,
  }));
  const { caller } = decided;
  return { ...(found.routes ? { routes: found.routes } : {}), principal: caller.principal, credential: caller.credential === null ? `binding:${caller.workload.binding.id}` : caller.credential.id, personal: decided.environment.owner !== null, items };
}

/**
 * A use: from memory while it is fresh, else one read.
 *
 * While the database cannot be reached (`isUnreachable`: no connection to
 * it, not a pool with none to give, nor a statement that gave up waiting
 * behind another, nor a key service that does not answer), a proxied use
 * is answered all the same, where the deployment set `outageSeconds`: from
 * the rows this ask was last answered from as a proxied use (`spareOf`),
 * for that long after they were read. So it is given what it was given and logged for before, and nothing
 * else: the same credential, keys and versions, never handed back, and none
 * past the bulk cap. The decision is made again as of now, so a credential
 * that expires in the outage stops.
 *
 * Only rows the database has not answered past: where outages are
 * answered, a read that answers takes their place whatever becomes of its
 * use, so a use whose read answered and whose write did not fails as the
 * database did, and what it read stands. What an outage cannot see is what the rows do not hold: a change
 * since they were read, `outageSeconds` ago at most, or one made through an
 * instance that still reaches the database. Any other use fails with the
 * database, as does every change.
 *
 * The failure is remembered for two seconds (`DOWN_MS`), whoever's use met
 * it: the proxied uses in them are answered at once, and the first one
 * after asks the database again.
 */
export async function use(vault: Serving, ask: Ask): Promise<Answer | Refusal> {
  const { memory } = vault;
  const shape = shapeOfAsk(ask);
  const found = ask.fresh === true ? undefined : recall(vault, ask, shape);
  const now = vault.now();
  const spare = spareOf(memory, ask, shape, now);
  if (spare !== undefined && now >= memory.downAt && now < memory.downAt + DOWN_MS) return answer(vault, ask, spare, shape, true);
  try {
    if (found !== undefined) return await answer(vault, ask, found, shape);
    const rows = await read(vault, ask);
    memory.downAt = -Infinity;
    // Ahead of its answer only where an outage could be answered from the older rows: else kept once answered, as ever.
    if (memory.outageSeconds > 0) remember(memory, ask, shape, rows, now);
    return await answer(vault, ask, rows, shape);
  } catch (error) {
    if (error instanceof KekUnavailableError || !isUnreachable(error)) throw error;
    const failed = vault.now();
    memory.downAt = failed;
    // Looked for again, as of now: the failure took its time, and the rows may be gone, to a read that answered or a refusal.
    const left = spareOf(memory, ask, shape, failed);
    if (left === undefined) throw error;
    return answer(vault, ask, left, shape, true);
  }
}
