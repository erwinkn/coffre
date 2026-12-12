import type { JsonObject } from '@coffre/core/schemas';
import type { PasskeyPolicy } from '@coffre/core/passkeys';
import { MAX_LIVE_VERSIONS, proxyRoutesDigest, type Nature, type Peeked, type Upstream, type VersionSelector } from '@coffre/core/vault';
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

export type Ask = {
  token: Buffer | null;
  bound: string | null;
  project: string;
  environment: string;
  mine: boolean;
  keys: readonly string[] | null;
  purpose: string;
  upstream: Upstream | null;
  proof: string | null;
  request: string | null;
  ip: string | null;
  fresh?: boolean;
  version?: VersionSelector;
  includeVersions?: number[];
  route?: string;
  allRoutes?: boolean;
};

export type Value = { key: string; secret: string; version: number; currentVersion?: number; nature: Nature; value: Buffer } | { key: string; refused: string };

export type Answer = {
  route?: string;
  routes?: string;
  principal: string;
  credential: string;
  expiresAt: string;
  values: Value[];
  workload: { binding: string; profile: string; policy: BindingPolicy; constraints: Constraints | null } | null;
};

export type Serving = Running & {
  cap: { count: number; windowMs: number };
  passkeys: PasskeyPolicy;
  workloads: Workloads;
  memory: Memory;
};

const READ = { credential: credentials, principal: principals, identity: identities, grant: grants, role: roles, binding: bindings, ancestor: credentials, policy, project: projects, environment: environments, secret: secrets, dismissed: dismissedKeys, version: secretVersions };
type Seen = { [K in keyof typeof READ]: Row<(typeof READ)[K]>[] };

export type Read = { generation: number; order: number; databaseTime?: DatabaseTime; route?: string | null; routes?: string | null; at: number; seen: Seen; opened: Map<string, Buffer>; used?: boolean };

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

  replace(key: string, value: V | undefined, expired: (row: V) => boolean): void {
    super.delete(key);
    if (value !== undefined) this.set(key, value);
    for (const [old, row] of this) if (this.size > MOST || expired(row)) this.delete(old);
  }
}

export type Memory = {
  seconds: number;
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

const LOGGED_MS = 60_000;
const DOWN_MS = 2000;
const MAX_PARENTS = 3;
const MOST_VERSION = 2 ** 31 - 1;
const asksRoutes = (ask: Ask) => ask.allRoutes === true || ask.purpose === 'expose';
const matchesRoute = (ask: Ask, read: Read) => ask.route === undefined || read.route === ask.route;
const shapeOfAsk = (ask: Ask) => JSON.stringify([ask.token?.toString('hex') ?? `bound:${ask.bound}`, ask.project, ask.environment, ask.mine, ask.keys, ask.route === undefined ? null : ask.upstream?.credential, asksRoutes(ask), ask.version ?? null, ask.includeVersions ?? null]);

const isVersion = (value: unknown) => typeof value === 'number' && Number.isSafeInteger(value) && value >= 1 && value <= MOST_VERSION;

function pins(values: readonly number[]): number[] {
  if (!Array.isArray(values) || values.length > 256) throw new TypeError('a use takes at most 256 versions');
  const copy = [...values];
  if (!copy.every(isVersion)) throw new TypeError('versions must be positive integers');
  return [...new Set(copy)].sort((a, b) => a - b);
}

export function checkVersion(ask: Ask): Ask {
  const { version, includeVersions } = ask;
  if (includeVersions !== undefined && version !== 'live') throw new TypeError('only a live use can include additional versions');
  if (version === undefined) return ask;
  if (ask.purpose !== 'use' || ask.upstream === null || ask.keys?.length !== 1) {
    throw new TypeError("versioned use requires purpose 'use', an upstream and exactly one key");
  }
  if (version === 'live') return includeVersions === undefined ? ask : { ...ask, includeVersions: pins(includeVersions) };
  if (isVersion(version)) return ask;
  if (typeof version === 'object' && version !== null && !Array.isArray(version)) {
    const { kind, current, versions, ...extra } = version;
    const selected = pins(versions);
    if (kind === 'exact' && typeof current === 'boolean' && (current || selected.length > 0) && selected.length === versions.length && Object.keys(extra).length === 0) {
      return { ...ask, version: { kind, current, versions: selected } };
    }
  }
  throw new TypeError("version must be a positive integer, 'live', or an exact selection of distinct versions");
}

function versionRows({ version, includeVersions }: Ask): SQL {
  if (version === undefined || typeof version === 'number') {
    return sql`SELECT 'version', to_jsonb(t) FROM secret_versions t JOIN held ON t.secret_id = held.id AND t.version = ${version ?? sql`held.current_version`}`;
  }
  const range = sql`BETWEEN coalesce(held.min_version, 1) AND held.current_version`;
  if (version !== 'live') {
    const asked = sql`${sql.param(version.versions)}::integer[]`;
    const selected = version.current ? sql`array_append(${asked}, held.current_version)` : asked;
    return sql`SELECT 'version', to_jsonb(t) FROM held JOIN secret_versions t
      ON t.secret_id = held.id AND t.version = ANY(${selected}) AND t.version ${range}`;
  }
  const window = sql`FROM secret_versions v WHERE v.secret_id = held.id AND v.version ${range} ORDER BY v.version DESC LIMIT ${sql.raw(String(MAX_LIVE_VERSIONS))}`;
  if (!includeVersions?.length) return sql`SELECT 'version', to_jsonb(t) FROM held CROSS JOIN LATERAL (SELECT v.* ${window}) t`;
  return sql`SELECT 'version', to_jsonb(t) FROM held CROSS JOIN LATERAL (
    (SELECT v.version ${window}) UNION SELECT pin FROM unnest(${sql.param(includeVersions)}::integer[]) pin WHERE pin ${range}
  ) wanted JOIN secret_versions t ON t.secret_id = held.id AND t.version = wanted.version`;
}

const BOUND_MS = 3_600_000;

const within = (read: Read, now: number, ms: number) => now >= read.at && now < read.at + ms;

const keptMs = (memory: Memory, read: Read) => Math.max(memory.seconds, read.used === true ? memory.outageSeconds : 0) * 1000;

function spareOf(memory: Memory, ask: Ask, shape: string, now: number): Read | undefined {
  if (ask.purpose !== 'use') return undefined;
  const kept = memory.reads.get(shape);
  return kept?.used === true && matchesRoute(ask, kept) && within(kept, now, memory.outageSeconds * 1000) ? kept : undefined;
}

export function recall(vault: Serving, ask: Ask, shape = shapeOfAsk(ask)): Read | undefined {
  const { memory } = vault;
  const read = memory.reads.get(shape);
  if (read === undefined) return undefined;
  const now = vault.now();
  if (!within(read, now, keptMs(memory, read))) memory.reads.delete(shape);
  return within(read, now, memory.seconds * 1000) && matchesRoute(ask, read) && remembered(ask, read) ? read : undefined;
}

function remembered(ask: Ask, found: Read): boolean {
  if (ask.purpose === 'use') return true;
  const [credential] = found.seen.credential;
  return credential !== undefined && !credential.principal.startsWith('user:');
}

function remember(memory: Memory, ask: Ask, shape: string, found: Read, at: number): void {
  const previous = memory.reads.get(shape);
  if ((previous?.order ?? 0) > found.order || (memory.retired.get(shape)?.order ?? 0) > found.order) return;
  if (found.generation !== memory.reads.generation) {
    if (previous && previous.order < found.order) memory.reads.delete(shape);
    return;
  }
  const store = keptMs(memory, found) > 0 && remembered(ask, found);
  if (!store && memory.outageSeconds > 0 && (previous || ask.purpose === 'use')) {
    keep(memory.retired, shape, { at, order: found.order }, at - memory.outageSeconds * 1000);
  }
  memory.reads.replace(shape, store ? found : undefined, (read) => read.at + keptMs(memory, read) <= at);
}

function refused(memory: Memory, shape: string, at: number): void {
  memory.reads.delete(shape);
  if (memory.outageSeconds > 0) keep(memory.retired, shape, { at, order: memory.readOrder }, at - memory.outageSeconds * 1000);
}

export async function read(vault: Serving, ask: Ask): Promise<Read> {
  if ((ask.token === null) === (ask.bound === null) || (ask.token !== null && ask.token.length !== 32) || (ask.keys?.length ?? 0) > 1000) throw new Error('a use names a token by its SHA-256, or the service a binding names, and 1,000 keys at most');
  const generation = vault.memory.reads.generation;
  const order = ++vault.memory.readOrder;
  const at = vault.now();
  const keyed = (key: SQL) => (ask.keys === null ? sql`true` : sql`${key} = ANY(${sql.param(ask.keys)}::text[])`);
  const service = ask.bound;
  const of = (table: string, column: string) => (service === null ? sql`${sql.raw(table)} t, c WHERE t.${sql.raw(column)} = c.principal` : sql`${sql.raw(table)} t WHERE t.${sql.raw(column)} = ${service}`);
  const routeRows = sql`UNION ALL SELECT 'route', to_jsonb(t) FROM proxy_routes t`;
  const routePart = asksRoutes(ask) ? routeRows : ask.route === undefined ? sql`` : sql`${routeRows} WHERE t.name = ${ask.upstream!.credential}`;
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
    UNION ALL ${versionRows(ask)}) parts`, { prepare: true });
  const seen: Seen = { credential: [], principal: [], identity: [], grant: [], role: [], binding: [], ancestor: [], policy: [], project: [], environment: [], secret: [], dismissed: [], version: [] };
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
    if (!('mac' in table) || sealedBy(vault.keys, table as Sealed, row as Row<Sealed>) !== undefined) (seen[part] as object[]).push(row);
  }
  return { generation, order, at, seen, opened: new Map(),
    ...(hasEnrollment(seen.credential, seen.ancestor) && { databaseTime: { timestamp: Number(found[0]!.read_at), started } }),
    ...(asksRoutes(ask) ? { routes: invalidRoute ? null : proxyRoutesDigest(routes) } : {}),
    ...(ask.route === undefined ? {} : { route: routes[0]?.digest ?? null }),
  };
}

type Given = { key: string; held: Row<typeof secrets>; asked: Row<typeof secrets>; version: Row<typeof secretVersions>; owner: string | null };
type Decided = { caller: Caller | BoundCaller; project: Row<typeof projects>; environment: Row<typeof environments>; items: (Given | { key: string; refused: string })[] };

const NO_ACCESS: Refusal = { refused: 'no_access' };

function decide(found: Read, ask: Ask, vault: Serving, at: number): Decided | Refusal {
  const { seen } = found;
  const rows = { credential: seen.credential, principal: seen.principal, identity: seen.identity, grants: seen.grant, roles: seen.role, environments: seen.environment, binding: seen.binding, ancestors: seen.ancestor, policy: seen.policy };
  const caller = ask.bound === null ? callerOf(rows, ask, vault, at) : boundCallerOf(rows, ask.bound, vault.workloads, at);
  if (caller === null) return { refused: 'unauthenticated' };
  if ('refused' in caller) return caller;
  if (caller.credential === null && ask.purpose !== 'use') return { refused: 'use_only' };
  if (caller.credential === null && ask.mine) return NO_ACCESS;
  if (caller.mcp !== null && !caller.mcp.scopes.includes('reveal')) return { refused: 'mcp_no_reveal' };
  const handed = ask.purpose !== 'use';
  const { workload } = caller;
  if (workload?.stop != null) return { refused: workload.stop };
  const within = (list: readonly string[] | undefined, name: string | null) => list === undefined || (name !== null && list.includes(name));
  if (workload?.narrowed === true && (handed || !within(workload.constraints?.places, `${ask.project}/${ask.environment}${ask.mine ? '@me' : ''}`) || !within(workload.constraints?.credentials, ask.upstream?.credential ?? null))) return { refused: 'narrowed' };
  if (!matchesRoute(ask, found) || found.routes === null) return { refused: 'route_changed' };
  const environment = new Map(seen.environment.map((row) => [row.id, row]));
  const place = (row: Row<typeof environments>): Place => ({ projectId: row.projectId, environmentId: row.id, environmentSlug: row.slug });

  const layerOf = (row: Row<typeof environments>) => {
    const { id, owner } = row;
    let admitted: boolean | undefined;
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
    const admits = () => admitted ??= (allows(caller.holds, 'secret.use', here) || (ask.purpose === 'expose' && reads()));
    return { id, owner, admits, reads };
  };

  const project = seen.project.find((row) => row.slug === ask.project && live(row));
  const base = project && seen.environment.find((row) => row.projectId === project.id && row.slug === ask.environment && live(row));
  if (project === undefined || base === undefined) return NO_ACCESS;
  const first = (ask.mine ? seen.environment.find((row) => row.parentId === base.id && row.owner === caller.principal && live(row)) : undefined) ?? base;
  const layers = [layerOf(first)];
  if (!layers[0]!.admits()) return NO_ACCESS;
  if (ask.upstream !== null && base.frozenCredentials.includes(ask.upstream.credential)) return { refused: 'frozen' };

  for (let last = first; last.parentId !== null; layers.push(layerOf(last))) {
    const parent = environment.get(last.parentId);
    if (parent === undefined || !live(parent) || parent.projectId !== project.id || layers.length > MAX_PARENTS + (first === base ? 0 : 1)) return { refused: 'broken_chain' };
    last = parent;
  }

  const projectsById = new Map(seen.project.map((row) => [row.id, row]));
  const secret = new Map(seen.secret.map((row) => [row.id, row]));
  const keyed = new Map(seen.secret.filter((row) => row.archivedAt === null).map((row) => [`${row.environmentId} ${row.key}`, row]));
  const versions = new Map(seen.version.map((row) => [`${row.secretId} ${row.version}`, row]));
  const dismissed = new Set(seen.dismissed.filter((row) => row.restoredAt === null).map((row) => `${row.environmentId} ${row.key}`));
  const given = (key: string, asked: Row<typeof secrets>, layer: ReturnType<typeof layerOf>): Decided['items'] => {
    if (!layer.admits()) return [{ key, refused: 'parent_unreadable' }];
    let held = asked;
    if (asked.sourceId !== null) {
      const source = secret.get(asked.sourceId);
      const where = source && environment.get(source.environmentId);
      const whose = source && projectsById.get(source.projectId);
      if (source === undefined || source.archivedAt !== null || source.sourceId !== null || layer.owner !== null) return [{ key, refused: 'unreadable' }];
      if (where === undefined || !live(where) || where.owner !== null || whose === undefined || !live(whose)) return [{ key, refused: 'unreadable' }];
      held = source;
    }
    if (held.currentVersion === null) return [{ key, refused: held === asked ? 'no_value' : 'unreadable' }];
    const owner = asked === held ? layer.owner : null;
    if (ask.version !== undefined) {
      const current = held.currentVersion;
      const floor = held.minVersion ?? 1;
      const selected = new Set<number>();
      if (typeof ask.version === 'number') {
        if (ask.version < floor || ask.version > current) return [{ key, refused: 'unknown_version' }];
        selected.add(ask.version);
      } else {
        const selector = ask.version;
        const count = selector === 'live' ? MAX_LIVE_VERSIONS : selector.current ? 1 : 0;
        for (let i = 0; i < count && current - i >= floor; i++) selected.add(current - i);
        const pins = selector === 'live' ? ask.includeVersions ?? [] : selector.versions;
        for (const pin of pins) if (pin >= floor && pin <= current) selected.add(pin);
      }
      return [...selected].sort((a, b) => b - a).map((number) => {
        const version = versions.get(`${held.id} ${number}`);
        if (!version || (number === current && natureOf(version) !== held.nature)) return { key, refused: 'unreadable' };
        return { key, held, asked, version, owner };
      });
    }
    const version = versions.get(`${held.id} ${held.currentVersion}`);
    if (version === undefined || natureOf(version) !== held.nature) return [{ key, refused: 'unreadable' }];
    const reads = () => layer.reads() && !useOnly(caller.holds, { projectId: held.projectId, environmentId: held.environmentId, secretId: held.id });
    if (handed && version.plaintext === null && !reads()) return [{ key, refused: 'use_only' }];
    if (handed && version.sensitive && caller.holds.service !== true) return [{ key, refused: 'sensitive' }];
    if (handed && version.sensitive && !readsSensitive(caller.holds, asked.projectId)) return [{ key, refused: 'not_owner_issued' }];
    return [{ key, held, asked, version, owner }];
  };
  const resolve = (key: string): Decided['items'] => {
    for (const layer of layers) {
      const asked = keyed.get(`${layer.id} ${key}`);
      if (asked !== undefined) return given(key, asked, layer);
      if (dismissed.has(`${layer.id} ${key}`)) break;
    }
    return [{ key, refused: 'unknown_key' }];
  };
  const every = () => [...new Set(seen.secret.filter((row) => row.archivedAt === null && layers.some((layer) => layer.id === row.environmentId)).map((row) => row.key))].sort();
  const items = ask.keys === null ? every().flatMap(resolve).filter((item) => !('refused' in item) || item.refused !== 'unknown_key') : ask.keys.flatMap(resolve);
  return { caller, project, environment: first, items };
}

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
      value ??= await open(version, contextOf(held, version, item.owner), vault.keks);
    } catch (error) {
      if (error instanceof KekUnavailableError) throw error;
      values.push({ key: item.key, refused: 'unreadable' });
      continue;
    }
    found.opened.set(version.id, value);
    values.push({ key: item.key, secret: held.id, version: version.version, ...(ask.version === undefined ? {} : { currentVersion: held.currentVersion! }), nature: natureOf(version), value: Buffer.from(value) });
    read.push(item);
  }

  const as = caller.credential === null ? `binding:${caller.workload.binding.id}` : caller.credential.id;
  const mark = ({ held, version }: Given) => JSON.stringify([as, ask.purpose, held.id, version.version, ask.upstream?.credential ?? null, ask.upstream?.host ?? null, ask.upstream?.egress === true]);
  const fresh = read.filter((item) => (memory.logged.get(mark(item))?.at ?? -Infinity) + LOGGED_MS <= at);
  const { workload } = caller;
  const used = caller.mcp?.connection ?? caller.credential;
  const ends = caller.credential === null ? at + BOUND_MS : endOf(caller.credential, found.seen.ancestor);
  const answered: Answer = { ...(found.route ? { route: found.route } : {}), ...(found.routes ? { routes: found.routes } : {}), principal: caller.principal, credential: as, expiresAt: new Date(ends).toISOString(), values, workload: workload && { binding: workload.binding.id, profile: workload.binding.profile, policy: workload.policy, constraints: workload.constraints } };
  if (down) {
    const missed = memory.unlogged.get(as);
    if (fresh.length > 0) keep(memory.unlogged, as, { at: missed?.at ?? at, uses: (missed?.uses ?? 0) + 1 }, -Infinity);
    return answered;
  }
  if (fresh.length > 0) {
    const ids = [...new Set(fresh.map((item) => item.held.id))];
    const loggedAt = vault.now();
    const written = found.databaseTime ? databaseNow(found.databaseTime) : loggedAt;
    const unlogged = ask.purpose === 'use' ? memory.unlogged.get(as) : undefined;
    const said = (objects: string[], items: readonly Given[], name: (item: Given) => string, more: JsonObject = {}) => pending(vault.keys[0]!, {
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
      { ...ask.upstream, ...(unlogged === undefined ? {} : { unlogged: { since: new Date(unlogged.at).toISOString(), uses: unlogged.uses } }) });
    const sources = new Map<string, Given[]>();
    for (const item of fresh) {
      if (item.asked === item.held || item.held.environmentId === environment.id) continue;
      const bucket = sources.get(item.held.environmentId);
      if (bucket === undefined) sources.set(item.held.environmentId, [item]);
      else bucket.push(item);
    }
    const entries = [entry, ...[...sources.values()].map((items) => said([`project:${items[0]!.held.projectId}`, `environment:${items[0]!.held.environmentId}`, ...who, ...items.map((item) => `secret:${item.held.id}`)], items, (item) => item.held.key))];
    const time = sql`${new Date(loggedAt).toISOString()}::timestamptz`;
    const since = sql`${new Date(loggedAt - vault.cap.windowMs).toISOString()}::timestamptz`;
    const moved = used === null ? undefined : touching(memory, used, ask.ip, at, sql`(SELECT ok FROM cap)`);
    const [{ ok }] = await bounded<{ ok: boolean }>(vault.db, sql`
      WITH ids AS (SELECT id FROM unnest(${sql.param(ids)}::uuid[]) AS id),
        cap AS (SELECT (SELECT count(*) FROM exposures WHERE principal = ${caller.principal} AND seen_at > ${since} AND secret_id NOT IN (SELECT id FROM ids)) + ${ids.length} <= ${vault.cap.count} AS ok),${moved === undefined ? sql`` : sql`
        used AS (${moved}),`}
        seen AS (INSERT INTO exposures (principal, secret_id, seen_at) SELECT ${caller.principal}, id, ${time} FROM ids, cap WHERE cap.ok ORDER BY id ON CONFLICT (principal, secret_id) DO UPDATE SET seen_at = greatest(exposures.seen_at, excluded.seen_at)),
        entry AS (INSERT INTO log_pending (kept, body, mac) SELECT ${entry.kept}, body, decode(mac, 'hex') FROM unnest(${sql.param(entries.map((each) => each.body))}::text[], ${sql.param(entries.map((each) => each.mac.toString('hex')))}::text[]) WITH ORDINALITY AS e(body, mac, n), cap WHERE cap.ok ORDER BY n)
      SELECT ok FROM cap`) as [{ ok: boolean }];
    if (!ok) {
      found.used = false;
      return { refused: 'bulk_limit' };
    }
    for (const each of entries) vault.wake(each.hash);
    if (unlogged !== undefined && memory.unlogged.get(as) === unlogged) memory.unlogged.delete(as);
    for (const item of fresh) memory.logged.set(mark(item), { at: loggedAt });
    keep(memory.logged, mark(fresh[0]!), { at: loggedAt }, at - LOGGED_MS);
    if (moved !== undefined) touched(memory, used!, at);
  } else if (used !== null) await touch(vault, used, ask.ip, at);
  if (ask.purpose === 'use') found.used = true;
  remember(memory, ask, shape, found, at);
  return answered;
}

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
    versionId: item.version.id, recipe: item.asked.recipe, own: item.owner !== null,
  }));
  const { caller } = decided;
  return { ...(found.routes ? { routes: found.routes } : {}), principal: caller.principal, credential: caller.credential === null ? `binding:${caller.workload.binding.id}` : caller.credential.id, personal: decided.environment.owner !== null, items };
}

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
    if (memory.outageSeconds > 0) remember(memory, ask, shape, rows, now);
    return await answer(vault, ask, rows, shape);
  } catch (error) {
    if (error instanceof KekUnavailableError || !isUnreachable(error)) throw error;
    const failed = vault.now();
    memory.downAt = failed;
    const left = spareOf(memory, ask, shape, failed);
    if (left === undefined) throw error;
    return answer(vault, ask, left, shape, true);
  }
}
