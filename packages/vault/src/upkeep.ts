import { parseJson } from '@coffre/core/schemas';
import { createHash } from 'node:crypto';

import { KekRegistry } from '@coffre/core/kek';
import { HASH_SIZE, inclusionProof, nodesFrom, leafHash, tileKey, tilesFor, verifyInclusion, WIDTH, type Edge } from '@coffre/core/log';
import { credentials, deviceLogins, enrollmentCodes, oauthClients } from '@coffre/db/schema';
import { sql, type SQL } from 'drizzle-orm';

import { change, drop, part, type Running } from './change.ts';
import { ID } from './credential-time.ts';
import type { Entry } from './entry.ts';
import type { Finding, Signing, Tree } from './signer.ts';

const PRUNE_MOST = 40;
const RECHECK = 3;
const DAY_MS = 24 * 60 * 60_000;
const DELETE_MOST = 100;
const UNUSED_CLIENT_MS = 7 * DAY_MS;
const SPENT_MS = 2 * 60 * 60_000;

type Ask = <Row>(statement: SQL) => Promise<Row[]>;

type Block = { tree: Tree; block: number };
export type Walk = Block & { since: number; ends: Record<Tree, number> };

type Held = { bodies: string[]; lost: string[]; tile?: Buffer };

async function read(ask: Ask, trees: Record<Tree, Edge>, blocks: readonly Block[]): Promise<Held[]> {
  const ranges = blocks.map(({ tree, block }) => ({ kept: tree === 'kept', first: block * WIDTH, last: Math.min((block + 1) * WIDTH, trees[tree].size) - 1 }));
  const tiles = blocks.flatMap(({ tree, block }) => [{ level: 0, index: block }, ...tilesFor((nodes) => inclusionProof(nodes, block * WIDTH, trees[tree].size))].map(({ level, index }) => sql`(${tree === 'kept'}, ${level}, ${index})`));
  const rows = await ask<{ kept: boolean; level: number; place: number; body: string | null; hashes: Buffer | null }>(sql`
    SELECT l.kept, 0 AS level, l.leaf::float8 AS place, l.body, NULL::bytea AS hashes FROM log l
      WHERE ${sql.join(ranges.map(({ kept, first, last }) => sql`(l.kept = ${kept} AND l.leaf BETWEEN ${first} AND ${last})`), sql` OR `)}
    UNION ALL
    SELECT t.kept, t.level, t.number::float8, NULL, t.hashes FROM log_tiles t WHERE (t.kept, t.level, t.number) IN (${sql.join(tiles, sql`, `)})`);
  const stored = { kept: new Map<string, Buffer>(), aging: new Map<string, Buffer>() };
  const entries = { kept: new Map<number, string>(), aging: new Map<number, string>() };
  for (const row of rows) {
    const tree = row.kept ? 'kept' : 'aging';
    if (row.hashes === null) entries[tree].set(row.place, row.body!);
    else stored[tree].set(tileKey(row.level, row.place), Buffer.from(row.hashes));
  }
  return blocks.map(({ tree, block }, i): Held => {
    const { first, last } = ranges[i]!;
    const { size } = trees[tree];
    const tile = stored[tree].get(tileKey(0, block));
    let proven: boolean;
    try {
      proven = tile !== undefined && tile.length >= (last - first + 1) * HASH_SIZE && verifyInclusion(tile.subarray(0, HASH_SIZE), first, size, inclusionProof(nodesFrom(stored[tree]), first, size), trees[tree].root());
    } catch {
      proven = false;
    }
    const bodies = Array.from({ length: last - first + 1 }, (_, n) => entries[tree].get(first + n));
    if (!proven || bodies.every((body) => body === undefined)) return { bodies: [], lost: [`${tree} ${first}-${last}`] };
    const lost = bodies.flatMap((body, n) => {
      const hash = tile!.subarray(n * HASH_SIZE, (n + 1) * HASH_SIZE);
      return body !== undefined && leafHash(Buffer.from(body)).equals(hash) ? [] : [hash.toString('hex')];
    });
    return { bodies: bodies.filter((body) => body !== undefined), lost, ...(tile === undefined ? {} : { tile }) };
  });
}

export async function pruned(ask: Ask, { keepUsesDays, now }: Signing, trees: Record<Tree, Edge>, from: number, databaseAt: number): Promise<{ to: number; tiles: string[] }> {
  const tiles: string[] = [];
  if (keepUsesDays === null) return { to: from, tiles };
  const before = now() - keepUsesDays * DAY_MS;
  const databaseBefore = databaseAt - keepUsesDays * DAY_MS;
  const end = Math.floor((trees.aging.size - 1) / WIDTH);
  let block = from / WIDTH;
  for (const count of [1, PRUNE_MOST - 1]) {
    const next = Array.from({ length: Math.max(0, Math.min(block + count, end) - block) }, (_, n) => ({ tree: 'aging' as const, block: block + n }));
    if (next.length === 0) break;
    for (const held of await read(ask, trees, next)) {
      if (held.lost.length > 0 || held.bodies.some((body) => {
        const entry = parseJson(body) as Entry;
        return entry.at >= (entry.databaseClock ? databaseBefore : before);
      })) return { to: block * WIDTH, tiles };
      tiles.push(createHash('sha256').update(held.tile!).digest('hex'));
      block += 1;
    }
  }
  return { to: block * WIDTH, tiles };
}

export async function recheck(ask: Ask, now: number, trees: Record<Tree, Edge>, agingFrom: number, walk: Walk): Promise<{ found: Finding[]; walk: Walk }> {
  const blocks: Block[] = [];
  let { tree, block, since, ends } = walk;
  while (blocks.length < RECHECK) {
    if (tree === 'kept' && block === 0) {
      if (now < since + DAY_MS) break;
      [since, ends] = [now, { kept: trees.kept.size, aging: trees.aging.size }];
    }
    block = Math.max(block, tree === 'aging' ? agingFrom / WIDTH : 0);
    if (block * WIDTH < ends[tree]) blocks.push({ tree, block: block++ });
    else [tree, block] = [tree === 'kept' ? 'aging' : 'kept', 0];
  }
  const held = blocks.length === 0 ? [] : await read(ask, trees, blocks);
  return { found: held.flatMap(({ lost }) => lost.map((of) => ({ found: 'lost' as const, of }))), walk: { tree, block, since, ends } };
}

const refuse = () => Promise.reject(new Error('the upkeep seals no value'));
const SEALS_NOTHING = new KekRegistry({ provider: 'none', keyId: 'upkeep', keyVersion: '0', wrap: refuse, unwrap: refuse });

export async function expire(vault: Pick<Running, 'db' | 'keys' | 'now'>, ask: Ask, told: (hash: Buffer) => Promise<void>): Promise<boolean> {
  const at = vault.now();
  const before = sql`${new Date(at - DAY_MS).toISOString()}::timestamptz`;
  const databaseBefore = sql`statement_timestamp() - interval '24 hours'`;
  const enrolled = sql`e.enrollment_id IS NOT NULL OR (e.kind = 'workload' AND e.ancestors IS NOT NULL AND EXISTS (
    SELECT 1 FROM jsonb_array_elements_text(CASE WHEN e.ancestors ~ '^[[]("${ID}"(,"${ID}")*)?[]]$' THEN e.ancestors::jsonb END) above(id)
    JOIN credentials parent ON parent.id = above.id::uuid WHERE parent.enrollment_id IS NOT NULL))`;
  const oldest = <T extends typeof credentials | typeof deviceLogins | typeof enrollmentCodes>(table: T, cutoff: SQL, more = sql``) =>
    part(table, sql`${table.id} IN (SELECT e.id FROM ${table} e WHERE e.expires_at < ${cutoff}${more} ORDER BY e.expires_at, e.id LIMIT ${DELETE_MOST})`);
  const read = {
    credentials: oldest(credentials, sql`greatest(${before}, ${databaseBefore})`,
      sql` AND e.expires_at < CASE WHEN ${enrolled} THEN ${databaseBefore} ELSE ${before} END`),
    logins: oldest(deviceLogins, before),
    codes: oldest(enrollmentCodes, databaseBefore, sql` AND NOT EXISTS (SELECT 1 FROM credentials c WHERE c.enrollment_id = e.id)`),
    clients: part(oauthClients, sql`${oauthClients.id} IN (SELECT o.id FROM oauth_clients o WHERE o.created_at < ${new Date(at - UNUSED_CLIENT_MS).toISOString()}::timestamptz
      AND NOT EXISTS (SELECT 1 FROM credentials c WHERE c.client IS NOT NULL AND (c.client::jsonb ->> 'id') = o.id::text) ORDER BY o.created_at, o.id LIMIT ${DELETE_MOST})`),
  };
  let telling: Promise<void> | undefined;
  const committed = change({ ...vault, keks: SEALS_NOTHING, refused: new Map(), wake: (hash) => void (telling = told(hash)) }, {
    read,
    decide: ({ credentials: sessions, logins, codes, clients }) => {
      const writes = [...sessions.map((row) => drop(credentials, row)), ...logins.map((row) => drop(deviceLogins, row)), ...codes.map((row) => drop(enrollmentCodes, row)), ...clients.map((row) => drop(oauthClients, row))];
      if (writes.length === 0) return { refused: 'none' };
      const objects = [...sessions.map(({ id }) => `credential:${id}`), ...logins.map(({ id }) => `device_login:${id}`), ...codes.map(({ id }) => `enrollment_code:${id}`), ...clients.map(({ id }) => `oauth_client:${id}`)];
      return { writes, entry: { kept: false, action: 'upkeep.expire', actor: null, credential: null, request: null, ip: null, objects, detail: {} }, answer: null };
    },
  });
  try {
    await committed;
  } finally {
    await telling;
  }
  await ask(sql`WITH spent AS (DELETE FROM spent_id_tokens WHERE hash IN (SELECT hash FROM spent_id_tokens WHERE spent_at < ${new Date(at - SPENT_MS).toISOString()}::timestamptz LIMIT ${DELETE_MOST})),
    approvals AS (DELETE FROM mcp_approvals WHERE id IN (SELECT id FROM mcp_approvals WHERE expires_at < ${before} LIMIT ${DELETE_MOST}))
    SELECT 1`);
  return telling !== undefined;
}
