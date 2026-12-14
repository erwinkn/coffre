import { parseJson } from '@coffre/core/schemas';
import { Edge, edgeOf, HASH_SIZE, leafHash, tileKey, WIDTH } from '@coffre/core/log';
import type { Database } from '@coffre/db';
import * as schema from '@coffre/db/schema';
import { is, sql, type SQL } from 'drizzle-orm';
import { PgTable } from 'drizzle-orm/pg-core';

import { bounded } from './change.ts';
import { entryOf, leafSql } from './entry.ts';
import { resolveEnv, type RuntimeEnv } from './env.ts';
import { checked, macOf, shapeOf, type Key, type Sealed } from './rows.ts';
import {
  ADOPTION,
  HEAD_ROW,
  headText,
  hydrateSignerCoreState,
  isSignerAdopted,
  isSignerBlank,
  MOST,
  stepSignerCore,
  treeOf,
  TREES,
  type End,
  type Finding,
  type Move,
  type MoveHead,
  type SignerCoreEvent,
  type SignerCoreState,
  type Tree,
} from './signer-core.ts';
import { expire, pruned, recheck } from './upkeep.ts';

export { ADOPTION, HEAD_ROW, headText, type Finding, type Tree };

export type Store = {
  read(): Promise<Map<string, unknown>>;
  write(changes: ReadonlyMap<string, unknown>): Promise<void>;
};

export type Signing = { db: Database; keys: readonly Key[]; now(): number; env?: RuntimeEnv; store: Store; keepUsesDays: number | null };

const STATEMENT_MS = 30_000;

export const MIRRORED = (Object.values(schema) as unknown[]).filter((table): table is Sealed => is(table, PgTable) && 'mac' in table && table !== schema.logPending && table !== schema.logHead && table !== schema.auditArchive);

const leafOf = (body: string) => sql.raw(leafSql(body));

const WAITING = (most: number | null) =>
  sql`SELECT 'pending' AS part, id::text AS name, NULL::jsonb AS key, kept, body, mac FROM (SELECT * FROM log_pending ORDER BY id LIMIT ${most === null ? sql`ALL` : most + 1}) waiting`;
const ROWS = sql.join(
  MIRRORED.map((table) => {
    const { name, key } = shapeOf(table);
    return sql`SELECT 'row', ${sql.raw(`'${name}'`)}, jsonb_build_array(${sql.join(key.map((column) => sql.identifier(column.name)), sql`, `)}), NULL, NULL, mac FROM ${sql.identifier(name)}`;
  }),
  sql` UNION ALL `,
);
const ENDS = sql`SELECT 'end', encode(${leafOf('last.body')}, 'hex'), to_jsonb(coalesce(last.leaf + 1, 0)), tree.kept, NULL, NULL
  FROM (VALUES (true), (false)) tree(kept) LEFT JOIN LATERAL (SELECT leaf, body FROM log WHERE log.kept = tree.kept ORDER BY leaf DESC LIMIT 1) last ON true`;
export const HEAD_SIGNED_SQL = `jsonb_build_array(size, kept_size, encode(kept_root, 'hex'), aging_size, encode(aging_root, 'hex'), aging_from,
  CASE WHEN isfinite(signed_at) THEN round(extract(epoch FROM signed_at) * 1000)::bigint END)`;
export const HEAD_SIGNED = sql.raw(HEAD_SIGNED_SQL);
const HEAD = sql`SELECT 'head', NULL, ${HEAD_SIGNED}, NULL, NULL, mac FROM log_head`;

type Waiting = { id: string; kept: boolean; body: string; mac: Uint8Array };

export type Snapshot = {
  at: number;
  databaseAt: number;
  expected: ReadonlySet<string>;
  pending: Waiting[];
  drained: boolean;
  rows: Map<string, string> | null;
  ends: Record<Tree, End> | null;
  head: string | null;
};

const asSigned = (taken: Move['taken']) => sql`
  SELECT l.seq::int FROM log l JOIN jsonb_to_recordset(${JSON.stringify(taken)}::jsonb) AS t(kept boolean, seq bigint, leaf bigint, hash text)
  ON l.seq = t.seq AND l.kept = t.kept AND l.leaf = t.leaf AND ${leafOf('l.body')} = decode(t.hash, 'hex')`;

function asArray(value: unknown): readonly unknown[] | null {
  if (!Array.isArray(value)) return null;
  const out: unknown[] = [];
  for (let i = 0; i < value.length; i += 1) out.push(value[i]);
  return out;
}

function parseHeadTuple(headJson: string): [number, number, string, number, string, number, number | null, string] | null {
  const parsed = asArray(parseJson(headJson));
  if (parsed === null || parsed.length !== 8) return null;
  const [size, keptSize, keptRoot, agingSize, agingRoot, agingFrom, signedAt, mac] = parsed;
  if (
    typeof size !== 'number' || typeof keptSize !== 'number' || typeof keptRoot !== 'string' ||
    typeof agingSize !== 'number' || typeof agingRoot !== 'string' || typeof agingFrom !== 'number' ||
    (signedAt !== null && typeof signedAt !== 'number') || typeof mac !== 'string'
  ) return null;
  return [size, keptSize, keptRoot, agingSize, agingRoot, agingFrom, signedAt, mac];
}

export class Signer {
  readonly #on: Signing;
  #state: SignerCoreState;
  #owed = false;
  #behind = false;
  #running = false;

  private constructor(on: Signing, state: SignerCoreState) {
    this.#on = on;
    this.#state = state;
  }

  get checked(): number {
    return this.#state.checked;
  }

  static async open(on: Signing): Promise<Signer> {
    const kept = await on.store.read();
    const { state, initDiff } = hydrateSignerCoreState(kept, on.now());
    if (initDiff.size > 0) await on.store.write(initDiff);
    return new Signer(on, state);
  }

  async #apply(event: SignerCoreEvent): Promise<void> {
    try {
      const { state, kvDiff } = stepSignerCore(this.#state, event);
      this.#state = state;
      if (kvDiff.size > 0) await this.#on.store.write(kvDiff);
    } catch (error) {
      if (!this.#state.dead) this.#state = stepSignerCore(this.#state, { type: 'fail' }).state;
      throw error;
    }
  }

  #signHead = (head: Omit<MoveHead, 'mac'>): string => {
    const key = this.#on.keys[0];
    if (key === undefined) throw new Error('a signer has at least one signing key');
    return macOf(key, key.entries, headText(head)).toString('hex');
  };

  get blank(): boolean {
    this.#alive();
    return isSignerBlank(this.#state);
  }

  get adopted(): boolean {
    this.#alive();
    return isSignerAdopted(this.#state);
  }

  get standing(): Finding[] {
    return [...this.#state.stands];
  }

  get dead(): boolean {
    return this.#state.dead;
  }

  #alive(): void {
    if (this.#state.dead) throw new Error('this signer failed a step: open another');
  }

  #ask<Row>(statement: SQL): Promise<Row[]> {
    return bounded<Row>(this.#on.db, statement, { runMs: STATEMENT_MS });
  }

  wake(hash: Uint8Array): Promise<void> {
    return this.#apply({ type: 'wake', hex: Buffer.from(hash).toString('hex') });
  }

  async take(send: (found: Finding[]) => boolean | Promise<boolean> = () => true): Promise<Finding[]> {
    this.#alive();
    const found = [...this.#state.found];
    const reached = await send(found);
    await this.#apply({ type: 'take_findings', sent: found, reached });
    return found;
  }

  async read(full: boolean, most: number | null = MOST): Promise<Snapshot> {
    this.#alive();
    if (this.#state.moving !== null) throw new Error('the last run is not moved yet');
    const expected = new Set(this.#state.expected);
    const at = this.#on.now();
    const found = await this.#ask<{ database_at: number; part: null | 'pending' | 'row' | 'end' | 'head'; name: string | null; key: unknown; kept: boolean; body: string; mac: Uint8Array }>(
      sql`SELECT parts.*, clock_timestamp() AS read_at, (extract(epoch FROM statement_timestamp()) * 1000)::float8 AS database_at FROM (${full ? sql`${WAITING(most)} UNION ALL ${ROWS} UNION ALL ${ENDS} UNION ALL ${HEAD}` : WAITING(most)}) parts RIGHT JOIN (VALUES (1)) sample(n) ON true`,
    );
    const waiting: Waiting[] = [];
    const rows = full ? new Map<string, string>() : null;
    const ends: Record<Tree, End> | null = full ? { kept: { size: 0, last: null }, aging: { size: 0, last: null } } : null;
    let head: string | null = null;
    for (const row of found) {
      if (row.part === 'pending' && row.name !== null) {
        waiting.push({ id: row.name, kept: row.kept, body: row.body, mac: row.mac });
      } else if (row.part === 'row' && rows !== null) {
        const keyParts = asArray(row.key);
        if (keyParts !== null) rows.set(JSON.stringify([row.name, ...keyParts]), Buffer.from(row.mac).toString('hex'));
      } else if (row.part === 'end' && ends !== null && typeof row.key === 'number') {
        ends[treeOf(row.kept)] = { size: row.key, last: row.name };
      } else if (row.part === 'head' && head === null) {
        const headParts = asArray(row.key);
        if (headParts !== null) head = JSON.stringify([...headParts, Buffer.from(row.mac).toString('hex')]);
      }
    }
    waiting.sort((a, b) => (BigInt(a.id) < BigInt(b.id) ? -1 : 1));
    const databaseAt = Number(found[0]?.database_at);
    return {
      at,
      databaseAt,
      expected,
      pending: most === null ? waiting : waiting.slice(0, most),
      drained: most === null || waiting.length <= most,
      rows,
      ends,
      head,
    };
  }

  sign(snapshot: Snapshot): Promise<void> {
    const env = resolveEnv(this.#on);
    const drainAt = env.databaseClock === undefined ? snapshot.databaseAt : env.databaseClock();
    const pending = snapshot.pending.map((row) => {
      const hash = leafHash(Buffer.from(row.body));
      return { id: row.id, kept: row.kept, hash, hex: hash.toString('hex'), entry: entryOf(this.#on.keys, row) };
    });
    return this.#apply({
      type: 'sign',
      snapshot: {
        at: snapshot.at,
        drainAt,
        expected: snapshot.expected,
        pending,
        drained: snapshot.drained,
        rows: snapshot.rows,
        ends: snapshot.ends,
        head: snapshot.head,
      },
      signedAt: this.#on.now(),
      signHead: this.#signHead,
    });
  }

  async resume(): Promise<boolean> {
    if (!this.blank) throw new Error('only a signer whose storage is empty goes on from the database');
    const snapshot = await this.read(true, null);
    if (snapshot.head === null) return false;
    const tuple = parseHeadTuple(snapshot.head);
    const refused = (why: string) => new Error(`the database's log is begun, and its signer has signed none of it: ${why}`);
    if (tuple === null) throw refused('its head is malformed');
    const [size, keptSize, keptRoot, agingSize, agingRoot, agingFrom, signedAt, mac] = tuple;
    if (keptSize === 0) return false;
    if (checked(this.#on.keys, (key) => key.entries, `head\n${JSON.stringify([size, keptSize, keptRoot, agingSize, agingRoot, agingFrom, signedAt])}`, Buffer.from(mac, 'hex')) === undefined) throw refused("its head is not the vault's");
    const from = { kept: Math.max(0, Math.floor((keptSize - 1) / WIDTH) * WIDTH), aging: Math.max(agingFrom, Math.floor((agingSize - 1) / WIDTH) * WIDTH) };
    const edges = TREES.flatMap((tree) => edgeOf(from[tree]).filter(({ width }) => width > 0).map(({ level, index }) => sql`(${tree === 'kept'}, ${level}, ${index})`));
    const found = await this.#ask<{ kept: boolean; level: number | null; place: number; hash: Buffer }>(sql`
      SELECT kept, NULL::int AS level, leaf::float8 AS place, ${leafOf('body')} AS hash FROM log
        WHERE (kept AND leaf >= ${from.kept} AND leaf < ${keptSize}) OR (NOT kept AND leaf >= ${from.aging} AND leaf < ${agingSize})
      ${edges.length === 0 ? sql`` : sql`UNION ALL SELECT kept, level, number::float8, hashes FROM log_tiles WHERE (kept, level, number) IN (${sql.join(edges, sql`, `)})`}
      ORDER BY 1, 2 NULLS FIRST, 3`);
    const trees: Record<Tree, Edge> = { kept: Edge.empty(), aging: Edge.empty() };
    const last: Record<Tree, string | null> = { kept: null, aging: null };
    for (const tree of TREES) {
      const mine = found.filter((row) => treeOf(row.kept) === tree);
      const tileEntries = mine.flatMap((row) => (row.level === null ? [] : [[tileKey(row.level, row.place), Buffer.from(row.hash)] as const]));
      try {
        trees[tree] = Edge.load(from[tree], new Map(tileEntries));
      } catch {
        throw refused(`the tiles of its ${tree} tree are not there`);
      }
      const leaves = mine.filter((row) => row.level === null).map((row) => Buffer.from(row.hash));
      trees[tree].append(leaves);
      last[tree] = leaves.at(-1)?.toString('hex') ?? null;
    }
    if (trees.kept.size !== keptSize || trees.aging.size !== agingSize || trees.kept.root().toString('hex') !== keptRoot || trees.aging.root().toString('hex') !== agingRoot) throw refused('its log does not reach its head');
    const mirror = new Map(snapshot.rows);
    for (const entry of snapshot.pending.map((row) => entryOf(this.#on.keys, row)).reverse()) {
      for (const { row, was, now } of [...(entry?.rows ?? [])].reverse()) {
        if (now === was) continue;
        if (was === null) mirror.delete(row);
        else mirror.set(row, was);
      }
    }
    await this.#apply({ type: 'resume', mirror, trees, last, agingFrom, head: snapshot.head });
    return true;
  }

  async move(): Promise<void> {
    this.#alive();
    const moving = this.#state.moving;
    if (moving === null) return;
    const { head } = moving;
    const bytes = (hex: string) => sql`decode(${hex}, 'hex')`;
    const time = sql`${new Date(head.signedAt).toISOString()}::timestamptz`;
    const put = await this.#ask<{ seq: number }>(sql`
      WITH taken AS (SELECT * FROM jsonb_to_recordset(${JSON.stringify(moving.taken)}::jsonb) AS t(id bigint, kept boolean, seq bigint, leaf bigint, hash text)),
        moved AS (DELETE FROM log_pending p USING taken t WHERE p.id = t.id AND p.kept = t.kept AND ${leafOf('p.body')} = decode(t.hash, 'hex') RETURNING t.seq, t.kept, t.leaf, p.body),
        logged AS (INSERT INTO log (seq, kept, leaf, body) SELECT seq, kept, leaf, body FROM moved ON CONFLICT DO NOTHING RETURNING seq),
        indexed AS (
          INSERT INTO log_index (object, seq) SELECT DISTINCT mentioned.object, moved.seq FROM moved JOIN logged USING (seq), jsonb_array_elements_text(moved.body::jsonb -> 'objects') AS mentioned(object)
          ON CONFLICT DO NOTHING),
        refused AS (DELETE FROM log_pending p USING jsonb_array_elements_text(${JSON.stringify(moving.refused)}::jsonb) AS r(id) WHERE p.id = r.id::bigint),
        untiled AS (
          DELETE FROM log_tiles t WHERE t.kept = false AND t.level = 0 AND t.number >= ${moving.pruning / WIDTH} AND t.number < ${head.agingFrom / WIDTH}
          RETURNING t.number, t.hashes, sha256(t.hashes) AS digest),
        proven AS MATERIALIZED (
          SELECT u.number, u.hashes FROM untiled u, jsonb_array_elements_text(${JSON.stringify(moving.pruned)}::jsonb) WITH ORDINALITY AS d(digest, n)
          WHERE u.number = ${moving.pruning / WIDTH} + d.n - 1 AND u.digest = decode(d.digest, 'hex')),
        pruned AS (
          DELETE FROM log l USING proven t WHERE l.kept = false AND l.leaf >= ${moving.pruning} AND l.leaf < ${head.agingFrom} AND t.number = l.leaf / ${WIDTH}
            AND ${leafOf('l.body')} = substring(t.hashes FROM ((l.leaf - t.number * ${WIDTH}) * ${HASH_SIZE} + 1)::int FOR ${HASH_SIZE})
          RETURNING l.seq, l.body),
        mentions AS (SELECT array_agg(o.object) AS objects, array_agg(p.seq) AS seqs FROM pruned p, jsonb_array_elements_text(p.body::jsonb -> 'objects') AS o(object)),
        unindexed AS (DELETE FROM log_index i USING mentions m, unnest(m.objects, m.seqs) AS k(object, seq) WHERE i.object = k.object AND i.seq = k.seq),
        tiled AS (
          INSERT INTO log_tiles (kept, level, number, hashes) SELECT kept, level, number, decode(hashes, 'hex') FROM jsonb_to_recordset(${JSON.stringify(moving.tiles)}::jsonb) AS t(kept boolean, level smallint, number bigint, hashes text)
          ON CONFLICT (kept, level, number) DO UPDATE SET hashes = excluded.hashes),
        headed AS (
          INSERT INTO log_head (only_row, size, kept_size, kept_root, aging_size, aging_root, aging_from, signed_at, mac)
          VALUES (true, ${head.size}, ${head.keptSize}, ${bytes(head.keptRoot)}, ${head.agingSize}, ${bytes(head.agingRoot)}, ${head.agingFrom}, ${time}, ${bytes(head.mac)})
          ON CONFLICT (only_row) DO UPDATE SET size = excluded.size, kept_size = excluded.kept_size, kept_root = excluded.kept_root, aging_size = excluded.aging_size, aging_root = excluded.aging_root, aging_from = excluded.aging_from, signed_at = excluded.signed_at, mac = excluded.mac)
      SELECT seq::int FROM logged`);
    const there = new Set(put.map((row) => row.seq));
    const absent = moving.taken.filter((entry) => !there.has(entry.seq));
    if (absent.length > 0) for (const { seq } of await this.#ask<{ seq: number }>(asSigned(absent))) there.add(seq);
    await this.#apply({ type: 'moved', presentSeqs: there });
  }

  async #upkeep(at: number, drainAt: number): Promise<boolean> {
    const ask = <Row>(statement: SQL) => this.#ask<Row>(statement);
    const from = this.#state.agingFrom;
    const { to, tiles } = await pruned(ask, this.#on, this.#state.trees, from, drainAt);
    if (to > from) {
      await this.#apply({ type: 'prune', to, tiles, signedAt: this.#on.now(), signHead: this.#signHead });
      await this.move();
    }
    const waits = await expire(this.#on, ask, (hash) => this.wake(hash));
    const { found, walk } = await recheck(ask, this.#on.now(), this.#state.trees, to, this.#state.walk);
    await this.#apply({ type: 'upkeep_done', lost: found.map((item) => item.of), walk, checked: at });
    return waits;
  }

  async run(full: boolean): Promise<boolean> {
    if (this.#running) throw new Error('the signer runs one at a time');
    this.#running = true;
    try {
      this.#owed ||= full;
      await this.move();
      const checking = this.#owed && !this.#behind;
      let [snapshot, failed] = await this.read(checking).then(
        (read) => [read, null] as const,
        async (error: unknown) => {
          if (!checking) throw error;
          return [await this.read(false), error] as const;
        },
      );
      if (snapshot.rows === null && this.#state.trees.kept.size === 0 && snapshot.pending.some((row) => entryOf(this.#on.keys, row)?.action === ADOPTION)) {
        snapshot = await this.read(true);
        failed = null;
      }
      await this.sign(snapshot);
      await this.move();
      this.#behind = !snapshot.drained;
      if (failed !== null || (snapshot.drained && snapshot.rows !== null)) this.#owed = false;
      if (failed !== null) throw failed instanceof Error ? failed : new Error('signer read failed', { cause: failed });
      const env = resolveEnv(this.#on);
      const drainAt = env.databaseClock === undefined ? snapshot.databaseAt : env.databaseClock();
      const waits = snapshot.drained && snapshot.rows !== null && (await this.#upkeep(snapshot.at, drainAt));
      return this.#behind || this.#owed || waits;
    } finally {
      this.#running = false;
    }
  }
}
