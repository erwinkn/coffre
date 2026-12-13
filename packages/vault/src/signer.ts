import { parseJson } from '@coffre/core/schemas';
import { Edge, edgeOf, HASH_SIZE, leafHash, tileKey, tileMap, WIDTH } from '@coffre/core/log';
import type { LogAction } from '@coffre/core/vault';
import type { Database } from '@coffre/db';
import * as schema from '@coffre/db/schema';
import { is, sql, type SQL } from 'drizzle-orm';
import { PgTable } from 'drizzle-orm/pg-core';

import { bounded } from './change.ts';
import { entryOf, leafSql } from './entry.ts';
import { checked, macOf, shapeOf, type Key, type Sealed } from './rows.ts';
import { expire, pruned, recheck, type Walk } from './upkeep.ts';

export type Store = {
  read(): Promise<Map<string, unknown>>;
  write(changes: ReadonlyMap<string, unknown>): Promise<void>;
};

export type Signing = { db: Database; keys: readonly Key[]; now(): number; store: Store; keepUsesDays: number | null };

export type Finding = { found: 'forged' | 'replayed' | 'stale' | 'missing' | 'rewritten' | 'row' | 'cut' | 'lost'; of: string };

const FRESH_MS = 60_000;
const MOST = 256;
const MOST_ROWS = 1000;
const STATEMENT_MS = 30_000;

const TREES = ['kept', 'aging'] as const;
export type Tree = (typeof TREES)[number];
const treeOf = (kept: boolean): Tree => (kept ? 'kept' : 'aging');

export const ADOPTION = 'vault.adopt' satisfies LogAction;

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
export const HEAD_ROW = JSON.stringify(['log_head']);

type Waiting = { id: string; kept: boolean; body: string; mac: Uint8Array };
type End = { size: number; last: string | null };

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

type Move = {
  taken: { id: string; kept: boolean; seq: number; leaf: number; hash: string }[];
  refused: string[];
  tiles: { kept: boolean; level: number; number: number; hashes: string }[];
  pruning: number;
  pruned: string[];
  head: { size: number; keptSize: number; keptRoot: string; agingSize: number; agingRoot: string; agingFrom: number; signedAt: number; mac: string };
};

export const headText = (head: Omit<Move['head'], 'mac'>) => `head\n${JSON.stringify([head.size, head.keptSize, head.keptRoot, head.agingSize, head.agingRoot, head.agingFrom, head.signedAt])}`;

const headRow = (head: Move['head']) => JSON.stringify([head.size, head.keptSize, head.keptRoot, head.agingSize, head.agingRoot, head.agingFrom, head.signedAt, head.mac]);

const asSigned = (taken: Move['taken']) => sql`
  SELECT l.seq::int FROM log l JOIN jsonb_to_recordset(${JSON.stringify(taken)}::jsonb) AS t(kept boolean, seq bigint, leaf bigint, hash text)
  ON l.seq = t.seq AND l.kept = t.kept AND l.leaf = t.leaf AND ${leafOf('l.body')} = decode(t.hash, 'hex')`;

type SignedDate = number | { databaseAt: number };
type Kept = { drained: number; databaseDrained?: number; trees: Record<Tree, End & { tiles: { level: number; index: number; hashes: string }[] }> };

export class Signer {
  readonly #on: Signing;
  readonly #mirror = new Map<string, string>();
  readonly #expected = new Set<string>();
  #told = false;
  readonly #signed = new Map<string, SignedDate>();
  #drained = 0;
  #databaseDrained = 0;
  #trees: Record<Tree, Edge> = { kept: Edge.empty(), aging: Edge.empty() };
  #last: Record<Tree, string | null> = { kept: null, aging: null };
  #moving: Move | null = null;
  #head: string | null = null;
  #agingFrom = 0;
  #walk: Walk = { tree: 'kept', block: 0, since: 0, ends: { kept: 0, aging: 0 } };
  #found: Finding[] = [];
  #stands: Finding[] = [];
  #checked: number;
  #owed = false;
  #behind = false;
  #running = false;
  #dead = false;

  private constructor(on: Signing) {
    this.#on = on;
    this.#checked = on.now();
  }

  get checked(): number {
    return this.#checked;
  }

  static async open(on: Signing): Promise<Signer> {
    const signer = new Signer(on);
    const kept = await on.store.read();
    if (!kept.has('checked')) await on.store.write(new Map([['checked', signer.#checked]]));
    for (const [key, value] of kept) {
      const space = key.indexOf(' ');
      const [kind, name] = space < 0 ? [key, ''] : [key.slice(0, space), key.slice(space + 1)];
      if (kind === 'row') signer.#mirror.set(name, value as string);
      else if (kind === 'expected') signer.#expected.add(name);
      else if (kind === 'told') signer.#told = true;
      else if (kind === 'signed') signer.#signed.set(name, value as SignedDate);
      else if (kind === 'moving') signer.#moving = value as Move;
      else if (kind === 'head') signer.#head = value as string;
      else if (kind === 'found') signer.#found = value as Finding[];
      else if (kind === 'stands') signer.#stands = value as Finding[];
      else if (kind === 'checked') signer.#checked = value as number;
      else if (kind === 'agingFrom') signer.#agingFrom = value as number;
      else if (kind === 'walk') signer.#walk = value as Walk;
      else if (kind === 'state') {
        const { drained, databaseDrained, trees } = value as Kept;
        signer.#databaseDrained = databaseDrained ?? 0;
        signer.#drained = drained;
        for (const tree of TREES) {
          signer.#trees[tree] = Edge.load(trees[tree].size, tileMap(trees[tree].tiles.map((tile) => ({ ...tile, hashes: Buffer.from(tile.hashes, 'hex') }))));
          signer.#last[tree] = trees[tree].last;
        }
      }
    }
    return signer;
  }

  async #step(change: (changes: Map<string, unknown>) => void): Promise<void> {
    this.#alive();
    const changes = new Map<string, unknown>();
    try {
      change(changes);
      if (changes.size > 0) await this.#on.store.write(changes);
    } catch (error) {
      this.#dead = true;
      throw error;
    }
  }

  get blank(): boolean {
    this.#alive();
    return this.#trees.kept.size + this.#trees.aging.size === 0 && this.#moving === null && !this.#told;
  }

  get adopted(): boolean {
    this.#alive();
    return this.#trees.kept.size + this.#trees.aging.size > 0;
  }

  get standing(): Finding[] {
    return [...this.#stands];
  }

  get dead(): boolean {
    return this.#dead;
  }

  #alive(): void {
    if (this.#dead) throw new Error('this signer failed a step: open another');
  }

  #find(changes: Map<string, unknown>, found: Finding['found'], of: string): void {
    this.#found.push({ found, of });
    changes.set('found', [...this.#found]);
  }

  #ask<Row>(statement: SQL): Promise<Row[]> {
    return bounded<Row>(this.#on.db, statement, { runMs: STATEMENT_MS });
  }

  wake(hash: Uint8Array): Promise<void> {
    const hex = Buffer.from(hash).toString('hex');
    return this.#step((changes) => {
      if (this.#signed.has(hex) || this.#expected.has(hex)) return;
      this.#expected.add(hex);
      changes.set(`expected ${hex}`, true);
      if (this.#told) return;
      this.#told = true;
      changes.set('told', true);
    });
  }

  async take(send: (found: Finding[]) => boolean | Promise<boolean> = () => true): Promise<Finding[]> {
    this.#alive();
    const found = [...this.#found];
    const reached = await send(found);
    await this.#step((changes) => {
      const sent = new Set(found);
      this.#found = this.#found.filter((each) => !sent.has(each));
      if (found.length > 0) changes.set('found', this.#found.length > 0 ? [...this.#found] : undefined);
      if (reached || this.#stands.length === 0) return;
      this.#stands = [];
      changes.set('stands', undefined);
    });
    return found;
  }

  async read(full: boolean, most: number | null = MOST): Promise<Snapshot> {
    this.#alive();
    if (this.#moving !== null) throw new Error('the last run is not moved yet');
    const expected = new Set(this.#expected);
    const at = this.#on.now();
    const found = await this.#ask<{ database_at: number; part: null | 'pending' | 'row' | 'end' | 'head'; name: string | null; key: unknown; kept: boolean; body: string; mac: Uint8Array }>(
      sql`SELECT parts.*, clock_timestamp() AS read_at, (extract(epoch FROM statement_timestamp()) * 1000)::float8 AS database_at FROM (${full ? sql`${WAITING(most)} UNION ALL ${ROWS} UNION ALL ${ENDS} UNION ALL ${HEAD}` : WAITING(most)}) parts RIGHT JOIN (VALUES (1)) sample(n) ON true`,
    );
    const waiting = found.filter((row) => row.part === 'pending').map(({ name, kept, body, mac }) => ({ id: name!, kept, body, mac }));
    waiting.sort((a, b) => (BigInt(a.id) < BigInt(b.id) ? -1 : 1));
    return {
      at,
      databaseAt: Number(found[0]!.database_at),
      expected,
      pending: most === null ? waiting : waiting.slice(0, most),
      drained: most === null || waiting.length <= most,
      rows: full ? new Map(found.filter((row) => row.part === 'row').map((row) => [JSON.stringify([row.name, ...(row.key as unknown[])]), Buffer.from(row.mac).toString('hex')])) : null,
      ends: full ? (Object.fromEntries(found.filter((row) => row.part === 'end').map((row) => [treeOf(row.kept), { size: row.key, last: row.name }])) as Record<Tree, End>) : null,
      head: found.filter((row) => row.part === 'head').map((row) => JSON.stringify([...(row.key as unknown[]), Buffer.from(row.mac).toString('hex')]))[0] ?? null,
    };
  }

  sign(snapshot: Snapshot): Promise<void> {
    return this.#step((changes) => {
      if (this.#moving !== null) throw new Error('the last run is not moved yet');
      const taken: Move['taken'] = [];
      const hashes: Record<Tree, Buffer[]> = { kept: [], aging: [] };
      const refused: string[] = [];
      const seen = new Set<string>();
      for (const row of snapshot.pending) {
        const entry = entryOf(this.#on.keys, row);
        const hash = leafHash(Buffer.from(row.body));
        const hex = hash.toString('hex');
        const drained = entry?.databaseClock ? this.#databaseDrained : this.#drained;
        const found = entry === undefined ? 'forged' : this.#signed.has(hex) ? 'replayed' : entry.at + FRESH_MS < drained ? 'stale' : null;
        if (entry !== undefined) seen.add(hex);
        if (entry === undefined || found !== null) {
          this.#find(changes, found!, entry === undefined ? `pending:${row.id}` : hex);
          refused.push(row.id);
          continue;
        }
        if (entry.action === ADOPTION && this.#trees.kept.size + hashes.kept.length === 0) {
          if (snapshot.rows === null) throw new Error("the adoption's entry is signed by a run that reads the rows it sealed");
          for (const [name, mac] of snapshot.rows) {
            this.#mirror.set(name, mac);
            changes.set(`row ${name}`, mac);
          }
        }
        for (const { row: name, was, now } of entry.rows) {
          if ((this.#mirror.get(name) ?? null) !== was) this.#find(changes, 'rewritten', name);
          if (now === was) continue;
          if (now === null) this.#mirror.delete(name);
          else this.#mirror.set(name, now);
          changes.set(`row ${name}`, now ?? undefined);
        }
        const tree = treeOf(row.kept);
        taken.push({ id: row.id, kept: row.kept, seq: this.#trees.kept.size + this.#trees.aging.size + taken.length, leaf: this.#trees[tree].size + hashes[tree].length, hash: hex });
        hashes[tree].push(hash);
        const date = entry.databaseClock ? { databaseAt: entry.at } : entry.at;
        this.#signed.set(hex, date);
        changes.set(`signed ${hex}`, date);
      }
      const gone = snapshot.drained ? [...snapshot.expected].filter((hex) => !seen.has(hex)) : [];
      for (const hex of gone) this.#find(changes, 'missing', hex);
      for (const hex of [...seen, ...gone]) if (this.#expected.delete(hex)) changes.set(`expected ${hex}`, undefined);

      if (snapshot.drained && snapshot.rows !== null && snapshot.ends !== null) {
        const wrong = [...new Set([...snapshot.rows.keys(), ...this.#mirror.keys()])].filter((name) => snapshot.rows!.get(name) !== this.#mirror.get(name));
        const stands: Finding[] = [
          ...(wrong.length > MOST_ROWS ? wrong.sort().slice(0, MOST_ROWS) : wrong).map((of) => ({ found: 'row' as const, of })),
          ...TREES.filter((tree) => snapshot.ends![tree].size !== this.#trees[tree].size || snapshot.ends![tree].last !== this.#last[tree]).map((of) => ({ found: 'cut' as const, of })),
          ...(snapshot.head === this.#head ? [] : [{ found: 'row' as const, of: HEAD_ROW }]),
        ];
        const known = new Set([...this.#stands, ...this.#found].map(({ found, of }) => `${found} ${of}`));
        for (const { found, of } of stands) if (!known.has(`${found} ${of}`)) this.#find(changes, found, of);
        if (stands.length > 0 || this.#stands.length > 0) changes.set('stands', stands.length > 0 ? stands : undefined);
        this.#stands = stands;
      }

      const tiles: Move['tiles'] = [];
      for (const tree of TREES) {
        for (const { level, index, hashes: tile } of this.#trees[tree].append(hashes[tree])) tiles.push({ kept: tree === 'kept', level, number: index, hashes: tile.toString('hex') });
        this.#last[tree] = hashes[tree].at(-1)?.toString('hex') ?? this.#last[tree];
      }
      if (snapshot.drained) {
        this.#drained = Math.max(this.#drained, snapshot.at);
        this.#databaseDrained = Math.max(this.#databaseDrained, snapshot.databaseAt);
        for (const [hex, date] of this.#signed) {
          const fresh = typeof date === 'number' ? date + FRESH_MS >= this.#drained : date.databaseAt + FRESH_MS >= this.#databaseDrained;
          if (fresh) continue;
          this.#signed.delete(hex);
          changes.set(`signed ${hex}`, undefined);
        }
      }
      if (taken.length > 0 || refused.length > 0) this.#move(changes, { taken, refused, tiles, pruning: this.#agingFrom, pruned: [] });
      if (changes.size === 0) return;
      this.#state(changes);
    });
  }

  #state(changes: Map<string, unknown>): void {
    const trees = Object.fromEntries(TREES.map((tree) => [tree, { size: this.#trees[tree].size, last: this.#last[tree], tiles: this.#trees[tree].edgeTiles().map(({ level, index, hashes: tile }) => ({ level, index, hashes: tile.toString('hex') })) }])) as Kept['trees'];
    changes.set('state', { drained: this.#drained, databaseDrained: this.#databaseDrained, trees } satisfies Kept);
  }

  async resume(): Promise<boolean> {
    if (!this.blank) throw new Error('only a signer whose storage is empty goes on from the database');
    const snapshot = await this.read(true, null);
    if (snapshot.head === null) return false;
    const [size, keptSize, keptRoot, agingSize, agingRoot, agingFrom, signedAt, mac] = parseJson(snapshot.head) as [number, number, string, number, string, number, number | null, string];
    if (keptSize === 0) return false;
    const refused = (why: string) => new Error(`the database's log is begun, and its signer has signed none of it: ${why}`);
    if (checked(this.#on.keys, (key) => key.entries, `head\n${JSON.stringify([size, keptSize, keptRoot, agingSize, agingRoot, agingFrom, signedAt])}`, Buffer.from(mac, 'hex')) === undefined) throw refused('its head is not the vault\'s');
    const from = { kept: Math.max(0, Math.floor((keptSize - 1) / WIDTH) * WIDTH), aging: Math.max(agingFrom, Math.floor((agingSize - 1) / WIDTH) * WIDTH) };
    const edges = TREES.flatMap((tree) => edgeOf(from[tree]).filter(({ width }) => width > 0).map(({ level, index }) => sql`(${tree === 'kept'}, ${level}, ${index})`));
    const found = await this.#ask<{ kept: boolean; level: number | null; place: number; hash: Buffer }>(sql`
      SELECT kept, NULL::int AS level, leaf::float8 AS place, ${leafOf('body')} AS hash FROM log
        WHERE (kept AND leaf >= ${from.kept} AND leaf < ${keptSize}) OR (NOT kept AND leaf >= ${from.aging} AND leaf < ${agingSize})
      ${edges.length === 0 ? sql`` : sql`UNION ALL SELECT kept, level, number::float8, hashes FROM log_tiles WHERE (kept, level, number) IN (${sql.join(edges, sql`, `)})`}
      ORDER BY 1, 2 NULLS FIRST, 3`);
    const trees = { kept: Edge.empty(), aging: Edge.empty() };
    const last: Record<Tree, string | null> = { kept: null, aging: null };
    for (const tree of TREES) {
      const mine = found.filter((row) => treeOf(row.kept) === tree);
      try {
        trees[tree] = Edge.load(from[tree], new Map(mine.filter((row) => row.level !== null).map((row) => [tileKey(row.level!, row.place), Buffer.from(row.hash)])));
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
    await this.#step((changes) => {
      for (const [name, row] of mirror) {
        this.#mirror.set(name, row);
        changes.set(`row ${name}`, row);
      }
      this.#trees = trees;
      this.#last = last;
      this.#agingFrom = agingFrom;
      changes.set('agingFrom', agingFrom);
      this.#head = snapshot.head;
      changes.set('head', snapshot.head);
      this.#state(changes);
    });
    return true;
  }

  #move(changes: Map<string, unknown>, move: Omit<Move, 'head'>): void {
    const { kept, aging } = this.#trees;
    const head = { size: kept.size + aging.size, keptSize: kept.size, keptRoot: kept.root().toString('hex'), agingSize: aging.size, agingRoot: aging.root().toString('hex'), agingFrom: this.#agingFrom, signedAt: this.#on.now() };
    const key = this.#on.keys[0]!;
    this.#moving = { ...move, head: { ...head, mac: macOf(key, key.entries, headText(head)).toString('hex') } };
    changes.set('moving', this.#moving);
    this.#head = headRow(this.#moving.head);
    changes.set('head', this.#head);
  }

  async move(): Promise<void> {
    this.#alive();
    const moving = this.#moving;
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
        -- Each block's tile goes, and of its entries those that hash to it as the signer proved it: a body swapped since stays,
        -- and is never parsed, so no row a writer plants stops the move. The tiles proven apart, and the entries by their
        -- range: joined on a list the planner cannot count, it hashes each tile once per entry, and compiles every move.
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
        -- By each entry's own keys, one probe each, however many rows of an object lie between them. Unnested from arrays, a
        -- list the planner takes for short: from the entries' lists, it counts a hundred each and reads all of the index.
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
    await this.#step((changes) => {
      for (const { seq, hash } of moving.taken) if (!there.has(seq)) this.#find(changes, 'lost', hash);
      this.#moving = null;
      changes.set('moving', undefined);
    });
  }

  async #upkeep(at: number, databaseAt: number): Promise<boolean> {
    const ask = <Row>(statement: SQL) => this.#ask<Row>(statement);
    const from = this.#agingFrom;
    const { to, tiles } = await pruned(ask, this.#on, this.#trees, from, databaseAt);
    if (to > from) {
      await this.#step((changes) => {
        this.#agingFrom = to;
        changes.set('agingFrom', to);
        this.#move(changes, { taken: [], refused: [], tiles: [], pruning: from, pruned: tiles });
      });
      await this.move();
    }
    const waits = await expire(this.#on, ask, (hash) => this.wake(hash));
    const { found, walk } = await recheck(ask, this.#on.now(), this.#trees, to, this.#walk);
    await this.#step((changes) => {
      for (const { of } of found) this.#find(changes, 'lost', of);
      this.#walk = walk;
      changes.set('walk', walk);
      this.#checked = at;
      changes.set('checked', at);
    });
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
      if (snapshot.rows === null && this.#trees.kept.size === 0 && snapshot.pending.some((row) => entryOf(this.#on.keys, row)?.action === ADOPTION)) {
        snapshot = await this.read(true);
        failed = null;
      }
      await this.sign(snapshot);
      await this.move();
      this.#behind = !snapshot.drained;
      if (failed !== null || (snapshot.drained && snapshot.rows !== null)) this.#owed = false;
      if (failed !== null) throw failed instanceof Error ? failed : new Error('signer read failed', { cause: failed });
      const waits = snapshot.drained && snapshot.rows !== null && (await this.#upkeep(snapshot.at, snapshot.databaseAt));
      return this.#behind || this.#owed || waits;
    } finally {
      this.#running = false;
    }
  }
}
