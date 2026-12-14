import { Edge, tileMap } from '@coffre/core/log';
import type { JsonObject } from '@coffre/core/schemas';
import type { LogAction } from '@coffre/core/vault';

import type { Entry } from './entry.ts';
import type { Walk } from './upkeep.ts';

export const FRESH_MS = 60_000;
export const MOST = 256;
export const MOST_ROWS = 1000;
export const TREES = ['kept', 'aging'] as const;
export type Tree = (typeof TREES)[number];
export const treeOf = (kept: boolean): Tree => (kept ? 'kept' : 'aging');
export const ADOPTION: LogAction = 'vault.adopt';
export const HEAD_ROW = JSON.stringify(['log_head']);

export const TICK_MS = 1000;
export const CHECK_MS = 60_000;
export const STOPPED_MS = 5 * CHECK_MS;
export const ALERT_MS = 5000;
export const KEEP = 1000;
export const ADOPT_AGAIN_MS = 10_000;

export type Finding = { readonly found: 'forged' | 'replayed' | 'stale' | 'missing' | 'rewritten' | 'row' | 'cut' | 'lost'; readonly of: string };
export type Alerted = Finding | { readonly found: 'stopped'; readonly of: string };
export type SignerAlert = { readonly text: string; readonly findings: Alerted[] };
export type Took = { readonly at: number; readonly said: string };
export type SignerStatus = { readonly checked: number; readonly standing: Alerted[]; readonly adopted: boolean; readonly adoption: { readonly at: number; readonly error: string } | null; readonly took: Took | null };
export type End = { readonly size: number; readonly last: string | null };
export type MoveHead = { readonly size: number; readonly keptSize: number; readonly keptRoot: string; readonly agingSize: number; readonly agingRoot: string; readonly agingFrom: number; readonly signedAt: number; readonly mac: string };
export type Move = {
  readonly taken: { readonly id: string; readonly kept: boolean; readonly seq: number; readonly leaf: number; readonly hash: string }[];
  readonly refused: string[];
  readonly tiles: { readonly kept: boolean; readonly level: number; readonly number: number; readonly hashes: string }[];
  readonly pruning: number;
  readonly pruned: string[];
  readonly head: MoveHead;
};
export type Kept = { readonly drained: number; readonly trees: Record<Tree, End & { readonly tiles: { readonly level: number; readonly index: number; readonly hashes: string }[] }> };
export type VerifiedPending = { readonly id: string; readonly kept: boolean; readonly hash: Buffer; readonly hex: string; readonly entry: Entry | undefined };
export type VerifiedSnapshot = { readonly at: number; readonly drainAt: number; readonly expected: ReadonlySet<string>; readonly pending: readonly VerifiedPending[]; readonly drained: boolean; readonly rows: ReadonlyMap<string, string> | null; readonly ends: Readonly<Record<Tree, End>> | null; readonly head: string | null };
export type SignerPhase = 'blank' | 'active' | 'moving' | 'dead';

export type SignerCoreState = {
  mirror: Map<string, string>;
  expected: Set<string>;
  told: boolean;
  signed: Map<string, number>;
  drained: number;
  trees: Record<Tree, Edge>;
  last: Record<Tree, string | null>;
  moving: Move | null;
  head: string | null;
  agingFrom: number;
  walk: Walk;
  found: Finding[];
  stands: Finding[];
  checked: number;
  dead: boolean;
};

export type SignerCoreEvent =
  | { readonly type: 'wake'; readonly hex: string }
  | { readonly type: 'sign'; readonly snapshot: VerifiedSnapshot; readonly signedAt: number; readonly signHead: (head: Omit<MoveHead, 'mac'>) => string }
  | { readonly type: 'moved'; readonly presentSeqs: ReadonlySet<number> }
  | { readonly type: 'prune'; readonly to: number; readonly tiles: readonly string[]; readonly signedAt: number; readonly signHead: (head: Omit<MoveHead, 'mac'>) => string }
  | { readonly type: 'upkeep_done'; readonly lost: readonly string[]; readonly walk: Walk; readonly checked: number }
  | { readonly type: 'resume'; readonly mirror: ReadonlyMap<string, string>; readonly trees: Record<Tree, Edge>; readonly last: Record<Tree, string | null>; readonly agingFrom: number; readonly head: string }
  | { readonly type: 'take_findings'; readonly sent: readonly Finding[]; readonly reached: boolean }
  | { readonly type: 'fail' };

const SAYS: Record<Alerted['found'], string> = {
  forged: "an entry that waited to be signed was not the vault's. Removed",
  replayed: 'an entry already signed was put back to be signed again. Removed',
  stale: "an entry of the vault's was dated before anything the signer still takes, and it does not remember signing it. Removed",
  missing: 'an entry the vault committed was gone before it was signed',
  rewritten: 'a change replaced this row, or was decided on it, and it was not the row the log says',
  row: 'this row is not what the log says: changed, put back, deleted, or written behind the vault',
  cut: 'this tree of the log does not end with the entry signed last',
  lost: 'an entry signed, or a block of them, is not in the log as it was signed',
  stopped: 'the signer has completed no check of the database since then: its runs fail, or entries keep it waiting',
};

export function alertOf(findings: Alerted[]): SignerAlert {
  const lines = findings.slice(0, 10).map(({ found, of }) => `- ${found} ${of}: ${SAYS[found]}`);
  if (findings.length > 10) lines.push(`and ${findings.length - 10} more`);
  return { text: `coffre's signer reports (${findings.length}):\n${lines.join('\n')}`, findings };
}

export const headText = (h: Omit<MoveHead, 'mac'>) => `head\n${JSON.stringify([h.size, h.keptSize, h.keptRoot, h.agingSize, h.agingRoot, h.agingFrom, h.signedAt])}`;
export const headRow = (h: MoveHead) => JSON.stringify([h.size, h.keptSize, h.keptRoot, h.agingSize, h.agingRoot, h.agingFrom, h.signedAt, h.mac]);
export const isSignerBlank = (s: SignerCoreState) => s.trees.kept.size + s.trees.aging.size === 0 && s.moving === null && !s.told;
export const isSignerAdopted = (s: SignerCoreState) => s.trees.kept.size + s.trees.aging.size > 0;
export const signerPhaseOf = (s: SignerCoreState): SignerPhase => (s.dead ? 'dead' : s.moving !== null ? 'moving' : isSignerBlank(s) ? 'blank' : 'active');
export const stoppedFindings = (adopted: boolean, checked: number, now: number): Alerted[] => (adopted && now - checked > STOPPED_MS ? [{ found: 'stopped', of: new Date(checked).toISOString() }] : []);
export const nextCheckDue = (adopted: boolean, checked: number, asked: number, now: number) => (adopted ? Math.max(checked, asked) + CHECK_MS : now + CHECK_MS);
export const shouldRunFullCheck = (adopted: boolean, checked: number, asked: number, now: number) => now >= nextCheckDue(adopted, checked, asked, now);
export const canRetryAdoption = (failed: { readonly at: number; readonly error: string } | null, now: number) => failed === null || now >= failed.at + ADOPT_AGAIN_MS;
export const shouldDropUndelivered = (foundCount: number) => foundCount > KEEP;

const isObj = (v: unknown): v is JsonObject => typeof v === 'object' && v !== null && !Array.isArray(v);
const isFindingKind = (v: unknown): v is Finding['found'] => v === 'forged' || v === 'replayed' || v === 'stale' || v === 'missing' || v === 'rewritten' || v === 'row' || v === 'cut' || v === 'lost';
const toFindings = (v: unknown): Finding[] =>
  Array.isArray(v) ? v.flatMap((x) => (isObj(x) && isFindingKind(x.found) && typeof x.of === 'string' ? [{ found: x.found, of: x.of }] : [])) : [];

function toMove(v: unknown): Move | null {
  if (!isObj(v) || !Array.isArray(v.taken) || !Array.isArray(v.refused) || !Array.isArray(v.tiles) || typeof v.pruning !== 'number' || !Array.isArray(v.pruned) || !isObj(v.head)) return null;
  const h = v.head;
  if (typeof h.size !== 'number' || typeof h.keptSize !== 'number' || typeof h.keptRoot !== 'string' || typeof h.agingSize !== 'number' || typeof h.agingRoot !== 'string' || typeof h.agingFrom !== 'number' || typeof h.signedAt !== 'number' || typeof h.mac !== 'string') return null;
  const taken = v.taken.flatMap((t) => (isObj(t) && typeof t.id === 'string' && typeof t.kept === 'boolean' && typeof t.seq === 'number' && typeof t.leaf === 'number' && typeof t.hash === 'string' ? [{ id: t.id, kept: t.kept, seq: t.seq, leaf: t.leaf, hash: t.hash }] : []));
  const tiles = v.tiles.flatMap((t) => (isObj(t) && typeof t.kept === 'boolean' && typeof t.level === 'number' && typeof t.number === 'number' && typeof t.hashes === 'string' ? [{ kept: t.kept, level: t.level, number: t.number, hashes: t.hashes }] : []));
  if (taken.length !== v.taken.length || tiles.length !== v.tiles.length) return null;
  return {
    taken,
    refused: v.refused.filter((x): x is string => typeof x === 'string'),
    tiles,
    pruning: v.pruning,
    pruned: v.pruned.filter((x): x is string => typeof x === 'string'),
    head: { size: h.size, keptSize: h.keptSize, keptRoot: h.keptRoot, agingSize: h.agingSize, agingRoot: h.agingRoot, agingFrom: h.agingFrom, signedAt: h.signedAt, mac: h.mac },
  };
}

export function hydrateSignerCoreState(kept: ReadonlyMap<string, unknown>, defaultChecked: number): { readonly state: SignerCoreState; readonly initDiff: Map<string, unknown> } {
  const state: SignerCoreState = {
    mirror: new Map(), expected: new Set(), told: false, signed: new Map(), drained: 0,
    trees: { kept: Edge.empty(), aging: Edge.empty() }, last: { kept: null, aging: null },
    moving: null, head: null, agingFrom: 0, walk: { tree: 'kept', block: 0, since: 0, ends: { kept: 0, aging: 0 } },
    found: [], stands: [], checked: defaultChecked, dead: false,
  };
  const initDiff = new Map<string, unknown>();
  if (!kept.has('checked')) initDiff.set('checked', defaultChecked);
  for (const [key, value] of kept) {
    const space = key.indexOf(' ');
    const [kind, name] = space < 0 ? [key, ''] : [key.slice(0, space), key.slice(space + 1)];
    if (kind === 'row' && typeof value === 'string') state.mirror.set(name, value);
    else if (kind === 'expected') state.expected.add(name);
    else if (kind === 'told') state.told = true;
    else if (kind === 'signed') {
      if (typeof value === 'number') state.signed.set(name, value);
      else if (isObj(value) && typeof value.databaseAt === 'number') state.signed.set(name, value.databaseAt);
    } else if (kind === 'moving') state.moving = toMove(value);
    else if (kind === 'head' && typeof value === 'string') state.head = value;
    else if (kind === 'found') state.found = toFindings(value);
    else if (kind === 'stands') state.stands = toFindings(value);
    else if (kind === 'checked' && typeof value === 'number') state.checked = value;
    else if (kind === 'agingFrom' && typeof value === 'number') state.agingFrom = value;
    else if (kind === 'walk' && isObj(value) && (value.tree === 'kept' || value.tree === 'aging') && typeof value.block === 'number' && typeof value.since === 'number' && isObj(value.ends) && typeof value.ends.kept === 'number' && typeof value.ends.aging === 'number') {
      state.walk = { tree: value.tree, block: value.block, since: value.since, ends: { kept: value.ends.kept, aging: value.ends.aging } };
    } else if (kind === 'state' && isObj(value)) {
      state.drained = Math.max(typeof value.drained === 'number' ? value.drained : 0, typeof value.databaseDrained === 'number' ? value.databaseDrained : 0);
      if (isObj(value.trees)) {
        for (const tree of TREES) {
          const t = value.trees[tree];
          if (!isObj(t) || typeof t.size !== 'number' || (t.last !== null && typeof t.last !== 'string') || !Array.isArray(t.tiles)) continue;
          const tiles = t.tiles.flatMap((x) => (isObj(x) && typeof x.level === 'number' && typeof x.index === 'number' && typeof x.hashes === 'string' ? [{ level: x.level, index: x.index, hashes: Buffer.from(x.hashes, 'hex') }] : []));
          state.trees[tree] = Edge.load(t.size, tileMap(tiles));
          state.last[tree] = t.last;
        }
      }
    }
  }
  return { state, initDiff };
}

function keptStateOf(s: SignerCoreState): Kept {
  return {
    drained: s.drained,
    trees: {
      kept: { size: s.trees.kept.size, last: s.last.kept, tiles: s.trees.kept.edgeTiles().map(({ level, index, hashes }) => ({ level, index, hashes: hashes.toString('hex') })) },
      aging: { size: s.trees.aging.size, last: s.last.aging, tiles: s.trees.aging.edgeTiles().map(({ level, index, hashes }) => ({ level, index, hashes: hashes.toString('hex') })) },
    },
  };
}

function attachMove(s: SignerCoreState, kvDiff: Map<string, unknown>, signedAt: number, move: Omit<Move, 'head'>, signHead: (head: Omit<MoveHead, 'mac'>) => string): void {
  const { kept, aging } = s.trees;
  const unsignedHead: Omit<MoveHead, 'mac'> = { size: kept.size + aging.size, keptSize: kept.size, keptRoot: kept.root().toString('hex'), agingSize: aging.size, agingRoot: aging.root().toString('hex'), agingFrom: s.agingFrom, signedAt };
  s.moving = { ...move, head: { ...unsignedHead, mac: signHead(unsignedHead) } };
  s.head = headRow(s.moving.head);
  kvDiff.set('moving', s.moving);
  kvDiff.set('head', s.head);
}

export function stepSignerCore(state: SignerCoreState, event: SignerCoreEvent): { readonly kvDiff: Map<string, unknown>; readonly newFindings: readonly Finding[] } {
  if (state.dead) throw new Error('this signer failed a step: open another');
  const kvDiff = new Map<string, unknown>();
  const newFindings: Finding[] = [];
  const find = (found: Finding['found'], of: string) => {
    const item: Finding = { found, of };
    state.found.push(item);
    newFindings.push(item);
    kvDiff.set('found', [...state.found]);
  };

  switch (event.type) {
    case 'fail':
      state.dead = true;
      return { kvDiff, newFindings };

    case 'wake': {
      if (state.signed.has(event.hex) || state.expected.has(event.hex)) return { kvDiff, newFindings };
      state.expected.add(event.hex);
      kvDiff.set(`expected ${event.hex}`, true);
      if (!state.told) {
        state.told = true;
        kvDiff.set('told', true);
      }
      return { kvDiff, newFindings };
    }

    case 'sign': {
      if (state.moving !== null) throw new Error('the last run is not moved yet');
      const { snapshot, signedAt, signHead } = event;
      const taken: Move['taken'] = [];
      const hashes: Record<Tree, Buffer[]> = { kept: [], aging: [] };
      const refused: string[] = [];
      const seen = new Set<string>();
      for (const row of snapshot.pending) {
        const { entry, hash, hex } = row;
        const issue: Finding['found'] | null = entry === undefined ? 'forged' : state.signed.has(hex) ? 'replayed' : entry.at + FRESH_MS < state.drained ? 'stale' : null;
        if (entry !== undefined) seen.add(hex);
        if (entry === undefined || issue !== null) {
          find(issue ?? 'forged', entry === undefined ? `pending:${row.id}` : hex);
          refused.push(row.id);
          continue;
        }
        if (entry.action === ADOPTION && state.trees.kept.size + hashes.kept.length === 0) {
          if (snapshot.rows === null) throw new Error("the adoption's entry is signed by a run that reads the rows it sealed");
          for (const [name, mac] of snapshot.rows) {
            state.mirror.set(name, mac);
            kvDiff.set(`row ${name}`, mac);
          }
        }
        for (const { row: name, was, now } of entry.rows) {
          if ((state.mirror.get(name) ?? null) !== was) find('rewritten', name);
          if (now === was) continue;
          if (now === null) state.mirror.delete(name);
          else state.mirror.set(name, now);
          kvDiff.set(`row ${name}`, now ?? undefined);
        }
        const tree = treeOf(row.kept);
        taken.push({ id: row.id, kept: row.kept, seq: state.trees.kept.size + state.trees.aging.size + taken.length, leaf: state.trees[tree].size + hashes[tree].length, hash: hex });
        hashes[tree].push(hash);
        state.signed.set(hex, entry.at);
        kvDiff.set(`signed ${hex}`, entry.at);
      }
      const gone = snapshot.drained ? [...snapshot.expected].filter((hex) => !seen.has(hex)) : [];
      for (const hex of gone) find('missing', hex);
      for (const hex of [...seen, ...gone]) if (state.expected.delete(hex)) kvDiff.set(`expected ${hex}`, undefined);

      if (snapshot.drained && snapshot.rows !== null && snapshot.ends !== null) {
        const rows = snapshot.rows;
        const ends = snapshot.ends;
        const wrong = [...new Set([...rows.keys(), ...state.mirror.keys()])].filter((name) => rows.get(name) !== state.mirror.get(name));
        const stands: Finding[] = [
          ...(wrong.length > MOST_ROWS ? wrong.sort().slice(0, MOST_ROWS) : wrong).map((of): Finding => ({ found: 'row', of })),
          ...TREES.filter((tree) => ends[tree].size !== state.trees[tree].size || ends[tree].last !== state.last[tree]).map((of): Finding => ({ found: 'cut', of })),
          ...(snapshot.head === state.head ? [] : [{ found: 'row' as const, of: HEAD_ROW }]),
        ];
        const known = new Set([...state.stands, ...state.found].map(({ found: f, of }) => `${f} ${of}`));
        for (const { found: f, of } of stands) if (!known.has(`${f} ${of}`)) find(f, of);
        if (stands.length > 0 || state.stands.length > 0) kvDiff.set('stands', stands.length > 0 ? stands : undefined);
        state.stands = stands;
      }

      const tiles: Move['tiles'] = [];
      for (const tree of TREES) {
        for (const { level, index, hashes: tile } of state.trees[tree].append(hashes[tree])) tiles.push({ kept: tree === 'kept', level, number: index, hashes: tile.toString('hex') });
        const tail = hashes[tree].at(-1);
        if (tail !== undefined) state.last[tree] = tail.toString('hex');
      }

      const prevDrained = state.drained;
      if (snapshot.drained) {
        state.drained = Math.max(state.drained, snapshot.drainAt);
        for (const [hex, entryAt] of state.signed) {
          if (entryAt + FRESH_MS >= state.drained) continue;
          state.signed.delete(hex);
          kvDiff.set(`signed ${hex}`, undefined);
        }
      }
      if (taken.length > 0 || refused.length > 0) attachMove(state, kvDiff, signedAt, { taken, refused, tiles, pruning: state.agingFrom, pruned: [] }, signHead);
      if (kvDiff.size > 0 || state.drained > prevDrained) kvDiff.set('state', keptStateOf(state));
      return { kvDiff, newFindings };
    }

    case 'moved': {
      if (state.moving === null) return { kvDiff, newFindings };
      for (const { seq, hash } of state.moving.taken) if (!event.presentSeqs.has(seq)) find('lost', hash);
      state.moving = null;
      kvDiff.set('moving', undefined);
      return { kvDiff, newFindings };
    }

    case 'prune': {
      if (state.moving !== null) throw new Error('the last run is not moved yet');
      if (event.to <= state.agingFrom) return { kvDiff, newFindings };
      const from = state.agingFrom;
      state.agingFrom = event.to;
      kvDiff.set('agingFrom', event.to);
      attachMove(state, kvDiff, event.signedAt, { taken: [], refused: [], tiles: [], pruning: from, pruned: [...event.tiles] }, event.signHead);
      return { kvDiff, newFindings };
    }

    case 'upkeep_done': {
      for (const ofItem of event.lost) find('lost', ofItem);
      state.walk = event.walk;
      state.checked = event.checked;
      kvDiff.set('walk', event.walk);
      kvDiff.set('checked', event.checked);
      return { kvDiff, newFindings };
    }

    case 'resume': {
      if (!isSignerBlank(state)) throw new Error('only a signer whose storage is empty goes on from the database');
      for (const [name, row] of event.mirror) {
        state.mirror.set(name, row);
        kvDiff.set(`row ${name}`, row);
      }
      state.trees = event.trees;
      state.last = event.last;
      state.agingFrom = event.agingFrom;
      state.head = event.head;
      kvDiff.set('agingFrom', event.agingFrom);
      kvDiff.set('head', event.head);
      kvDiff.set('state', keptStateOf(state));
      return { kvDiff, newFindings };
    }

    case 'take_findings': {
      const sentSet = new Set(event.sent);
      state.found = state.found.filter((each) => !sentSet.has(each));
      if (event.sent.length > 0) kvDiff.set('found', state.found.length > 0 ? [...state.found] : undefined);
      if (!event.reached && state.stands.length > 0) {
        state.stands = [];
        kvDiff.set('stands', undefined);
      }
      return { kvDiff, newFindings };
    }
  }
}
