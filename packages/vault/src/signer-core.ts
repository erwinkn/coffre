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

export type Finding = {
  readonly found: 'forged' | 'replayed' | 'stale' | 'missing' | 'rewritten' | 'row' | 'cut' | 'lost';
  readonly of: string;
};

export type Alerted = Finding | { readonly found: 'stopped'; readonly of: string };
export type SignerAlert = { readonly text: string; readonly findings: Alerted[] };
export type Took = { readonly at: number; readonly said: string };
export type SignerStatus = {
  readonly checked: number;
  readonly standing: Alerted[];
  readonly adopted: boolean;
  readonly adoption: { readonly at: number; readonly error: string } | null;
  readonly took: Took | null;
};

export type End = { readonly size: number; readonly last: string | null };

export type MoveHead = {
  readonly size: number;
  readonly keptSize: number;
  readonly keptRoot: string;
  readonly agingSize: number;
  readonly agingRoot: string;
  readonly agingFrom: number;
  readonly signedAt: number;
  readonly mac: string;
};

export type Move = {
  readonly taken: { readonly id: string; readonly kept: boolean; readonly seq: number; readonly leaf: number; readonly hash: string }[];
  readonly refused: string[];
  readonly tiles: { readonly kept: boolean; readonly level: number; readonly number: number; readonly hashes: string }[];
  readonly pruning: number;
  readonly pruned: string[];
  readonly head: MoveHead;
};

export type Kept = {
  readonly drained: number;
  readonly trees: Record<Tree, End & { readonly tiles: { readonly level: number; readonly index: number; readonly hashes: string }[] }>;
};

export type VerifiedPending = {
  readonly id: string;
  readonly kept: boolean;
  readonly hash: Buffer;
  readonly hex: string;
  readonly entry: Entry | undefined;
};

export type VerifiedSnapshot = {
  readonly at: number;
  readonly drainAt: number;
  readonly expected: ReadonlySet<string>;
  readonly pending: readonly VerifiedPending[];
  readonly drained: boolean;
  readonly rows: ReadonlyMap<string, string> | null;
  readonly ends: Readonly<Record<Tree, End>> | null;
  readonly head: string | null;
};

export type SignerPhase = 'blank' | 'active' | 'moving' | 'dead';

export type SignerCoreState = {
  readonly mirror: ReadonlyMap<string, string>;
  readonly expected: ReadonlySet<string>;
  readonly told: boolean;
  readonly signed: ReadonlyMap<string, number>;
  readonly drained: number;
  readonly trees: Readonly<Record<Tree, Edge>>;
  readonly last: Readonly<Record<Tree, string | null>>;
  readonly moving: Move | null;
  readonly head: string | null;
  readonly agingFrom: number;
  readonly walk: Walk;
  readonly found: readonly Finding[];
  readonly stands: readonly Finding[];
  readonly checked: number;
  readonly dead: boolean;
};

export type SignerCoreEvent =
  | { readonly type: 'wake'; readonly hex: string }
  | { readonly type: 'sign'; readonly snapshot: VerifiedSnapshot; readonly signedAt: number; readonly signHead: (head: Omit<MoveHead, 'mac'>) => string }
  | { readonly type: 'moved'; readonly presentSeqs: ReadonlySet<number> }
  | { readonly type: 'prune'; readonly to: number; readonly tiles: readonly string[]; readonly signedAt: number; readonly signHead: (head: Omit<MoveHead, 'mac'>) => string }
  | { readonly type: 'upkeep_done'; readonly lost: readonly string[]; readonly walk: Walk; readonly checked: number }
  | { readonly type: 'resume'; readonly mirror: ReadonlyMap<string, string>; readonly trees: Readonly<Record<Tree, Edge>>; readonly last: Readonly<Record<Tree, string | null>>; readonly agingFrom: number; readonly head: string }
  | { readonly type: 'take_findings'; readonly sent: readonly Finding[]; readonly reached: boolean }
  | { readonly type: 'fail' };

export type SignerCoreStep = {
  readonly state: SignerCoreState;
  readonly kvDiff: Map<string, unknown>;
  readonly newFindings: readonly Finding[];
};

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
const NAMED = 10;

export function alertOf(findings: Alerted[]): SignerAlert {
  const lines = findings.slice(0, NAMED).map(({ found, of }) => `- ${found} ${of}: ${SAYS[found]}`);
  if (findings.length > NAMED) lines.push(`and ${findings.length - NAMED} more`);
  return { text: `coffre's signer reports (${findings.length}):\n${lines.join('\n')}`, findings };
}

export const headText = (head: Omit<MoveHead, 'mac'>) =>
  `head\n${JSON.stringify([head.size, head.keptSize, head.keptRoot, head.agingSize, head.agingRoot, head.agingFrom, head.signedAt])}`;

export const headRow = (head: MoveHead) =>
  JSON.stringify([head.size, head.keptSize, head.keptRoot, head.agingSize, head.agingRoot, head.agingFrom, head.signedAt, head.mac]);

export function cloneEdge(edge: Edge): Edge {
  return Edge.load(edge.size, tileMap(edge.edgeTiles().map((tile) => ({ ...tile, hashes: Buffer.from(tile.hashes) }))));
}

export function createSignerCoreState(checked: number): SignerCoreState {
  return {
    mirror: new Map(),
    expected: new Set(),
    told: false,
    signed: new Map(),
    drained: 0,
    trees: { kept: Edge.empty(), aging: Edge.empty() },
    last: { kept: null, aging: null },
    moving: null,
    head: null,
    agingFrom: 0,
    walk: { tree: 'kept', block: 0, since: 0, ends: { kept: 0, aging: 0 } },
    found: [],
    stands: [],
    checked,
    dead: false,
  };
}

export function isSignerBlank(state: SignerCoreState): boolean {
  return state.trees.kept.size + state.trees.aging.size === 0 && state.moving === null && !state.told;
}

export function isSignerAdopted(state: SignerCoreState): boolean {
  return state.trees.kept.size + state.trees.aging.size > 0;
}

export function signerPhaseOf(state: SignerCoreState): SignerPhase {
  if (state.dead) return 'dead';
  if (state.moving !== null) return 'moving';
  return isSignerBlank(state) ? 'blank' : 'active';
}

function isJsonObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parseFinding(value: unknown): Finding | undefined {
  if (!isJsonObject(value) || typeof value.found !== 'string' || typeof value.of !== 'string') return undefined;
  const f = value.found;
  if (f === 'forged' || f === 'replayed' || f === 'stale' || f === 'missing' || f === 'rewritten' || f === 'row' || f === 'cut' || f === 'lost') {
    return { found: f, of: value.of };
  }
  return undefined;
}

function parseFindings(value: unknown): Finding[] {
  if (!Array.isArray(value)) return [];
  const out: Finding[] = [];
  for (const item of value) {
    const parsed = parseFinding(item);
    if (parsed !== undefined) out.push(parsed);
  }
  return out;
}

function parseWalk(value: unknown): Walk | undefined {
  if (!isJsonObject(value)) return undefined;
  const tree = value.tree;
  if ((tree !== 'kept' && tree !== 'aging') || typeof value.block !== 'number' || typeof value.since !== 'number' || !isJsonObject(value.ends)) return undefined;
  if (typeof value.ends.kept !== 'number' || typeof value.ends.aging !== 'number') return undefined;
  return { tree, block: value.block, since: value.since, ends: { kept: value.ends.kept, aging: value.ends.aging } };
}

function parseTreeState(value: unknown): { edge: Edge; last: string | null } | undefined {
  if (!isJsonObject(value) || typeof value.size !== 'number' || (value.last !== null && typeof value.last !== 'string') || !Array.isArray(value.tiles)) return undefined;
  const tiles: { level: number; index: number; hashes: Buffer }[] = [];
  for (const tile of value.tiles) {
    if (!isJsonObject(tile) || typeof tile.level !== 'number' || typeof tile.index !== 'number' || typeof tile.hashes !== 'string') return undefined;
    tiles.push({ level: tile.level, index: tile.index, hashes: Buffer.from(tile.hashes, 'hex') });
  }
  return { edge: Edge.load(value.size, tileMap(tiles)), last: value.last };
}

function parseMove(value: unknown): Move | null {
  if (!isJsonObject(value) || !Array.isArray(value.taken) || !Array.isArray(value.refused) || !Array.isArray(value.tiles) || typeof value.pruning !== 'number' || !Array.isArray(value.pruned) || !isJsonObject(value.head)) return null;
  const h = value.head;
  if (
    typeof h.size !== 'number' || typeof h.keptSize !== 'number' || typeof h.keptRoot !== 'string' ||
    typeof h.agingSize !== 'number' || typeof h.agingRoot !== 'string' || typeof h.agingFrom !== 'number' ||
    typeof h.signedAt !== 'number' || typeof h.mac !== 'string'
  ) return null;
  const taken: Move['taken'] = [];
  for (const t of value.taken) {
    if (!isJsonObject(t) || typeof t.id !== 'string' || typeof t.kept !== 'boolean' || typeof t.seq !== 'number' || typeof t.leaf !== 'number' || typeof t.hash !== 'string') return null;
    taken.push({ id: t.id, kept: t.kept, seq: t.seq, leaf: t.leaf, hash: t.hash });
  }
  const tiles: Move['tiles'] = [];
  for (const t of value.tiles) {
    if (!isJsonObject(t) || typeof t.kept !== 'boolean' || typeof t.level !== 'number' || typeof t.number !== 'number' || typeof t.hashes !== 'string') return null;
    tiles.push({ kept: t.kept, level: t.level, number: t.number, hashes: t.hashes });
  }
  const refused = value.refused.filter((x): x is string => typeof x === 'string');
  const pruned = value.pruned.filter((x): x is string => typeof x === 'string');
  return {
    taken,
    refused,
    tiles,
    pruning: value.pruning,
    pruned,
    head: {
      size: h.size,
      keptSize: h.keptSize,
      keptRoot: h.keptRoot,
      agingSize: h.agingSize,
      agingRoot: h.agingRoot,
      agingFrom: h.agingFrom,
      signedAt: h.signedAt,
      mac: h.mac,
    },
  };
}

export function hydrateSignerCoreState(
  kept: ReadonlyMap<string, unknown>,
  defaultChecked: number,
): { readonly state: SignerCoreState; readonly initDiff: Map<string, unknown> } {
  const mirror = new Map<string, string>();
  const expected = new Set<string>();
  const signed = new Map<string, number>();
  let told = false;
  let drained = 0;
  const trees: Record<Tree, Edge> = { kept: Edge.empty(), aging: Edge.empty() };
  const last: Record<Tree, string | null> = { kept: null, aging: null };
  let moving: Move | null = null;
  let head: string | null = null;
  let agingFrom = 0;
  let walk: Walk = { tree: 'kept', block: 0, since: 0, ends: { kept: 0, aging: 0 } };
  let found: Finding[] = [];
  let stands: Finding[] = [];
  let checked = defaultChecked;
  const initDiff = new Map<string, unknown>();
  if (!kept.has('checked')) initDiff.set('checked', checked);

  for (const [key, value] of kept) {
    const space = key.indexOf(' ');
    const [kind, name] = space < 0 ? [key, ''] : [key.slice(0, space), key.slice(space + 1)];
    if (kind === 'row' && typeof value === 'string') mirror.set(name, value);
    else if (kind === 'expected') expected.add(name);
    else if (kind === 'told') told = true;
    else if (kind === 'signed') {
      if (typeof value === 'number') signed.set(name, value);
      else if (isJsonObject(value) && typeof value.databaseAt === 'number') signed.set(name, value.databaseAt);
    } else if (kind === 'moving') moving = parseMove(value);
    else if (kind === 'head' && typeof value === 'string') head = value;
    else if (kind === 'found') found = parseFindings(value);
    else if (kind === 'stands') stands = parseFindings(value);
    else if (kind === 'checked' && typeof value === 'number') checked = value;
    else if (kind === 'agingFrom' && typeof value === 'number') agingFrom = value;
    else if (kind === 'walk') {
      const parsed = parseWalk(value);
      if (parsed !== undefined) walk = parsed;
    } else if (kind === 'state' && isJsonObject(value)) {
      const rawDrained = typeof value.drained === 'number' ? value.drained : 0;
      const rawDbDrained = typeof value.databaseDrained === 'number' ? value.databaseDrained : 0;
      drained = Math.max(rawDrained, rawDbDrained);
      if (isJsonObject(value.trees)) {
        for (const tree of TREES) {
          const parsedTree = parseTreeState(value.trees[tree]);
          if (parsedTree !== undefined) {
            trees[tree] = parsedTree.edge;
            last[tree] = parsedTree.last;
          }
        }
      }
    }
  }
  return {
    state: { mirror, expected, told, signed, drained, trees, last, moving, head, agingFrom, walk, found, stands, checked, dead: false },
    initDiff,
  };
}

function serializeKeptState(trees: Readonly<Record<Tree, Edge>>, last: Readonly<Record<Tree, string | null>>, drained: number): Kept {
  return {
    drained,
    trees: {
      kept: { size: trees.kept.size, last: last.kept, tiles: trees.kept.edgeTiles().map(({ level, index, hashes }) => ({ level, index, hashes: hashes.toString('hex') })) },
      aging: { size: trees.aging.size, last: last.aging, tiles: trees.aging.edgeTiles().map(({ level, index, hashes }) => ({ level, index, hashes: hashes.toString('hex') })) },
    },
  };
}

function buildMove(
  trees: Readonly<Record<Tree, Edge>>,
  agingFrom: number,
  signedAt: number,
  move: Omit<Move, 'head'>,
  signHead: (head: Omit<MoveHead, 'mac'>) => string,
): { readonly move: Move; readonly head: string } {
  const { kept, aging } = trees;
  const unsignedHead: Omit<MoveHead, 'mac'> = {
    size: kept.size + aging.size,
    keptSize: kept.size,
    keptRoot: kept.root().toString('hex'),
    agingSize: aging.size,
    agingRoot: aging.root().toString('hex'),
    agingFrom,
    signedAt,
  };
  const signedHead: MoveHead = { ...unsignedHead, mac: signHead(unsignedHead) };
  return { move: { ...move, head: signedHead }, head: headRow(signedHead) };
}

export function stepSignerCore(state: SignerCoreState, event: SignerCoreEvent): SignerCoreStep {
  if (state.dead) throw new Error('this signer failed a step: open another');
  const kvDiff = new Map<string, unknown>();
  const newFindings: Finding[] = [];

  switch (event.type) {
    case 'fail':
      return { state: { ...state, dead: true }, kvDiff, newFindings };

    case 'wake': {
      if (state.signed.has(event.hex) || state.expected.has(event.hex)) {
        return { state, kvDiff, newFindings };
      }
      const expected = new Set(state.expected);
      expected.add(event.hex);
      kvDiff.set(`expected ${event.hex}`, true);
      let told = state.told;
      if (!told) {
        told = true;
        kvDiff.set('told', true);
      }
      return { state: { ...state, expected, told }, kvDiff, newFindings };
    }

    case 'sign': {
      if (state.moving !== null) throw new Error('the last run is not moved yet');
      const { snapshot, signedAt, signHead } = event;
      const mirror = new Map(state.mirror);
      const expected = new Set(state.expected);
      const signed = new Map(state.signed);
      const found = [...state.found];
      let stands = [...state.stands];
      const trees: Record<Tree, Edge> = { kept: cloneEdge(state.trees.kept), aging: cloneEdge(state.trees.aging) };
      const last: Record<Tree, string | null> = { kept: state.last.kept, aging: state.last.aging };
      let drained = state.drained;
      let moving: Move | null = state.moving;
      let head = state.head;

      const recordFinding = (kind: Finding['found'], of: string) => {
        const item: Finding = { found: kind, of };
        found.push(item);
        newFindings.push(item);
        kvDiff.set('found', [...found]);
      };

      const taken: Move['taken'] = [];
      const hashes: Record<Tree, Buffer[]> = { kept: [], aging: [] };
      const refused: string[] = [];
      const seen = new Set<string>();

      for (const row of snapshot.pending) {
        const { entry, hash, hex } = row;
        const issue: Finding['found'] | null =
          entry === undefined ? 'forged' : signed.has(hex) ? 'replayed' : entry.at + FRESH_MS < drained ? 'stale' : null;
        if (entry !== undefined) seen.add(hex);
        if (entry === undefined || issue !== null) {
          recordFinding(issue ?? 'forged', entry === undefined ? `pending:${row.id}` : hex);
          refused.push(row.id);
          continue;
        }
        if (entry.action === ADOPTION && trees.kept.size + hashes.kept.length === 0) {
          if (snapshot.rows === null) throw new Error("the adoption's entry is signed by a run that reads the rows it sealed");
          for (const [name, mac] of snapshot.rows) {
            mirror.set(name, mac);
            kvDiff.set(`row ${name}`, mac);
          }
        }
        for (const { row: name, was, now } of entry.rows) {
          if ((mirror.get(name) ?? null) !== was) recordFinding('rewritten', name);
          if (now === was) continue;
          if (now === null) mirror.delete(name);
          else mirror.set(name, now);
          kvDiff.set(`row ${name}`, now ?? undefined);
        }
        const tree = treeOf(row.kept);
        taken.push({
          id: row.id,
          kept: row.kept,
          seq: trees.kept.size + trees.aging.size + taken.length,
          leaf: trees[tree].size + hashes[tree].length,
          hash: hex,
        });
        hashes[tree].push(hash);
        signed.set(hex, entry.at);
        kvDiff.set(`signed ${hex}`, entry.at);
      }

      const gone = snapshot.drained ? [...snapshot.expected].filter((hex) => !seen.has(hex)) : [];
      for (const hex of gone) recordFinding('missing', hex);
      for (const hex of [...seen, ...gone]) {
        if (expected.delete(hex)) kvDiff.set(`expected ${hex}`, undefined);
      }

      if (snapshot.drained && snapshot.rows !== null && snapshot.ends !== null) {
        const snapshotRows = snapshot.rows;
        const snapshotEnds = snapshot.ends;
        const wrong = [...new Set([...snapshotRows.keys(), ...mirror.keys()])].filter((name) => snapshotRows.get(name) !== mirror.get(name));
        const nextStands: Finding[] = [
          ...(wrong.length > MOST_ROWS ? wrong.sort().slice(0, MOST_ROWS) : wrong).map((of): Finding => ({ found: 'row', of })),
          ...TREES.filter((tree) => snapshotEnds[tree].size !== trees[tree].size || snapshotEnds[tree].last !== last[tree]).map((of): Finding => ({ found: 'cut', of })),
          ...(snapshot.head === head ? [] : [{ found: 'row' as const, of: HEAD_ROW }]),
        ];
        const known = new Set([...stands, ...found].map(({ found: f, of }) => `${f} ${of}`));
        for (const { found: f, of } of nextStands) {
          if (!known.has(`${f} ${of}`)) recordFinding(f, of);
        }
        if (nextStands.length > 0 || stands.length > 0) kvDiff.set('stands', nextStands.length > 0 ? nextStands : undefined);
        stands = nextStands;
      }

      const tiles: Move['tiles'] = [];
      for (const tree of TREES) {
        for (const { level, index, hashes: tile } of trees[tree].append(hashes[tree])) {
          tiles.push({ kept: tree === 'kept', level, number: index, hashes: tile.toString('hex') });
        }
        const tail = hashes[tree].at(-1);
        if (tail !== undefined) last[tree] = tail.toString('hex');
      }

      if (snapshot.drained) {
        drained = Math.max(drained, snapshot.drainAt);
        for (const [hex, entryAt] of signed) {
          if (entryAt + FRESH_MS >= drained) continue;
          signed.delete(hex);
          kvDiff.set(`signed ${hex}`, undefined);
        }
      }

      if (taken.length > 0 || refused.length > 0) {
        const built = buildMove(trees, state.agingFrom, signedAt, { taken, refused, tiles, pruning: state.agingFrom, pruned: [] }, signHead);
        moving = built.move;
        head = built.head;
        kvDiff.set('moving', moving);
        kvDiff.set('head', head);
      }

      if (kvDiff.size > 0 || drained > state.drained) kvDiff.set('state', serializeKeptState(trees, last, drained));
      return {
        state: { ...state, mirror, expected, signed, drained, trees, last, moving, head, found, stands },
        kvDiff,
        newFindings,
      };
    }

    case 'moved': {
      if (state.moving === null) return { state, kvDiff, newFindings };
      const found = [...state.found];
      for (const { seq, hash } of state.moving.taken) {
        if (!event.presentSeqs.has(seq)) {
          const item: Finding = { found: 'lost', of: hash };
          found.push(item);
          newFindings.push(item);
          kvDiff.set('found', [...found]);
        }
      }
      kvDiff.set('moving', undefined);
      return { state: { ...state, found, moving: null }, kvDiff, newFindings };
    }

    case 'prune': {
      if (state.moving !== null) throw new Error('the last run is not moved yet');
      if (event.to <= state.agingFrom) return { state, kvDiff, newFindings };
      const built = buildMove(
        state.trees,
        event.to,
        event.signedAt,
        { taken: [], refused: [], tiles: [], pruning: state.agingFrom, pruned: [...event.tiles] },
        event.signHead,
      );
      kvDiff.set('agingFrom', event.to);
      kvDiff.set('moving', built.move);
      kvDiff.set('head', built.head);
      return { state: { ...state, agingFrom: event.to, moving: built.move, head: built.head }, kvDiff, newFindings };
    }

    case 'upkeep_done': {
      const found = [...state.found];
      for (const ofItem of event.lost) {
        const item: Finding = { found: 'lost', of: ofItem };
        found.push(item);
        newFindings.push(item);
        kvDiff.set('found', [...found]);
      }
      kvDiff.set('walk', event.walk);
      kvDiff.set('checked', event.checked);
      return { state: { ...state, found, walk: event.walk, checked: event.checked }, kvDiff, newFindings };
    }

    case 'resume': {
      if (!isSignerBlank(state)) throw new Error('only a signer whose storage is empty goes on from the database');
      const mirror = new Map(state.mirror);
      for (const [name, row] of event.mirror) {
        mirror.set(name, row);
        kvDiff.set(`row ${name}`, row);
      }
      kvDiff.set('agingFrom', event.agingFrom);
      kvDiff.set('head', event.head);
      kvDiff.set('state', serializeKeptState(event.trees, event.last, state.drained));
      return {
        state: {
          ...state,
          mirror,
          trees: { kept: cloneEdge(event.trees.kept), aging: cloneEdge(event.trees.aging) },
          last: { kept: event.last.kept, aging: event.last.aging },
          agingFrom: event.agingFrom,
          head: event.head,
        },
        kvDiff,
        newFindings,
      };
    }

    case 'take_findings': {
      const sentSet = new Set(event.sent);
      const found = state.found.filter((each) => !sentSet.has(each));
      if (event.sent.length > 0) kvDiff.set('found', found.length > 0 ? [...found] : undefined);
      let stands = state.stands;
      if (!event.reached && stands.length > 0) {
        stands = [];
        kvDiff.set('stands', undefined);
      }
      return { state: { ...state, found, stands }, kvDiff, newFindings };
    }
  }
}

export function stoppedFindings(adopted: boolean, checked: number, now: number): Alerted[] {
  return adopted && now - checked > STOPPED_MS ? [{ found: 'stopped', of: new Date(checked).toISOString() }] : [];
}

export function nextCheckDue(adopted: boolean, checked: number, asked: number, now: number): number {
  return adopted ? Math.max(checked, asked) + CHECK_MS : now + CHECK_MS;
}

export function shouldRunFullCheck(adopted: boolean, checked: number, asked: number, now: number): boolean {
  return now >= nextCheckDue(adopted, checked, asked, now);
}

export function canRetryAdoption(failed: { readonly at: number; readonly error: string } | null, now: number): boolean {
  return failed === null || now >= failed.at + ADOPT_AGAIN_MS;
}

export function shouldDropUndelivered(foundCount: number): boolean {
  return foundCount > KEEP;
}
