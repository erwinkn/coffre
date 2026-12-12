import { HASH_SIZE, nodeHash, treeHash, type Hash, type Nodes } from './tree.ts';

export const HEIGHT = 8;
export const WIDTH = 256;

export type TileKey = { level: number; index: number };
export type Tile = TileKey & { hashes: Buffer };

export const tileKey = (level: number, index: number) => `${level}/${index}`;

export function tileOf(level: number, index: number): { tile: TileKey; offset: number; count: number } {
  const t = Math.floor(level / HEIGHT);
  const count = 2 ** (level - t * HEIGHT);
  const first = index * count;
  return { tile: { level: t, index: Math.floor(first / WIDTH) }, offset: first % WIDTH, count };
}

export function nodesFrom(tiles: ReadonlyMap<string, Buffer>): Nodes {
  return (level, index) => {
    const { tile, offset, count } = tileOf(level, index);
    const hashes = tiles.get(tileKey(tile.level, tile.index));
    if (hashes === undefined || hashes.length < (offset + count) * HASH_SIZE) {
      throw new Error(`tile ${tile.level}/${tile.index} lacks node ${level}/${index}`);
    }
    const layer: Hash[] = [];
    for (let i = 0; i < count; i += 1) layer.push(hashes.subarray((offset + i) * HASH_SIZE, (offset + i + 1) * HASH_SIZE));
    return hashUp(layer);
  };
}

function hashUp(hashes: readonly Hash[]): Hash {
  let layer = hashes;
  while (layer.length > 1) {
    const up: Hash[] = [];
    for (let i = 0; i < layer.length; i += 2) up.push(nodeHash(layer[i]!, layer[i + 1]!));
    layer = up;
  }
  return Buffer.from(layer[0]!);
}

export function tilesFor(compute: (nodes: Nodes) => unknown): TileKey[] {
  const seen = new Map<string, TileKey>();
  compute((level, index) => {
    const { tile } = tileOf(level, index);
    seen.set(tileKey(tile.level, tile.index), tile);
    return Buffer.alloc(HASH_SIZE);
  });
  return [...seen.values()];
}

export function tileMap(tiles: readonly Tile[]): Map<string, Buffer> {
  return new Map(tiles.map((t) => [tileKey(t.level, t.index), t.hashes]));
}

export function edgeOf(size: number): (TileKey & { width: number })[] {
  const edge: (TileKey & { width: number })[] = [];
  for (let t = 0; ; t += 1) {
    const below = Math.floor(size / 2 ** (t * HEIGHT));
    edge.push({ level: t, index: Math.floor(below / WIDTH), width: below % WIDTH });
    if (below < WIDTH) return edge;
  }
}

export class Edge {
  size: number;
  private tiles: Hash[][];

  private constructor(size: number, tiles: Hash[][]) {
    this.size = size;
    this.tiles = tiles;
  }

  static empty(): Edge {
    return new Edge(0, [[]]);
  }

  static load(size: number, stored: ReadonlyMap<string, Buffer>): Edge {
    const tiles = edgeOf(size).map(({ level, index, width }) => {
      if (width === 0) return [];
      const hashes = stored.get(tileKey(level, index));
      if (hashes === undefined || hashes.length < width * HASH_SIZE) throw new Error(`edge tile ${level}/${index} missing or short`);
      return Array.from({ length: width }, (_, i) => Buffer.from(hashes.subarray(i * HASH_SIZE, (i + 1) * HASH_SIZE)));
    });
    return new Edge(size, tiles);
  }

  clone(): Edge {
    return new Edge(this.size, this.tiles.map((t) => [...t]));
  }

  append(leaves: readonly Hash[]): Tile[] {
    const changed: Tile[] = [];
    const grew = new Set<number>();
    for (const leaf of leaves) {
      let hash = leaf;
      for (let t = 0; ; t += 1) {
        const tile = (this.tiles[t] ??= []);
        tile.push(hash);
        if (tile.length < WIDTH) {
          grew.add(t);
          break;
        }
        changed.push({ level: t, index: Math.floor(this.size / 2 ** ((t + 1) * HEIGHT)), hashes: Buffer.concat(tile) });
        grew.delete(t);
        hash = hashUp(tile);
        this.tiles[t] = [];
      }
      this.size += 1;
    }
    for (const t of grew) changed.push({ level: t, index: Math.floor(this.size / 2 ** ((t + 1) * HEIGHT)), hashes: Buffer.concat(this.tiles[t]!) });
    return changed;
  }

  root(): Hash {
    return treeHash(nodesFrom(tileMap(this.edgeTiles())), this.size);
  }

  edgeTiles(): Tile[] {
    return edgeOf(this.size).map(({ level, index }) => ({ level, index, hashes: Buffer.concat(this.tiles[level] ?? []) }));
  }
}
