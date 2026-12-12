import { createHash } from 'node:crypto';

export type Hash = Buffer;

export const HASH_SIZE = 32;

const LEAF = Buffer.from([0]);
const NODE = Buffer.from([1]);

export function leafHash(data: Uint8Array): Hash {
  return createHash('sha256').update(LEAF).update(data).digest();
}

export function nodeHash(left: Hash, right: Hash): Hash {
  return createHash('sha256').update(NODE).update(left).update(right).digest();
}

export const EMPTY_ROOT: Hash = createHash('sha256').digest();

export type Nodes = (level: number, index: number) => Hash;

function split(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

const log2 = (n: number) => Math.round(Math.log2(n));

export const isPowerOfTwo = (n: number) => n > 0 && 2 ** log2(n) === n;

export function rangeHash(nodes: Nodes, start: number, n: number): Hash {
  if (n === 0) return EMPTY_ROOT;
  if (isPowerOfTwo(n) && start % n === 0) return nodes(log2(n), start / n);
  const k = split(n);
  return nodeHash(rangeHash(nodes, start, k), rangeHash(nodes, start + k, n - k));
}

export function treeHash(nodes: Nodes, size: number): Hash {
  return rangeHash(nodes, 0, size);
}

export function inclusionProof(nodes: Nodes, m: number, n: number): Hash[] {
  if (!Number.isSafeInteger(m) || m < 0 || m >= n) throw new Error(`leaf ${m} is not in a tree of ${n}`);
  const path: Hash[] = [];
  const walk = (m: number, start: number, n: number): void => {
    if (n === 1) return;
    const k = split(n);
    if (m < k) {
      walk(m, start, k);
      path.push(rangeHash(nodes, start + k, n - k));
    } else {
      walk(m - k, start + k, n - k);
      path.push(rangeHash(nodes, start, k));
    }
  };
  walk(m, 0, n);
  return path;
}

export function consistencyProof(nodes: Nodes, m: number, n: number): Hash[] {
  if (!Number.isSafeInteger(m) || m < 0 || m > n) throw new Error(`no consistency from ${m} to ${n}`);
  if (m === 0 || m === n) return [];
  const path: Hash[] = [];
  const sub = (m: number, start: number, n: number, whole: boolean): void => {
    if (m === n) {
      if (!whole) path.push(rangeHash(nodes, start, n));
      return;
    }
    const k = split(n);
    if (m <= k) {
      sub(m, start, k, whole);
      path.push(rangeHash(nodes, start + k, n - k));
    } else {
      sub(m - k, start + k, n - k, false);
      path.push(rangeHash(nodes, start, k));
    }
  };
  sub(m, 0, n, true);
  return path;
}

export function verifyInclusion(leaf: Hash, m: number, n: number, proof: readonly Hash[], root: Hash): boolean {
  if (!Number.isSafeInteger(m) || !Number.isSafeInteger(n) || m < 0 || m >= n) return false;
  let fn = m;
  let sn = n - 1;
  let r = leaf;
  for (const p of proof) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      r = nodeHash(p, r);
      if (fn % 2 === 0) {
        while (fn % 2 === 0 && fn !== 0) {
          fn = Math.floor(fn / 2);
          sn = Math.floor(sn / 2);
        }
      }
    } else {
      r = nodeHash(r, p);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  return sn === 0 && r.equals(root);
}

export function verifyConsistency(m: number, n: number, first: Hash, second: Hash, proof: readonly Hash[]): boolean {
  if (!Number.isSafeInteger(m) || !Number.isSafeInteger(n) || m < 0 || m > n) return false;
  if (m === 0) return proof.length === 0 && first.equals(EMPTY_ROOT) && (n > 0 || second.equals(EMPTY_ROOT));
  if (m === n) return proof.length === 0 && first.equals(second);
  const path = isPowerOfTwo(m) ? [first, ...proof] : [...proof];
  if (path.length === 0) return false;
  let fn = m - 1;
  let sn = n - 1;
  while (fn % 2 === 1) {
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  let fr = path[0]!;
  let sr = path[0]!;
  for (const c of path.slice(1)) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      fr = nodeHash(c, fr);
      sr = nodeHash(c, sr);
      if (fn % 2 === 0) {
        while (fn % 2 === 0 && fn !== 0) {
          fn = Math.floor(fn / 2);
          sn = Math.floor(sn / 2);
        }
      }
    } else {
      sr = nodeHash(sr, c);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  return sn === 0 && fr.equals(first) && sr.equals(second);
}
