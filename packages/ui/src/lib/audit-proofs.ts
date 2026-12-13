import type { AuditEntryView, RouteOutput } from '@coffre/client';

export type Proof = AuditEntryView['proof'];
export type Head = RouteOutput<'GET /audit'>['head'];

export function proofOf(proofs: readonly Proof[]): Proof {
  return proofs.includes('failed') ? 'failed' : proofs.includes('unproven') ? 'unproven' : 'proven';
}

export type Proved = Map<string, Set<number>>;

const headKey = (head: NonNullable<Head>) => `${head.size}@${head.signedAt}`;

export function shownProofs(proved: Proved, head: Head, entries: readonly AuditEntryView[]): Map<number, Proof> {
  const seen = head === null ? undefined : proved.get(headKey(head));
  return new Map(entries.map((entry) => [entry.seq, entry.proof === 'unproven' && seen?.has(entry.seq) ? 'failed' : entry.proof]));
}

export function remember(proved: Proved, head: Head, entries: readonly AuditEntryView[]): boolean {
  if (head === null) return false;
  const key = headKey(head);
  const existing = proved.get(key);
  let seen: Set<number> | undefined;
  for (const entry of entries) {
    if (entry.proof !== 'proven' || existing?.has(entry.seq) || seen?.has(entry.seq)) continue;
    if (seen === undefined) {
      seen = new Set(existing);
      proved.set(key, seen);
    }
    seen.add(entry.seq);
  }
  return seen !== undefined;
}
