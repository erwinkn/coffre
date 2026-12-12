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

export function remember(proved: Proved, head: Head, entries: readonly AuditEntryView[]): void {
  if (head === null) return;
  const key = headKey(head);
  const seen = proved.get(key) ?? new Set<number>();
  for (const entry of entries) if (entry.proof === 'proven') seen.add(entry.seq);
  proved.set(key, seen);
}
