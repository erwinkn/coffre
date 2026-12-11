import { byFolder, type SecretKey } from '@coffre/client';

import { indexGenerations } from './recipes.ts';
import type { SecretDraft } from './secret-edit-batch.ts';

/** Number the complete ledger before filtering or sorting it for display. */
export function indexLedger(keys: readonly SecretKey[], drafts: readonly SecretDraft[]) {
  const versions = new Map<string, number | null>();
  for (const entry of keys) {
    // Drafts can also write archived names. Keep the first match, even a null version.
    if (!versions.has(entry.key)) versions.set(entry.key, entry.version);
  }

  const active = byFolder(keys.filter((entry) => !entry.archived)).flatMap(([, entries]) => entries);
  const ordinals = new Map<SecretKey, number>();
  const activeByName = new Map<string, SecretKey>();
  for (const [index, entry] of active.entries()) {
    if (!ordinals.has(entry)) ordinals.set(entry, index + 1);
    if (!activeByName.has(entry.key)) activeByName.set(entry.key, entry);
  }

  const draftNames = new Set<string>();
  for (const draft of drafts) {
    draftNames.add(draft.key.trim());
    if (draft.companion !== undefined) draftNames.add(draft.companion.key.trim());
  }
  return { active, ordinals, versions, activeByName, draftNames, liveGeneration: indexGenerations(active) };
}

/**
 * How an environment's table is ordered: by name, as listed, or by when
 * each value was written, ascending the oldest first.
 */
export type Sort = { by: 'key' | 'written'; descending: boolean };

/**
 * The keys in `sort`'s order, from the listing's, by name. By age, those
 * without a value come last either way, and keys written together keep
 * their names' order.
 */
export function sortKeys(entries: SecretKey[], sort: Sort): SecretKey[] {
  if (sort.by === 'key') return sort.descending ? [...entries].reverse() : entries;
  const direction = sort.descending ? -1 : 1;
  return [...entries].sort((a, b) => {
    if (a.updatedAt === b.updatedAt) return 0;
    if (a.updatedAt === null) return 1;
    if (b.updatedAt === null) return -1;
    return a.updatedAt < b.updatedAt ? -direction : direction;
  });
}
