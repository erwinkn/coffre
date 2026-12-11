import type { SecretKey } from '@coffre/client';
import type { Generation, KeyPairNames } from '@coffre/core/recipe';

/**
 * A listed key's recipe, as far as the page may act on it: a key pair's
 * only while the list holds both its halves, live, each saying the same of
 * the pair. The server lists a pair by that rule; this holds the page to it
 * between a change shown at once and the list read back, while a value
 * typed over one half, or an archive, has not reached the other half yet.
 */
export function indexGenerations(entries: readonly SecretKey[]) {
  // Overlapping saves can show several rows under one name. Any live
  // match counts, even when the first row describes a different pair.
  const members = new Set<string>();
  const member = (key: string, recipe: string, pair: KeyPairNames) =>
    JSON.stringify([key, recipe, pair.private, pair.public]);
  for (const { key, generated, archived } of entries) {
    if (!archived && generated?.pair !== undefined) members.add(member(key, generated.recipe, generated.pair));
  }
  return function liveGeneration({ generated }: SecretKey): Generation | null {
    if (generated === null || generated.pair === undefined) return generated;
    const { pair, recipe } = generated;
    return members.has(member(pair.private, recipe, pair)) && members.has(member(pair.public, recipe, pair))
      ? generated
      : null;
  };
}

/**
 * The list after keys were renamed, `from` to `to`: each pair names its
 * halves as they are now, in both halves, as the server lists them.
 */
export function renamePairs(entries: readonly SecretKey[], renames: ReadonlyMap<string, string>): readonly SecretKey[] {
  if (renames.size === 0) return entries;
  const now = (key: string) => renames.get(key) ?? key;
  return entries.map((entry) =>
    entry.generated?.pair === undefined
      ? entry
      : {
          ...entry,
          generated: {
            ...entry.generated,
            pair: { private: now(entry.generated.pair.private), public: now(entry.generated.pair.public) },
          },
        },
  );
}

/** The keys regenerating a key writes: itself, or a key pair's two halves. */
export function regeneratedKeys(key: string, generated: Generation): string[] {
  return generated.pair === undefined ? [key] : [generated.pair.private, generated.pair.public];
}

/**
 * Whether a key's Regenerate waits: while the key, or either half of its
 * pair, is busy, being edited or with a save on its way. A regenerate
 * addresses keys by name, so one sent beside a rename of a half could land
 * on either side of it: before, and the rename fails with the old name
 * holding the old private key beside a new public key; after, and it
 * writes the old name again. Regenerate's own save marks every key it
 * writes busy (`regenerateSecret`), so neither half is edited meanwhile.
 */
export function regenerateWaits(key: string, generated: Generation, busy: (key: string) => boolean): boolean {
  return [key, ...regeneratedKeys(key, generated)].some(busy);
}
