import type { SecretKey } from '@coffre/client';
import type { Generation, KeyPairNames } from '@coffre/core/recipe';

export function indexGenerations(entries: readonly SecretKey[]) {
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

export function regeneratedKeys(key: string, generated: Generation): string[] {
  return generated.pair === undefined ? [key] : [generated.pair.private, generated.pair.public];
}

export function regenerateWaits(key: string, generated: Generation, busy: (key: string) => boolean): boolean {
  return [key, ...regeneratedKeys(key, generated)].some(busy);
}
