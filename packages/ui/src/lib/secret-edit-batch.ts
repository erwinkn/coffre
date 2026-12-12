import type { Generation } from '@coffre/core/recipe';
import type { Sensitivity } from '../shared/models.ts';
import { stricter } from './sensitivity.ts';

export type Companion = { key: string; value: string; sensitivity?: 'secret' | 'sensitive' };

export type SecretDraft = {
  id: number;
  key: string;
  value: string;
  companion?: Companion;
  recipe?: string;
  sensitivity: Sensitivity;
};

export type SecretChange = {
  key: string;
  value: string | null;
  archived: boolean;
  companion?: Companion;
  recipe?: string;
  sensitivity?: Sensitivity;
};

export function valueEdit(
  from: { start: string; level: Sensitivity | null },
  next: { value: string | null; sensitivity: Sensitivity },
): Pick<SecretChange, 'value' | 'sensitivity'> {
  const level = from.level ?? 'secret';
  const opened = stricter(level, next.sensitivity) ? '' : from.start;
  const value = next.value === opened ? null : next.value;
  return { value, sensitivity: value === null && next.sensitivity === level ? undefined : next.sensitivity };
}

type ActiveSecret = { key: string; sensitivity?: Sensitivity | null };

export type SecretPatch = Record<
  string,
  | { value: string; sensitivity: Sensitivity }
  | { value: string; generated: Generation; sensitivity: 'secret' | 'sensitive' }
  | { sensitivity: Sensitivity }
  | null
>;

function generationOf(key: string, edit: { recipe?: string; companion?: Companion }): Generation | undefined {
  if (edit.recipe === undefined) return undefined;
  return edit.companion === undefined
    ? { recipe: edit.recipe }
    : { recipe: edit.recipe, pair: { private: key, public: edit.companion.key.trim() } };
}

type ValueEdit = { recipe?: string; companion?: Companion; sensitivity?: Sensitivity };

function levelOf(edit: ValueEdit): 'secret' | 'sensitive' | 'plain' {
  return edit.sensitivity === 'sensitive' || (edit.sensitivity === 'plain' && edit.recipe === undefined) ? edit.sensitivity : 'secret';
}

function levelsNow(
  active: readonly ActiveSecret[],
  changes: Readonly<Record<string, SecretChange>>,
): Map<string, Sensitivity | null> {
  const out = new Map<string, Sensitivity | null>();
  for (const entry of active) {
    const change = secretChangeFor(changes, entry.key);
    if (change?.archived) continue;
    out.set(change?.key.trim() ?? entry.key, entry.sensitivity ?? null);
  }
  return out;
}

function companionLevel(companion: Companion, now: ReadonlyMap<string, Sensitivity | null>): 'secret' | 'sensitive' {
  return companion.sensitivity ?? (now.get(companion.key.trim()) === 'sensitive' ? 'sensitive' : 'secret');
}

export function patchOf(
  active: readonly ActiveSecret[],
  drafts: readonly SecretDraft[],
  changes: Readonly<Record<string, SecretChange>>,
  now = levelsNow(active, changes),
): SecretPatch {
  const patch: SecretPatch = Object.create(null);
  function write(key: string, value: string, edit: ValueEdit) {
    const generated = generationOf(key, edit);
    const entry = (each: string, sensitivity: Sensitivity) => (generated === undefined || sensitivity === 'plain'
      ? { value: each, sensitivity }
      : { value: each, generated, sensitivity });
    patch[key] = entry(value, levelOf(edit));
    const { companion } = edit;
    if (companion !== undefined) patch[companion.key.trim()] = entry(companion.value, companionLevel(companion, now));
  }

  for (const entry of active) {
    const change = secretChangeFor(changes, entry.key);
    if (change === undefined) continue;
    const key = change.key.trim();
    if (change.archived) patch[entry.key] = null;
    else if (change.value !== null) write(key, change.value, change);
    else if (change.sensitivity !== undefined) patch[key] = { sensitivity: change.sensitivity };
  }
  for (const draft of drafts) write(draft.key.trim(), draft.value, draft);
  return patch;
}

export function madeSensitive(
  active: readonly ActiveSecret[],
  drafts: readonly SecretDraft[],
  changes: Readonly<Record<string, SecretChange>>,
): string[] {
  const now = levelsNow(active, changes);
  return Object.entries(patchOf(active, drafts, changes, now))
    .filter(([key, write]) => write !== null && write.sensitivity === 'sensitive' && now.get(key) !== 'sensitive')
    .map(([key]) => key);
}

type SecretEditOperations = {
  rename: (key: string, nextKey: string) => Promise<void>;
  write: (patch: SecretPatch) => Promise<void>;
};

type PlannedEdit = { sourceKey: string; change: SecretChange };

export function secretChangeFor(
  changes: Readonly<Record<string, SecretChange>>,
  key: string,
): SecretChange | undefined {
  return Object.hasOwn(changes, key) ? changes[key] : undefined;
}

export type SecretEditBatchResult = {
  applied: number;
  drafts: SecretDraft[];
  changes: Record<string, SecretChange>;
  error: unknown | null;
};

export function companionsOf(
  active: readonly ActiveSecret[],
  drafts: readonly SecretDraft[],
  changes: Readonly<Record<string, SecretChange>>,
): Companion[] {
  return [
    ...drafts.flatMap((draft) => (draft.companion === undefined ? [] : [draft.companion])),
    ...active.flatMap((entry) => {
      const change = secretChangeFor(changes, entry.key);
      return change === undefined || change.archived || change.value === null || change.companion === undefined
        ? []
        : [change.companion];
    }),
  ];
}

export function hasSecretEditConflict(
  active: readonly ActiveSecret[],
  drafts: readonly SecretDraft[],
  changes: Readonly<Record<string, SecretChange>>,
): boolean {
  const finalActiveKeys = active
    .filter((entry) => !secretChangeFor(changes, entry.key)?.archived)
    .map((entry) => secretChangeFor(changes, entry.key)?.key.trim() ?? entry.key);
  if (new Set(finalActiveKeys).size !== finalActiveKeys.length) return true;

  const draftKeys = [...drafts, ...companionsOf(active, drafts, changes)].map((draft) => draft.key.trim());
  if (new Set(draftKeys).size !== draftKeys.length) return true;

  const valueEditTargets = new Set(
    active.flatMap((entry) => {
      const change = secretChangeFor(changes, entry.key);
      return change !== undefined && !change.archived && (change.value !== null || change.sensitivity !== undefined)
        ? [change.key.trim()]
        : [];
    }),
  );
  if (draftKeys.some((key) => valueEditTargets.has(key))) return true;

  const archivedKeys = new Set(
    active
      .filter((entry) => secretChangeFor(changes, entry.key)?.archived)
      .map((entry) => entry.key),
  );
  return draftKeys.some((key) => archivedKeys.has(key));
}

export async function applySecretEditBatch({
  active,
  drafts,
  changes,
  operations,
}: {
  active: readonly ActiveSecret[];
  drafts: readonly SecretDraft[];
  changes: Readonly<Record<string, SecretChange>>;
  operations: SecretEditOperations;
}): Promise<SecretEditBatchResult> {
  const plan = planEdits(active, drafts, changes);
  if (plan instanceof Error) {
    return { applied: 0, drafts: [...drafts], changes: { ...changes }, error: plan };
  }

  const remainingChanges: Record<string, SecretChange> = Object.assign(Object.create(null), changes);
  let applied = 0;
  const patch = patchOf(active, drafts, changes);
  try {
    for (const { sourceKey, change } of plan) {
      const key = change.key.trim();
      if (change.archived || key === sourceKey) continue;
      await operations.rename(sourceKey, key);
      delete remainingChanges[sourceKey];
      applied += 1;
      if (change.value !== null || change.sensitivity !== undefined) remainingChanges[key] = { ...change, key };
    }

    const written = Object.keys(patch).length;
    if (written > 0) await operations.write({ ...patch });
    return { applied: applied + written, drafts: [], changes: {}, error: null };
  } catch (error) {
    return { applied, drafts: [...drafts], changes: { ...remainingChanges }, error };
  }
}

function planEdits(
  active: readonly ActiveSecret[],
  drafts: readonly SecretDraft[],
  changes: Readonly<Record<string, SecretChange>>,
): PlannedEdit[] | Error {
  const activeKeys = new Set(active.map((entry) => entry.key));
  const archivedKeys = new Set(
    active
      .filter((entry) => secretChangeFor(changes, entry.key)?.archived)
      .map((entry) => entry.key),
  );
  const restoredByDraft = [...drafts, ...companionsOf(active, drafts, changes)].find((draft) =>
    archivedKeys.has(draft.key.trim()),
  );
  if (restoredByDraft) {
    return new Error(
      `${restoredByDraft.key.trim()}: cannot archive and write the same key in one save`,
    );
  }

  const renames = new Map<string, SecretChange>();
  const otherEdits: PlannedEdit[] = [];
  for (const entry of active) {
    const change = secretChangeFor(changes, entry.key);
    if (change === undefined) continue;
    if (!change.archived && change.key.trim() !== entry.key) {
      renames.set(entry.key, change);
    } else {
      otherEdits.push({ sourceKey: entry.key, change });
    }
  }

  for (const [sourceKey, change] of renames) {
    const destination = change.key.trim();
    if (activeKeys.has(destination) && !renames.has(destination)) {
      return new Error(`${sourceKey}: ${destination} is already in use`);
    }
  }

  const orderedRenames: PlannedEdit[] = [];
  const freedKeys = new Set<string>();
  while (renames.size > 0) {
    const ready = [...renames].find(([, change]) => {
      const destination = change.key.trim();
      return !activeKeys.has(destination) || freedKeys.has(destination);
    });
    if (!ready) {
      return new Error('Secret renames contain a cycle. Save them in separate steps.');
    }
    const [sourceKey, change] = ready;
    renames.delete(sourceKey);
    freedKeys.add(sourceKey);
    orderedRenames.push({ sourceKey, change });
  }

  return [...orderedRenames, ...otherEdits];
}
