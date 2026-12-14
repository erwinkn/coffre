import type { Generation } from '@coffre/core/recipe';
import type { Sensitivity } from '../shared/models.ts';
import { stricter } from './sensitivity.ts';

export type Companion = { key: string; value: string; sensitivity?: 'secret' | 'sensitive' };

export type SecretDraft = { id: number; key: string; value: string; companion?: Companion | undefined; recipe?: string | undefined; sensitivity: Sensitivity };
export type SecretChange = { key: string; value: string | null; archived: boolean; companion?: Companion | undefined; recipe?: string | undefined; sensitivity?: Sensitivity | undefined };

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

type ValueEdit = { recipe?: string | undefined; companion?: Companion | undefined; sensitivity?: Sensitivity | undefined };

const generationOf = (key: string, edit: ValueEdit): Generation | undefined =>
  edit.recipe === undefined ? undefined : edit.companion === undefined ? { recipe: edit.recipe } : { recipe: edit.recipe, pair: { private: key, public: edit.companion.key.trim() } };

const levelOf = (edit: ValueEdit): Sensitivity =>
  edit.sensitivity === 'sensitive' || (edit.sensitivity === 'plain' && edit.recipe === undefined) ? edit.sensitivity : 'secret';

function levelsNow(active: readonly ActiveSecret[], changes: Readonly<Record<string, SecretChange>>): Map<string, Sensitivity | null> {
  const out = new Map<string, Sensitivity | null>();
  for (const entry of active) {
    const change = secretChangeFor(changes, entry.key);
    if (!change?.archived) out.set(change?.key.trim() ?? entry.key, entry.sensitivity ?? null);
  }
  return out;
}

export function patchOf(
  active: readonly ActiveSecret[],
  drafts: readonly SecretDraft[],
  changes: Readonly<Record<string, SecretChange>>,
  now = levelsNow(active, changes),
): SecretPatch {
  const patch = new Map<string, SecretPatch[string]>();
  function write(key: string, value: string, edit: ValueEdit) {
    const generated = generationOf(key, edit);
    const entry = (each: string, sensitivity: Sensitivity) =>
      generated === undefined || sensitivity === 'plain' ? { value: each, sensitivity } : { value: each, generated, sensitivity };
    patch.set(key, entry(value, levelOf(edit)));
    const { companion } = edit;
    if (companion !== undefined) {
      const level = companion.sensitivity ?? (now.get(companion.key.trim()) === 'sensitive' ? 'sensitive' : 'secret');
      patch.set(companion.key.trim(), entry(companion.value, level));
    }
  }
  for (const entry of active) {
    const change = secretChangeFor(changes, entry.key);
    if (change === undefined) continue;
    const key = change.key.trim();
    if (change.archived) patch.set(entry.key, null);
    else if (change.value !== null) write(key, change.value, change);
    else if (change.sensitivity !== undefined) patch.set(key, { sensitivity: change.sensitivity });
  }
  for (const draft of drafts) write(draft.key.trim(), draft.value, draft);
  return Object.fromEntries(patch);
}

export function madeSensitive(active: readonly ActiveSecret[], drafts: readonly SecretDraft[], changes: Readonly<Record<string, SecretChange>>): string[] {
  const now = levelsNow(active, changes);
  return Object.entries(patchOf(active, drafts, changes, now))
    .filter(([key, write]) => write !== null && write.sensitivity === 'sensitive' && now.get(key) !== 'sensitive')
    .map(([key]) => key);
}

type SecretEditOperations = { rename: (key: string, nextKey: string) => Promise<void>; write: (patch: SecretPatch) => Promise<void> };
type PlannedEdit = { sourceKey: string; change: SecretChange };

export const secretChangeFor = (changes: Readonly<Record<string, SecretChange>>, key: string): SecretChange | undefined =>
  Object.hasOwn(changes, key) ? changes[key] : undefined;

export type SecretEditBatchResult = { applied: number; drafts: SecretDraft[]; changes: Record<string, SecretChange>; error: unknown | null };

export function companionsOf(active: readonly ActiveSecret[], drafts: readonly SecretDraft[], changes: Readonly<Record<string, SecretChange>>): Companion[] {
  return [
    ...drafts.flatMap((draft) => (draft.companion === undefined ? [] : [draft.companion])),
    ...active.flatMap((entry) => {
      const change = secretChangeFor(changes, entry.key);
      return change === undefined || change.archived || change.value === null || change.companion === undefined ? [] : [change.companion];
    }),
  ];
}

export function hasSecretEditConflict(active: readonly ActiveSecret[], drafts: readonly SecretDraft[], changes: Readonly<Record<string, SecretChange>>): boolean {
  const finalActiveKeys = active
    .filter((entry) => !secretChangeFor(changes, entry.key)?.archived)
    .map((entry) => secretChangeFor(changes, entry.key)?.key.trim() ?? entry.key);
  if (new Set(finalActiveKeys).size !== finalActiveKeys.length) return true;

  const draftKeys = [...drafts, ...companionsOf(active, drafts, changes)].map((draft) => draft.key.trim());
  if (new Set(draftKeys).size !== draftKeys.length) return true;

  const valueEditTargets = new Set(
    active.flatMap((entry) => {
      const change = secretChangeFor(changes, entry.key);
      return change !== undefined && !change.archived && (change.value !== null || change.sensitivity !== undefined) ? [change.key.trim()] : [];
    }),
  );
  if (draftKeys.some((key) => valueEditTargets.has(key))) return true;

  const archivedKeys = new Set(active.filter((entry) => secretChangeFor(changes, entry.key)?.archived).map((entry) => entry.key));
  return draftKeys.some((key) => archivedKeys.has(key));
}

export async function applySecretEditBatch({ active, drafts, changes, operations }: {
  active: readonly ActiveSecret[];
  drafts: readonly SecretDraft[];
  changes: Readonly<Record<string, SecretChange>>;
  operations: SecretEditOperations;
}): Promise<SecretEditBatchResult> {
  const plan = planEdits(active, drafts, changes);
  if (plan instanceof Error) return { applied: 0, drafts: [...drafts], changes: { ...changes }, error: plan };

  const remaining = new Map(Object.entries(changes));
  let applied = 0;
  const patch = patchOf(active, drafts, changes);
  const renames = plan.filter(({ sourceKey, change }) => !change.archived && change.key.trim() !== sourceKey);
  const runRename = async (index: number): Promise<void> => {
    const step = renames[index];
    if (step === undefined) return;
    const key = step.change.key.trim();
    await operations.rename(step.sourceKey, key);
    remaining.delete(step.sourceKey);
    applied += 1;
    if (step.change.value !== null || step.change.sensitivity !== undefined) remaining.set(key, { ...step.change, key });
    await runRename(index + 1);
  };
  try {
    await runRename(0);
    const written = Object.keys(patch).length;
    if (written > 0) await operations.write({ ...patch });
    return { applied: applied + written, drafts: [], changes: {}, error: null };
  } catch (error) {
    return { applied, drafts: [...drafts], changes: Object.fromEntries(remaining), error };
  }
}

function planEdits(active: readonly ActiveSecret[], drafts: readonly SecretDraft[], changes: Readonly<Record<string, SecretChange>>): PlannedEdit[] | Error {
  const activeKeys = new Set(active.map((entry) => entry.key));
  const archivedKeys = new Set(active.filter((entry) => secretChangeFor(changes, entry.key)?.archived).map((entry) => entry.key));
  const restoredByDraft = [...drafts, ...companionsOf(active, drafts, changes)].find((draft) => archivedKeys.has(draft.key.trim()));
  if (restoredByDraft) return new Error(`${restoredByDraft.key.trim()}: cannot archive and write the same key in one save`);

  const renames = new Map<string, SecretChange>();
  const otherEdits: PlannedEdit[] = [];
  for (const entry of active) {
    const change = secretChangeFor(changes, entry.key);
    if (change === undefined) continue;
    if (!change.archived && change.key.trim() !== entry.key) renames.set(entry.key, change);
    else otherEdits.push({ sourceKey: entry.key, change });
  }
  for (const [sourceKey, change] of renames) {
    const destination = change.key.trim();
    if (activeKeys.has(destination) && !renames.has(destination)) return new Error(`${sourceKey}: ${destination} is already in use`);
  }

  const orderedRenames: PlannedEdit[] = [];
  const freedKeys = new Set<string>();
  while (renames.size > 0) {
    const ready = [...renames].find(([, change]) => {
      const destination = change.key.trim();
      return !activeKeys.has(destination) || freedKeys.has(destination);
    });
    if (!ready) return new Error('Secret renames contain a cycle. Save them in separate steps.');
    const [sourceKey, change] = ready;
    renames.delete(sourceKey);
    freedKeys.add(sourceKey);
    orderedRenames.push({ sourceKey, change });
  }
  return [...orderedRenames, ...otherEdits];
}
