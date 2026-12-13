import type { SaveSecretsVars } from './changes.ts';
import { secretChangeFor, type SecretChange, type SecretDraft } from './secret-edit-batch.ts';

export type Surface =
  | { kind: 'history' | 'lent' | 'move' | 'reference' | 'regenerate' | 'archive' | 'hide' | 'show'; row: string }
  | { kind: 'break'; row: string; path: string }
  | { kind: 'generate'; row: string | number }
  | { kind: 'sensitive'; keys: string[]; batch: SaveSecretsVars; row?: string | number }
  | { kind: 'folder' | 'import' };

export type Edits = Pick<SaveSecretsVars, 'drafts' | 'changes'>;
export type Editor = Edits & {
  editing: ReadonlySet<string>;
  surface: Surface | null;
  saveError: string | null;
};

export type Action =
  | { type: 'surface'; surface: Surface | null }
  | { type: 'add'; draft: SecretDraft }
  | { type: 'draft'; id: number; patch: Partial<SecretDraft> }
  | { type: 'edit' | 'archive'; key: string }
  | { type: 'patch'; key: string; patch: Partial<SecretChange> }
  | { type: 'discard'; row?: number | string }
  | { type: 'recover'; left: Edits; error: string };

export const emptyEditor: Editor = { drafts: [], changes: {}, editing: new Set(), surface: null, saveError: null };

export function editor(state: Editor, action: Action): Editor {
  const { drafts, changes, editing } = state;
  switch (action.type) {
    case 'surface':
      return { ...state, surface: action.surface };
    case 'add':
      return { ...state, drafts: [...drafts, action.draft] };
    case 'draft':
      return { ...state, drafts: drafts.map((draft) => (draft.id === action.id ? { ...draft, ...action.patch } : draft)) };
    case 'edit':
      return { ...state, editing: new Set(editing).add(action.key) };
    case 'archive': {
      const { key } = action;
      return { ...state, surface: null, changes: { ...changes, [key]: { key, value: null, archived: true } } };
    }
    case 'patch': {
      const { key, patch } = action;
      const next = { ...(secretChangeFor(changes, key) ?? { key, value: null, archived: false }), ...patch };
      const dirty = next.key !== key || next.value !== null || next.sensitivity !== undefined || next.archived;
      if (dirty) return { ...state, changes: { ...changes, [key]: next } };
      const { [key]: _, ...rest } = changes;
      return { ...state, changes: rest };
    }
    case 'discard': {
      const { row } = action;
      if (row === undefined) return emptyEditor;
      const cleared = { ...state, surface: null, saveError: null };
      if (typeof row === 'number') return { ...cleared, drafts: drafts.filter((draft) => draft.id !== row) };
      const { [row]: _, ...rest } = changes;
      const open = new Set(editing);
      open.delete(row);
      return { ...cleared, changes: rest, editing: open };
    }
    case 'recover':
      return {
        ...state,
        saveError: action.error,
        drafts: [...action.left.drafts, ...drafts],
        changes: { ...action.left.changes, ...changes },
      };
  }
}
