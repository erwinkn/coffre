import type { Reveal } from './reveal';

export type RowReads = {
  reveal: Reveal | null;
  revealing: boolean;
  error: string | null;
  copyError: string | null;
};

export const noReads: RowReads = { reveal: null, revealing: false, error: null, copyError: null };

export type RowReadsAction =
  | { type: 'set-reveal'; reveal: Reveal | null }
  | { type: 'read-started' }
  | { type: 'read-succeeded'; reveal: Reveal | null }
  | { type: 'read-failed'; message: string }
  | { type: 'copy-started' }
  | { type: 'copy-succeeded' }
  | { type: 'copy-failed'; message: string };

export function rowReads(state: RowReads, action: RowReadsAction): RowReads {
  switch (action.type) {
    case 'set-reveal':
      return { ...state, reveal: action.reveal };
    case 'read-started':
      return { ...state, revealing: true };
    case 'read-succeeded':
      return {
        ...state,
        revealing: false,
        error: null,
        reveal: action.reveal ?? state.reveal,
      };
    case 'read-failed':
      return { ...state, revealing: false, error: action.message };
    case 'copy-started':
    case 'copy-succeeded':
      return { ...state, copyError: null };
    case 'copy-failed':
      return { ...state, copyError: action.message };
  }
}

export function revealToggleDisabled(state: RowReads, shown: Reveal | null): boolean {
  return shown === null && state.revealing;
}

export async function valueToEdit<T>(row: { value: string | null; readable: boolean }, read: () => Promise<T | null>, listed: (value: string) => T): Promise<T | null> {
  if (row.value !== null) return listed(row.value);
  return row.readable ? read() : null;
}
