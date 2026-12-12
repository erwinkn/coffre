import { useReducer } from 'react';

type Review<D, P> =
  | { stage: 'editing'; draft: D; preview: null }
  | { stage: 'reviewed'; draft: D; preview: P };

type Transition<D, P> =
  | { type: 'edit'; patch: Partial<D> }
  | { type: 'reset'; draft: D }
  | { type: 'lookup'; source: Review<D, P>; patch: Partial<D> }
  | { type: 'review'; source: Review<D, P>; preview: P };

export function review<D, P>(state: Review<D, P>, action: Transition<D, P>): Review<D, P> {
  switch (action.type) {
    case 'edit':
    case 'lookup':
      if (action.type === 'lookup' && state !== action.source) return state;
      return { stage: 'editing', draft: { ...state.draft, ...action.patch }, preview: null };
    case 'reset':
      return { stage: 'editing', draft: action.draft, preview: null };
    case 'review':
      return state === action.source ? { stage: 'reviewed', draft: state.draft, preview: action.preview } : state;
  }
}

export function useReview<D, P>(initial: D) {
  const [state, dispatch] = useReducer(review<D, P>, { stage: 'editing', draft: initial, preview: null });
  return {
    ...state,
    edit: (patch: Partial<D>) => dispatch({ type: 'edit', patch }),
    reset: (draft = initial) => dispatch({ type: 'reset', draft }),
    found: (patch: Partial<D>) => dispatch({ type: 'lookup', source: state, patch }),
    reviewed: (preview: P) => dispatch({ type: 'review', source: state, preview }),
  };
}
