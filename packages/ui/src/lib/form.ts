import { useReducer } from 'react';

export function useForm<T extends object>(initial: T) {
  return useReducer((current: T, patch: Partial<T>) => ({ ...current, ...patch }), initial);
}
