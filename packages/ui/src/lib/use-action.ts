import { useQueryClient, type QueryKey } from '@tanstack/react-query';
import { useReducer, useState } from 'react';

import { failureMessage } from './coffre';
import { refresh } from './queries';

export function useAction() {
  const queryClient = useQueryClient();
  const [active, count] = useReducer((current: number, event: 'start' | 'finish') => current + (event === 'start' ? 1 : -1), 0);
  const [error, setError] = useState<string | null>(null);

  async function run<T>(
    fn: () => Promise<T>,
    {
      affects,
      onSuccess,
    }: {
      affects: QueryKey[] | ((result: T) => QueryKey[]);
      onSuccess?: ((result: T) => Promise<void>) | ((result: T) => void);
    },
  ): Promise<void> {
    count('start');
    let saved = false;
    try {
      const result = await fn();
      saved = true;
      setError(null);
      await refresh(queryClient, typeof affects === 'function' ? affects(result) : affects);
      await onSuccess?.(result);
    } catch (failure) {
      setError(saved ? 'The change was saved, but the page could not refresh. Reload before you retry.' : failureMessage(failure));
    } finally {
      count('finish');
    }
  }

  return { pending: active > 0, error, setError, run };
}
