import { useQueryClient, type QueryKey } from '@tanstack/react-query';
import { useState } from 'react';

import { failureMessage } from './coffre';
import { refresh } from './queries';

export function useAction() {
  const queryClient = useQueryClient();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function run<T>(
    fn: () => Promise<T>,
    {
      affects,
      onSuccess,
    }: {
      affects: QueryKey[] | ((result: T) => QueryKey[]);
      onSuccess?: (result: T) => unknown;
    },
  ): Promise<void> {
    setPending(true);
    let result: T;
    try {
      result = await fn();
    } catch (failure) {
      setError(failureMessage(failure));
      setPending(false);
      return;
    }

    setError(null);
    try {
      await refresh(queryClient, typeof affects === 'function' ? affects(result) : affects);
      await onSuccess?.(result);
    } catch {
      setError('The change was saved, but the page could not refresh. Reload before you retry.');
    }
    setPending(false);
  }

  return { pending, error, setError, run };
}
