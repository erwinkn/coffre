import { useMutation, useMutationState, useQueryClient, type QueryKey } from '@tanstack/react-query';
import { useCallback } from 'react';

import {
  changeKey,
  changeOptions,
  dismiss,
  failedAdds,
  itemStatus,
  type Change,
  type ChangeContext,
} from './optimistic';

export function useChange<TData, TItem, TVars, TResult>(change: Change<TData, TItem, TVars, TResult>) {
  const queryClient = useQueryClient();
  return useMutation(changeOptions(queryClient, change)).mutate;
}

export function useChangeStatus(list: QueryKey) {
  const queryClient = useQueryClient();
  const changes = useMutationState({
    filters: { mutationKey: changeKey(list) },
    select: (mutation) => ({
      mutationId: mutation.mutationId,
      state: mutation.state as typeof mutation.state & { context: ChangeContext | undefined },
    }),
  });

  const status = useCallback((id: string) => itemStatus(changes, id), [changes]);

  const refusedAdds = useCallback(
    <TVars,>(present: readonly string[]) => failedAdds<TVars>(changes, present),
    [changes],
  );

  const forget = useCallback((mutationId: number) => dismiss(queryClient, mutationId), [queryClient]);

  return { status, failedAdds: refusedAdds, dismiss: forget };
}
