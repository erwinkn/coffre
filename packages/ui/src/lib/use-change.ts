import { useMutation, useMutationState, useQueryClient, type QueryKey } from '@tanstack/react-query';
import { useCallback, useMemo } from 'react';

import { changeKey, changeOptions, dismiss, failedAdds, statusIndex, type Change } from './optimistic';

export function useListMutation<TData, TItem, TVars, TResult>(change: Change<TData, TItem, TVars, TResult>) {
  const queryClient = useQueryClient();
  return useMutation(changeOptions(queryClient, change));
}

export function useChange<TData, TItem, TVars, TResult>(change: Change<TData, TItem, TVars, TResult>) {
  return useListMutation(change).mutate;
}

export function useChangeStatus(list: QueryKey) {
  const queryClient = useQueryClient();
  const changes = useMutationState({
    filters: { mutationKey: changeKey(list) },
    select: (mutation) => ({ mutationId: mutation.mutationId, state: mutation.state }),
  });

  const status = useMemo(() => statusIndex(changes), [changes]);

  const refusedAdds = useCallback(
    (present: readonly string[]) => failedAdds(changes, present, status),
    [changes, status],
  );

  const forget = useCallback((mutationId: number) => dismiss(queryClient, mutationId), [queryClient]);

  return { status, failedAdds: refusedAdds, dismiss: forget };
}
