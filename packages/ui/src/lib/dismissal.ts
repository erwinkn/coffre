import type { MissingKey } from '@coffre/client';
import { toast } from 'sonner';

import { failureMessage } from './coffre.ts';

export function dismissWithUndo<D, R>(
  entries: MissingKey[],
  { dismiss, restore }: { dismiss: (entries: MissingKey[]) => Promise<D>; restore: (entries: MissingKey[]) => Promise<R> },
): string | number {
  const [only] = entries;
  const said = toast.success(entries.length === 1 && only !== undefined ? `${only.key} dismissed` : `${entries.length} keys dismissed`, {
    action: {
      label: 'Undo',
      onClick: () => void restore(entries).catch((error: unknown) => toast.error(`Not restored. ${failureMessage(error)}`)),
    },
  });
  dismiss(entries).catch((error: unknown) => toast.error(`Not dismissed. ${failureMessage(error)}`, { id: said, action: undefined }));
  return said;
}
