import type { MissingKey } from '@coffre/client';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';

import { dismissMissing, missingList, restoreMissing } from '../lib/changes';
import { useCoffre } from '../lib/coffre';
import { dismissWithUndo } from '../lib/dismissal';
import { changeOptions } from '../lib/optimistic';
import { queries } from '../lib/queries';
import { useChangeStatus } from '../lib/use-change';
import { Card } from './page';
import { RowFailure, rowClass } from './row-state';

export function MissingKeys({
  project,
  environment,
  canWrite,
  onAdd,
}: {
  project: string;
  environment: string;
  canWrite: boolean;
  onAdd: (key: string) => void;
}) {
  const coffre = useCoffre();
  const place = { project, environment };
  const { data } = useQuery(queries.missing(coffre, place));
  const queryClient = useQueryClient();
  const dismissKeys = useMutation(changeOptions(queryClient, dismissMissing(coffre, place))).mutateAsync;
  const restoreKeys = useMutation(changeOptions(queryClient, restoreMissing(coffre, place))).mutateAsync;
  const list = missingList(place);
  const { status, dismiss: forget } = useChangeStatus(list.queryKey);
  const missing = data === undefined ? [] : list.items(data);
  if (missing.length === 0) return null;
  const columns = canWrite ? 3 : 2;

  const dismiss = (entries: MissingKey[]) => void dismissWithUndo(entries, { dismiss: dismissKeys, restore: restoreKeys });

  return (
    <>
      <Card
        wide
        labelledBy="missing-keys"
        title={`${missing.length} ${missing.length === 1 ? 'key' : 'keys'} from other environments ${missing.length === 1 ? "isn't" : "aren't"} here`}
        description="Compared with every other environment of the project, by key name."
      >
        <div className="dt-wrap">
          <table className="dt stacks missing-keys">
            <tbody>
              {missing.map((entry) => {
                const state = status(entry.key);
                return [
                  <tr key={entry.key} className={rowClass(state)}>
                    <td className="mono" data-label="Key">{entry.key}</td>
                    <td className="cell-muted" data-label="In">
                      In {entry.in.join(', ')}
                      {entry.folder !== null && <>, in {entry.folder}/</>}
                    </td>
                    {canWrite && (
                      <td className="col-actions">
                        <div className="acts">
                          <button type="button" className="btn btn-sm" onClick={() => onAdd(entry.key)}>
                            Add
                          </button>
                          <button type="button" className="btn btn-sm btn-quiet" onClick={() => dismiss([entry])}>
                            Dismiss
                          </button>
                        </div>
                      </td>
                    )}
                  </tr>,
                  <RowFailure
                    key={`failure:${entry.key}`}
                    status={state}
                    columns={columns}
                    onDismiss={() => state.state === 'failed' && forget(state.mutationId)}
                  />,
                ];
              })}
            </tbody>
          </table>
        </div>
      </Card>
      {canWrite && missing.length > 1 && (
        <div className="table-actions">
          <button type="button" className="btn" onClick={() => dismiss(missing)}>
            Dismiss all
          </button>
        </div>
      )}
    </>
  );
}
