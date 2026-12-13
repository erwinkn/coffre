import type { ReactNode } from 'react';
import { useQuery } from '@tanstack/react-query';
import { shownMember, type Deletion } from '@coffre/client';

import { useCoffre } from '../lib/coffre';
import { affects, queries } from '../lib/queries';
import { Trash } from './icons';
import { ActionModal } from './reviewed-modal';
import { ErrorLine, Notice, Spinner, TextField } from './ui';

export function DeletePlaceDialog({ path, open, onOpenChange, onDeleted }: {
  path: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onDeleted: (deletion: Deletion) => void;
}) {
  const coffre = useCoffre();
  const plan = useQuery({ ...queries.deletion(coffre, path), enabled: open });
  const what = path.includes('/') ? 'environment' : 'project';
  const deletion = plan.data?.ok === true ? plan.data.deletion : null;

  return (
    <ActionModal
      open={open}
      onClose={() => onOpenChange(false)}
      initial=""
      title={<>Delete <span className="mono">{path}</span> for good?</>}
      submitLabel={`Delete ${what}`}
      danger
      submitIcon={<Trash size={14} />}
      disabled={(typed) => typed !== path || deletion === null}
      affects={affects.places()}
      run={() => (what === 'project' ? coffre.projects.delete(path) : coffre.environments.delete(path))}
      onSuccess={(result) => onDeleted(result.deletion)}
      beforeForm={
        <>
          <div className="dialog-body">
            {plan.data === undefined ? (
              <Spinner />
            ) : plan.data.ok ? (
              <DeletionSummary deletion={plan.data.deletion} what={what} />
            ) : (
              <ErrorLine error={plan.data.error} />
            )}
          </div>
          <div className="dialog-body">
            <Notice tone="bad">
              Nothing brings it back, except a database backup from before now, with the vault key.
            </Notice>
          </div>
        </>
      }
    >
      {(typed, setTyped) => (
        <TextField
          label={<>Type <span className="mono">{path}</span> to confirm</>}
          className="input input-mono"
          autoFocus
          spellCheck={false}
          autoComplete="off"
          value={typed}
          onChange={setTyped}
        />
      )}
    </ActionModal>
  );
}

function DeletionSummary({ deletion, what }: { deletion: Deletion; what: 'project' | 'environment' }) {
  const count = (n: number, one: string) => `${n} ${one}${n === 1 ? '' : 's'}`;
  const join = <T,>(items: readonly T[], key: (item: T) => string, render: (item: T) => ReactNode) =>
    items.map((item, index) => (
      <span key={key(item)}>
        {index > 0 && ', '}
        {render(item)}
      </span>
    ));
  return (
    <ul className="deletion-summary">
      <li>
        <strong>Erased:</strong> the values of {count(deletion.versions, 'secret version')}
        {what === 'project' && deletion.environments.length > 0 && <> in <span className="mono">{deletion.environments.join(', ')}</span></>}.
      </li>
      <li>
        <strong>Revoked:</strong> {count(deletion.grants.length, 'grant')}
        {deletion.grants.length > 0 && (
          <>{', '}{join(deletion.grants, (g) => `${g.member} ${g.place}`, (g) => <><span className="mono">{shownMember(g.member)}</span> on <span className="mono">{g.place}</span></>)}</>
        )}.
      </li>
      {deletion.references.length > 0 && (
        <li>
          <strong>Ended:</strong> {count(deletion.references.length, 'reference')}, which read it from elsewhere or which it reads:{' '}
          {join(deletion.references, (r) => `${r.holder} ${r.source}`, (r) => <><span className="mono">{r.holder}</span> from <span className="mono">{r.source}</span></>)}.
        </li>
      )}
      <li>
        <strong>Kept, names only:</strong> the {what} and its {count(deletion.keys, 'key')}, as{' '}
        <span className="mono">{deletion.tombstone}</span>, for the audit log. Its name is free to use again.
      </li>
      {deletion.stranded.length > 0 && (
        <li>
          <strong>Left with no access:</strong>{' '}
          {join(deletion.stranded, (m) => m, (m) => <span className="mono">{shownMember(m)}</span>)}
          . Offboard them on the Users or Service accounts page if they are no longer needed.
        </li>
      )}
    </ul>
  );
}
