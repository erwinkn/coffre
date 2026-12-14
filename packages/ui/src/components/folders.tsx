import { useState, type ReactNode } from 'react';

import { folderProblem } from '../lib/validation';
import { Folder, Pencil, X } from './icons';
import { ConfirmDialog, FormDialog, MenuAction, plural, RowMenu, TextField } from './ui';

export function FolderRow({ folder, count, columns, actions }: { folder: string; count: number; columns: number; actions?: ReactNode }) {
  return (
    <tr className="folder-row">
      <th colSpan={columns} scope="rowgroup">
        <span className="folder-row-head">
          <span className="th"><Folder size={14} />{folder}<span className="count">{count}</span></span>
          {actions}
        </span>
      </th>
    </tr>
  );
}

export function FolderMenu({ folder, count, what, folders, onRename, onRemove }: {
  folder: string; count: number; what: string; folders: readonly string[]; onRename: (name: string) => void; onRemove: () => void;
}) {
  type Dialog = { kind: 'rename'; name: string } | { kind: 'remove' } | null;
  const [dialog, show] = useState<Dialog>(null);
  const close = () => show(null);
  const name = dialog?.kind === 'rename' ? dialog.name : folder;
  const problem = folderProblem(name);
  const merges = name !== folder && folders.includes(name);
  const items = plural(count, what);
  return (
    <>
      <RowMenu label={`Actions for the folder ${folder}`} className="act act-icon act-quiet folder-row-menu">
        <MenuAction icon={Pencil} onClick={() => show({ kind: 'rename', name: folder })}>Rename folder…</MenuAction>
        <MenuAction icon={X} danger onClick={() => show({ kind: 'remove' })}>Remove folder…</MenuAction>
      </RowMenu>
      <FormDialog
        open={dialog?.kind === 'rename'}
        onOpenChange={close}
        title={`Rename ${folder}`}
        description={`Its ${items} move with it. Nothing else changes.`}
        action={merges ? 'Merge' : 'Rename'}
        disabled={problem !== null || name === '' || name === folder}
        submit={() => onRename(name)}
      >
        <TextField label="Name" value={name} autoFocus spellCheck={false} autoComplete="off" options={folders.filter((each) => each !== folder)}
          onChange={(next) => show({ kind: 'rename', name: next })} problem={problem} hint={merges ? `${name} is in use: the two become one folder.` : 'One level: no slash.'} />
      </FormDialog>
      <ConfirmDialog open={dialog?.kind === 'remove'} onOpenChange={close} title={`Remove the folder ${folder}?`}
        body={`Its ${items} stay where they are, in no folder. Nothing else changes.`} confirmLabel="Remove folder" onConfirm={onRemove} />
    </>
  );
}

export function MoveToFolder({ open = true, onOpenChange, what, current, folders, onMove }: {
  open?: boolean; onOpenChange: (open: boolean) => void; what: string; current: string | null; folders: readonly string[]; onMove: (folder: string | null) => void;
}) {
  const [name, setName] = useState(current ?? '');
  const problem = folderProblem(name);
  const folder = name === '' ? null : name;
  return (
    <FormDialog
      open={open}
      onOpenChange={onOpenChange}
      title={`Move ${what} to a folder`}
      description="Folders only arrange the list: names, values and access stay as they are."
      action={folder === null && current !== null ? 'Take out of its folder' : 'Move'}
      disabled={problem !== null || folder === current}
      submit={() => onMove(folder)}
    >
      <TextField label="Folder" value={name} autoFocus spellCheck={false} autoComplete="off" placeholder="No folder" options={folders}
        onChange={setName} problem={problem} hint="Pick one in use, or name a new one. Empty for no folder." />
    </FormDialog>
  );
}
