import { createContext, memo, useContext, useEffect, useId, useReducer, useRef, useState, type Dispatch, type ReactNode } from 'react';
import { ageInDays, CoffreError, olderThan, shownMember, type ListedReference } from '@coffre/client';
import type { Generation } from '@coffre/core/recipe';
import { Menu } from '@base-ui/react/menu';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { toast } from 'sonner';

import type { ForkAction, SaveSecretsVars } from '../lib/changes';
import { failureMessage, useCoffre } from '../lib/coffre';
import { createCopier } from '../lib/copy-attempts';
import type { Action, Surface } from '../lib/editor';
import type { ItemStatus } from '../lib/optimistic';
import { affects, keys as queryKeys, queries } from '../lib/queries';
import { revealIsCurrent, stampedRead, type Read, type Reveal } from '../lib/reveal';
import { noReads, revealToggleDisabled, rowReads, valueToEdit } from '../lib/row-reads';
import { valueEdit, type Companion, type SecretChange, type SecretDraft } from '../lib/secret-edit-batch';
import { LEVELS, levelsIn, markable, SENSITIVITIES, stricter, waitsForValue } from '../lib/sensitivity';
import { useAction } from '../lib/use-action';
import { secretKeyProblem } from '../lib/validation';
import type { SecretKey, Sensitivity } from '../shared/models';
import { SecretReadOnly } from './affordances';
import {
  Archive, ArrowRight, Check, Eye, EyeOff, Folder, Generate, History, Lock, MoreHorizontal, Pencil, RotateBack, SlashCircle, X,
} from './icons';
import { MaskedInput, MaskedTextarea } from './masked';
import { archiveBlockers, LentReferences, ReferenceValue } from './references';
import { RecipeMark } from './regenerate';
import { ActionCell, RowFailure, rowClass } from './row-state';
import { Table } from './table';
import { breakAfterUnderscores, ConfirmButton, CopyButton, ErrorLine, MenuAction, MenuPopup, Spinner, Timestamp, Tip } from './ui';

const REVEAL_TTL_SECONDS = 45;

export type LedgerActions = {
  project: string;
  environment: string;
  personal: boolean;
  rotateAfterDays: number | null;
  canLoosen: boolean;
  canList: boolean;
  canWrite: boolean;
  canReveal: boolean;
  canArchive: boolean;
  canReference: boolean;
  dispatch: Dispatch<Action>;
  open: (surface: Surface | null) => void;
  close: () => void;
  send: (batch: SaveSecretsVars, row?: string | number) => void;
  saveRow: (row: string | SecretDraft) => void;
  readyAlone: (edit: SecretDraft | { entry: SecretKey; change: SecretChange }) => boolean;
  versionOf: (key: string) => number | null;
  dismiss: (mutationId: number) => void;
  restoreSecretKey: (key: string) => void;
  forkAction: (entry: SecretKey, action: ForkAction) => void;
  onMove: (key: string, folder: string | null) => void;
  onRegenerate: (key: string, generated: Generation) => void;
  markSensitivity: (key: string, next: Sensitivity) => void;
  onMakeReference: (key: string, source: string) => void;
  onBreakReference: (row: string, path: string) => void;
  registerRevealClear: (key: string, clear: (() => void) | null) => void;
};

export const LedgerContext = createContext<LedgerActions | null>(null);

export function useLedgerActions(): LedgerActions {
  const value = useContext(LedgerContext);
  if (value === null) throw new Error('LedgerContext is missing.');
  return value;
}

const lineCount = (text: string) => text.split('\n').length;
const readFailureMessage = (failure: unknown) =>
  failure instanceof CoffreError ? failureMessage(failure) : 'The request could not be sent. Nothing was read.';

function useSecondsLeft(reveal: Reveal | null): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (reveal === null) return;
    const tick = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(tick);
  }, [reveal]);
  return reveal === null ? 0 : Math.max(0, Math.ceil(REVEAL_TTL_SECONDS - Math.max(0, now - reveal.at) / 1000));
}

function SecretCells({
  className, index, indexLabel, keyLabel = 'Key', keyCell, valueCell, valueActions, versionCell, writtenCell, writtenHideNarrow, actionCell,
}: {
  className: string; index: ReactNode; indexLabel?: string; keyLabel?: string; keyCell: ReactNode;
  valueCell?: ReactNode; valueActions?: ReactNode; versionCell: ReactNode; writtenCell: ReactNode; writtenHideNarrow?: boolean; actionCell: ReactNode;
}) {
  return (
    <tr className={className}>
      <td className="n" aria-label={indexLabel}>{index}</td>
      <td className="cell-key" data-label={keyLabel}>{keyCell}</td>
      {valueCell !== undefined && (
        <td data-label="Value">
          <div className="value-cell">
            <div className="value-content">{valueCell}</div>
            {valueActions !== undefined && <div className="acts value-acts">{valueActions}</div>}
          </div>
        </td>
      )}
      <td className="col-version" data-label="Version">{versionCell}</td>
      <td className={writtenHideNarrow ? 'col-written col-hide-narrow' : 'col-written'} data-label="Last written">{writtenCell}</td>
      {actionCell}
    </tr>
  );
}

function ValueField({ label, value, start = '', onChange, placeholder, disabled, autoFocus, onEscape, generateLabel, onGenerate, plain = false }: {
  label: string; value: string; start?: string; onChange: (value: string) => void; placeholder: string; disabled: boolean;
  autoFocus?: boolean; onEscape?: () => void; generateLabel: string; onGenerate: () => void; plain?: boolean;
}) {
  const [shown, setShown] = useState(false);
  const [lines, setLines] = useState(() => start.includes('\n') || value.includes('\n'));
  if (!lines && value.includes('\n')) setLines(true);
  const caret = useRef<number | null>(null);
  const insert = (text: string, field: HTMLInputElement) => {
    const from = field.selectionStart ?? value.length;
    const to = field.selectionEnd ?? from;
    caret.current = from + text.length;
    onChange(value.slice(0, from) + text + value.slice(to));
  };
  const field = {
    className: 'input input-mono', masked: !shown && !plain, 'aria-label': label, placeholder, value, disabled, autoFocus,
    onChange: (event: { target: { value: string } }) => onChange(event.target.value),
    onKeyDown: (event: { key: string }) => { if (event.key === 'Escape' && onEscape !== undefined) onEscape(); },
  };
  return (
    <div className="input-group has-generate">
      {lines ? (
        <MaskedTextarea
          {...field}
          ref={(node) => {
            if (node === null || caret.current === null) return;
            node.focus();
            node.setSelectionRange(caret.current, caret.current);
            caret.current = null;
          }}
          className="input input-mono value-lines"
          rows={Math.min(8, 1 + Math.max(0, lineCount(value) - lineCount(start)))}
        />
      ) : (
        <MaskedInput
          {...field}
          onPaste={(event) => {
            const pasted = event.clipboardData.getData('text/plain');
            if (!/[\r\n]/.test(pasted)) return;
            event.preventDefault();
            insert(pasted.replace(/\r\n?/g, '\n'), event.currentTarget);
          }}
          onKeyDown={(event) => {
            if (event.key === 'Enter' && event.shiftKey && !event.metaKey && !event.ctrlKey && !event.nativeEvent.isComposing) {
              event.preventDefault();
              insert('\n', event.currentTarget);
            } else field.onKeyDown(event);
          }}
        />
      )}
      <Tip label="Generate a value">
        <button type="button" className="btn btn-quiet btn-sm btn-icon input-addon input-addon-generate" aria-label={generateLabel} disabled={disabled} onClick={onGenerate}>
          <Generate size={14} />
        </button>
      </Tip>
      {!plain && (
        <button type="button" className="btn btn-quiet btn-sm btn-icon input-addon" aria-label={shown ? 'Mask the value' : 'Show the value'} aria-pressed={shown} onClick={() => setShown((current) => !current)}>
          {shown ? <EyeOff size={14} /> : <Eye size={14} />}
        </button>
      )}
    </div>
  );
}

function NameInput({ name, original, focus, disabled, existing, rename, cancel }: {
  name: string; original?: string; focus: boolean; disabled: boolean; existing: boolean; rename: (name: string) => void; cancel: () => void;
}) {
  const [touched, setTouched] = useState(false);
  const draft = original === undefined;
  const empty = name.trim() === '';
  const problem = draft && empty ? (touched ? 'Give it a name.' : null) : secretKeyProblem(name.trim());
  const note = draft
    ? !empty && existing && 'This name exists here already. Saving adds a new version to it.'
    : original !== name && <>Renamed from <span className="mono">{original}</span></>;
  return (
    <div className="edit-stack">
      <input className="input input-mono" autoFocus={focus} disabled={disabled} aria-label={draft ? 'Name of the new secret' : `Name for ${original}`}
        aria-invalid={problem !== null} placeholder={draft ? 'NAME_OF_SECRET' : undefined} spellCheck={false} autoComplete="off"
        value={name} onBlur={() => setTouched(true)} onChange={(event) => rename(event.target.value)}
        onKeyDown={(event) => { if (event.key === 'Escape') cancel(); }} />
      {(problem !== null || note) && <span className={`edit-note${problem !== null ? ' edit-note-error' : ''}`}>{problem ?? note}</span>}
    </div>
  );
}

function SensitivityField({ name, value, levels, disabled, onChange }: {
  name: string; value: Sensitivity; levels: Record<Sensitivity, { label: string; hint: string }>; disabled: boolean; onChange: (level: Sensitivity) => void;
}) {
  const id = useId();
  const [pointed, setPointed] = useState<Sensitivity | null>(null);
  return (
    <div className="edit-note sensitivity-field">
      <div className="segmented segmented-sm" role="radiogroup" aria-label={`Who sees ${name}`} aria-describedby={`${id}-hint`}>
        {SENSITIVITIES.map((level) => (
          <label key={level} onPointerEnter={() => setPointed(level)} onPointerLeave={() => setPointed(null)}>
            <input type="radio" className="visually-hidden" name={id} value={level} checked={value === level} disabled={disabled} onChange={() => onChange(level)} />
            {levels[level].label}
          </label>
        ))}
      </div>
      <span id={`${id}-hint`}>{levels[pointed ?? value].hint}</span>
    </div>
  );
}

function CompanionNote({ companion, versionOf }: { companion: Companion | undefined; versionOf: (key: string) => number | null }) {
  if (companion === undefined) return null;
  const version = versionOf(companion.key);
  return (
    <span className="edit-note">
      <span>Saves its public key as <span className="mono">{companion.key.trim()}</span>{version === null ? ', a new secret' : `, v${version} → v${version + 1}`}</span>
    </span>
  );
}

type EditableRow =
  | { kind: 'draft'; draft: SecretDraft }
  | { kind: 'stored'; entry: SecretKey; change: SecretChange; error: string | null; disabled: boolean; focusName: boolean; editBase: Reveal | null };

function editableCells(actions: LedgerActions, row: EditableRow) {
  const { dispatch, personal, versionOf } = actions;
  const draft = row.kind === 'draft';
  const original = draft ? null : row.entry;
  const id = draft ? row.draft.id : row.entry.key;
  const edit = draft ? row.draft : row.change;
  const name = edit.key.trim() || original?.key || 'the new secret';
  const label = original?.key ?? name;
  const disabled = !draft && row.disabled;
  const focusName = draft || row.focusName;
  const archive = !draft && row.change.archived;
  const level = edit.sensitivity ?? original?.sensitivity ?? 'secret';
  const from = { start: draft ? '' : (row.editBase?.value ?? ''), level: original?.sensitivity ?? null };
  const parent = original?.parent;
  const reference = original?.reference;
  const loosening = !(personal && parent?.state === 'inherited') && from.level !== null && stricter(from.level, level);
  const start = loosening ? '' : from.start;
  const placeholder = loosening ? 'Its value, typed again'
    : draft || row.editBase !== null ? 'Value'
    : original?.sensitivity === 'sensitive' ? 'Type a new value'
    : row.error !== null ? 'New value; the current one could not be read'
    : original?.readable ? 'New value' : 'New value; the current one is hidden from you';
  const cancel = () => dispatch({ type: 'discard', row: id });
  function patch(fields: Partial<Omit<SecretDraft, 'id'>>) {
    if (row.kind === 'draft') return dispatch({ type: 'draft', id: row.draft.id, patch: fields });
    const normalized = fields.recipe || (fields.value === undefined && fields.sensitivity === undefined)
      ? fields
      : { ...fields, ...valueEdit(from, { value: fields.value ?? row.change.value, sensitivity: fields.sensitivity ?? level }) };
    dispatch({ type: 'patch', key: row.entry.key, patch: normalized });
  }
  const manual = { companion: undefined, recipe: undefined };
  const ready = draft ? actions.readyAlone(row.draft) : actions.readyAlone(row);
  return {
    name: <NameInput name={edit.key} {...(original?.key === undefined ? {} : { original: original.key })} focus={focusName} disabled={disabled} existing={versionOf(edit.key) !== null} rename={(key) => patch({ key })} cancel={cancel} />,
    fields: (
      <div className="edit-stack">
        <ValueField label={draft ? `Value for ${label}` : `New value for ${label}`} value={edit.value ?? start} start={start} placeholder={placeholder}
          plain={level === 'plain'} disabled={disabled} autoFocus={!focusName} onChange={(value) => patch({ value, ...manual })} onEscape={cancel}
          generateLabel={`Generate a value for ${edit.key.trim() === '' ? 'the new secret' : edit.key.trim()}`} onGenerate={() => actions.open({ kind: 'generate', row: id })} />
        <SensitivityField name={name} value={level} levels={levelsIn(personal)} disabled={disabled}
          onChange={(sensitivity) => patch(sensitivity === 'plain' ? { sensitivity, ...manual } : { sensitivity })} />
        {!draft && waitsForValue(row.entry, row.change) && (
          <span className="edit-note">{loosening ? 'Making it visible takes a new value: type it again.' : 'Type its value: only a value of its own here is marked.'}</span>
        )}
        <CompanionNote companion={edit.companion} versionOf={versionOf} />
        {parent && parent.state !== 'overridden' && <span className="edit-note">Saved here, over {parent.from}'s value</span>}
        {reference?.state === 'live' && <span className="edit-note">Saving a value stops following <span className="mono">{reference.source}</span></span>}
      </div>
    ),
    actions: (
      <>
        <Tip label={archive ? 'Archive now' : 'Save'}>
          <button type="button" className="act act-icon act-accent" disabled={disabled || !ready} onClick={() => actions.saveRow(draft ? row.draft : row.entry.key)}
            aria-label={draft && !edit.key.trim() ? 'Save this new secret now' : `${archive ? 'Archive' : 'Save'} ${label} now`}>
            <Check size={15} />
          </button>
        </Tip>
        <Tip label={archive ? 'Keep' : 'Cancel'}>
          <button type="button" className="act act-icon act-quiet" onClick={cancel} disabled={disabled}
            aria-label={draft ? (edit.key.trim() ? `Remove new secret ${name}` : 'Remove this new secret') : archive ? `Keep ${label}` : `Cancel editing ${label}`}>
            <X size={15} />
          </button>
        </Tip>
      </>
    ),
  };
}

function Standing({ project, secretKey, parent }: { project: string; secretKey: string; parent: NonNullable<SecretKey['parent']> }) {
  const from = <Link className="tag-link" to="/projects/$project/$environment" params={{ project, environment: parent.from }} search={{ filter: secretKey }}>{parent.from}</Link>;
  switch (parent.state) {
    case 'inherited': return <span className="tag tag-outline">from {from}</span>;
    case 'removed': return <span className="tag tag-outline">removed here · {parent.held ? <>not inherited from {from}</> : <>{from} dropped it too</>}</span>;
    case 'overridden':
      return (
        <>
          <span className="tag tag-outline">overrides {from}</span>
          {parent.changed && (
            <Tip label={`${parent.from} has written a newer value since this one: check the override still holds`}>
              <span className="tag tag-amber" tabIndex={0}>{parent.from} changed since</span>
            </Tip>
          )}
        </>
      );
  }
}

function Written({ entry, rotateAfterDays }: { entry: SecretKey; rotateAfterDays: number | null }) {
  const { reference } = entry;
  const made = reference?.createdBy == null || reference.createdAt === null
    ? undefined
    : `Reference made by ${shownMember(reference.createdBy).replace(/^user:/, '')} on ${reference.createdAt.slice(0, 10)}`;
  if (entry.updatedAt === null) return <span className="cell-muted" title={made}>—</span>;
  const by = entry.updatedBy ?? 'unknown';
  return (
    <span className="written">
      {reference === null ? (
        <span className="written-by" title={by}>{by.split('@')[0]}</span>
      ) : (
        <span className="written-by cell-muted" title={made === undefined ? "Its source's current version" : `Its source's current version. ${made}`}>source</span>
      )}
      <span className="cell-muted" aria-hidden>·</span>
      <span className="cell-muted"><Timestamp iso={entry.updatedAt} display="relative" /></span>
      {rotateAfterDays !== null && olderThan(entry, rotateAfterDays) && (
        <Tip label={`Unchanged for ${ageInDays(entry)} days, past the ${rotateAfterDays} this deployment allows: rotate it`}>
          <span className="tag tag-amber written-flag" tabIndex={0}>Rotate</span>
        </Tip>
      )}
    </span>
  );
}

function VersionHistory({ project, environment, secretKey, currentVersion, canWrite, onClose, onRolledBack }: {
  project: string; environment: string; secretKey: string; currentVersion: number | null; canWrite: boolean; onClose: () => void; onRolledBack: () => void;
}) {
  const coffre = useCoffre();
  const { data } = useQuery(queries.secretVersions(coffre, { project, environment }, secretKey, currentVersion));
  const { pending, error, run } = useAction();

  return (
    <div className="history">
      <div className="history-head">
        <span className="history-title th"><History size={14} />Versions of <span className="mono">{secretKey}</span></span>
        <button type="button" className="act" onClick={onClose}>Close</button>
      </div>
      {data === undefined ? (
        <p className="hint history-body"><Spinner size={13} /> Loading versions…</p>
      ) : !data.ok ? (
        <div className="history-body"><ErrorLine error={data.error} /></div>
      ) : (
        <div className="dt-wrap">
          <Table actions="Actions" headings={<><th className="col-shrink">Version</th><th className="col-shrink">Written (UTC)</th><th>By</th><th className="col-shrink">Key id</th></>}>
            {data.versions.map((version) => (
              <tr key={version.version}>
                <td className="cell-mono nowrap">
                  v{version.version}{' '}
                  {version.current && <span className="tag tag-blue">Current</span>}
                  {version.sensitivity !== 'secret' && <>{' '}<span className="tag" title={LEVELS[version.sensitivity].hint}>{LEVELS[version.sensitivity].label}</span></>}
                </td>
                <td className="nowrap"><Timestamp iso={version.createdAt} /></td>
                <td>
                  {version.createdBy}
                  {version.recipe !== null && <span className="cell-muted"> · generated, <span className="mono">{version.recipe}</span></span>}
                </td>
                <td className="cell-mono cell-muted nowrap">{version.kek}</td>
                <td className="col-actions">
                  {canWrite && !version.current && (
                    <ConfirmButton
                      trigger={<button type="button" className="act" disabled={pending}><RotateBack size={13} />Roll back</button>}
                      title={<>Roll <span className="mono">{secretKey}</span> back to v{version.version}?</>}
                      body={<>v{version.version} becomes current, and anything reading <span className="mono">{project}/{environment}</span> gets it at once. Every version stays.</>}
                      confirmLabel={`Roll back to v${version.version}`}
                      destructive={false}
                      onConfirm={() => run(() => coffre.secrets.restore(`${project}/${environment}/${secretKey}`, version.version), {
                        affects: affects.secrets({ project, environment }),
                        onSuccess: () => { onRolledBack(); toast.success(`${secretKey} rolled back to v${version.version}`); },
                      })}
                    />
                  )}
                </td>
              </tr>
            ))}
          </Table>
        </div>
      )}
      {error !== null && <div className="history-body"><ErrorLine error={error} /></div>}
    </div>
  );
}

export const DraftRow = memo(function DraftRow({ draft, existingVersion }: { draft: SecretDraft; existingVersion: number | null }) {
  const edit = editableCells(useLedgerActions(), { kind: 'draft', draft });
  return (
    <SecretCells
      className="secret-row is-draft" index="+" indexLabel="New" keyLabel="New secret"
      keyCell={edit.name} valueCell={edit.fields} valueActions={edit.actions}
      versionCell={<span className="version-shift">{existingVersion === null || !draft.key.trim() ? <b>new</b> : <>v{existingVersion} → <b>v{existingVersion + 1}</b></>}</span>}
      writtenCell={<span className="cell-muted">—</span>} writtenHideNarrow actionCell={<td className="col-actions" />}
    />
  );
});

export type StoredSecretProps = {
  entry: SecretKey;
  number: number;
  archived: boolean;
  status: ItemStatus;
  pending: SecretChange | undefined;
  isEditing: boolean;
  inlinePanel: 'history' | 'lent' | null;
  lent: readonly ListedReference[];
  generated: Generation | null;
  regenerateDisabled: boolean;
  rowError: string | null;
};

export const StoredSecret = memo(function StoredSecret({
  entry, number, archived, status, pending, isEditing, inlinePanel, lent, generated, regenerateDisabled, rowError,
}: StoredSecretProps) {
  const actions = useLedgerActions();
  const {
    project, environment, personal, canWrite, canList, canReveal, canArchive, canLoosen, canReference,
    rotateAfterDays, dismiss, open, close, dispatch: update, restoreSecretKey, forkAction, markSensitivity, registerRevealClear,
  } = actions;
  const { key, reference, parent } = entry;
  const columns = archived ? 5 : 6;
  const disabled = status.state === 'pending';
  const change = pending ?? { key, value: null, archived: false };
  const editing = !archived && !change.archived && (pending !== undefined || isEditing);
  const historyOpen = inlinePanel === 'history';
  const lentOpen = inlinePanel === 'lent';
  const show = (kind: 'history' | 'lent' | 'move' | 'reference' | 'regenerate' | 'archive' | 'hide' | 'show') =>
    open(inlinePanel === kind ? null : { kind, row: key });

  const [reads, dispatch] = useReducer(rowReads, noReads);
  const { reveal, revealing, error, copyError } = reads;
  const setReveal = (next: Reveal | null) => dispatch({ type: 'set-reveal', reveal: next });
  const coffre = useCoffre();
  const queryClient = useQueryClient();

  const inherited = parent?.state === 'inherited';
  const removed = parent?.state === 'removed';
  const overridden = parent?.state === 'overridden';
  const own = !inherited && !removed;
  const sensitive = entry.sensitivity === 'sensitive';
  const readVersion = archived || reference === null ? entry.version : reference.version;
  const readFrom = entry.secret;
  const holderPath = `${project}/${environment}/${key}`;
  const rowPlain = entry.value !== null;

  const [edit, setEdit] = useState<{ opening: boolean; focusName: boolean; base: Reveal | null }>({ opening: false, focusName: false, base: null });
  const [copier] = useState(() => createCopier());

  const shown = revealIsCurrent(reveal, readVersion, readFrom) ? reveal : null;
  useEffect(() => { if (reveal !== null && !revealIsCurrent(reveal, readVersion, readFrom)) setReveal(null); }, [reveal, readVersion, readFrom]);
  useEffect(() => {
    if (reveal === null) return;
    registerRevealClear(key, () => dispatch({ type: 'set-reveal', reveal: null }));
    const timer = setTimeout(() => setReveal(null), REVEAL_TTL_SECONDS * 1000);
    return () => { clearTimeout(timer); registerRevealClear(key, null); };
  }, [reveal, key, registerRevealClear]);

  const secondsLeft = useSecondsLeft(shown);
  const editBase = editing && revealIsCurrent(edit.base, readVersion, readFrom) ? edit.base : null;

  async function fetchValue(): Promise<Read> {
    if (entry.value !== null) return { value: entry.value, version: readVersion, from: readFrom };
    const { values, versions, secrets } = await coffre.secrets.reveal(holderPath);
    return { value: values[key] ?? '', version: versions[key] ?? null, from: secrets[key] ?? null };
  }

  async function readValue({ show = true } = {}): Promise<Reveal | null> {
    if (shown !== null) return shown;
    dispatch({ type: 'read-started' });
    try {
      const read = await stampedRead({ version: readVersion, from: readFrom }, fetchValue, () =>
        queryClient.refetchQueries({ queryKey: queryKeys.secrets({ project, environment }) }),
      );
      dispatch({ type: 'read-succeeded', reveal: show ? read : null });
      return read;
    } catch (failure) {
      dispatch({ type: 'read-failed', message: readFailureMessage(failure) });
      return null;
    }
  }

  function copyValue() {
    dispatch({ type: 'copy-started' });
    const read: { failed: boolean; failure?: unknown } = { failed: false };
    const text = shown !== null
      ? shown.value
      : fetchValue().then(({ value }) => value, (failure: unknown) => { read.failed = true; read.failure = failure; throw failure; });
    void copier.run(text).then((result) => {
      if (result.outcome === 'superseded') return;
      dispatch(result.outcome === 'copied' ? { type: 'copy-succeeded' } : {
        type: 'copy-failed',
        message: read.failed ? readFailureMessage(read.failure) : 'The browser did not allow copying to the clipboard. Reveal the value and copy it by hand.',
      });
    });
  }

  async function startEdit({ name = false } = {}) {
    setEdit({ focusName: name, opening: entry.value === null && entry.readable, base: null });
    const value = await valueToEdit(entry, () => readValue({ show: false }), (listed) => ({ value: listed, version: readVersion, from: readFrom, at: Date.now() }));
    setEdit({ focusName: name, opening: false, base: value });
    setReveal(null);
    update({ type: 'edit', key });
  }

  function chooseLevel(next: Sensitivity) {
    if (entry.sensitivity === null || next === entry.sensitivity) return;
    if (canLoosen && entry.sensitivity === 'sensitive' && next === 'secret') show('show');
    else if (stricter(entry.sensitivity, next)) {
      setEdit({ focusName: false, base: null, opening: false });
      setReveal(null);
      update({ type: 'edit', key });
      update({ type: 'patch', key, patch: { sensitivity: next } });
    } else if (next === 'sensitive') show('hide');
    else markSensitivity(key, next);
  }

  const leaving = change.archived;
  const valueChanged = change.value !== null || change.sensitivity !== undefined;
  const cells = editing || leaving ? editableCells(actions, { kind: 'stored', entry, change, error, disabled, focusName: edit.focusName, editBase }) : null;
  const stateClass = archived ? ' is-archived'
    : leaving ? ' is-leaving'
    : editing && (change.key !== key || valueChanged) ? ' is-changed'
    : shown !== null ? ' is-revealed'
    : removed ? ' is-removed'
    : inherited ? ' is-inherited'
    : '';
  const version = entry.version ?? 0;
  const canEdit = !archived && canWrite && !editing && !leaving;
  const hasMenu = archived ? canList || canArchive : !removed && (canList || canEdit || (canArchive && !leaving && own && !overridden));
  const onFork = (action: ForkAction) => forkAction(entry, action);

  const menu = hasMenu && !disabled && (
    <Menu.Root>
      <Menu.Trigger className="act act-icon act-quiet" aria-label={`More for ${key}`} disabled={disabled}><MoreHorizontal size={16} /></Menu.Trigger>
      <MenuPopup align="end">
        <SecretReadOnly canReveal={canList && (archived || own)}>
          <MenuAction icon={History} onClick={() => show('history')}>{historyOpen ? 'Hide history' : 'Version history'}</MenuAction>
        </SecretReadOnly>
        {archived && canArchive && (
          <>{canList && <Menu.Separator className="menu-sep" />}<MenuAction icon={RotateBack} onClick={() => restoreSecretKey(key)}>Restore</MenuAction></>
        )}
        {canEdit && inherited && (
          <>
            <MenuAction icon={Pencil} onClick={() => void startEdit()}>Override…</MenuAction>
            {parent!.reset && <MenuAction icon={RotateBack} onClick={() => onFork('override')}>Use its own value again</MenuAction>}
            <MenuAction icon={SlashCircle} onClick={() => onFork('remove')}>Remove from {environment}</MenuAction>
          </>
        )}
        {canEdit && overridden && <MenuAction icon={RotateBack} onClick={() => onFork('reset')}>Reset to {parent!.from}</MenuAction>}
        {canEdit && own && <MenuAction icon={Pencil} onClick={() => void startEdit({ name: true })}>Rename</MenuAction>}
        {canEdit && generated !== null && <MenuAction icon={Generate} disabled={regenerateDisabled} onClick={() => show('regenerate')}>Regenerate…</MenuAction>}
        {canEdit && own && <MenuAction icon={Folder} onClick={() => show('move')}>Move to folder…</MenuAction>}
        {canEdit && own && canReference && (
          <MenuAction icon={ArrowRight} onClick={() => show('reference')}>{reference === null ? 'Make a reference…' : 'Point elsewhere…'}</MenuAction>
        )}
        {canEdit && own && reference?.state === 'live' && (
          <MenuAction icon={SlashCircle} onClick={() => open({ kind: 'break', row: key, path: holderPath })}>Break reference…</MenuAction>
        )}
        {canEdit && markable(entry) && (
          <>
            <Menu.Separator className="menu-sep" />
            <Menu.RadioGroup value={entry.sensitivity} onValueChange={(next: Sensitivity) => chooseLevel(next)}>
              <Menu.GroupLabel className="menu-label">Who sees it</Menu.GroupLabel>
              {SENSITIVITIES.map((each) => (
                <Menu.RadioItem key={each} value={each} className="menu-item menu-item-level" closeOnClick>
                  <span className="menu-item-text">{levelsIn(personal)[each].label}<span className="menu-item-hint">{levelsIn(personal)[each].hint}</span></span>
                  <Menu.RadioItemIndicator className="menu-check"><Check size={14} /></Menu.RadioItemIndicator>
                </Menu.RadioItem>
              ))}
            </Menu.RadioGroup>
          </>
        )}
        {!archived && canArchive && !leaving && own && !overridden && (
          <>
            {(canReveal || canWrite) && <Menu.Separator className="menu-sep" />}
            <MenuAction icon={Archive} danger onClick={() => {
              setReveal(null);
              if (archiveBlockers(holderPath, lent).length > 0) show('archive');
              else update({ type: 'archive', key });
            }}>Archive<span className="menu-hint">on save</span></MenuAction>
          </>
        )}
      </MenuPopup>
    </Menu.Root>
  );

  return (
    <>
      <SecretCells
        className={`secret-row${stateClass} ${rowClass(status)}`}
        index={number}
        keyCell={archived ? breakAfterUnderscores(key) : editing && canWrite && own ? cells?.name : (
          <div className="key-cell">
            <span>{breakAfterUnderscores(key)}</span>
            {generated !== null && <RecipeMark generated={generated} />}
            {rowPlain && <span className="tag" title={levelsIn(personal && own).plain.hint}>Plain</span>}
            {sensitive && <span className="tag" title={levelsIn(personal && own).sensitive.hint}><Lock size={11} aria-hidden />Sensitive</span>}
            {leaving && <span className="tag tag-red">Will be archived</span>}
            {parent !== null && <Standing project={project} secretKey={key} parent={parent} />}
            {lent.length > 0 && (
              <button type="button" className="tag tag-button tag-violet" aria-expanded={lentOpen} onClick={() => show('lent')}>
                {lent.length} {lent.length === 1 ? 'reference' : 'references'}
              </button>
            )}
          </div>
        )}
        valueCell={archived ? undefined : editing && canWrite ? cells?.fields
          : rowPlain && !leaving ? <span className="revealed-value plain-value">{entry.value === '' ? '(empty)' : entry.value}</span>
          : shown !== null && !leaving ? (
              <div className="revealed" style={{ ['--reveal-ttl' as string]: `${REVEAL_TTL_SECONDS}s` }}>
                <span className="revealed-value">{shown.value === '' ? '(empty)' : shown.value}</span>
                <span className="revealed-note">Hides in {secondsLeft}s</span>
                <span className="revealed-meter" aria-hidden />
              </div>
            )
          : removed ? <span className="cell-muted">Not served here</span>
          : reference !== null ? <ReferenceValue reference={reference} />
          : <span className="mask" aria-label={sensitive ? 'Never shown' : 'Hidden'}>••••••••••••</span>}
        valueActions={archived || status.state === 'pending' ? undefined : editing || leaving ? cells?.actions
          : removed ? canWrite && <button type="button" className="btn btn-sm" onClick={() => onFork('restore')} disabled={disabled}>Restore</button>
          : (
              <>
                <SecretReadOnly canReveal={entry.readable}>
                  <CopyButton variant="act" copier={copier} onCopy={copyValue} label={`Copy ${key}`} />
                  {!rowPlain && (
                    <Tip label={shown === null ? 'Reveal' : 'Hide'}>
                      <button type="button" className="act act-icon act-accent" onClick={() => (shown !== null ? setReveal(null) : void readValue())}
                        disabled={revealToggleDisabled(reads, shown)} aria-label={`${shown === null ? 'Reveal' : 'Hide'} ${key}`}>
                        {revealing && !edit.opening ? <Spinner size={13} /> : shown === null ? <Eye size={15} /> : <EyeOff size={15} />}
                      </button>
                    </Tip>
                  )}
                </SecretReadOnly>
                {canWrite && (
                  <Tip label={inherited ? `Override ${parent!.from}'s` : 'Edit'}>
                    <button type="button" className="act act-icon" onClick={() => void startEdit()} disabled={disabled || revealing} aria-label={inherited ? `Override ${key}` : `Edit ${key}`}>
                      {edit.opening ? <Spinner size={13} /> : <Pencil size={14} />}
                    </button>
                  </Tip>
                )}
              </>
            )}
        versionCell={editing && valueChanged && !overridden && parent !== null
          ? <span className="version-shift"><b>own</b></span>
          : editing && valueChanged
            ? <span className="version-shift">v{version} → <b>v{version + 1}</b></span>
            : <span className="version-shift" title={inherited ? `${parent!.from}'s version` : reference === null ? undefined : "The source's version"}>{readVersion === null ? '—' : `v${readVersion}`}</span>}
        writtenCell={(archived || !removed) && <Written entry={entry} rotateAfterDays={archived ? null : rotateAfterDays} />}
        writtenHideNarrow={archived}
        actionCell={<ActionCell status={status}>{archived && hasMenu ? <div className="acts">{menu}</div> : menu}</ActionCell>}
      />
      {lentOpen && lent.length > 0 && (
        <tr className="detail-row"><td colSpan={columns}><LentReferences references={lent} onBreak={(each) => open({ kind: 'break', row: key, path: each.holder })} /></td></tr>
      )}
      {historyOpen && canList && (
        <tr className="detail-row">
          <td colSpan={columns}>
            <VersionHistory project={project} environment={environment} secretKey={key} currentVersion={entry.version} canWrite={!archived && canWrite} onClose={close} onRolledBack={() => setReveal(null)} />
          </td>
        </tr>
      )}
      {((error ?? rowError) !== null || copyError !== null) && (
        <tr className="row-error"><td colSpan={columns}><ErrorLine error={error ?? rowError} /><ErrorLine error={copyError} /></td></tr>
      )}
      <RowFailure status={status} columns={columns} onDismiss={() => status.state === 'failed' && dismiss(status.mutationId)} />
    </>
  );
});
