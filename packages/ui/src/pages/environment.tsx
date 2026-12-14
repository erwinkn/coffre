import { useCallback, useEffect, useMemo, useReducer, useRef, useState, type ReactNode } from 'react';
import { byFolder, foldersOf, type ListedReference } from '@coffre/client';
import type { Generation } from '@coffre/core/recipe';
import { Menu } from '@base-ui/react/menu';
import { useQuery, useQueryClient, useSuspenseQuery, type QueryKey } from '@tanstack/react-query';
import { Link, useNavigate } from '@tanstack/react-router';
import { toast } from 'sonner';

import {
  archiveSecret, environmentId, forkKey, moveSecret, regenerateSecret, restoreSecret, saveSecrets, UnsavedEdits,
  type ForkAction, type SaveSecretsVars,
} from '../lib/changes';
import { canRevealSecrets } from '../lib/capabilities';
import { failureMessage, useCoffre } from '../lib/coffre';
import { editor, emptyEditor, type Surface } from '../lib/editor';
import { changeKey } from '../lib/optimistic';
import { pageRoute } from '../lib/page-route';
import { isActiveAccessibleEnvironment } from '../lib/project-environments';
import { affects, keys as queryKeys, queries, refresh, type loadEnvironment } from '../lib/queries';
import { regeneratedKeys, regenerateWaits } from '../lib/recipes';
import { companionsOf, hasSecretEditConflict, madeSensitive, secretChangeFor, type Companion, type SecretChange, type SecretDraft } from '../lib/secret-edit-batch';
import { indexLedger, sortKeys, type Sort } from '../lib/secret-order';
import { waitsForValue } from '../lib/sensitivity';
import { inDialog } from '../lib/shortcuts';
import { useAction } from '../lib/use-action';
import { useChange, useChangeStatus, useListMutation } from '../lib/use-change';
import { useShell } from '../lib/use-shell';
import { secretKeyProblem } from '../lib/validation';
import type { environment } from '../options';
import type { SecretKey, Sensitivity } from '../shared/models';
import { FolderMenu, FolderRow } from '../components/folders';
import { AlertCircle, ChevronDown, ChevronsUpDown, Clock, Folder, Hash, Key, Lock, Plus, Search, Terminal, Trash, Upload } from '../components/icons';
import { MissingKeys } from '../components/missing';
import { Card, ClosedDoor, PageHeader } from '../components/page';
import { Protection } from '../components/protected';
import { ItemFailure, RowPending } from '../components/row-state';
import { DraftRow, LedgerContext, StoredSecret, type LedgerActions } from '../components/secret-cells';
import { SurfaceHost } from '../components/surface-host';
import { Column, Table } from '../components/table';
import { ConfirmButton, CopyButton, EmptyState, ErrorLine, MenuAction, MenuPopup, Spinner } from '../components/ui';

const Route = pageRoute<typeof environment>();
const EMPTY_DRAFTS: readonly SecretDraft[] = [];
const EMPTY_REFS: readonly ListedReference[] = [];
const heldHere = (entry: SecretKey) => entry.parent === null || entry.parent.state === 'overridden';

type Pending = { key: string; what: string };
type Secrets = Extract<Awaited<ReturnType<typeof loadEnvironment>>, { ok: true }>;

export function EnvironmentPage() {
  const { project, environment } = Route.useParams();
  const { data: result } = useSuspenseQuery(queries.secrets(useCoffre(), { project, environment }));
  if (!result.ok) {
    return (
      <ClosedDoor icon={<Lock size={18} />} label={<span className="mono">{project}/{environment}</span>} title="This environment is closed to you"
        actions={<Link className="btn" to="/projects/$project" params={{ project }}>Back to {project}</Link>}>
        {result.error}
      </ClosedDoor>
    );
  }
  if (result.personal?.fallback === true) return <NoPersonalConfig project={project} of={result.personal.of} />;
  return <EnvironmentLedger key={`${project}/${environment}`} project={project} environment={environment} result={result} />;
}

function readiness({ active, drafts, changes }: SaveSecretsVars) {
  const names = [
    ...drafts.map((row) => row.key.trim()),
    ...active.flatMap(({ key }) => { const edit = secretChangeFor(changes, key); return edit && !edit.archived ? [edit.key.trim()] : []; }),
    ...companionsOf(active, drafts, changes).map(({ key }) => key.trim()),
  ];
  if (names.includes('')) return { ready: false, problem: null };
  if (hasSecretEditConflict(active, drafts, changes)) {
    return { ready: false, problem: 'Two pending edits would end up with the same name. Secret names are unique in an environment.' };
  }
  if (names.some((name) => secretKeyProblem(name) !== null)) {
    return { ready: false, problem: 'Names are letters, digits and underscores, and cannot start with a digit.' };
  }
  const waiting = active.find((entry) => waitsForValue(entry, secretChangeFor(changes, entry.key)));
  return { ready: !waiting, problem: waiting ? `${waiting.key} waits for its value: type it again.` : null };
}

function useRowAction() {
  const queryClient = useQueryClient();
  const [failed, setFailed] = useState<{ row: string; error: string } | null>(null);
  const run = useCallback(async <T,>(row: string, fn: () => Promise<T>, touched: QueryKey[], onSuccess?: (result: T) => void) => {
    let saved = false;
    try {
      const result = await fn();
      saved = true;
      setFailed((current) => (current?.row === row ? null : current));
      await refresh(queryClient, touched);
      onSuccess?.(result);
    } catch (failure) {
      setFailed({ row, error: saved ? 'The change was saved, but the page could not refresh. Reload before you retry.' : failureMessage(failure) });
    }
  }, [queryClient]);
  return { failed, run };
}

function EnvironmentLedger({ project, environment, result }: { project: string; environment: string; result: Secrets }) {
  const { permissions, keys, rotateAfterDays } = result;
  const parents = result.parents ?? [];
  const personal = result.personal != null;
  const canLoosen = result.loosenable === true;
  const here = useMemo(() => ({ project, environment }), [project, environment]);
  const place = `${project}/${environment}`;
  const coffre = useCoffre();
  const queryClient = useQueryClient();
  const { principal, projects } = useShell();
  const inProject = projects.find((entry) => entry.slug === project)?.environments.find((entry) => entry.slug === environment);
  const { status: projectStatus, dismiss: dismissProject } = useChangeStatus(queryKeys.projects);
  const protecting = projectStatus(environmentId(project, environment));

  const { mutateAsync: save } = useListMutation(saveSecrets(coffre, here, principal?.id ?? null));
  const restore = useChange(restoreSecret(coffre, here));
  const archive = useChange(archiveSecret(coffre, here));
  const move = useChange(moveSecret(coffre, here));
  const regenerate = useChange(regenerateSecret(coffre, here, principal?.id ?? null));
  const fork = {
    remove: useChange(forkKey(coffre, here, 'remove')),
    restore: useChange(forkKey(coffre, here, 'restore')),
    reset: useChange(forkKey(coffre, here, 'reset')),
    override: useChange(forkKey(coffre, here, 'override')),
  };

  const { data: references } = useQuery(queries.references(coffre, place));
  const lentBy = useMemo(() => {
    const map = new Map<string, ListedReference[]>();
    for (const reference of references?.ok === true ? references.references : []) {
      const [sourceProject, sourceEnvironment, key] = reference.source.split('/');
      if (sourceProject !== project || sourceEnvironment !== environment || key === undefined) continue;
      const bucket = map.get(key);
      if (bucket) bucket.push(reference);
      else map.set(key, [reference]);
    }
    return map;
  }, [references, project, environment]);

  const environments = useMemo(
    () => personal ? [] : projects.flatMap((each) => each.environments.filter((one) => isActiveAccessibleEnvironment(one) && !one.personal).map((one) => `${each.slug}/${one.slug}`)),
    [personal, projects],
  );

  const { status, dismiss } = useChangeStatus(queryKeys.secrets(here));
  const [state, dispatch] = useReducer(editor, emptyEditor);
  const { drafts, changes, editing, surface } = state;
  const open = useCallback((next: Surface | null) => dispatch({ type: 'surface', surface: next }), []);
  const close = useCallback(() => dispatch({ type: 'surface', surface: null }), []);

  const [query, setQuery] = useState(Route.useSearch().filter ?? '');
  const [sort, setSort] = useState<Sort>({ by: 'key', descending: false });
  const sortBy = (by: Sort['by']) => setSort((current) => ({ by, descending: current.by === by && !current.descending }));
  const nextDraftId = useRef(0);
  const refile = useAction();
  const rowAction = useRowAction();
  const revealClearers = useRef(new Map<string, () => void>());

  const canWrite = permissions.includes('secret.write');
  const canArchive = permissions.includes('secret.archive');
  const canReveal = canRevealSecrets(permissions);
  const canList = canReveal || permissions.includes('secret.use');

  const { active, ordinals, versions, activeByName, liveGeneration } = useMemo(() => indexLedger(keys, EMPTY_DRAFTS), [keys]);
  const archived = useMemo(() => keys.filter((entry) => entry.archived), [keys]);
  const folders = useMemo(() => foldersOf(active), [active]);
  const draftNames = useMemo(() => new Set(drafts.map((draft) => draft.key.trim()).filter(Boolean)), [drafts]);
  const settled = useMemo(
    () => active.filter((entry) => heldHere(entry) && status(entry.key).state !== 'pending' && secretChangeFor(changes, entry.key) === undefined),
    [active, status, changes],
  );
  const needle = query.trim().toLowerCase();
  const listed = useMemo(() => sortKeys(needle === '' ? active : active.filter((entry) => entry.key.toLowerCase().includes(needle)), sort), [active, needle, sort]);
  const grouped = useMemo(() => byFolder(listed), [listed]);

  const registerRevealClear = useCallback((key: string, clear: (() => void) | null) => {
    if (clear === null) revealClearers.current.delete(key);
    else revealClearers.current.set(key, clear);
  }, []);

  const changedEntries = active.flatMap((entry) => {
    const change = secretChangeFor(changes, entry.key);
    return change === undefined ? [] : [{ entry, change }];
  });
  const pendingCount = drafts.length + changedEntries.length;
  const { problem, ready } = readiness({ active, drafts, changes });

  const addDraft = (key = '') => dispatch({ type: 'add', draft: { id: nextDraftId.current++, key, value: '', sensitivity: 'secret' } });

  function send(batch: SaveSecretsVars, row?: string | number) {
    dispatch({ type: 'discard', ...(row === undefined ? {} : { row }) });
    void save(batch).catch((error: unknown) => {
      const mutationKey = changeKey(queryKeys.secrets(here));
      for (const each of queryClient.getMutationCache().findAll({ mutationKey })) if (each.state.variables === batch) dismiss(each.mutationId);
      dispatch({ type: 'recover', left: error instanceof UnsavedEdits ? error.outcome : batch, error: failureMessage(error) });
    });
  }

  function single(row: string | SecretDraft, rows: SecretKey[]): SaveSecretsVars {
    if (typeof row !== 'string') return { active: rows, drafts: [row], changes: {} };
    const change = secretChangeFor(changes, row);
    return { active: rows, drafts: [], changes: change ? { [row]: change } : {} };
  }

  function saveChanges(row?: string | SecretDraft) {
    if (row === undefined && (!ready || !pendingCount)) return;
    if (typeof row === 'string' && !secretChangeFor(changes, row)) return dispatch({ type: 'discard', row });
    const id = typeof row === 'string' ? row : row?.id;
    const batch = row === undefined ? { active, drafts, changes } : single(row, active);
    const sensitive = madeSensitive(active, batch.drafts, batch.changes);
    if (sensitive.length === 0) send(batch, id);
    else open({ kind: 'sensitive', keys: sensitive, batch, ...(id === undefined ? {} : { row: id }) });
  }

  function readyAlone(edit: SecretDraft | { entry: SecretKey; change: SecretChange }) {
    const row = 'entry' in edit ? edit.entry.key : edit;
    if (activeByName.size !== active.length) return readiness(single(row, active)).ready;
    const rows: SecretKey[] = [];
    if ('entry' in edit) {
      rows.push(edit.entry);
      const destination = activeByName.get(edit.change.key.trim());
      if (destination && destination !== edit.entry) rows.push(destination);
    }
    return readiness(single(row, rows)).ready;
  }

  const actRow = <T,>(row: string, fn: () => Promise<T>, said: string) =>
    void rowAction.run(row, fn, affects.secrets(here), () => toast.success(said));

  function forkAction(entry: SecretKey, action: ForkAction) {
    const from = entry.parent?.from ?? parents[0] ?? 'its parent';
    const undo: Record<ForkAction, ForkAction> = { remove: 'restore', restore: 'remove', reset: 'override', override: 'reset' };
    const said: Record<ForkAction, string> = {
      remove: `${entry.key} removed: ${environment} does without ${from}'s`,
      restore: `${entry.key} inherited from ${from} again`,
      reset: `${entry.key} reads ${from}'s value again; its own is kept`,
      override: `${entry.key} overrides ${from} again`,
    };
    fork[action]({ key: entry.key }, {
      onSuccess: () => toast.success(said[action], { action: { label: 'Undo', onClick: () => fork[undo[action]]({ key: entry.key }) } }),
    });
  }

  const handlers = {
    send, saveChanges, readyAlone, versions, dismiss, forkAction,
    restoreSecretKey: (key: string) => restore({ key }, { onSuccess: () => toast.success(`${key} restored`, { action: { label: 'Undo', onClick: () => archive({ key }) } }) }),
    onMove: (key: string, folder: string | null) => move({ key, folder }),
    onRegenerate: (key: string, generated: Generation) => {
      const names = regeneratedKeys(key, generated);
      for (const name of names) revealClearers.current.get(name)?.();
      const versionMap = Object.fromEntries(names.flatMap((name) => {
        const versionId = activeByName.get(name)?.versionId ?? null;
        return versionId === null ? [] : ([[name, versionId]] as const);
      }));
      regenerate({ key, generated, versions: versionMap }, { onSuccess: () => toast.success(`Regenerated ${names.join(' and ')}`) });
    },
    markSensitivity: (key: string, next: Sensitivity) => {
      revealClearers.current.get(key)?.();
      actRow(key, () => coffre.secrets.set(place, { [key]: { sensitivity: next } }), `Made ${key} ${next}`);
    },
    onMakeReference: (key: string, source: string) => actRow(key, () => coffre.secrets.set(place, { [key]: { ref: source } }), `${key} reads ${source}`),
    onBreakReference: (row: string, path: string) => actRow(row, () => coffre.references.break(path), `Broke ${path}`),
  };
  const live = useRef(handlers);
  useEffect(() => { live.current = handlers; });

  useEffect(() => {
    if (pendingCount === 0) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Enter' && (event.metaKey || event.ctrlKey) && !inDialog(event.target)) { event.preventDefault(); live.current.saveChanges(); }
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [pendingCount]);

  const canReference = environments.length > 0;
  const actions = useMemo<LedgerActions>(() => ({
    project, environment, personal, rotateAfterDays, canLoosen, canList, canWrite, canReveal, canArchive, canReference,
    dispatch, open, close, registerRevealClear,
    send: (batch, row) => live.current.send(batch, row),
    saveRow: (row) => live.current.saveChanges(row),
    readyAlone: (edit) => live.current.readyAlone(edit),
    versionOf: (key) => live.current.versions.get(key.trim()) ?? null,
    dismiss: (id) => live.current.dismiss(id),
    restoreSecretKey: (key) => live.current.restoreSecretKey(key),
    forkAction: (entry, action) => live.current.forkAction(entry, action),
    onMove: (key, folder) => live.current.onMove(key, folder),
    onRegenerate: (key, generated) => live.current.onRegenerate(key, generated),
    markSensitivity: (key, next) => live.current.markSensitivity(key, next),
    onMakeReference: (key, source) => live.current.onMakeReference(key, source),
    onBreakReference: (row, path) => live.current.onBreakReference(row, path),
  }), [project, environment, personal, rotateAfterDays, canLoosen, canList, canWrite, canReveal, canArchive, canReference, open, close, registerRevealClear]);

  const busy = (key: string) =>
    status(key).state === 'pending' || editing.has(key) || secretChangeFor(changes, key) !== undefined || draftNames.has(key) || (activeByName.get(key)?.versionId ?? null) === null;

  const withCompanion = (what: string, companion: Companion | undefined) => (companion === undefined ? what : `${what}, with ${companion.key.trim()}`);
  const pending: Pending[] = [
    ...drafts.map((draft) => ({ key: draft.key.trim() || 'unnamed', what: withCompanion(versions.has(draft.key.trim()) ? 'new version' : 'added', draft.companion) })),
    ...changedEntries.map(({ entry, change }) => {
      if (change.archived) return { key: entry.key, what: 'archived' };
      const renamed = change.key.trim() !== entry.key;
      const level = change.sensitivity === undefined || change.sensitivity === entry.sensitivity ? null : change.sensitivity;
      const written = change.value === null
        ? level === null ? null : `made ${level}`
        : withCompanion(level === null ? 'new value' : `new value, ${level}`, change.companion);
      if (renamed) return { key: entry.key, what: written === null ? `→ ${change.key.trim()}` : `→ ${change.key.trim()}, ${written}` };
      if (entry.parent !== null && entry.parent.state !== 'overridden') return { key: entry.key, what: withCompanion(`overrides ${entry.parent.from}`, change.companion) };
      return { key: entry.key, what: written ?? 'new value' };
    }),
  ];

  const folderMenu = (folder: string, count: number) => canWrite && count > 0 && (
    <FolderMenu folder={folder} count={count} what="key" folders={folders}
      onRename={(name) => void refile.run(() => coffre.folders.renameKeys(place, folder, name), { affects: affects.secrets(here), onSuccess: () => toast.success(`${folder}/ is ${name}/ now`) })}
      onRemove={() => void refile.run(() => coffre.folders.removeKeys(place, folder), { affects: affects.secrets(here), onSuccess: () => toast.success(`${folder}/ removed: its keys are in no folder`) })} />
  );

  const inlinePanelFor = (key: string): 'history' | 'lent' | null =>
    surface !== null && (surface.kind === 'history' || surface.kind === 'lent') && surface.row === key ? surface.kind : null;

  const [directParent] = parents;
  const columns = 6;
  return (
    <LedgerContext.Provider value={actions}>
      <PageHeader
        tile={project}
        title={environment}
        aside={inProject !== undefined && <Protection project={project} environment={inProject} />}
        actions={personal && directParent !== undefined
          ? <DeletePersonal project={project} environment={environment} of={directParent} />
          : principal?.type === 'user' && canList && (
              <Link className="btn btn-sm" to="/projects/$project/$environment" params={{ project, environment: `${environment}@me` }}>
                <Key size={14} />My own {environment}
              </Link>
            )}
        meta={protecting.state === 'pending' ? <RowPending status={protecting} /> : protecting.state === 'failed' ? <ItemFailure status={protecting} onDismiss={() => dismissProject(protecting.mutationId)} /> : undefined}
        description={personal && directParent !== undefined ? (
          <span className="inherits">
            Your own <Link className="mono" to="/projects/$project/$environment" params={{ project, environment: directParent }}>{project}/{directParent}</Link>:
            {' '}what you set here is yours alone, while you read or use {directParent}; the rest is {directParent}'s, as it changes.
          </span>
        ) : directParent !== undefined && (
          <span className="inherits">
            Inherits from <Link className="mono" to="/projects/$project/$environment" params={{ project, environment: directParent }}>{project}/{directParent}</Link>
            {parents.length > 1 && <>, which inherits from {parents.slice(1).map((parent) => `${project}/${parent}`).join(', then ')}</>}
            : its keys, as they change, but for those set or removed here.
          </span>
        )}
      />

      {(active.length > 0 || drafts.length > 0) && (
        <div className="toolbar">
          <label className="filter input-group">
            <span className="visually-hidden">Filter secrets by name</span>
            <Search size={14} className="input-icon" />
            <input className="input" type="search" placeholder="Filter by name…" spellCheck={false} autoComplete="off" value={query} onChange={(event) => setQuery(event.target.value)} />
          </label>
          <div className="toolbar-meta">
            <span className="th" title="Run a process with these secrets in its environment">
              <Terminal size={14} /><code>coffre run {place} -- …</code><CopyButton value={`coffre run ${place} -- `} label="Copy command" />
            </span>
          </div>
        </div>
      )}

      <MissingKeys project={project} environment={environment} canWrite={canWrite} onAdd={addDraft} />

      {refile.error !== null && <ErrorLine error={refile.error} />}
      <section className="card card-wide" aria-label="Secrets">
        {active.length === 0 && drafts.length === 0 ? (
          <EmptyState title="No secrets yet">{canWrite ? 'Add them one by one, or import a .env file.' : 'Adding secrets here needs secret.write.'}</EmptyState>
        ) : (
          <div className="dt-wrap">
            <Table className="dt secrets stacks sortable" actions="Actions" headings={<>
              <th className="n">#</th>
              <SortHeader className="col-key" by="key" sort={sort} onSort={sortBy}><Key size={14} />Key</SortHeader>
              <th><span className="th"><Lock size={14} />Value{!canReveal && <span className="th-note">hidden from you</span>}</span></th>
              <Column className="col-version" icon={Hash}>Version</Column>
              <SortHeader className="col-written" by="written" sort={sort} onSort={sortBy}><Clock size={14} />Last written</SortHeader>
            </>}>
              {grouped.flatMap(([folder, entries]) => [
                ...(folder === null ? [] : [<FolderRow key={`folder:${folder}`} folder={folder} count={entries.length} columns={columns} actions={folderMenu(folder, entries.filter(heldHere).length)} />]),
                ...entries.map((entry) => {
                  const generated = liveGeneration(entry);
                  return (
                    <StoredSecret key={entry.key} entry={entry} number={ordinals.get(entry) ?? 0} archived={false} status={status(entry.key)}
                      pending={secretChangeFor(changes, entry.key)} isEditing={editing.has(entry.key)} inlinePanel={inlinePanelFor(entry.key)}
                      lent={lentBy.get(entry.key) ?? EMPTY_REFS} generated={generated}
                      regenerateDisabled={generated !== null && regenerateWaits(entry.key, generated, busy)}
                      rowError={rowAction.failed?.row === entry.key ? rowAction.failed.error : null} />
                  );
                }),
              ])}
              {listed.length === 0 && active.length > 0 && (
                <tr><td colSpan={columns} className="cell-muted" style={{ padding: '1rem' }}>No secret name contains “{query.trim()}”.</td></tr>
              )}
              {drafts.map((draft) => <DraftRow key={draft.id} draft={draft} existingVersion={versions.get(draft.key.trim()) ?? null} />)}
            </Table>
          </div>
        )}
        {pending.length > 0 && (
          <PendingBar pending={pending} ready={ready} error={state.saveError ?? problem} onDiscard={() => dispatch({ type: 'discard' })} onSave={() => saveChanges()} />
        )}
      </section>

      {canWrite && (
        <div className="table-actions">
          <AddButton onAddSecret={() => addDraft()} onAddFolder={() => open({ kind: 'folder' })} canAddFolder={settled.length > 0} />
          {canReveal && <button type="button" className="btn" onClick={() => open({ kind: 'import' })}><Upload size={14} />Import .env</button>}
        </div>
      )}

      {archived.length > 0 && (
        <Card wide labelledBy="archived-secrets" title="Archived" description="No longer served; restoring one brings it back with its history.">
          <div className="dt-wrap">
            <Table className="dt secrets secrets-archived stacks" actions="Actions" headings={<>
              <th className="n">#</th>
              <Column className="col-key" icon={Key}>Key</Column>
              <Column className="col-version" icon={Hash}>Version</Column>
              <Column className="col-written col-hide-narrow" icon={Clock}>Last written</Column>
            </>}>
              {archived.map((entry, index) => (
                <StoredSecret key={entry.key} entry={entry} number={index + 1} archived status={status(entry.key)}
                  pending={undefined} isEditing={false} inlinePanel={inlinePanelFor(entry.key)} lent={EMPTY_REFS}
                  generated={null} regenerateDisabled={false} rowError={rowAction.failed?.row === entry.key ? rowAction.failed.error : null} />
              ))}
            </Table>
          </div>
        </Card>
      )}

      <SurfaceHost surface={surface} folders={folders} environments={environments} settled={settled}
        activeByName={activeByName} drafts={drafts} changes={changes} lentBy={lentBy} liveGeneration={liveGeneration} />
    </LedgerContext.Provider>
  );
}

function PendingBar({ pending, ready, error, onDiscard, onSave }: { pending: Pending[]; ready: boolean; error: string | null; onDiscard: () => void; onSave: () => void }) {
  const count = pending.length;
  return (
    <div className="pending-bar" role="region" aria-label="Unsaved changes">
      <span className="pending-count"><span className="dot" aria-hidden />{count} unsaved change{count === 1 ? '' : 's'}</span>
      <span className="pending-summary">
        {pending.slice(0, 3).map((item, index) => <span key={`${item.key}:${item.what}`}>{index > 0 && ' · '}<span className="mono">{item.key}</span> {item.what}</span>)}
        {count > 3 && ` · and ${count - 3} more`}
      </span>
      <div className="pending-actions">
        <button type="button" className="btn btn-sm" onClick={onDiscard}>Discard</button>
        <button type="button" className="btn btn-sm btn-primary" onClick={onSave} disabled={!ready} title="Save (⌘ Enter or Ctrl Enter)" aria-keyshortcuts="Meta+Enter Control+Enter">
          Save {count === 1 ? 'change' : `${count} changes`}
        </button>
      </div>
      {error !== null && <p className="pending-error" role="alert"><AlertCircle size={14} /><span>{error}</span></p>}
    </div>
  );
}

function AddButton({ onAddSecret, onAddFolder, canAddFolder }: { onAddSecret: () => void; onAddFolder: () => void; canAddFolder: boolean }) {
  return (
    <div className="split-button">
      <button type="button" className="btn btn-primary" onClick={onAddSecret}><Plus size={14} />Add secret</button>
      <Menu.Root>
        <Menu.Trigger className="btn btn-primary btn-icon" aria-label="More to add"><ChevronDown size={14} /></Menu.Trigger>
        <MenuPopup align="start">
          <MenuAction icon={Folder} onClick={onAddFolder} disabled={!canAddFolder}>Add folder…{!canAddFolder && <span className="menu-hint">after a secret</span>}</MenuAction>
        </MenuPopup>
      </Menu.Root>
    </div>
  );
}

function DeletePersonal({ project, environment, of }: { project: string; environment: string; of: string }) {
  const coffre = useCoffre();
  const navigate = useNavigate();
  const { error, run } = useAction();
  return (
    <>
      <ConfirmButton
        trigger={<button type="button" className="btn btn-sm"><Trash size={14} />Delete…</button>}
        title={<>Delete your own <span className="mono">{of}</span>?</>}
        body={`The values you set in ${project}/${environment} are erased for good. ${project}/${of} is untouched, and ${environment} reads it again.`}
        confirmLabel="Delete"
        onConfirm={() => void run(() => coffre.environments.delete(`${project}/${environment}`), {
          affects: [...affects.secrets({ project, environment }), ...affects.places()],
          onSuccess: () => {
            toast.success(`Your own ${of} is deleted`);
            void navigate({ to: '/projects/$project/$environment', params: { project, environment: of } });
          },
        })}
      />
      {error !== null && <ErrorLine error={error} />}
    </>
  );
}

function NoPersonalConfig({ project, of }: { project: string; of: string }) {
  const coffre = useCoffre();
  const { pending, error, run } = useAction();
  return (
    <>
      <PageHeader tile={project} title={`${of}@me`} />
      <Card labelledBy="no-personal-config" title={`You have no personal ${of} yet`}>
        <div className="card-row">
          <div>
            <p className="card-row-desc">
              A personal config is your own <span className="mono">{project}/{of}</span>: it reads {of}'s keys as they change,
              and the values you set or remove there are yours alone. No one else reads them, an Owner included, and you read
              them only while you read {of}. Until you make one, <span className="mono">{project}/{of}@me</span> reads {of} itself,
              so a script can name it either way.
            </p>
            {error !== null && <ErrorLine error={error} />}
          </div>
          <button type="button" className="btn btn-primary" disabled={pending}
            onClick={() => void run(() => coffre.environments.create(`${project}/${of}@me`), {
              affects: [...affects.secrets({ project, environment: `${of}@me` }), ...affects.places()],
              onSuccess: () => toast.success(`Your own ${of} is made: what you set there is yours alone`),
            })}>
            {pending ? <Spinner size={13} /> : <Plus size={14} />}Make my own {of}
          </button>
        </div>
      </Card>
    </>
  );
}

function SortHeader({ className, by, sort, onSort, children }: { className: string; by: Sort['by']; sort: Sort; onSort: (by: Sort['by']) => void; children: ReactNode }) {
  const sorted = sort.by === by;
  return (
    <th className={`${className} th-sortable`} aria-sort={sorted ? (sort.descending ? 'descending' : 'ascending') : undefined}>
      <button type="button" className="th th-sort" onClick={() => onSort(by)}>
        {children}
        {sorted ? <ChevronDown size={13} className={sort.descending ? 'sort-mark' : 'sort-mark is-ascending'} /> : <ChevronsUpDown size={13} className="sort-mark is-idle" />}
      </button>
    </th>
  );
}
