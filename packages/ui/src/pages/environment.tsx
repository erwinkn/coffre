import { Column, Table } from '../components/table';
import { ageInDays, byFolder, CoffreError, foldersOf, olderThan, planImport, shownMember, type CoffreClient, type ListedReference } from '@coffre/client';
import { parseDotenv } from '@coffre/core/dotenv';
import { editor, emptyEditor } from '../lib/editor';
import { useReview } from '../lib/review';
import { useEffect, useId, useReducer, useRef, useState, type ReactNode } from 'react';
import { useQuery, useQueryClient, useSuspenseQuery } from '@tanstack/react-query';
import { Link, useNavigate } from '@tanstack/react-router';
import { useShell } from '../lib/use-shell';
import { Menu } from '@base-ui/react/menu';
import { toast } from 'sonner';
import { failureMessage, useCoffre } from '../lib/coffre';
import { archiveSecret, environmentId, forkKey, moveSecret, regenerateSecret, restoreSecret, saveSecrets, UnsavedEdits, type ForkAction, type SaveSecretsVars } from '../lib/changes';
import { changeKey } from '../lib/optimistic';
import { affects, keys as queryKeys, queries, type loadEnvironment } from '../lib/queries';
import { useChange, useChangeStatus, useListMutation } from '../lib/use-change';
import { ActionCell, ItemFailure, RowFailure, RowPending, rowClass } from '../components/row-state';
import { useAction } from '../lib/use-action';
import type {
  ImportPlanEntry,
  SecretKey,
  SecretVersion,
  Sensitivity,
} from '../shared/models';
import { canRevealSecrets } from '../lib/capabilities';
import { LEVELS, levelsIn, markable, SENSITIVITIES, stricter, waitsForValue } from '../lib/sensitivity';
import {
  companionsOf,
  hasSecretEditConflict,
  madeSensitive,
  secretChangeFor,
  valueEdit,
  type Companion,
  type SecretChange,
  type SecretDraft,
} from '../lib/secret-edit-batch';
import { createCopier } from '../lib/copy-attempts';
import { revealIsCurrent, stampedRead, type Read, type Reveal } from '../lib/reveal';
import { noReads, revealToggleDisabled, rowReads, valueToEdit } from '../lib/row-reads';
import { indexLedger, sortKeys, type Sort } from '../lib/secret-order';
import { inDialog } from '../lib/shortcuts';
import { folderProblem, secretKeyProblem } from '../lib/validation';
import {
  breakAfterUnderscores,
  ConfirmButton,
  ConfirmDialog,
  CopyButton,
  EmptyState,
  ErrorLine,
  Form,
  FormActions,
  MenuPopup,
  MenuAction,
  Modal,
  Notice,
  Spinner,
  TextField,
  Timestamp,
  Tip,
} from '../components/ui';
import { Card, ClosedDoor, PageHeader } from '../components/page';
import { Protection } from '../components/protected';
import { SecretReadOnly } from '../components/affordances';
import { GenerateValue, type GeneratedUse } from '../components/generate-value';
import { RecipeMark, RegenerateSecret } from '../components/regenerate';
import { regeneratedKeys, regenerateWaits } from '../lib/recipes';
import { MaskedInput, MaskedTextarea } from '../components/masked';
import { FolderMenu, FolderRow, MoveToFolder } from '../components/folders';
import { MissingKeys } from '../components/missing';
import { MultiCombobox } from '../components/multi-combobox';
import { ArchiveBlocked, archiveBlockers, LentReferences, MakeReference, ReferenceValue } from '../components/references';
import { isActiveAccessibleEnvironment } from '../lib/project-environments';
import {
  AlertCircle,
  Archive,
  Check,
  Clock,
  Eye,
  ArrowRight,
  ChevronDown,
  ChevronsUpDown,
  EyeOff,
  Folder,
  Generate,
  Hash,
  History,
  Key,
  Lock,
  MoreHorizontal,
  Pencil,
  Plus,
  RotateBack,
  Search,
  SlashCircle,
  Terminal,
  Trash,
  Upload,
  X,
} from '../components/icons';
import { pageRoute } from '../lib/page-route';
import type { environment } from '../options';

const Route = pageRoute<typeof environment>();

const REVEAL_TTL_SECONDS = 45;

function readFailureMessage(failure: unknown): string {
  return failure instanceof CoffreError
    ? failureMessage(failure)
    : 'The request could not be sent. Nothing was read.';
}

export function EnvironmentPage() {
  const { project, environment } = Route.useParams();
  const { data: result } = useSuspenseQuery(queries.secrets(useCoffre(), { project, environment }));

  if (!result.ok) {
    return (
      <ClosedDoor
        icon={<Lock size={18} />}
        label={
          <span className="mono">
            {project}/{environment}
          </span>
        }
        title="This environment is closed to you"
        actions={
          <Link className="btn" to="/projects/$project" params={{ project }}>
            Back to {project}
          </Link>
        }
      >
        {result.error}
      </ClosedDoor>
    );
  }

  if (result.personal?.fallback === true) return <NoPersonalConfig project={project} of={result.personal.of} />;

  return (
    <EnvironmentLedger key={`${project}/${environment}`} project={project} environment={environment} result={result} />
  );
}

type Pending = { key: string; what: string };

type Secrets = Extract<Awaited<ReturnType<typeof loadEnvironment>>, { ok: true }>;

function readiness({ active, drafts, changes }: SaveSecretsVars) {
  const names = [
    ...drafts.map((row) => row.key.trim()),
    ...active.flatMap(({ key }) => {
      const edit = secretChangeFor(changes, key);
      return edit && !edit.archived ? [edit.key.trim()] : [];
    }),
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

function useLedger({ project, environment, result }: { project: string; environment: string; result: Secrets }) {
  const { permissions, keys, rotateAfterDays } = result;
  const parents = result.parents ?? [];
  const personal = result.personal != null;
  const loosenable = result.loosenable === true;
  const here = { project, environment };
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
  const forkChanges = {
    remove: useChange(forkKey(coffre, here, 'remove')),
    restore: useChange(forkKey(coffre, here, 'restore')),
    reset: useChange(forkKey(coffre, here, 'reset')),
    override: useChange(forkKey(coffre, here, 'override')),
  };
  const { data: references } = useQuery(queries.references(coffre, `${project}/${environment}`));
  const lentBy = new Map<string, ListedReference[]>();
  for (const reference of references?.ok === true ? references.references : []) {
    const [sourceProject, sourceEnvironment, key] = reference.source.split('/') as [string, string, string];
    if (sourceProject !== project || sourceEnvironment !== environment) continue;
    const bucket = lentBy.get(key);
    if (bucket) bucket.push(reference);
    else lentBy.set(key, [reference]);
  }
  const readable = projects.flatMap((each) => each.environments
    .filter((one) => isActiveAccessibleEnvironment(one) && !one.personal)
    .map((one) => `${each.slug}/${one.slug}`));
  const { status, dismiss } = useChangeStatus(queryKeys.secrets(here));
  const [state, dispatch] = useReducer(editor, emptyEditor);
  const { drafts, changes, editing, surface } = state;
  const open = (surface: typeof state.surface) => dispatch({ type: 'surface', surface });
  const close = () => open(null);
  const [query, setQuery] = useState(Route.useSearch().filter ?? '');
  const [sort, setSort] = useState<Sort>({ by: 'key', descending: false });
  const sortBy = (by: Sort['by']) => setSort((current) => ({ by, descending: current.by === by && !current.descending }));
  const nextDraftId = useRef(0);

  const canWrite = permissions.includes('secret.write');
  const canArchive = permissions.includes('secret.archive');
  const canReveal = canRevealSecrets(permissions);
  const canList = canReveal || permissions.includes('secret.use');

  const { active, ordinals, versions, activeByName, draftNames, liveGeneration } = indexLedger(keys, drafts);
  const folders = foldersOf(active);
  const heldHere = (entry: SecretKey) => entry.parent === null || entry.parent.state === 'overridden';
  const settled = active.filter((entry) => heldHere(entry) && status(entry.key).state !== 'pending' && secretChangeFor(changes, entry.key) === undefined);
  const refile = useAction();
  const place = `${project}/${environment}`;
  const folderMenu = (folder: string, count: number) =>
    canWrite && count > 0 && (
      <FolderMenu
        folder={folder}
        count={count}
        what="key"
        folders={folders}
        onRename={(name) =>
          void refile.run(() => coffre.folders.renameKeys(place, folder, name), {
            affects: affects.secrets(here),
            onSuccess: () => toast.success(`${folder}/ is ${name}/ now`),
          })}
        onRemove={() =>
          void refile.run(() => coffre.folders.removeKeys(place, folder), {
            affects: affects.secrets(here),
            onSuccess: () => toast.success(`${folder}/ removed: its keys are in no folder`),
          })}
      />
    );
  const archived = keys.filter((entry) => entry.archived);
  const versionOf = (key: string) => versions.get(key.trim()) ?? null;
  const versionIdOf = (name: string) => activeByName.get(name)?.versionId ?? null;
  const versionsOf = (names: readonly string[]) =>
    Object.fromEntries(names.flatMap((name) => {
      const version = versionIdOf(name);
      return version === null ? [] : [[name, version] as const];
    }));

  const changedEntries = active.filter((entry) => secretChangeFor(changes, entry.key) !== undefined);
  const pendingCount = drafts.length + changedEntries.length;
  const { problem, ready } = readiness({ active, drafts, changes });

  function addDraft(key = '') {
    dispatch({ type: 'add', draft: { id: nextDraftId.current++, key, value: '', sensitivity: 'secret' } });
  }

  function send(batch: SaveSecretsVars, row?: string | number) {
    dispatch({ type: 'discard', row });
    void save(batch).catch((error: unknown) => {
      const mutationKey = changeKey(queryKeys.secrets(here));
      for (const each of queryClient.getMutationCache().findAll({ mutationKey })) {
        if (each.state.variables === batch) dismiss(each.mutationId);
      }
      const left = error instanceof UnsavedEdits ? error.outcome : batch;
      dispatch({ type: 'recover', left, error: failureMessage(error) });
    });
  }

  function saveChanges(row?: string | SecretDraft) {
    if (row === undefined && (!ready || !pendingCount)) return;
    if (typeof row === 'string' && !secretChangeFor(changes, row)) return dispatch({ type: 'discard', row });
    const id = typeof row === 'string' ? row : row?.id;
    const batch = row === undefined ? { active, drafts, changes } : single(row, active);
    const keys = madeSensitive(active, batch.drafts, batch.changes);
    if (keys.length === 0) send(batch, id);
    else open({ kind: 'sensitive', keys, batch, row: id });
  }

  function single(row: string | SecretDraft, active: SecretKey[]): SaveSecretsVars {
    if (typeof row !== 'string') return { active, drafts: [row], changes: {} };
    const change = secretChangeFor(changes, row);
    return { active, drafts: [], changes: change ? { [row]: change } : {} };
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

  function restoreSecretKey(key: string) {
    restore(
      { key },
      {
        onSuccess: () =>
          toast.success(`${key} restored`, {
            action: { label: 'Undo', onClick: () => archive({ key }) },
          }),
      },
    );
  }

  function forkAction(entry: SecretKey, action: ForkAction) {
    const from = entry.parent?.from ?? parents[0] ?? 'its parent';
    const undo: Record<ForkAction, ForkAction> = { remove: 'restore', restore: 'remove', reset: 'override', override: 'reset' };
    const said: Record<ForkAction, string> = {
      remove: `${entry.key} removed: ${environment} does without ${from}'s`,
      restore: `${entry.key} inherited from ${from} again`,
      reset: `${entry.key} reads ${from}'s value again; its own is kept`,
      override: `${entry.key} overrides ${from} again`,
    };
    forkChanges[action](
      { key: entry.key },
      {
        onSuccess: () =>
          toast.success(said[action], {
            action: { label: 'Undo', onClick: () => forkChanges[undo[action]]({ key: entry.key }) },
          }),
      },
    );
  }

  const saveRef = useRef(saveChanges);
  saveRef.current = saveChanges;
  useEffect(() => {
    if (pendingCount === 0) return;
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === 'Enter' && (event.metaKey || event.ctrlKey) && !inDialog(event.target)) {
        event.preventDefault();
        saveRef.current();
      }
    }
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [pendingCount]);

  const withCompanion = (what: string, companion: Companion | undefined) =>
    companion === undefined ? what : `${what}, with ${companion.key.trim()}`;
  const pending: Pending[] = [
    ...drafts.map((draft) => ({
      key: draft.key.trim() || 'unnamed',
      what: withCompanion(versions.has(draft.key.trim()) ? 'new version' : 'added', draft.companion),
    })),
    ...changedEntries.map((entry) => {
      const change = secretChangeFor(changes, entry.key)!;
      if (change.archived) return { key: entry.key, what: 'archived' };
      const renamed = change.key.trim() !== entry.key;
      const level = change.sensitivity === undefined || change.sensitivity === entry.sensitivity ? null : change.sensitivity;
      const written = change.value === null
        ? (level === null ? null : `made ${level}`)
        : withCompanion(level === null ? 'new value' : `new value, ${level}`, change.companion);
      if (renamed) return { key: entry.key, what: written === null ? `→ ${change.key.trim()}` : `→ ${change.key.trim()}, ${written}` };
      if (entry.parent !== null && entry.parent.state !== 'overridden') return { key: entry.key, what: withCompanion(`overrides ${entry.parent.from}`, change.companion) };
      return { key: entry.key, what: written ?? 'new value' };
    }),
  ];

  const needle = query.trim().toLowerCase();
  const listed = sortKeys(
    needle === '' ? active : active.filter((entry) => entry.key.toLowerCase().includes(needle)),
    sort,
  );
  const busy = (key: string) => status(key).state === 'pending' || editing.has(key) ||
    secretChangeFor(changes, key) !== undefined || draftNames.has(key) || versionIdOf(key) === null;

  return {
    project, environment, personal, parents, rotateAfterDays, canLoosen: loosenable, canList, canWrite, canReveal, canArchive,
    inProject, principal, protecting, dismissProject, refile, query, setQuery, sort, sortBy, folderMenu, heldHere,
    active, archived, listed, ordinals, settled, folders, drafts, changes, editing, surface, open, close, dispatch,
    addDraft, saveChanges, readyAlone, send, pending, ready, error: state.saveError ?? problem,
    lentBy, environments: personal ? [] : readable, liveGeneration, busy, versionsOf, versionOf,
    status, dismiss, regenerate, move, forkAction, restoreSecretKey,
  };
}

type Ledger = ReturnType<typeof useLedger>;

function EnvironmentLedger(props: Parameters<typeof useLedger>[0]) {
  const ledger = useLedger(props);
  const {
    project, environment, personal, parents, canList, canWrite, canReveal, inProject, principal, protecting, dismissProject,
    refile, query, setQuery, sort, sortBy, folderMenu, heldHere, active, archived, listed, ordinals, settled, folders, drafts,
    surface, open, close, dispatch, addDraft, saveChanges, send, pending, ready, error, move,
  } = ledger;
  const hiding = surface?.kind === 'sensitive' ? surface : null;
  const columns = 6;

  return (
    <>
      <PageHeader
        tile={project}
        title={environment}
        aside={inProject !== undefined && <Protection project={project} environment={inProject} />}
        actions={personal ? (
          <DeletePersonal project={project} environment={environment} of={parents[0]!} />
        ) : principal?.type === 'user' && canList && (
          <Link className="btn btn-sm" to="/projects/$project/$environment" params={{ project, environment: `${environment}@me` }}>
            <Key size={14} />
            My own {environment}
          </Link>
        )}
        meta={protecting.state === 'pending' ? (
          <RowPending status={protecting} />
        ) : protecting.state === 'failed' ? (
          <ItemFailure status={protecting} onDismiss={() => dismissProject(protecting.mutationId)} />
        ) : undefined}
        description={personal ? (
          <span className="inherits">
            Your own{' '}
            <Link className="mono" to="/projects/$project/$environment" params={{ project, environment: parents[0]! }}>
              {project}/{parents[0]}
            </Link>
            : what you set here is yours alone, while you read or use {parents[0]}; the rest is {parents[0]}'s, as it changes.
          </span>
        ) : parents.length > 0 && (
          <span className="inherits">
            Inherits from{' '}
            <Link className="mono" to="/projects/$project/$environment" params={{ project, environment: parents[0]! }}>
              {project}/{parents[0]}
            </Link>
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
            <input
              className="input"
              type="search"
              placeholder="Filter by name…"
              spellCheck={false}
              autoComplete="off"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
            />
          </label>
          <div className="toolbar-meta">
            <span className="th" title="Run a process with these secrets in its environment">
              <Terminal size={14} />
              <code>
                coffre run {project}/{environment} -- …
              </code>
              <CopyButton
                value={`coffre run ${project}/${environment} -- `}
                label="Copy command"
              />
            </span>
          </div>
        </div>
      )}

      <MissingKeys
        project={project}
        environment={environment}
        canWrite={canWrite}
        onAdd={addDraft}
      />

      {refile.error !== null && <ErrorLine error={refile.error} />}
      <section className="card card-wide" aria-label="Secrets">
        {active.length === 0 && drafts.length === 0 ? (
          <EmptyState title="No secrets yet">
            {canWrite
              ? 'Add them one by one, or import a .env file.'
              : 'Adding secrets here needs secret.write.'}
          </EmptyState>
        ) : (
          <div className="dt-wrap">
            <Table className="dt secrets stacks sortable" actions="Actions" headings={<>
              <th className="n">#</th>
              <SortHeader className="col-key" by="key" sort={sort} onSort={sortBy}>
                <Key size={14} />
                Key
              </SortHeader>
              <th>
                <span className="th">
                  <Lock size={14} />
                  Value
                  {!canReveal && <span className="th-note">hidden from you</span>}
                </span>
              </th>
              <Column className="col-version" icon={Hash}>Version</Column>
              <SortHeader className="col-written" by="written" sort={sort} onSort={sortBy}>
                <Clock size={14} />
                Last written
              </SortHeader>
            </>}>
              {byFolder(listed).flatMap(([folder, entries]) => [
                ...(folder === null ? [] : [<FolderRow key={`folder:${folder}`} folder={folder} count={entries.length} columns={columns} actions={folderMenu(folder, entries.filter(heldHere).length)} />]),
                ...entries.map((entry) => (
                  <LedgerRow key={entry.key} ledger={ledger} row={{ kind: 'active', entry, number: ordinals.get(entry)! }} />
                )),
              ])}

              {listed.length === 0 && active.length > 0 && (
                <tr>
                  <td colSpan={columns} className="cell-muted" style={{ padding: '1rem' }}>
                    No secret name contains “{query.trim()}”.
                  </td>
                </tr>
              )}

              {drafts.map((draft) => (
                <LedgerRow key={draft.id} ledger={ledger} row={{ kind: 'draft', draft }} />
              ))}
            </Table>
          </div>
        )}
        {pending.length > 0 && (
          <PendingBar
            pending={pending}
            ready={ready}
            error={error}
            onDiscard={() => dispatch({ type: 'discard' })}
            onSave={() => saveChanges()}
          />
        )}
      </section>

      <ConfirmDialog
        open={hiding !== null}
        onOpenChange={close}
        title={hiding?.keys.length === 1 ? <>Make <span className="mono">{hiding.keys[0]}</span> sensitive?</> : `Make ${hiding?.keys.length ?? 0} keys sensitive?`}
        body={`${hiding !== null && hiding.keys.length > 1 ? `${hiding.keys.join(', ')}: n` : 'N'}obody, Owners included, will see ${hiding?.keys.length === 1 ? 'this value' : 'these values'} again. Apps use ${hiding?.keys.length === 1 ? 'it' : 'them'} through the proxy; service accounts still read ${hiding?.keys.length === 1 ? 'it' : 'them'}.`}
        confirmLabel="Make sensitive"
        destructive={false}
        onConfirm={() => hiding && send(hiding.batch, hiding.row)}
      />

      {canWrite && (
        <div className="table-actions">
          <AddButton onAddSecret={() => addDraft()} onAddFolder={() => open({ kind: 'folder' })} canAddFolder={settled.length > 0} />
          {canReveal && <ImportEnv ledger={ledger} />}
          <AddFolder
            open={surface?.kind === 'folder'}
            onOpenChange={close}
            keys={settled.map((entry) => entry.key)}
            folders={folders}
            onAdd={(folder, keys) => {
              for (const entry of settled) {
                if (keys.includes(entry.key) && entry.folder !== folder) move({ key: entry.key, folder });
              }
            }}
          />
        </div>
      )}

      {archived.length > 0 && (
        <Card
          wide
          labelledBy="archived-secrets"
          title="Archived"
          description="No longer served; restoring one brings it back with its history."
        >
          <div className="dt-wrap">
            <Table className="dt secrets secrets-archived stacks" actions="Actions" headings={<>
              <th className="n">#</th>
              <Column className="col-key" icon={Key}>Key</Column>
              <Column className="col-version" icon={Hash}>Version</Column>
              <Column className="col-written col-hide-narrow" icon={Clock}>Last written</Column>
            </>}>
              {archived.map((entry, index) => (
                <LedgerRow key={entry.key} ledger={ledger} row={{ kind: 'archived', entry, number: index + 1 }} />
              ))}
            </Table>
          </div>
        </Card>
      )}

    </>
  );
}

function PendingBar({
  pending,
  ready,
  error,
  onDiscard,
  onSave,
}: {
  pending: Pending[];
  ready: boolean;
  error: string | null;
  onDiscard: () => void;
  onSave: () => void;
}) {
  const count = pending.length;
  return (
    <div className="pending-bar" role="region" aria-label="Unsaved changes">
      <span className="pending-count">
        <span className="dot" aria-hidden />
        {count} unsaved change{count === 1 ? '' : 's'}
      </span>
      <span className="pending-summary">
        {pending.slice(0, 3).map((item, index) => (
          <span key={`${item.key}:${index}`}>
            {index > 0 && ' · '}
            <span className="mono">{item.key}</span> {item.what}
          </span>
        ))}
        {count > 3 && ` · and ${count - 3} more`}
      </span>
      <div className="pending-actions">
        <button className="btn btn-sm" onClick={onDiscard}>
          Discard
        </button>
        <button
          className="btn btn-sm btn-primary"
          onClick={onSave}
          disabled={!ready}
          title="Save (⌘ Enter or Ctrl Enter)"
          aria-keyshortcuts="Meta+Enter Control+Enter"
        >
          Save {count === 1 ? 'change' : `${count} changes`}
        </button>
      </div>
      {error !== null && (
        <p className="pending-error" role="alert">
          <AlertCircle size={14} />
          <span>{error}</span>
        </p>
      )}
    </div>
  );
}

function AddButton({
  onAddSecret,
  onAddFolder,
  canAddFolder,
}: {
  onAddSecret: () => void;
  onAddFolder: () => void;
  canAddFolder: boolean;
}) {
  return (
    <div className="split-button">
      <button className="btn btn-primary" onClick={onAddSecret}>
        <Plus size={14} />
        Add secret
      </button>
      <Menu.Root>
        <Menu.Trigger className="btn btn-primary btn-icon" aria-label="More to add">
          <ChevronDown size={14} />
        </Menu.Trigger>
        <MenuPopup align="start">
          <MenuAction icon={Folder} onClick={onAddFolder} disabled={!canAddFolder}>Add folder…
            {!canAddFolder && <span className="menu-hint">after a secret</span>}</MenuAction>
        </MenuPopup>
      </Menu.Root>
    </div>
  );
}

function AddFolder({
  open,
  onOpenChange,
  keys,
  folders,
  onAdd,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  keys: readonly string[];
  folders: readonly string[];
  onAdd: (folder: string, keys: string[]) => void;
}) {
  const [name, setName] = useState('');
  const [chosen, setChosen] = useState<string[]>([]);
  useEffect(() => {
    if (!open) return;
    setName('');
    setChosen([]);
  }, [open]);
  const problem = folderProblem(name);
  const joins = folders.includes(name);
  const ready = name !== '' && problem === null && chosen.length > 0;

  return (
    <Modal
      open={open}
      onOpenChange={onOpenChange}
      title="Add a folder"
      description="Folders only arrange the list: names, values and access stay as they are."
    >
      <Form onSubmit={() => {
        if (!ready) return;
        onAdd(name, chosen);
        onOpenChange(false);
      }}>
        <TextField label="Name" value={name} autoFocus spellCheck={false} autoComplete="off" onChange={setName}
          problem={problem} hint={joins ? `${name} is in use: the secrets join it.` : 'One level: no slash.'} />
        <MultiCombobox
          label="Secrets in it"
          options={keys}
          value={chosen}
          onChange={setChosen}
          placeholder="Pick one or more…"
          hint="A folder holds at least one secret."
          mono
        />
        <FormActions cancel={() => onOpenChange(false)} disabled={!ready}>Add folder</FormActions>
      </Form>
    </Modal>
  );
}

const lineCount = (text: string) => text.split('\n').length;

function ValueField({
  label,
  value,
  start = '',
  onChange,
  placeholder,
  disabled,
  autoFocus,
  onEscape,
  generate,
  plain = false,
}: {
  label: string;
  value: string;
  start?: string;
  onChange: (value: string) => void;
  placeholder: string;
  disabled: boolean;
  autoFocus?: boolean;
  onEscape?: () => void;
  generate: {
    name: string;
    renamable: boolean;
    companion: Companion | undefined;
    onUse: (use: GeneratedUse) => void;
    open: boolean;
    onOpenChange: (open: boolean) => void;
  };
  plain?: boolean;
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
    className: 'input input-mono',
    masked: !shown && !plain,
    'aria-label': label,
    placeholder,
    value,
    disabled,
    autoFocus,
    onChange: (event: { target: { value: string } }) => onChange(event.target.value),
    onKeyDown: (event: { key: string }) => {
      if (event.key === 'Escape' && onEscape !== undefined) onEscape();
    },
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
        <button
          type="button"
          className="btn btn-quiet btn-sm btn-icon input-addon input-addon-generate"
          aria-label={`Generate a value for ${generate.name.trim() === '' ? 'the new secret' : generate.name.trim()}`}
          disabled={disabled}
          onClick={() => generate.onOpenChange(true)}
        >
          <Generate size={14} />
        </button>
      </Tip>
      {!plain && (
        <button
          type="button"
          className="btn btn-quiet btn-sm btn-icon input-addon"
          aria-label={shown ? 'Mask the value' : 'Show the value'}
          aria-pressed={shown}
          onClick={() => setShown((current) => !current)}
        >
          {shown ? <EyeOff size={14} /> : <Eye size={14} />}
        </button>
      )}
      {generate.open && <GenerateValue {...generate} />}
    </div>
  );
}

function CompanionNote({
  companion,
  versionOf,
}: {
  companion: Companion | undefined;
  versionOf: (key: string) => number | null;
}) {
  if (companion === undefined) return null;
  const version = versionOf(companion.key);
  return (
    <span className="edit-note">
      <span>
        Saves its public key as <span className="mono">{companion.key.trim()}</span>
        {version === null ? ', a new secret' : `, v${version} → v${version + 1}`}
      </span>
    </span>
  );
}

function useSecondsLeft(reveal: Reveal | null): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (reveal === null) return;
    setNow(Date.now());
    const tick = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(tick);
  }, [reveal]);
  if (reveal === null) return 0;
  return Math.max(0, Math.ceil(REVEAL_TTL_SECONDS - (now - reveal.at) / 1000));
}

type StoredRow = { kind: 'active' | 'archived'; entry: SecretKey; number: number };
type Row = StoredRow | { kind: 'draft'; draft: SecretDraft };

function LedgerRow({ row, ledger }: { row: Row; ledger: Ledger }) {
  if (row.kind === 'draft') {
    const { draft } = row;
    const version = ledger.versionOf(draft.key);
    const edit = editable(ledger, row);
    return (
      <tr className="secret-row is-draft">
        <td className="n" aria-label="New">+</td>
        <td className="cell-key" data-label="New secret">{edit.name}</td>
        <td data-label="Value">
          <div className="value-cell">
            <div className="value-content">{edit.fields}</div>
            <div className="acts value-acts">{edit.actions}</div>
          </div>
        </td>
        <td className="col-version" data-label="Version">
          <span className="version-shift">
            {version === null || !draft.key.trim() ? <b>new</b> : <>v{version} → <b>v{version + 1}</b></>}
          </span>
        </td>
        <td className="col-written col-hide-narrow"><span className="cell-muted">—</span></td>
        <td className="col-actions" />
      </tr>
    );
  }
  return <StoredSecret ledger={ledger} row={row} />;
}

type Editable =
  | { kind: 'draft'; draft: SecretDraft }
  | { kind: 'stored'; entry: SecretKey; change: SecretChange; error: string | null; disabled: boolean; focusName: boolean; editBase: Reveal | null };

function NameInput({ name, original, focus, disabled, existing, rename, cancel }: {
  name: string; original?: string; focus: boolean; disabled: boolean; existing: boolean;
  rename: (name: string) => void; cancel: () => void;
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
      <input className="input input-mono" autoFocus={focus} disabled={disabled}
        aria-label={draft ? 'Name of the new secret' : `Name for ${original}`} aria-invalid={problem !== null}
        placeholder={draft ? 'NAME_OF_SECRET' : undefined} spellCheck={false} autoComplete="off" value={name}
        onBlur={() => setTouched(true)} onChange={(event) => rename(event.target.value)}
        onKeyDown={(event) => { if (event.key === 'Escape') cancel(); }}
      />
      {(problem !== null || note) && <span className={`edit-note${problem !== null ? ' edit-note-error' : ''}`}>{problem ?? note}</span>}
    </div>
  );
}

function editable(ledger: Ledger, row: Editable) {
  const { dispatch, personal, versionOf, surface } = ledger;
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
  const from = { start: draft ? '' : row.editBase?.value ?? '', level: original?.sensitivity ?? null };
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
    const normalized = fields.recipe || (fields.value === undefined && fields.sensitivity === undefined) ? fields
      : { ...fields, ...valueEdit(from, { value: fields.value ?? row.change.value, sensitivity: fields.sensitivity ?? level }) };
    dispatch({ type: 'patch', key: row.entry.key, patch: normalized });
  }
  const manual = { companion: undefined, recipe: undefined };
  const ready = draft ? ledger.readyAlone(row.draft) : ledger.readyAlone(row);
  return {
    name: <NameInput name={edit.key} original={original?.key} focus={focusName} disabled={disabled}
      existing={versionOf(edit.key) !== null} rename={(key) => patch({ key })} cancel={cancel} />,
    fields: (
      <div className="edit-stack">
        <ValueField label={draft ? `Value for ${label}` : `New value for ${label}`} value={edit.value ?? start}
          start={start} placeholder={placeholder} plain={level === 'plain'} disabled={disabled} autoFocus={!focusName}
          onChange={(value) => patch({ value, ...manual })} onEscape={cancel}
          generate={{
            name: edit.key, renamable: draft, companion: edit.companion,
            open: surface?.kind === 'generate' && surface.row === id,
            onOpenChange: (open) => ledger.open(open ? { kind: 'generate', row: id } : null),
            onUse: ({ value, name, companion, recipe }) =>
              patch({ value, key: draft ? name : edit.key, companion, recipe, sensitivity: level === 'plain' ? 'secret' : level }),
          }}
        />
        <SensitivityField name={name} value={level} levels={levelsIn(personal)} disabled={disabled}
          onChange={(sensitivity) => patch(sensitivity === 'plain' ? { sensitivity, ...manual } : { sensitivity })} />
        {!draft && waitsForValue(row.entry, row.change) && (
          <span className="edit-note">
            {loosening ? 'Making it visible takes a new value: type it again.' : 'Type its value: only a value of its own here is marked.'}
          </span>
        )}
        <CompanionNote companion={edit.companion} versionOf={versionOf} />
        {parent && parent.state !== 'overridden' && <span className="edit-note">Saved here, over {parent.from}'s value</span>}
        {reference?.state === 'live' && (
          <span className="edit-note">Saving a value stops following <span className="mono">{reference.source}</span></span>
        )}
      </div>
    ),
    actions: (
      <>
        <Tip label={archive ? 'Archive now' : 'Save'}>
          <button className="act act-icon act-accent" disabled={disabled || !ready}
            onClick={() => ledger.saveChanges(draft ? row.draft : row.entry.key)}
            aria-label={draft && !edit.key.trim() ? 'Save this new secret now' : `${archive ? 'Archive' : 'Save'} ${label} now`}>
            <Check size={15} />
          </button>
        </Tip>
        <Tip label={archive ? 'Keep' : 'Cancel'}>
          <button className="act act-icon act-quiet" onClick={cancel} disabled={disabled}
            aria-label={draft ? (edit.key.trim() ? `Remove new secret ${name}` : 'Remove this new secret') : archive ? `Keep ${label}` : `Cancel editing ${label}`}>
            <X size={15} />
          </button>
        </Tip>
      </>
    ),
  };
}

function StoredSecret({ ledger, row }: { ledger: Ledger; row: StoredRow }) {
  const { entry, number } = row;
  const archived = row.kind === 'archived';
  const columns = archived ? 5 : 6;
  const {
    project, environment, personal, canWrite, canList, canReveal, canArchive, canLoosen, rotateAfterDays,
    busy, folders, environments, dismiss, surface, open, close, dispatch: update,
  } = ledger;
  const { key } = entry;
  const status = ledger.status(key);
  const disabled = status.state === 'pending';
  const generated = ledger.liveGeneration(entry);
  const lent = ledger.lentBy.get(key) ?? [];
  const pending = secretChangeFor(ledger.changes, key);
  const change = pending ?? { key, value: null, archived: false };
  const editing = !archived && !change.archived && (pending !== undefined || ledger.editing.has(key));
  const onFork = (action: ForkAction) => ledger.forkAction(entry, action);
  const onMarkArchive = () => update({ type: 'archive', key });
  const panel = surface && 'row' in surface && surface.row === key ? surface : null;
  const historyOpen = panel?.kind === 'history';
  const lentOpen = panel?.kind === 'lent';
  const show = (kind: 'history' | 'lent' | 'move' | 'reference' | 'regenerate' | 'archive' | 'hide' | 'show') =>
    open(panel?.kind === kind ? null : { kind, row: key });
  const [reads, dispatch] = useReducer(rowReads, noReads);
  const { reveal, revealing, error, copyError } = reads;
  const setReveal = (next: Reveal | null) => dispatch({ type: 'set-reveal', reveal: next });
  const coffre = useCoffre();
  const queryClient = useQueryClient();
  const blockers = archiveBlockers(`${project}/${environment}/${entry.key}`, lent);
  const { run: act, error: actError } = useAction();
  const { reference, parent } = entry;
  const inherited = parent?.state === 'inherited';
  const removed = parent?.state === 'removed';
  const overridden = parent?.state === 'overridden';
  const own = !inherited && !removed;
  const sensitive = entry.sensitivity === 'sensitive';
  const canRead = entry.readable;
  const readVersion = archived || reference === null ? entry.version : reference.version;
  const readFrom = entry.secret;
  const holderPath = `${project}/${environment}/${entry.key}`;
  const rowPlain = entry.value !== null;
  const [edit, setEdit] = useState<{ opening: boolean; focusName: boolean; base: Reveal | null }>({
    opening: false, focusName: false, base: null,
  });
  const { opening, focusName, base } = edit;

  const shown = revealIsCurrent(reveal, readVersion, readFrom) ? reveal : null;
  useEffect(() => {
    if (reveal !== null && !revealIsCurrent(reveal, readVersion, readFrom)) setReveal(null);
  }, [reveal, readVersion, readFrom]);

  useEffect(() => {
    if (reveal === null) return;
    const timer = setTimeout(() => setReveal(null), REVEAL_TTL_SECONDS * 1000);
    return () => clearTimeout(timer);
  }, [reveal]);

  const secondsLeft = useSecondsLeft(shown);

  const editBase = editing && revealIsCurrent(base, readVersion, readFrom) ? base : null;
  useEffect(() => {
    if (!editing) setEdit((current) => current.base === null ? current : { ...current, base: null });
  }, [editing]);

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

  async function fetchValue(): Promise<Read> {
    if (entry.value !== null) return { value: entry.value, version: readVersion, from: readFrom };
    const { values, versions, secrets } = await coffre.secrets.reveal(`${project}/${environment}/${entry.key}`);
    return { value: values[entry.key], version: versions[entry.key], from: secrets[entry.key] };
  }

  function toggleReveal() {
    if (shown !== null) setReveal(null);
    else void readValue();
  }

  const [copier] = useState(() => createCopier());
  function copyValue() {
    dispatch({ type: 'copy-started' });
    const read: { failed: boolean; failure?: unknown } = { failed: false };
    const text =
      shown !== null
        ? shown.value
        : fetchValue().then(({ value }) => value, (failure: unknown) => {
            read.failed = true;
            read.failure = failure;
            throw failure;
          });
    void copier.run(text).then((result) => {
      if (result.outcome === 'superseded') return;
      dispatch(
        result.outcome === 'copied'
          ? { type: 'copy-succeeded' }
          : {
              type: 'copy-failed',
              message: read.failed
                ? readFailureMessage(read.failure)
                : 'The browser did not allow copying to the clipboard. Reveal the value and copy it by hand.',
            },
      );
    });
  }

  async function startEdit({ name = false } = {}) {
    setEdit({ focusName: name, opening: entry.value === null && canRead, base: null });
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
    else mark(next);
  }

  function mark(next: Sensitivity) {
    setReveal(null);
    act(() => coffre.secrets.set(`${project}/${environment}`, { [entry.key]: { sensitivity: next } }), {
      affects: affects.secrets({ project, environment }),
      onSuccess: () => toast.success(`Made ${entry.key} ${next}`),
    });
  }

  const leaving = change.archived;
  const renamed = change.key !== entry.key;
  const valueChanged = change.value !== null || change.sensitivity !== undefined;
  const cells = editing || leaving ? editable(ledger, { kind: 'stored', entry, change, error, disabled, focusName, editBase }) : null;
  const state = archived ? ' is-archived' : leaving
    ? ' is-leaving'
    : editing && (renamed || valueChanged)
      ? ' is-changed'
      : shown !== null
        ? ' is-revealed'
        : removed
          ? ' is-removed'
          : inherited
            ? ' is-inherited'
            : '';
  const version = entry.version ?? 0;
  const canEdit = !archived && canWrite && !editing && !leaving;
  const hasMenu = archived ? canList || canArchive : !removed && (canList || canEdit || (canArchive && !leaving && own && !overridden));

  const menu = hasMenu && !disabled && (
    <Menu.Root>
      <Menu.Trigger
        className="act act-icon act-quiet"
        aria-label={`More for ${entry.key}`}
        disabled={disabled}
      >
        <MoreHorizontal size={16} />
      </Menu.Trigger>
      <MenuPopup align="end">
        <SecretReadOnly canReveal={canList && (archived || own)}>
          <MenuAction icon={History} onClick={() => show('history')}>{historyOpen ? 'Hide history' : 'Version history'}</MenuAction>
        </SecretReadOnly>
        {archived && canArchive && (
          <>
            {canList && <Menu.Separator className="menu-sep" />}
            <MenuAction icon={RotateBack} onClick={() => ledger.restoreSecretKey(key)}>Restore</MenuAction>
          </>
        )}
        {canEdit && inherited && (
          <>
            <MenuAction icon={Pencil} onClick={() => void startEdit()}>Override…</MenuAction>
            {parent!.reset && (
              <MenuAction icon={RotateBack} onClick={() => onFork('override')}>Use its own value again</MenuAction>
            )}
            <MenuAction icon={SlashCircle} onClick={() => onFork('remove')}>Remove from {environment}</MenuAction>
          </>
        )}
        {canEdit && overridden && (
          <MenuAction icon={RotateBack} onClick={() => onFork('reset')}>Reset to {parent!.from}</MenuAction>
        )}
        {canEdit && own && (
          <MenuAction icon={Pencil} onClick={() => void startEdit({ name: true })}>Rename</MenuAction>
        )}
        {canEdit && generated !== null && (
          <MenuAction icon={Generate} disabled={regenerateWaits(entry.key, generated, busy)}
            onClick={() => show('regenerate')}>Regenerate…</MenuAction>
        )}
        {canEdit && own && (
          <MenuAction icon={Folder} onClick={() => show('move')}>Move to folder…</MenuAction>
        )}
        {canEdit && own && environments.length > 0 && (
          <MenuAction icon={ArrowRight} onClick={() => show('reference')}>{reference === null ? 'Make a reference…' : 'Point elsewhere…'}</MenuAction>
        )}
        {canEdit && own && reference !== null && reference.state === 'live' && (
          <MenuAction icon={SlashCircle} onClick={() => open({ kind: 'break', row: key, path: holderPath })}>Break reference…</MenuAction>
        )}
        {canEdit && markable(entry) && (
          <>
            <Menu.Separator className="menu-sep" />
            <Menu.RadioGroup value={entry.sensitivity} onValueChange={(next: Sensitivity) => chooseLevel(next)}>
              <Menu.GroupLabel className="menu-label">Who sees it</Menu.GroupLabel>
              {SENSITIVITIES.map((each) => (
                <Menu.RadioItem key={each} value={each} className="menu-item menu-item-level" closeOnClick>
                  <span className="menu-item-text">
                    {levelsIn(personal)[each].label}
                    <span className="menu-item-hint">{levelsIn(personal)[each].hint}</span>
                  </span>
                  <Menu.RadioItemIndicator className="menu-check">
                    <Check size={14} />
                  </Menu.RadioItemIndicator>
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
                if (blockers.length > 0) show('archive');
                else onMarkArchive();
              }}>Archive
              <span className="menu-hint">on save</span></MenuAction>
          </>
        )}
      </MenuPopup>
    </Menu.Root>
  );

  return (
    <>
      <tr className={`secret-row${state} ${rowClass(status)}`}>
        <td className="n">{number}</td>
        <td className="cell-key" data-label="Key">
          {archived ? breakAfterUnderscores(key) : editing && canWrite && own ? cells?.name : (
            <div className="key-cell">
              <span>{breakAfterUnderscores(entry.key)}</span>
              {generated !== null && <RecipeMark generated={generated} />}
              {rowPlain && <span className="tag" title={levelsIn(personal && own).plain.hint}>Plain</span>}
              {sensitive && (
                <span className="tag" title={levelsIn(personal && own).sensitive.hint}>
                  <Lock size={11} aria-hidden />
                  Sensitive
                </span>
              )}
              {leaving && <span className="tag tag-red">Will be archived</span>}
              {parent !== null && <Standing project={project} secretKey={entry.key} parent={parent} />}
              {lent.length > 0 && (
                <button
                  type="button"
                  className="tag tag-button tag-violet"
                  aria-expanded={lentOpen}
                  onClick={() => show('lent')}
                >
                  {lent.length} {lent.length === 1 ? 'reference' : 'references'}
                </button>
              )}
            </div>
          )}
        </td>

        {!archived && <td data-label="Value">
          <div className="value-cell">
            <div className="value-content">
              {editing && canWrite ? cells?.fields : rowPlain && !leaving ? (
                <span className="revealed-value plain-value">{entry.value === '' ? '(empty)' : entry.value}</span>
              ) : shown !== null && !leaving ? (
                <div
                  className="revealed"
                  style={{ ['--reveal-ttl' as string]: `${REVEAL_TTL_SECONDS}s` }}
                >
                  <span className="revealed-value">{shown.value === '' ? '(empty)' : shown.value}</span>
                  <span className="revealed-note">
                    Hides in {secondsLeft}s
                  </span>
                  <span className="revealed-meter" aria-hidden />
                </div>
              ) : removed ? (
                <span className="cell-muted">Not served here</span>
              ) : reference !== null ? (
                <ReferenceValue reference={reference} />
              ) : (
                <span className="mask" aria-label={sensitive ? 'Never shown' : 'Hidden'}>
                  ••••••••••••
                </span>
              )}
            </div>
            {status.state !== 'pending' && (
              <div className="acts value-acts">
                {editing || leaving ? cells?.actions : removed ? (
                  canWrite && (
                    <button type="button" className="btn btn-sm" onClick={() => onFork('restore')} disabled={disabled}>
                      Restore
                    </button>
                  )
                ) : (
                  <>
                    <SecretReadOnly canReveal={canRead}>
                      <CopyButton variant="act" copier={copier} onCopy={copyValue} label={`Copy ${entry.key}`} />
                      {!rowPlain && <Tip label={shown === null ? 'Reveal' : 'Hide'}>
                        <button
                          className="act act-icon act-accent"
                          onClick={toggleReveal}
                          disabled={revealToggleDisabled(reads, shown)}
                          aria-label={`${shown === null ? 'Reveal' : 'Hide'} ${entry.key}`}
                        >
                          {revealing && !opening ? (
                            <Spinner size={13} />
                          ) : shown === null ? (
                            <Eye size={15} />
                          ) : (
                            <EyeOff size={15} />
                          )}
                        </button>
                      </Tip>}
                    </SecretReadOnly>
                    {canWrite && (
                      <Tip label={inherited ? `Override ${parent!.from}'s` : 'Edit'}>
                        <button
                          className="act act-icon"
                          onClick={() => void startEdit()}
                          disabled={disabled || revealing}
                          aria-label={inherited ? `Override ${entry.key}` : `Edit ${entry.key}`}
                        >
                          {opening ? <Spinner size={13} /> : <Pencil size={14} />}
                        </button>
                      </Tip>
                    )}
                  </>
                )}
              </div>
            )}
          </div>
        </td>}

        <td className="col-version" data-label="Version">
          {editing && valueChanged && !overridden && parent !== null ? (
            <span className="version-shift">
              <b>own</b>
            </span>
          ) : editing && valueChanged ? (
            <span className="version-shift">
              v{version} → <b>v{version + 1}</b>
            </span>
          ) : (
            <span
              className="version-shift"
              title={inherited ? `${parent!.from}'s version` : reference === null ? undefined : "The source's version"}
            >
              {readVersion === null ? '—' : `v${readVersion}`}
            </span>
          )}
        </td>

        <td className={archived ? 'col-written col-hide-narrow' : 'col-written'} data-label="Last written">
          {(archived || !removed) && <Written entry={entry} rotateAfterDays={archived ? null : rotateAfterDays} />}
        </td>

        <ActionCell status={status}>{archived && hasMenu ? <div className="acts">{menu}</div> : menu}</ActionCell>
      </tr>

      {panel?.kind === 'reference' && canWrite && (
        <MakeReference
          open onOpenChange={close}
          holder={holderPath}
          environments={environments}
          onMake={(source) =>
            act(() => coffre.secrets.set(`${project}/${environment}`, { [entry.key]: { ref: source } }), {
              affects: affects.secrets({ project, environment }),
              onSuccess: () => toast.success(`${entry.key} reads ${source}`),
            })
          }
        />
      )}

      {panel?.kind === 'regenerate' && canWrite && generated !== null && (
        <RegenerateSecret
          open onOpenChange={close}
          place={`${project}/${environment}`}
          entry={entry}
          generated={generated}
          onConfirm={() => {
            setReveal(null);
            const names = regeneratedKeys(key, generated);
            ledger.regenerate({ key, generated, versions: ledger.versionsOf(names) }, {
              onSuccess: () => toast.success(`Regenerated ${names.join(' and ')}`),
            });
          }}
        />
      )}

      {panel?.kind === 'archive' && <ConfirmDialog open onOpenChange={close}
        title={
          <>
            Archive <span className="mono">{entry.key}</span>?
          </>
        }
        body={`It is marked to archive when you save: ${project}/${environment} stops serving it, and its versions stay.`}
        detail={<ArchiveBlocked references={blockers} />}
        confirmLabel="Archive on save"
        confirmDisabled={blockers.length > 0}
        onConfirm={onMarkArchive}
      />}

      {panel?.kind === 'hide' && <ConfirmDialog open onOpenChange={close}
        title={
          <>
            Make <span className="mono">{entry.key}</span> sensitive?
          </>
        }
        body="Nobody, Owners included, will see this value again. Apps use it through the proxy; service accounts still read it."
        confirmLabel="Make sensitive"
        destructive={false}
        onConfirm={() => mark('sensitive')}
      />}

      {panel?.kind === 'show' && <ConfirmDialog open onOpenChange={close}
        title={
          <>
            Make <span className="mono">{entry.key}</span> a secret?
          </>
        }
        body={personal
          ? 'Its value is kept, and you will see it. Its earlier versions stay sensitive.'
          : `Its value is kept, and shown from now on to people whose role reads secrets in ${project}/${environment}, you included, and wherever a reference or a fork reads it. Its earlier versions stay sensitive.`}
        confirmLabel="Make secret"
        destructive={false}
        onConfirm={() => mark('secret')}
      />}

      {panel?.kind === 'break' && <ConfirmDialog open onOpenChange={close}
        title="Break this reference?"
        body={
          panel.path === holderPath
            ? `Whoever reads ${project}/${environment} stops reading ${reference?.source ?? 'its source'} through ${entry.key}, and a run of ${project}/${environment} refuses until ${entry.key} gets a value.`
            : `Whoever reads ${panel.path}'s environment stops reading ${project}/${environment}/${entry.key} through it, and a run there refuses until it gets a value.`
        }
        confirmLabel="Break"
        onConfirm={() => {
          const path = panel.path;
          act(() => coffre.references.break(path), {
            affects: affects.secrets({ project, environment }),
            onSuccess: () => toast.success(`Broke ${path}`),
          });
        }}
      />}

      {lentOpen && lent.length > 0 && (
        <tr className="detail-row">
          <td colSpan={columns}>
            <LentReferences references={lent} onBreak={(each) => open({ kind: 'break', row: key, path: each.holder })} />
          </td>
        </tr>
      )}

      {panel?.kind === 'move' && canWrite && (
        <MoveToFolder
          open onOpenChange={close}
          what={entry.key}
          current={entry.folder}
          folders={folders}
          onMove={(folder) => ledger.move({ key, folder })}
        />
      )}

      {historyOpen && canList && (
        <tr className="detail-row">
          <td colSpan={columns}>
            <VersionHistory
              project={project}
              environment={environment}
              secretKey={entry.key}
              currentVersion={entry.version}
              canWrite={!archived && canWrite}
              onClose={close}
              onRolledBack={() => setReveal(null)}
            />
          </td>
        </tr>
      )}

      {(error ?? actError) !== null || copyError !== null ? (
        <tr className="row-error">
          <td colSpan={columns}>
            <ErrorLine error={error ?? actError} />
            <ErrorLine error={copyError} />
          </td>
        </tr>
      ) : null}

      <RowFailure
        status={status}
        columns={columns}
        onDismiss={() => status.state === 'failed' && dismiss(status.mutationId)}
      />
    </>
  );
}

function DeletePersonal({ project, environment, of }: { project: string; environment: string; of: string }) {
  const coffre = useCoffre();
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const { error, run } = useAction();
  return (
    <>
      <button type="button" className="btn btn-sm" onClick={() => setOpen(true)}>
        <Trash size={14} />
        Delete…
      </button>
      {error !== null && <ErrorLine error={error} />}
      <ConfirmDialog
        open={open}
        onOpenChange={setOpen}
        title={<>Delete your own <span className="mono">{of}</span>?</>}
        body={`The values you set in ${project}/${environment} are erased for good. ${project}/${of} is untouched, and ${environment} reads it again.`}
        confirmLabel="Delete"
        onConfirm={() =>
          void run(() => coffre.environments.delete(`${project}/${environment}`), {
            affects: [...affects.secrets({ project, environment }), ...affects.places()],
            onSuccess: () => {
              toast.success(`Your own ${of} is deleted`);
              void navigate({ to: '/projects/$project/$environment', params: { project, environment: of } });
            },
          })}
      />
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
          <button
            type="button"
            className="btn btn-primary"
            disabled={pending}
            onClick={() => void run(() => coffre.environments.create(`${project}/${of}@me`), {
              affects: [...affects.secrets({ project, environment: `${of}@me` }), ...affects.places()],
              onSuccess: () => toast.success(`Your own ${of} is made: what you set there is yours alone`),
            })}
          >
            {pending ? <Spinner size={13} /> : <Plus size={14} />}
            Make my own {of}
          </button>
        </div>
      </Card>
    </>
  );
}

function Standing({ project, secretKey, parent }: { project: string; secretKey: string; parent: NonNullable<SecretKey['parent']> }) {
  const from = (
    <Link className="tag-link" to="/projects/$project/$environment" params={{ project, environment: parent.from }} search={{ filter: secretKey }}>
      {parent.from}
    </Link>
  );
  switch (parent.state) {
    case 'inherited':
      return <span className="tag tag-outline">from {from}</span>;
    case 'removed':
      return <span className="tag tag-outline">removed here · {parent.held ? <>not inherited from {from}</> : <>{from} dropped it too</>}</span>;
    case 'overridden':
      return (
        <>
          <span className="tag tag-outline">overrides {from}</span>
          {parent.changed && (
            <Tip label={`${parent.from} has written a newer value since this one: check the override still holds`}>
              <span className="tag tag-amber" tabIndex={0}>
                {parent.from} changed since
              </span>
            </Tip>
          )}
        </>
      );
  }
}

function SortHeader({
  className,
  by,
  sort,
  onSort,
  children,
}: {
  className: string;
  by: Sort['by'];
  sort: Sort;
  onSort: (by: Sort['by']) => void;
  children: ReactNode;
}) {
  const sorted = sort.by === by;
  return (
    <th className={`${className} th-sortable`} aria-sort={sorted ? (sort.descending ? 'descending' : 'ascending') : undefined}>
      <button type="button" className="th th-sort" onClick={() => onSort(by)}>
        {children}
        {sorted ? (
          <ChevronDown size={13} className={sort.descending ? 'sort-mark' : 'sort-mark is-ascending'} />
        ) : (
          <ChevronsUpDown size={13} className="sort-mark is-idle" />
        )}
      </button>
    </th>
  );
}

function Written({ entry, rotateAfterDays }: { entry: SecretKey; rotateAfterDays: number | null }) {
  const { reference } = entry;
  const made = reference?.createdBy == null || reference.createdAt === null
    ? undefined
    : `Reference made by ${shownMember(reference.createdBy).replace(/^user:/, '')} on ${reference.createdAt.slice(0, 10)}`;
  if (entry.updatedAt === null) {
    return <span className="cell-muted" title={made}>—</span>;
  }
  const by = entry.updatedBy ?? 'unknown';
  const due = rotateAfterDays !== null && olderThan(entry, rotateAfterDays);
  const age = ageInDays(entry);
  return (
    <span className="written">
      {reference === null ? (
        <span className="written-by" title={by}>
          {by.split('@')[0]}
        </span>
      ) : (
        <span className="written-by cell-muted" title={made === undefined ? "Its source's current version" : `Its source's current version. ${made}`}>
          source
        </span>
      )}
      <span className="cell-muted" aria-hidden>
        ·
      </span>
      <span className="cell-muted">
        <Timestamp iso={entry.updatedAt} display="relative" />
      </span>
      {due && (
        <Tip label={`Unchanged for ${age} days, past the ${rotateAfterDays} this deployment allows: rotate it`}>
          <span className="tag tag-amber written-flag" tabIndex={0}>
            Rotate
          </span>
        </Tip>
      )}
    </span>
  );
}

function SensitivityField({
  name,
  value,
  levels,
  disabled,
  onChange,
}: {
  name: string;
  value: Sensitivity;
  levels: Record<Sensitivity, { label: string; hint: string }>;
  disabled: boolean;
  onChange: (level: Sensitivity) => void;
}) {
  const id = useId();
  const [pointed, setPointed] = useState<Sensitivity | null>(null);
  return (
    <div className="edit-note sensitivity-field">
      <div className="segmented segmented-sm" role="radiogroup" aria-label={`Who sees ${name}`} aria-describedby={`${id}-hint`}>
        {SENSITIVITIES.map((level) => (
          <label key={level} onPointerEnter={() => setPointed(level)} onPointerLeave={() => setPointed(null)}>
            <input
              type="radio"
              className="visually-hidden"
              name={id}
              value={level}
              checked={value === level}
              disabled={disabled}
              onChange={() => onChange(level)}
            />
            {levels[level].label}
          </label>
        ))}
      </div>
      <span id={`${id}-hint`}>{levels[pointed ?? value].hint}</span>
    </div>
  );
}

function VersionHistory({
  project,
  environment,
  secretKey,
  currentVersion,
  canWrite,
  onClose,
  onRolledBack,
}: {
  project: string;
  environment: string;
  secretKey: string;
  currentVersion: number | null;
  canWrite: boolean;
  onClose: () => void;
  onRolledBack: () => void;
}) {
  const [versions, setVersions] = useState<SecretVersion[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const coffre = useCoffre();
  const { pending, error, run } = useAction();

  useEffect(() => {
    let cancelled = false;
    coffre.secrets
      .history(`${project}/${environment}/${secretKey}`)
      .then((result) => {
        if (cancelled) return;
        setVersions(result.versions);
        setLoadError(null);
      })
      .catch((failure: unknown) => {
        if (cancelled) return;
        setLoadError(
          failure instanceof CoffreError
            ? failureMessage(failure)
            : 'The version history could not be loaded.',
        );
      });
    return () => {
      cancelled = true;
    };
  }, [coffre, project, environment, secretKey, currentVersion]);

  return (
    <div className="history">
      <div className="history-head">
        <span className="history-title th">
          <History size={14} />
          Versions of <span className="mono">{secretKey}</span>
        </span>
        <button className="act" onClick={onClose}>
          Close
        </button>
      </div>

      {loadError !== null ? (
        <div className="history-body">
          <ErrorLine error={loadError} />
        </div>
      ) : versions === null ? (
        <p className="hint history-body">
          <Spinner size={13} /> Loading versions…
        </p>
      ) : (
        <div className="dt-wrap">
          <Table actions="Actions" headings={<>
            <th className="col-shrink">Version</th>
            <th className="col-shrink">Written (UTC)</th>
            <th>By</th>
            <th className="col-shrink">Key id</th>
          </>}>
            {versions.map((version) => (
              <tr key={version.version}>
                <td className="cell-mono nowrap">
                  v{version.version}{' '}
                  {version.current && <span className="tag tag-blue">Current</span>}
                  {version.sensitivity !== 'secret' && (
                    <>
                      {' '}
                      <span className="tag" title={LEVELS[version.sensitivity].hint}>{LEVELS[version.sensitivity].label}</span>
                    </>
                  )}
                </td>
                <td className="nowrap">
                  <Timestamp iso={version.createdAt} />
                </td>
                <td>
                  {version.createdBy}
                  {version.recipe !== null && (
                    <span className="cell-muted">
                      {' '}· generated, <span className="mono">{version.recipe}</span>
                    </span>
                  )}
                </td>
                <td className="cell-mono cell-muted nowrap">{version.kek}</td>
                <td className="col-actions">
                  {canWrite && !version.current && (
                    <ConfirmButton
                      trigger={
                        <button className="act" disabled={pending}>
                          <RotateBack size={13} />
                          Roll back
                        </button>
                      }
                      title={
                        <>
                          Roll <span className="mono">{secretKey}</span> back to v
                          {version.version}?
                        </>
                      }
                      body={
                        <>
                          v{version.version} becomes current, and anything reading{' '}
                          <span className="mono">
                            {project}/{environment}
                          </span>{' '}
                          gets it at once. Every version stays.
                        </>
                      }
                      confirmLabel={`Roll back to v${version.version}`}
                      destructive={false}
                      onConfirm={() =>
                        run(
                          () =>
                            coffre.secrets.restore(
                              `${project}/${environment}/${secretKey}`,
                              version.version,
                            ),
                          {
                            affects: affects.secrets({ project, environment }),
                            onSuccess: () => {
                              onRolledBack();
                              toast.success(`${secretKey} rolled back to v${version.version}`);
                            },
                          },
                        )
                      }
                    />
                  )}
                </td>
              </tr>
            ))}
          </Table>
        </div>
      )}

      {error !== null && (
        <div className="history-body">
          <ErrorLine error={error} />
        </div>
      )}
    </div>
  );
}

const PLAN_TAG: Record<ImportPlanEntry['action'], string> = {
  added: 'tag tag-green',
  changed: 'tag tag-blue',
  unchanged: 'tag',
};

async function planEnv(coffre: CoffreClient, path: string, content: string) {
  const parsed = parseDotenv(content);
  if (parsed.entries.length === 0) return { plan: [], changes: {}, problems: parsed.problems };
  return { ...(await planImport(coffre, path, parsed.entries)), problems: parsed.problems };
}

function ImportEnv({ ledger }: { ledger: Ledger }) {
  const { project, environment, surface } = ledger;
  const open = surface?.kind === 'import';
  const { draft: { content }, preview: plan, reviewed, edit, reset } =
    useReview<{ content: string }, Awaited<ReturnType<typeof planEnv>>>({ content: '' });
  const problems = plan?.problems ?? [];
  const coffre = useCoffre();
  const { pending, error, setError, run } = useAction();
  const path = `${project}/${environment}`;

  function preview() {
    run(
      () => planEnv(coffre, path, content),
      {
        affects: [],
        onSuccess: reviewed,
      },
    );
  }

  function apply() {
    if (plan === null) return;
    const written = Object.keys(plan.changes).length;
    run(
      () => coffre.secrets.set(path, plan.changes),
      {
        affects: affects.secrets({ project, environment }),
        onSuccess: () => {
          toast.success(`Imported ${written} change${written === 1 ? '' : 's'}`);
          close();
        },
      },
    );
  }

  function close() {
    ledger.close();
    reset();
    setError(null);
  }

  const changes = plan?.plan.filter((entry) => entry.action !== 'unchanged') ?? [];

  return (
    <>
      <button className="btn" onClick={() => ledger.open({ kind: 'import' })}>
        <Upload size={14} />
        Import .env
      </button>

      <Modal
        open={open}
        onOpenChange={close}
        title={
          <>
            Import into{' '}
            <span className="mono">
              {project}/{environment}
            </span>
          </>
        }
        wide
        description={
          <>
            Paste a .env file. coffre parses it as the CLI does and compares it with the current
            values, without sending them to this page.
          </>
        }
      >
        <div className="form" style={{ marginTop: '1.25rem' }}>
          <label className="field">
            <span className="label">File contents</span>
            <textarea
              className="textarea"
              autoFocus
              spellCheck={false}
              placeholder={'DATABASE_URL=postgres://…\nSTRIPE_KEY="sk_live_…"'}
              value={content}
              onChange={(event) => edit({ content: event.target.value })}
            />
          </label>

          {plan !== null && plan.plan.length > 0 && (
            <div className="card dt-wrap">
              <Table headings={<>
                <th>Key</th>
                <th className="col-shrink">Plan</th>
                <th className="col-shrink">Current</th>
              </>}>
                {plan.plan.map((entry) => (
                  <tr key={entry.key}>
                    <td className="cell-key">{breakAfterUnderscores(entry.key)}</td>
                    <td className="col-shrink">
                      <span className={PLAN_TAG[entry.action]}>{entry.action}</span>
                    </td>
                    <td className="col-shrink cell-mono cell-muted">
                      {entry.version === null ? '—' : `v${entry.version}`}
                    </td>
                  </tr>
                ))}
              </Table>
            </div>
          )}

          {plan !== null && plan.plan.length > 0 && changes.length === 0 && (
            <Notice tone="good">Every key already has this value.</Notice>
          )}

          {problems.length > 0 && (
            <Notice tone="bad">
              <strong>
                {problems.length} line{problems.length === 1 ? '' : 's'} could not be parsed
              </strong>
              <ul style={{ margin: '0.375rem 0 0', paddingLeft: '1.1rem' }}>
                {problems.map((problem) => (
                  <li key={problem.line}>
                    Line {problem.line}: {problem.reason}
                    {problem.key !== undefined && <span className="mono"> ({problem.key})</span>}
                  </li>
                ))}
              </ul>
            </Notice>
          )}

          <ErrorLine error={error} />

          <FormActions cancel={close} pending={pending} submit={plan === null ? preview : apply}
            disabled={plan === null ? content.trim() === '' : changes.length === 0}>
            {plan === null ? 'Preview changes' : `Write ${changes.length} change${changes.length === 1 ? '' : 's'}`}
          </FormActions>
        </div>
      </Modal>
    </>
  );
}
