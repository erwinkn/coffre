import { useState, type ReactNode } from 'react';
import { planImport, type CoffreClient, type ListedReference } from '@coffre/client';
import { parseDotenv } from '@coffre/core/dotenv';
import type { Generation } from '@coffre/core/recipe';
import { toast } from 'sonner';

import { useCoffre } from '../lib/coffre';
import type { Surface } from '../lib/editor';
import { affects } from '../lib/queries';
import { useReview } from '../lib/review';
import { secretChangeFor, type SecretChange, type SecretDraft } from '../lib/secret-edit-batch';
import { useAction } from '../lib/use-action';
import { folderProblem } from '../lib/validation';
import type { ImportPlanEntry, SecretKey } from '../shared/models';
import { MoveToFolder } from './folders';
import { GenerateValue } from './generate-value';
import { MultiCombobox } from './multi-combobox';
import { ArchiveBlocked, archiveBlockers, MakeReference } from './references';
import { RegenerateSecret } from './regenerate';
import { useLedgerActions } from './secret-cells';
import { Table } from './table';
import { breakAfterUnderscores, ConfirmDialog, ErrorLine, Form, FormActions, Modal, Notice, TextField } from './ui';

type ConfirmSpec = {
  title: ReactNode; body: ReactNode; detail?: ReactNode; confirmLabel: string; confirmDisabled?: boolean; destructive?: boolean; onConfirm: () => void;
};

export function SurfaceHost({
  surface, folders, environments, settled, activeByName, drafts, changes, lentBy, liveGeneration,
}: {
  surface: Surface | null;
  folders: readonly string[];
  environments: readonly string[];
  settled: readonly SecretKey[];
  activeByName: ReadonlyMap<string, SecretKey>;
  drafts: readonly SecretDraft[];
  changes: Readonly<Record<string, SecretChange>>;
  lentBy: ReadonlyMap<string, readonly ListedReference[]>;
  liveGeneration: (entry: SecretKey) => Generation | null;
}) {
  const { project, environment, personal, canWrite, dispatch, close, send, onMove, onRegenerate, markSensitivity, onMakeReference, onBreakReference } = useLedgerActions();
  if (surface === null) return null;
  const place = `${project}/${environment}`;
  const confirm = (spec: ConfirmSpec) => <ConfirmDialog open onOpenChange={close} {...spec} />;

  switch (surface.kind) {
    case 'history':
    case 'lent':
      return null;
    case 'sensitive':
      return confirm({
        title: surface.keys.length === 1 ? <>Make <span className="mono">{surface.keys[0]}</span> sensitive?</> : `Make ${surface.keys.length} keys sensitive?`,
        body: `${surface.keys.length > 1 ? `${surface.keys.join(', ')}: n` : 'N'}obody, Owners included, will see ${surface.keys.length === 1 ? 'this value' : 'these values'} again. Apps use ${surface.keys.length === 1 ? 'it' : 'them'} through the proxy; service accounts still read ${surface.keys.length === 1 ? 'it' : 'them'}.`,
        confirmLabel: 'Make sensitive',
        destructive: false,
        onConfirm: () => send(surface.batch, surface.row),
      });
    case 'archive': {
      const entry = activeByName.get(surface.row);
      if (entry === undefined) return null;
      const blockers = archiveBlockers(`${place}/${entry.key}`, lentBy.get(entry.key) ?? []);
      return confirm({
        title: <>Archive <span className="mono">{entry.key}</span>?</>,
        body: `It is marked to archive when you save: ${place} stops serving it, and its versions stay.`,
        detail: <ArchiveBlocked references={blockers} />,
        confirmLabel: 'Archive on save',
        confirmDisabled: blockers.length > 0,
        onConfirm: () => dispatch({ type: 'archive', key: entry.key }),
      });
    }
    case 'hide': {
      const entry = activeByName.get(surface.row);
      if (entry === undefined) return null;
      return confirm({
        title: <>Make <span className="mono">{entry.key}</span> sensitive?</>,
        body: 'Nobody, Owners included, will see this value again. Apps use it through the proxy; service accounts still read it.',
        confirmLabel: 'Make sensitive',
        destructive: false,
        onConfirm: () => markSensitivity(entry.key, 'sensitive'),
      });
    }
    case 'show': {
      const entry = activeByName.get(surface.row);
      if (entry === undefined) return null;
      return confirm({
        title: <>Make <span className="mono">{entry.key}</span> a secret?</>,
        body: personal
          ? 'Its value is kept, and you will see it. Its earlier versions stay sensitive.'
          : `Its value is kept, and shown from now on to people whose role reads secrets in ${place}, you included, and wherever a reference or a fork reads it. Its earlier versions stay sensitive.`,
        confirmLabel: 'Make secret',
        destructive: false,
        onConfirm: () => markSensitivity(entry.key, 'secret'),
      });
    }
    case 'break': {
      const entry = activeByName.get(surface.row);
      if (entry === undefined) return null;
      const holderPath = `${place}/${entry.key}`;
      return confirm({
        title: 'Break this reference?',
        body: surface.path === holderPath
          ? `Whoever reads ${place} stops reading ${entry.reference?.source ?? 'its source'} through ${entry.key}, and a run of ${place} refuses until ${entry.key} gets a value.`
          : `Whoever reads ${surface.path}'s environment stops reading ${holderPath} through it, and a run there refuses until it gets a value.`,
        confirmLabel: 'Break',
        onConfirm: () => onBreakReference(entry.key, surface.path),
      });
    }
    case 'move': {
      const entry = activeByName.get(surface.row);
      return !canWrite || entry === undefined ? null : (
        <MoveToFolder open onOpenChange={close} what={entry.key} current={entry.folder} folders={folders} onMove={(folder) => onMove(entry.key, folder)} />
      );
    }
    case 'reference': {
      const entry = activeByName.get(surface.row);
      return !canWrite || entry === undefined ? null : (
        <MakeReference open onOpenChange={close} holder={`${place}/${entry.key}`} environments={environments} onMake={(source) => onMakeReference(entry.key, source)} />
      );
    }
    case 'regenerate': {
      const entry = activeByName.get(surface.row);
      const generated = entry === undefined ? null : liveGeneration(entry);
      return !canWrite || entry === undefined || generated === null ? null : (
        <RegenerateSecret open onOpenChange={close} place={place} entry={entry} generated={generated} onConfirm={() => onRegenerate(entry.key, generated)} />
      );
    }
    case 'generate': {
      if (typeof surface.row === 'number') {
        const draft = drafts.find((each) => each.id === surface.row);
        return draft === undefined ? null : (
          <GenerateValue name={draft.key} renamable companion={draft.companion} onOpenChange={(next) => !next && close()}
            onUse={({ value, name, companion, recipe }) =>
              dispatch({ type: 'draft', id: draft.id, patch: { value, key: name, companion, recipe, sensitivity: draft.sensitivity === 'plain' ? 'secret' : draft.sensitivity } })
            } />
        );
      }
      const entry = activeByName.get(surface.row);
      if (entry === undefined) return null;
      const change = secretChangeFor(changes, entry.key);
      const editKey = change?.key ?? entry.key;
      const level = change?.sensitivity ?? entry.sensitivity ?? 'secret';
      return (
        <GenerateValue name={editKey} renamable={false} companion={change?.companion} onOpenChange={(next) => !next && close()}
          onUse={({ value, companion, recipe }) =>
            dispatch({ type: 'patch', key: entry.key, patch: { value, key: editKey, companion, recipe, sensitivity: level === 'plain' ? 'secret' : level } })
          } />
      );
    }
    case 'folder':
      return !canWrite ? null : (
        <AddFolder keys={settled.map((entry) => entry.key)} folders={folders} onClose={close} onAdd={(folder, selected) => {
          for (const entry of settled) if (selected.includes(entry.key) && entry.folder !== folder) onMove(entry.key, folder);
        }} />
      );
    case 'import':
      return <ImportEnvModal project={project} environment={environment} onClose={close} />;
  }
}

function AddFolder({ keys, folders, onClose, onAdd }: {
  keys: readonly string[]; folders: readonly string[]; onClose: () => void; onAdd: (folder: string, keys: string[]) => void;
}) {
  const [name, setName] = useState('');
  const [chosen, setChosen] = useState<string[]>([]);
  const problem = folderProblem(name);
  const ready = name !== '' && problem === null && chosen.length > 0;
  return (
    <Modal open onOpenChange={(next) => !next && onClose()} title="Add a folder" description="Folders only arrange the list: names, values and access stay as they are.">
      <Form onSubmit={() => { if (!ready) return; onAdd(name, chosen); onClose(); }}>
        <TextField label="Name" value={name} autoFocus spellCheck={false} autoComplete="off" onChange={setName}
          problem={problem} hint={folders.includes(name) ? `${name} is in use: the secrets join it.` : 'One level: no slash.'} />
        <MultiCombobox label="Secrets in it" options={keys} value={chosen} onChange={setChosen} placeholder="Pick one or more…" hint="A folder holds at least one secret." mono />
        <FormActions cancel={onClose} disabled={!ready}>Add folder</FormActions>
      </Form>
    </Modal>
  );
}

const PLAN_TAG: Record<ImportPlanEntry['action'], string> = { added: 'tag tag-green', changed: 'tag tag-blue', unchanged: 'tag' };

async function planEnv(coffre: CoffreClient, path: string, content: string) {
  const parsed = parseDotenv(content);
  if (parsed.entries.length === 0) return { plan: [], changes: {}, problems: parsed.problems };
  return { ...(await planImport(coffre, path, parsed.entries)), problems: parsed.problems };
}

function ImportEnvModal({ project, environment, onClose }: { project: string; environment: string; onClose: () => void }) {
  const { draft: { content }, preview: plan, reviewed, edit } = useReview<{ content: string }, Awaited<ReturnType<typeof planEnv>>>({ content: '' });
  const problems = plan?.problems ?? [];
  const coffre = useCoffre();
  const { pending, error, run } = useAction();
  const path = `${project}/${environment}`;
  const changes = plan?.plan.filter((entry) => entry.action !== 'unchanged') ?? [];

  return (
    <Modal open onOpenChange={(next) => !next && onClose()} title={<>Import into <span className="mono">{path}</span></>} wide
      description="Paste a .env file. coffre parses it as the CLI does and compares it with the current values, without sending them to this page.">
      <div className="form" style={{ marginTop: '1.25rem' }}>
        <label className="field">
          <span className="label">File contents</span>
          <textarea className="textarea" autoFocus spellCheck={false} placeholder={'DATABASE_URL=postgres://…\nSTRIPE_KEY="sk_live_…"'}
            value={content} onChange={(event) => edit({ content: event.target.value })} />
        </label>
        {plan !== null && plan.plan.length > 0 && (
          <div className="card dt-wrap">
            <Table headings={<><th>Key</th><th className="col-shrink">Plan</th><th className="col-shrink">Current</th></>}>
              {plan.plan.map((entry) => (
                <tr key={entry.key}>
                  <td className="cell-key">{breakAfterUnderscores(entry.key)}</td>
                  <td className="col-shrink"><span className={PLAN_TAG[entry.action]}>{entry.action}</span></td>
                  <td className="col-shrink cell-mono cell-muted">{entry.version === null ? '—' : `v${entry.version}`}</td>
                </tr>
              ))}
            </Table>
          </div>
        )}
        {plan !== null && plan.plan.length > 0 && changes.length === 0 && <Notice tone="good">Every key already has this value.</Notice>}
        {problems.length > 0 && (
          <Notice tone="bad">
            <strong>{problems.length} line{problems.length === 1 ? '' : 's'} could not be parsed</strong>
            <ul style={{ margin: '0.375rem 0 0', paddingLeft: '1.1rem' }}>
              {problems.map((problem) => (
                <li key={problem.line}>Line {problem.line}: {problem.reason}{problem.key !== undefined && <span className="mono"> ({problem.key})</span>}</li>
              ))}
            </ul>
          </Notice>
        )}
        <ErrorLine error={error} />
        <FormActions
          cancel={onClose}
          pending={pending}
          submit={plan === null
            ? () => void run(() => planEnv(coffre, path, content), { affects: [], onSuccess: reviewed })
            : () => void run(() => coffre.secrets.set(path, plan.changes), {
                affects: affects.secrets({ project, environment }),
                onSuccess: () => { toast.success(`Imported ${Object.keys(plan.changes).length} change${Object.keys(plan.changes).length === 1 ? '' : 's'}`); onClose(); },
              })}
          disabled={plan === null ? content.trim() === '' : changes.length === 0}
        >
          {plan === null ? 'Preview changes' : `Write ${changes.length} change${changes.length === 1 ? '' : 's'}`}
        </FormActions>
      </div>
    </Modal>
  );
}
