import { useState, type ReactNode } from 'react';
import { Menu } from '@base-ui/react/menu';
import { useQuery, useSuspenseQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { toast } from 'sonner';
import { archiveEnvironment, createEnvironment, environmentId, isSlugVars, renameEnvironment } from '../lib/changes';
import { useCoffre } from '../lib/coffre';
import { useForm } from '../lib/form';
import { pageRoute } from '../lib/page-route';
import { hasEnvironmentDetails, isActiveAccessibleEnvironment, type ProjectEnvironment } from '../lib/project-environments';
import { useProject } from '../lib/project-page';
import { affects, keys, queries } from '../lib/queries';
import { useAction } from '../lib/use-action';
import { useChange, useChangeStatus } from '../lib/use-change';
import { useShell } from '../lib/use-shell';
import { environmentSlugProblem } from '../lib/validation';
import type { projectEnvironments } from '../options';
import type { GrantRow, ProjectSummary } from '../shared/models';
import { DeletePlaceDialog } from '../components/delete-place';
import { Archive, ChevronRight, Pencil, RotateBack, Trash } from '../components/icons';
import { Card } from '../components/page';
import { PrincipalAvatar } from '../components/principal';
import { Protection } from '../components/protected';
import { ArchivePlace } from '../components/references';
import { ItemFailure, RowPending, rowClass } from '../components/row-state';
import { AddDialog, ConfirmButton, EmptyState, ErrorLine, FormDialog, MenuAction, Notice, plural, RowMenu, TextField, Timestamp } from '../components/ui';

const Route = pageRoute<typeof projectEnvironments>();

export function ProjectEnvironmentsPage() {
  const { project, managesAccess } = useProject(Route.useParams().project);
  const canManage = project.permissions.includes('environment.manage');
  return managesAccess
    ? <ManagedEnvironments project={project} canManage={canManage} />
    : <EnvironmentsPanel project={project} canManage={canManage} grants={[]} />;
}

function ManagedEnvironments({ project, canManage }: { project: ProjectSummary; canManage: boolean }) {
  const { data: result } = useSuspenseQuery(queries.grants(useCoffre(), project.slug));
  return <EnvironmentsPanel project={project} canManage={canManage} grants={result.ok ? result.grants : []} />;
}

function EnvironmentGrid({ project, environments, canManage, grants, ariaLabel, extra }: {
  project: string; environments: ProjectEnvironment[]; canManage: boolean; grants: GrantRow[]; ariaLabel?: string; extra?: ReactNode;
}) {
  return (
    <ul className="env-grid" aria-label={ariaLabel}>
      {environments.map((environment) => (
        <li key={`${project}:${environment.slug}`}>
          <EnvironmentCard project={project} environment={environment} isAdmin={canManage} grants={grants} />
        </li>
      ))}
      {extra}
    </ul>
  );
}

function EnvironmentsPanel({ project, canManage, grants }: { project: ProjectSummary; canManage: boolean; grants: GrantRow[] }) {
  const detailed = project.environments.filter(hasEnvironmentDetails);
  const archived = detailed.filter((e) => e.details.archivedAt !== null);
  const current = project.environments.filter((e) => e.details === null || e.details.archivedAt === null);
  const { failedAdds, dismiss } = useChangeStatus(keys.projects);
  const refused = failedAdds(project.environments.map((e) => environmentId(project.slug, e.slug))).flatMap((entry) =>
    isSlugVars(entry.vars) && entry.ids.every((id) => id.startsWith(`${project.slug}/`)) ? [{ ...entry, slug: entry.vars.slug }] : [],
  );

  return (
    <>
      {current.length === 0 && refused.length === 0 ? (
        <div className="card">
          <EmptyState title="No environments yet">
            {canManage ? 'Add the first with Add environment.' : 'Creating environments needs environment.manage on this project.'}
          </EmptyState>
        </div>
      ) : (
        <EnvironmentGrid
          project={project.slug} environments={current} canManage={canManage} grants={grants} ariaLabel="Environments"
          extra={refused.map(({ mutationId, slug, status }) => (
            <li key={mutationId}>
              <div className="env-card is-muted is-failed">
                <div className="env-card-text"><span className="env-card-name">{slug}</span></div>
                <ItemFailure status={status} onDismiss={() => dismiss(mutationId)}>Not added.</ItemFailure>
              </div>
            </li>
          ))}
        />
      )}
      {canManage && (
        <div className="table-actions">
          <NewEnvironment
            project={project.slug}
            sources={current.filter((e) => isActiveAccessibleEnvironment(e) && !e.personal).map((e) => e.slug)}
            guarded={current.filter((e) => e.protected).map((e) => e.slug)}
          />
        </div>
      )}
      {canManage && <PersonalConfigs project={project.slug} />}
      {archived.length > 0 && (
        <section aria-labelledby="archived-environments">
          <h2 className="section-title" id="archived-environments">Archived</h2>
          <EnvironmentGrid project={project.slug} environments={archived} canManage={canManage} grants={grants} />
        </section>
      )}
    </>
  );
}

function holdersOf(grants: GrantRow[], environment: string) {
  const seen = new Set<string>();
  return grants.filter((grant) => {
    const id = `${grant.principalType}:${grant.principalId}`;
    if ((grant.environmentSlug !== null && grant.environmentSlug !== environment) || seen.has(id)) return false;
    seen.add(id);
    return true;
  });
}

function useLastChange(project: string, environment: string, enabled: boolean) {
  const { data } = useQuery({ ...queries.secrets(useCoffre(), { project, environment }), enabled });
  if (data === undefined || !data.ok) return null;
  let last: { at: string; by: string | null } | null = null;
  for (const key of data.keys) {
    if (!key.archived && key.updatedAt !== null && (last === null || key.updatedAt > last.at)) last = { at: key.updatedAt, by: key.updatedBy };
  }
  return last;
}

const SHOWN_HOLDERS = 4;

function EnvironmentCard({ project, environment, isAdmin, grants }: {
  project: string; environment: ProjectEnvironment; isAdmin: boolean; grants: GrantRow[];
}) {
  type Dialog = { kind: 'rename'; slug: string } | { kind: 'archive' | 'delete' } | null;
  const [dialog, show] = useState<Dialog>(null);
  const slug = dialog?.kind === 'rename' ? dialog.slug : environment.slug;
  const close = () => show(null);
  const { capabilities } = useShell();
  const coffre = useCoffre();
  const rename = useChange(renameEnvironment(coffre, project));
  const archive = useChange(archiveEnvironment(coffre, project));
  const place = `${project}/${environment.slug}`;
  const { status, dismiss } = useChangeStatus(keys.projects);
  const state = status(environmentId(project, environment.slug));
  const pending = state.state === 'pending';
  const details = environment.details;
  const isArchived = details !== null && details.archivedAt !== null;
  const secretCount = details?.secretCount ?? null;
  const opens = details !== null && !isArchived && environment.accessible && !pending;
  const manageable = isAdmin && details !== null;
  const deletable = manageable && isArchived && capabilities.runsInstance;
  const slugError = slug === '' ? null : environmentSlugProblem(slug);
  const lastChange = useLastChange(project, environment.slug, opens);
  const holders = environment.personal === true ? [] : holdersOf(grants, environment.slug);
  const reslugged = slug !== environment.slug && slug !== '' && slugError === null;

  return (
    <div className={`env-card${opens ? ' is-link' : ' is-muted'} ${rowClass(state)}`}>
      <div className="env-card-text">
        <span className="env-card-head">
          {opens
            ? <Link className="env-card-name stretch" to="/projects/$project/$environment" params={{ project, environment: environment.slug }}>{environment.slug}</Link>
            : <span className="env-card-name">{environment.slug}</span>}
          <Protection project={project} environment={environment} />
          {environment.personal === true
            ? <span className="tag tag-blue">yours alone</span>
            : environment.parent != null && <span className="tag tag-outline">inherits {environment.parent}</span>}
        </span>

        {isArchived ? <span className="env-card-meta"><span className="tag tag-red">Archived</span></span>
          : !environment.accessible && !pending ? <span className="env-card-meta"><span className="tag tag-outline">No secret access</span></span>
          : secretCount !== null && (
            <span className="env-card-facts">
              <span className="env-card-count"><strong>{secretCount}</strong> secret{secretCount === 1 ? '' : 's'}</span>
              {lastChange !== null && (
                <span className="env-card-change">
                  Changed <Timestamp iso={lastChange.at} display="relative" />
                  {lastChange.by !== null && <> by {lastChange.by.split('@')[0]}</>}
                </span>
              )}
            </span>
          )}

        {holders.length > 0 && !isArchived && (
          <span className="env-card-holders" title={holders.map((g) => g.principalId).join(', ')}>
            <span className="avatar-stack">
              {holders.slice(0, SHOWN_HOLDERS).map((g) => <PrincipalAvatar key={`${g.principalType}:${g.principalId}`} type={g.principalType} id={g.principalId} />)}
            </span>
            <span>{holders.length} with access</span>
          </span>
        )}
      </div>

      {opens && <ChevronRight size={16} className="env-card-go" aria-hidden />}
      {pending && <RowPending status={state} />}

      {manageable && !pending && environment.personal !== true && (
        <RowMenu label={`Actions for ${environment.slug}`} className="act act-quiet env-card-menu">
          <MenuAction icon={Pencil} onClick={() => show({ kind: 'rename', slug: environment.slug })}>Rename</MenuAction>
          <Menu.Separator className="menu-sep" />
          <MenuAction icon={isArchived ? RotateBack : Archive} danger={!isArchived} onClick={() => show({ kind: 'archive' })}>
            {isArchived ? 'Restore' : 'Archive…'}
          </MenuAction>
          {deletable && <MenuAction icon={Trash} danger onClick={() => show({ kind: 'delete' })}>Delete…</MenuAction>}
        </RowMenu>
      )}

      {manageable && (
        <>
          <FormDialog open={dialog?.kind === 'rename'} onOpenChange={close} title={<>Rename <span className="mono">{place}</span></>}
            action="Save" disabled={slug === environment.slug || slug === '' || slugError !== null} submit={() => rename({ from: environment.slug, slug })}>
            <TextField label="Slug" className="input input-mono" autoFocus spellCheck={false} value={slug}
              onChange={(next) => show({ kind: 'rename', slug: next })} problem={slugError}
              hint={`Anything running coffre run ${place} will need the new path.`} />
            {reslugged && (
              <Notice tone="info">
                Instance roles scoped to <span className="mono">{environment.slug}</span> stop reaching it; those scoped to <span className="mono">{slug}</span> start.
              </Notice>
            )}
          </FormDialog>

          <ArchivePlace path={place} open={dialog?.kind === 'archive'} close={close} archived={isArchived}
            onConfirm={() => archive({ slug: environment.slug, archived: !isArchived })}>
            {secretCount === null ? 'This changes whether the environment serves its secrets. Values and history stay stored.'
              : isArchived ? `It serves its ${plural(secretCount, 'secret')} again, to everyone with a grant on it.`
                : (
                  <>
                    Its {plural(secretCount, 'secret')} stop being served, so anything running <code>coffre run</code> against{' '}
                    <span className="mono">{place}</span> loses them at its next start. Values and history survive, and restoring is one click.
                  </>
                )}
          </ArchivePlace>
        </>
      )}

      {deletable && <DeletePlaceDialog path={place} open={dialog?.kind === 'delete'} onOpenChange={close} onDeleted={() => toast.success(`${place} deleted`)} />}
      <ItemFailure status={state} onDismiss={() => state.state === 'failed' && dismiss(state.mutationId)} />
    </div>
  );
}

function PersonalConfigs({ project }: { project: string }) {
  const coffre = useCoffre();
  const { data } = useQuery(queries.personal(coffre, project));
  const { error, run } = useAction();
  if (data === undefined || !data.ok || data.configs.length === 0) return null;
  return (
    <Card labelledBy="personal-configs" title="Personal configs"
      description="Members' own forks of an environment, its keys and their values over it. Only their owner reads the values; you see whose they are and their key names.">
      {error !== null && <ErrorLine error={error} />}
      {data.configs.map((config) => {
        const owner = config.owner.replace(/^user:/, '');
        return (
          <div className="card-row" key={config.slug}>
            <div>
              <p className="card-row-title"><span className="mono">{config.of}</span> · {owner}{config.archived && <span className="tag tag-outline">archived</span>}</p>
              <p className="card-row-desc mono">{config.keys.length === 0 ? 'no keys of its own' : config.keys.join(', ')}</p>
            </div>
            <ConfirmButton
              trigger={<button type="button" className="btn btn-sm"><Trash size={14} />Delete…</button>}
              title={<>Delete {owner}'s <span className="mono">{config.of}</span>?</>}
              body={`Its ${config.keys.length} ${config.keys.length === 1 ? 'value is' : 'values are'} erased for good; ${project}/${config.of} itself is untouched.`}
              confirmLabel="Delete"
              onConfirm={() => void run(() => coffre.environments.delete(`${project}/${config.slug}`), {
                affects: [...affects.places(), ...affects.secrets({ project, environment: `${config.of}@me` })],
                onSuccess: () => toast.success(`Deleted ${owner}'s ${config.of}`),
              })}
            />
          </div>
        );
      })}
    </Card>
  );
}

function parseStart(start: string): { how: '' | 'inherit' | 'copy' | 'ref'; from: string } {
  const at = start.indexOf(':');
  if (at < 0) return { how: '', from: '' };
  const prefix = start.slice(0, at);
  return prefix === 'inherit' || prefix === 'copy' || prefix === 'ref' ? { how: prefix, from: start.slice(at + 1) } : { how: '', from: '' };
}

function NewEnvironment({ project, sources, guarded }: { project: string; sources: string[]; guarded: string[] }) {
  const [{ slug, start }, edit] = useForm({ slug: '', start: '' });
  const { how, from } = parseStart(start);
  const coffre = useCoffre();
  const { data: parent } = useQuery({ ...queries.secrets(coffre, { project, environment: from }), enabled: how === 'ref' });
  const copied = how === 'ref' && parent?.ok === true
    ? parent.keys.filter((key) => !key.archived && key.reference !== null && !key.reference.canOpenSource).map((key) => key.key)
    : [];
  const create = useChange(createEnvironment(coffre, project));
  const slugError = slug === '' ? null : environmentSlugProblem(slug);

  return (
    <AddDialog
      trigger="Add environment" action="Add environment" title={<>New environment in <span className="mono">{project}</span></>}
      disabled={slug === '' || slugError !== null}
      submit={() => {
        create({ slug, ...(from === '' ? {} : { from }), ...(how === 'ref' ? { references: true } : {}), ...(how === 'inherit' ? { inherit: true } : {}) });
        edit({ slug: '', start: '' });
      }}
    >
      <TextField label="Slug" className="input input-mono" autoFocus spellCheck={false} autoComplete="off"
        placeholder="staging" value={slug} onChange={(next) => edit({ slug: next })} problem={slugError}
        hint={<>The CLI will address it as <span className="mono">{project}/{slug === '' ? 'staging' : slug}</span>.</>} />
      {sources.length > 0 && (
        <label className="field">
          <span className="label">Start from</span>
          <select className="select" value={start} onChange={(event) => edit({ start: event.target.value })}>
            <option value="">Empty</option>
            {sources.map((s) => <option key={`inherit:${s}`} value={`inherit:${s}`}>Inheriting from {s}</option>)}
            {sources.map((s) => <option key={`copy:${s}`} value={`copy:${s}`}>A copy of {s}</option>)}
            {sources.map((s) => <option key={`ref:${s}`} value={`ref:${s}`}>References to {s}</option>)}
          </select>
          <span className="hint">
            {how === '' ? 'No secrets yet.'
              : how === 'inherit' ? `Keeps reading ${from}'s keys, live, except those you set or remove here. Whoever reads ${slug === '' ? 'the new environment' : slug} needs read on ${from} too, for those.`
              : how === 'copy' ? `Each of ${from}'s keys, with its current value and folder, without history.`
              : `Each key follows ${from}'s until it gets a value of its own. Whoever can read ${slug === '' ? 'the new environment' : slug} will read ${from}'s values through them, even without access to ${from}.`}
          </span>
          {from !== '' && guarded.includes(from) && <span className="hint"><span className="mono">{from}</span> is protected, so the new environment is too, from its first moment.</span>}
          {copied.length > 0 && <span className="hint">Copied instead, since you read their source only through {from}: <span className="mono">{copied.join(', ')}</span>.</span>}
        </label>
      )}
    </AddDialog>
  );
}
