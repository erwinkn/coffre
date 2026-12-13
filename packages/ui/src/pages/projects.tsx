import { useState, type ReactNode } from 'react';
import { byFolder } from '@coffre/client';
import { useSuspenseQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { toast } from 'sonner';
import { createProject, projectsList } from '../lib/changes';
import { useCoffre } from '../lib/coffre';
import type { ItemStatus } from '../lib/optimistic';
import { isActiveAccessibleEnvironment } from '../lib/project-environments';
import { affects, queries } from '../lib/queries';
import { useAction } from '../lib/use-action';
import { useChange } from '../lib/use-change';
import { useShell } from '../lib/use-shell';
import { slugProblem } from '../lib/validation';
import type { ProjectSummary } from '../shared/models';
import { ProjectEmptyStateCopy } from '../components/affordances';
import { FolderMenu, FolderRow } from '../components/folders';
import { AlertTriangle, Folder, Hash, Layers, Lock } from '../components/icons';
import { ClosedDoor, PageHeader } from '../components/page';
import { PasskeyPrompt } from '../components/passkeys';
import { ResourceSection, type ResourceColumn } from '../components/resource-section';
import { ResourceRow, RowPending } from '../components/row-state';
import { Tile } from '../components/tile';
import { AddDialog, ErrorLine, TextField } from '../components/ui';

const PROJECT_COLUMNS: readonly ResourceColumn<ProjectSummary>[] = [
  { id: 'project', header: 'Project', icon: Folder, headerClassName: 'col-project', render: () => null },
  { id: 'environments', header: 'Environments', icon: Layers, render: () => null },
  { id: 'secrets', header: 'Secrets', icon: Hash, headerClassName: 'col-shrink col-secrets', render: () => null },
];

export function ProjectsPage() {
  const { data: result, refetch } = useSuspenseQuery(queries.projects(useCoffre()));
  const { capabilities, passkeys } = useShell();

  if (!result.ok) {
    return (
      <ClosedDoor
        icon={<AlertTriangle size={18} />}
        title="Projects could not be listed"
        actions={
          result.signedOut ? (
            <Link className="btn" to="/login">Sign in again</Link>
          ) : (
            <button type="button" className="btn" onClick={() => void refetch()}>Try again</button>
          )
        }
      >
        {result.error}
      </ClosedDoor>
    );
  }

  const active = result.projects.filter((project) => project.archivedAt === null);
  const archived = result.projects.filter((project) => project.archivedAt !== null);

  return (
    <>
      <PageHeader title="Projects" />
      {passkeys?.policy === 'optional' && !passkeys.enrolled && <PasskeyPrompt />}

      <ProjectSection
        projects={active}
        ariaLabel="Projects"
        refused
        empty={{
          title: 'Nothing here for you yet',
          body: <ProjectEmptyStateCopy capabilities={capabilities} hasArchivedProjects={archived.length > 0} />,
        }}
        tableActions={capabilities.canCreateProject && <NewProject />}
      />

      {archived.length > 0 && (
        <section aria-labelledby="archived-projects">
          <h2 className="section-title" id="archived-projects">Archived</h2>
          <ProjectSection projects={archived} />
        </section>
      )}
    </>
  );
}

function ProjectSection({ projects, ariaLabel, refused = false, empty, tableActions }: {
  projects: ProjectSummary[];
  ariaLabel?: string;
  refused?: boolean;
  empty?: { title: string; body?: ReactNode };
  tableActions?: ReactNode;
}) {
  const groups = byFolder(projects);
  const numbers = new Map(groups.flatMap(([, inFolder]) => inFolder).map((project, index) => [project.slug, index]));
  const coffre = useCoffre();
  const refile = useAction();
  const folders = groups.flatMap(([folder]) => (folder === null ? [] : [folder]));

  const folderMenu = (folder: string, inFolder: ProjectSummary[]) =>
    inFolder.every((project) => project.permissions.includes('project.manage')) && (
      <FolderMenu
        folder={folder}
        count={inFolder.length}
        what="project"
        folders={folders}
        onRename={(name) =>
          void refile.run(() => coffre.folders.rename(folder, name), {
            affects: affects.places(),
            onSuccess: () => toast.success(`${folder} is ${name} now`),
          })
        }
        onRemove={() =>
          void refile.run(() => coffre.folders.remove(folder), {
            affects: affects.places(),
            onSuccess: () => toast.success(`${folder} removed: its projects are in no folder`),
          })
        }
      />
    );

  return (
    <ResourceSection<ProjectSummary, { slug: string }>
      ariaLabel={ariaLabel}
      items={projects}
      idOf={(project) => project.slug}
      queryKey={projectsList.queryKey}
      tableClassName="dt projects stacks"
      columns={PROJECT_COLUMNS}
      numbered
      banner={refile.error !== null && <ErrorLine error={refile.error} />}
      empty={empty}
      tableActions={tableActions}
      failedAdd={refused ? { render: (vars) => `Project ${vars.slug} was not created.` } : undefined}
      renderBody={({ status, dismiss, colCount }) =>
        groups.flatMap(([folder, inFolder]) => [
          ...(folder === null ? [] : [<FolderRow key={`folder:${folder}`} folder={folder} count={inFolder.length} columns={colCount} actions={folderMenu(folder, inFolder)} />]),
          ...inFolder.map((project) => (
            <ProjectRow
              key={project.slug}
              number={(numbers.get(project.slug) ?? 0) + 1}
              project={project}
              status={status(project.slug)}
              onDismiss={dismiss}
            />
          )),
        ])
      }
    />
  );
}

function ProjectRow({ number, project, status, onDismiss }: {
  number: number;
  project: ProjectSummary;
  status: ItemStatus;
  onDismiss: (mutationId: number) => void;
}) {
  const secrets = project.secretCount;
  const pending = status.state === 'pending';
  const isArchived = project.archivedAt !== null;
  const listedEnvironments = project.environments.filter(
    (environment) => environment.details === null || environment.details.archivedAt === null,
  );

  return (
    <ResourceRow status={status} columns={4} dismiss={onDismiss} link>
      <td className="n">{number}</td>
      <td className="col-project">
        <span className="cell-project">
          <Tile name={project.slug} />
          {pending ? <span>{project.slug}</span> : (
            <Link className="cell-link stretch" to="/projects/$project" params={{ project: project.slug }}>{project.slug}</Link>
          )}
        </span>
      </td>
      <td className="col-envs" data-label="Environments">
        {isArchived || listedEnvironments.length === 0 ? (
          <span className="cell-muted">
            {listedEnvironments.length === 0
              ? 'No environments yet'
              : `${listedEnvironments.length} environment${listedEnvironments.length === 1 ? '' : 's'}`}
          </span>
        ) : (
          <span className="env-links" aria-label={`Environments in ${project.slug}`}>
            {listedEnvironments.map((environment) =>
              isActiveAccessibleEnvironment(environment) ? (
                <Link
                  key={environment.slug}
                  className="env-link"
                  to="/projects/$project/$environment"
                  params={{ project: project.slug, environment: environment.slug }}
                >
                  {environment.slug}
                  {environment.protected && <Lock size={11} className="env-link-lock" label="protected" />}
                  <span className="count">{environment.details.secretCount}</span>
                </Link>
              ) : (
                <span key={environment.slug} className="env-link" title="You can't open this environment">
                  {environment.slug}
                  {environment.protected && <Lock size={11} className="env-link-lock" label="protected" />}
                </span>
              ),
            )}
          </span>
        )}
      </td>
      <td className="col-secrets num nowrap">
        {pending ? <RowPending status={status} /> : secrets !== null && !isArchived ? (
          <>{secrets}<span className="narrow-only"> secret{secrets === 1 ? '' : 's'}</span></>
        ) : (
          <span className="cell-muted wide-only">—</span>
        )}
      </td>
    </ResourceRow>
  );
}

function NewProject() {
  const [slug, setSlug] = useState('');
  const create = useChange(createProject(useCoffre()));
  const slugError = slug === '' ? null : slugProblem(slug);

  return (
    <AddDialog
      trigger="New project"
      action="Create project"
      description="A project holds environments."
      disabled={slug === '' || slugError !== null}
      submit={() => {
        create({ slug });
        setSlug('');
      }}
    >
      <TextField
        label="Slug"
        className="input input-mono"
        autoFocus
        spellCheck={false}
        autoComplete="off"
        placeholder="market"
        value={slug}
        onChange={setSlug}
        problem={slugError}
        hintId="new-project-slug-hint"
        hint="Used in paths, as in market/prod."
      />
    </AddDialog>
  );
}
