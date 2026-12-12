import { useEffect, useState } from 'react';
import { useRouter } from '@tanstack/react-router';
import { useShell } from '../lib/use-shell';
import { toast } from 'sonner';
import { useCoffre } from '../lib/coffre';
import { affects } from '../lib/queries';
import { useAction } from '../lib/use-action';
import type { ProjectSummary } from '../shared/models';
import { ArchivePlace } from '../components/references';
import { folderProblem, slugProblem } from '../lib/validation';
import { ErrorLine, Spinner, TextField } from '../components/ui';
import { Card } from '../components/page';
import { DeletePlaceDialog } from '../components/delete-place';
import { Archive, RotateBack, Trash } from '../components/icons';
import { pageRoute } from '../lib/page-route';
import { useProject } from '../lib/project-page';
import type { projectSettings } from '../options';

const Route = pageRoute<typeof projectSettings>();

export function ProjectSettingsPage() {
  const { project } = useProject(Route.useParams().project);
  return (
    <>
      <GeneralSettings project={project} />
      <DangerZone project={project} />
    </>
  );
}

function GeneralSettings({ project }: { project: ProjectSummary }) {
  const router = useRouter();
  const [slug, setSlug] = useState(project.slug);
  const [folder, setFolder] = useState(project.folder ?? '');
  const coffre = useCoffre();
  const { pending, error, run } = useAction();
  const slugError = slug === '' ? null : slugProblem(slug);
  const folderError = folderProblem(folder);
  const nextFolder = folder === '' ? null : folder;
  const dirty = slug !== project.slug || nextFolder !== project.folder;

  useEffect(() => {
    setSlug(project.slug);
    setFolder(project.folder ?? '');
  }, [project.slug, project.folder]);

  return (
    <section className="plain-form" aria-label="General">
      <form
        onSubmit={(event) => {
          event.preventDefault();
          run(
            () => coffre.projects.update(project.slug, {
              slug,
              ...(nextFolder === project.folder ? {} : { folder: nextFolder }),
            }),
            {
              affects: affects.places(),
              onSuccess: async () => {
                toast.success(slug === project.slug ? 'Project moved' : 'Project saved');
                if (slug !== project.slug) {
                  await router.navigate({ to: '/projects/$project/settings', params: { project: slug } });
                }
              },
            },
          );
        }}
      >
        <div className="form-row">
          <TextField label="Slug" value={slug} onChange={setSlug} className="input input-mono" spellCheck={false}
            problem={slugError} hint="Scripts that name the old slug will need the new one." />
          <TextField label="Folder" value={folder} onChange={setFolder} spellCheck={false} placeholder="No folder"
            problem={folderError} hint="Where Projects lists it. Changes nothing else." />
        </div>
        <div className="form-actions">
          <button
            className="btn btn-primary"
            type="submit"
            disabled={!dirty || pending || slug === '' || slugError !== null || folderError !== null}
          >
            {pending && <Spinner />}
            Save
          </button>
          {error !== null && (
            <span className="hint">
              <ErrorLine error={error} />
            </span>
          )}
        </div>
      </form>
    </section>
  );
}

function DangerZone({ project }: { project: ProjectSummary }) {
  const [dialog, show] = useState<'archive' | 'delete' | null>(null);
  const close = () => show(null);
  const coffre = useCoffre();
  const router = useRouter();
  const { capabilities } = useShell();
  const { pending, error, run } = useAction();
  const isArchived = project.archivedAt !== null;
  const canDelete = isArchived && capabilities.runsInstance;

  return (
    <Card labelledBy="danger-zone" title="Danger zone" tone="danger">
      <div className="card-row">
        <div>
          <p className="card-row-title">{isArchived ? 'Restore project' : 'Archive project'}</p>
          {!isArchived && (
            <p className="card-row-desc">Stops every read until restored; nothing is deleted.</p>
          )}
          {error !== null && (
            <div style={{ marginTop: '0.5rem' }}>
              <ErrorLine error={error} />
            </div>
          )}
        </div>
        <button
          className={`btn ${isArchived ? '' : 'btn-danger-outline'}`}
          onClick={() => show('archive')}
          disabled={pending}
        >
          {pending ? (
            <Spinner />
          ) : isArchived ? (
            <RotateBack size={14} />
          ) : (
            <Archive size={14} />
          )}
          {isArchived ? `Restore ${project.slug}` : `Archive ${project.slug}…`}
        </button>
      </div>

      {canDelete && (
        <div className="card-row">
          <div>
            <p className="card-row-title">Delete project</p>
            <p className="card-row-desc">
              Erases its values for good and frees its name. The audit log keeps the names.
            </p>
          </div>
          <button className="btn btn-danger-outline" onClick={() => show('delete')}>
            <Trash size={14} />
            {`Delete ${project.slug}…`}
          </button>
        </div>
      )}
      {canDelete && (
        <DeletePlaceDialog
          path={project.slug}
          open={dialog === 'delete'} onOpenChange={close}
          onDeleted={async () => {
            toast.success(`${project.slug} deleted`);
            await router.navigate({ to: '/projects' });
          }}
        />
      )}

      <ArchivePlace path={project.slug} open={dialog === 'archive'} close={close} archived={isArchived}
        onConfirm={() => run(() => coffre.projects.update(project.slug, { archived: !isArchived }), {
          affects: affects.places(),
          onSuccess: () => toast.success(isArchived ? `${project.slug} restored` : `${project.slug} archived`),
        })}>
        {isArchived ? 'Its environments serve reads again, to everyone with a grant on it.' : (
          <>
            Every environment in <span className="mono">{project.slug}</span> stops serving
            reads, to machines already running too. Nothing is deleted, and you can restore it here at any time.
          </>
        )}
      </ArchivePlace>
    </Card>
  );
}
