import { environmentId, protectEnvironment } from '../lib/changes';
import { useCoffre } from '../lib/coffre';
import type { ProjectEnvironment } from '../lib/project-environments';
import { keys } from '../lib/queries';
import { protectionInWords } from '../lib/roles';
import { useChange, useChangeStatus } from '../lib/use-change';
import { useRoles } from '../lib/use-roles';
import { useShell } from '../lib/use-shell';
import { Lock } from './icons';
import { ConfirmButton, Toggletip } from './ui';

const MEANING = 'Protected: each person here holds their role’s protected column, which an Owner sets in Settings › Roles. Service accounts hold their role as anywhere else.';
const WHO_UNPROTECTS = 'Only an Owner of its project takes protection off.';

export function Protection({ project, environment }: { project: string; environment: ProjectEnvironment }) {
  const { projects } = useShell();
  const manages = projects.find((entry) => entry.slug === project)?.permissions.includes('environment.manage') === true;
  const unprotects = environment.unprotectable === true;
  const guarded = environment.protected;
  if (manages && environment.details !== null && environment.personal !== true && (!guarded || unprotects)) {
    return <ChangeProtection project={project} slug={environment.slug} guarded={guarded} unprotects={unprotects} />;
  }
  if (!guarded) return null;
  return (
    <Toggletip label={`${MEANING} ${WHO_UNPROTECTS}`}>
      <button type="button" className="tag tag-amber tag-button">
        <Lock size={11} />
        Protected
      </button>
    </Toggletip>
  );
}

function ChangeProtection({ project, slug, guarded, unprotects }: { project: string; slug: string; guarded: boolean; unprotects: boolean }) {
  const { roles } = useRoles();
  const protect = useChange(protectEnvironment(useCoffre(), project));
  const { status } = useChangeStatus(keys.projects);
  const protection = protectionInWords(roles);
  const place = `${project}/${slug}`;
  return (
    <ConfirmButton
      trigger={
        <button
          type="button"
          className={`tag tag-button tag-control ${guarded ? 'tag-amber' : 'tag-outline'}`}
          aria-label={guarded ? `Protected: unprotect ${place}…` : `Protect ${place}…`}
        >
          <Lock size={11} />
          {guarded ? 'Protected' : 'Protect…'}
        </button>
      }
      disabled={status(environmentId(project, slug)).state === 'pending'}
      title={
        <>
          {guarded ? 'Unprotect' : 'Protect'} <span className="mono">{place}</span>?
        </>
      }
      body={
        guarded
          ? 'People holding a role here get its full column again, as in any other environment. Service accounts are unaffected.'
          : `People holding a role here get its protected column${protection === null ? ', which for now holds what the other does' : `: ${protection}`}. Service accounts are unaffected.${
              unprotects ? '' : ` ${WHO_UNPROTECTS}`
            }`
      }
      confirmLabel={guarded ? 'Unprotect' : 'Protect'}
      destructive={guarded}
      onConfirm={() => protect({ slug, protected: !guarded })}
    />
  );
}
