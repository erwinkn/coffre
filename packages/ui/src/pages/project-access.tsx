import { useId, type ReactNode } from 'react';
import { useSuspenseQuery } from '@tanstack/react-query';
import { expiryFromDate } from '../lib/access-plan';
import { grantAccess } from '../lib/changes';
import { useCoffre } from '../lib/coffre';
import { useForm } from '../lib/form';
import { pageRoute } from '../lib/page-route';
import { useProject } from '../lib/project-page';
import { listsServices, queries } from '../lib/queries';
import { roleNameOf } from '../lib/roles';
import { useChange } from '../lib/use-change';
import { useRoles } from '../lib/use-roles';
import { useShell } from '../lib/use-shell';
import type { projectServiceAccounts, projectUsers } from '../options';
import type { GrantRow, ProjectSummary } from '../shared/models';
import { KIND } from '../components/directory';
import { GrantsSection } from '../components/grants';
import { Key, User } from '../components/icons';
import { PrincipalLink } from '../components/principal';
import { PrincipalPicker } from '../components/principal-picker';
import { ReferencesInto } from '../components/references';
import { AddDialog, Choice, Notice, TextField } from '../components/ui';

export function ProjectUsersPage() {
  const { project: slug } = pageRoute<typeof projectUsers>().useParams();
  return (
    <ProjectAccess slug={slug} principalType="user">
      <ReferencesInto project={slug} />
    </ProjectAccess>
  );
}

export function ProjectServiceAccountsPage() {
  const { project: slug } = pageRoute<typeof projectServiceAccounts>().useParams();
  return <ProjectAccess slug={slug} principalType="service" />;
}

function ProjectAccess({ slug, principalType, children }: { slug: string; principalType: 'user' | 'service'; children?: ReactNode }) {
  const { project } = useProject(slug);
  const { data: result } = useSuspenseQuery(queries.grants(useCoffre(), slug));
  if (!result.ok) return <Notice tone="bad">{result.error}</Notice>;
  const people = principalType === 'user';
  const kind = KIND[principalType];
  const grants = result.grants.filter((grant) => grant.principalType === principalType);
  return (
    <>
      <GrantsSection
        ariaLabel={people ? 'Users with access' : 'Service accounts with access'}
        leadLabel={people ? 'Email' : 'Name'}
        leadIcon={people ? User : Key}
        project={slug}
        principalType={principalType}
        items={grants.map((grant) => ({
          project: slug,
          grant,
          lead: <PrincipalLink type={grant.principalType} id={grant.principalId} />,
        }))}
        empty={{
          title: `No ${kind} has access`,
          body: `Add a ${kind} with permissions on the whole project or on one environment.`,
        }}
        tableActions={
          <NewGrant
            principalType={principalType}
            project={slug}
            environments={project.environments.filter((environment) => !environment.personal)}
            grants={result.grants}
          />
        }
      />
      {children}
    </>
  );
}

function NewGrant({ principalType, project, environments, grants }: {
  principalType: 'user' | 'service';
  project: string;
  environments: ProjectSummary['environments'];
  grants: GrantRow[];
}) {
  const shell = useShell();
  const initial = { principalId: '', admit: false, role: 'viewer', where: '', expiresAt: '' };
  const [{ principalId, admit, role, where, expiresAt }, edit] = useForm(initial);
  const grant = useChange(grantAccess(useCoffre(), project));
  const { roles } = useRoles();
  const hint = useId();
  const chosen = roles.find((each) => each.id === role);
  const live = environments.filter((environment) => environment.details !== null && environment.details.archivedAt === null);
  const onProjectOnly = chosen !== undefined && !chosen.assignableToEnvironment;
  const kind = KIND[principalType];
  const service = principalType === 'service';

  return (
    <AddDialog trigger={`Add ${kind}`} action={admit ? 'Create and grant access' : 'Grant access'} wide
      title={<>Give a {kind} access to <span className="mono">{project}</span></>}
      description="A role on the whole project, or on one of its environments. Owners manage the whole project and its access."
      reset={() => edit(initial)}
      disabled={principalId.trim() === '' || chosen === undefined} submit={() => {
        grant({
          principalType,
          principalId: principalId.trim(),
          role,
          roleName: roleNameOf(roles, role),
          environmentSlug: onProjectOnly || where === '' ? null : where,
          expiresAt: expiryFromDate(expiresAt),
          admit,
        });
      }}>
      <PrincipalPicker
        principalType={principalType}
        canList={service ? listsServices(shell) : shell.capabilities.canManageGrants}
        canCreate={service && shell.capabilities.setsUpServices}
        grants={grants}
        value={principalId}
        admit={admit}
        onChange={(next, isNew) => edit({ principalId: next, admit: isNew })}
      />

      <div className="form-row">
        <Choice label="Role" value={role} options={roles} onChange={(next) => edit({ role: next })} />
        <label className="field">
          <span className="label">On</span>
          <select
            className="select"
            value={onProjectOnly ? '' : where}
            disabled={onProjectOnly}
            aria-describedby={hint}
            onChange={(event) => edit({ where: event.target.value })}
          >
            <option value="">The whole project</option>
            {live.map((environment) => (
              <option key={environment.slug} value={environment.slug}>
                {environment.slug}
                {environment.protected ? ' (protected)' : ''}
              </option>
            ))}
          </select>
        </label>
        <TextField label={<>Expires <span className="hint">(optional)</span></>} type="date"
          value={expiresAt} onChange={(next) => edit({ expiresAt: next })} />
      </div>

      {chosen !== undefined && (
        <p className="hint" id={hint}>
          {chosen.description}
          {onProjectOnly && ' It holds something project-wide, so it is granted on the whole project.'}
        </p>
      )}
    </AddDialog>
  );
}
