import { expiryFromDate } from '../lib/access-plan';
import { useForm } from '../lib/form';
import { useId, type ReactNode } from 'react';
import { useSuspenseQuery } from '@tanstack/react-query';
import { useShell } from '../lib/use-shell';
import { useCoffre } from '../lib/coffre';
import { grantAccess, grantId } from '../lib/changes';
import { listsServices, queries } from '../lib/queries';
import { useChange } from '../lib/use-change';
import type { GrantRow, ProjectSummary } from '../shared/models';
import { ReferencesInto } from '../components/references';
import { AddDialog, Choice, EmptyState, Notice, TextField } from '../components/ui';
import { GrantRowView, GrantsTable, RefusedGrants, useRefusedGrants } from '../components/grants';
import { KIND } from '../components/directory';
import { PrincipalLink } from '../components/principal';
import { PrincipalPicker } from '../components/principal-picker';
import { roleNameOf } from '../lib/roles';
import { useRoles } from '../lib/use-roles';
import { Key, User } from '../components/icons';
import { pageRoute } from '../lib/page-route';
import { useProject } from '../lib/project-page';
import type { projectServiceAccounts, projectUsers } from '../options';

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
  return (
    <>
      <AccessPanel principalType={principalType} project={slug} environments={project.environments.filter((environment) => !environment.personal)} grants={result.grants} />
      {children}
    </>
  );
}

function AccessPanel({
  principalType,
  project,
  environments,
  grants: all,
}: {
  principalType: 'user' | 'service';
  project: string;
  environments: ProjectSummary['environments'];
  grants: GrantRow[];
}) {
  const people = principalType === 'user';
  const kind = KIND[principalType];
  const grants = all.filter((grant) => grant.principalType === principalType);
  const refused = useRefusedGrants(project, grants, principalType);
  return (
    <>
      <section className="card" aria-label={people ? 'Users with access' : 'Service accounts with access'}>
        {grants.length === 0 && refused.length === 0 ? (
          <EmptyState title={`No ${kind} has access`}>
            Add a {kind} with permissions on the whole project or on one environment.
          </EmptyState>
        ) : (
          <GrantsTable
            lead={
              <span className="th">
                {people ? <User size={14} /> : <Key size={14} />}
                {people ? 'Email' : 'Name'}
              </span>
            }
          >
            {grants.map((grant, index) => (
              <GrantRowView
                key={grantId(grant)}
                number={index + 1}
                project={project}
                grant={grant}
                leadLabel={people ? 'Email' : 'Name'}
                lead={<PrincipalLink type={grant.principalType} id={grant.principalId} />}
              />
            ))}
            <RefusedGrants refused={refused} />
          </GrantsTable>
        )}
      </section>
      <div className="table-actions">
        <NewGrant
          principalType={principalType}
          project={project}
          environments={environments}
          grants={all}
        />
      </div>
    </>
  );
}

function NewGrant({
  principalType,
  project,
  environments,
  grants,
}: {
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
        onChange={(next, isNew) => {
          edit({ principalId: next, admit: isNew });
        }}
      />

      <div className="form-row">
        <Choice label="Role" value={role} options={roles} onChange={(role) => edit({ role })} />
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
          value={expiresAt} onChange={(expiresAt) => edit({ expiresAt })} />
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
