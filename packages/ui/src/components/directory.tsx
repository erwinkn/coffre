import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Menu } from '@base-ui/react/menu';
import { EVERYWHERE, scopeInWords, unscoped } from '@coffre/core/access';
import { profilePlatform } from '../lib/bindings';
import { changeRole, directoryList, invite, removeMember, type InviteVars, type RoleVars } from '../lib/changes';
import { memberRef, useCoffre } from '../lib/coffre';
import { useForm } from '../lib/form';
import { queries, waysFor } from '../lib/queries';
import { roleNameOf } from '../lib/roles';
import { useChange, useChangeStatus } from '../lib/use-change';
import { useRoles } from '../lib/use-roles';
import { useShell } from '../lib/use-shell';
import { scopeComplete } from '../lib/validation';
import type { DirectoryPrincipal } from '../shared/models';
import { setByDeployment } from './affordances';
import { Clock, Folder, GitHub, Key, Link, Lock, MoreHorizontal, Pencil, ShieldCheck, User, X } from './icons';
import { PrincipalLink } from './principal';
import { ResourceSection, type ResourceColumn } from './resource-section';
import { RoleField } from './role-field';
import { ActionCell, ResourceRow } from './row-state';
import { AddDialog, ConfirmDialog, Form, FormActions, MenuAction, MenuPopup, Modal, Spinner, TextField, Timestamp, Toggletip } from './ui';

type PrincipalType = DirectoryPrincipal['principalType'];

export const memberOf = (principal: Pick<DirectoryPrincipal, 'principalType' | 'principalId'>) =>
  memberRef(principal.principalType, principal.principalId);

const MEMBER: RoleVars = { role: 'member', scope: EVERYWHERE };
const roleOf = (principal: DirectoryPrincipal): RoleVars => ({ role: principal.instanceRole, scope: principal.scope ?? EVERYWHERE });

export const KIND: Record<PrincipalType, string> = {
  user: 'user',
  service: 'service account',
};

export function DirectoryTable({ principalType, principals, hasRemoved = false }: {
  principalType: PrincipalType;
  principals: DirectoryPrincipal[];
  hasRemoved?: boolean;
}) {
  const users = principalType === 'user';
  const { capabilities } = useShell();
  const label = users ? 'Email' : 'Name';

  const columns: ResourceColumn<DirectoryPrincipal>[] = [
    {
      id: 'principal',
      header: label,
      icon: users ? User : Key,
      headerClassName: 'col-principal',
      cellClassName: 'col-lead',
      cellLabel: label,
      render: (principal) => <PrincipalLink type={principal.principalType} id={principal.principalId} stretch />,
    },
    ...(users ? [{
      id: 'role',
      header: 'Role',
      icon: ShieldCheck,
      headerClassName: 'col-role',
      cellClassName: 'col-role',
      cellLabel: 'Role',
      render: (principal: DirectoryPrincipal) => <InstanceRole principal={principal} />,
    }] : [
      { id: 'signin', header: 'Signs in with', icon: Link, headerClassName: 'col-signin', render: () => null },
      { id: 'access', header: 'Access', icon: Folder, headerClassName: 'col-access', render: () => null },
      { id: 'used', header: 'Last used', icon: Clock, headerClassName: 'col-used', render: () => null },
    ]),
  ];

  return (
    <ResourceSection<DirectoryPrincipal, InviteVars>
      ariaLabel={users ? 'Users' : 'Service accounts'}
      items={principals}
      idOf={memberOf}
      queryKey={directoryList.queryKey}
      tableClassName={`dt directory directory-${principalType} stacks${users ? '' : ' stacks-inline'}`}
      columns={columns}
      numbered
      linkRow
      actions={(principal) => <PrincipalActions principal={principal} />}
      failedAdd={{
        filter: ({ vars }) => vars.principalType === principalType,
        render: (vars) => `${vars.principalId} was not added.`,
      }}
      empty={{
        title: hasRemoved ? `No active ${KIND[principalType]}s` : users ? 'Nobody is registered' : 'No service accounts yet',
        body: <>{hasRemoved ? `Add a ${KIND[principalType]}` : `Add the first ${KIND[principalType]}`}, then grant it project access from each project's page.</>,
      }}
      tableActions={(capabilities.runsInstance || (!users && capabilities.setsUpServices)) && <AddPrincipal principalType={principalType} />}
      renderBody={users ? undefined : ({ items, status, dismiss, colCount }) =>
        items.map((principal, index) => {
          const state = status(memberOf(principal));
          return (
            <ResourceRow key={principal.principalId} status={state} columns={colCount} dismiss={dismiss} link>
              <td className="n">{index + 1}</td>
              <td className="col-lead" data-label="Name">
                <PrincipalLink type={principal.principalType} id={principal.principalId} stretch />
              </td>
              <ServiceCells principal={principal} adding={state.state === 'pending' && state.kind === 'saving'} />
              <ActionCell status={state}>
                <PrincipalActions principal={principal} />
              </ActionCell>
            </ResourceRow>
          );
        })
      }
    />
  );
}

function ServiceCells({ principal, adding }: { principal: DirectoryPrincipal; adding: boolean }) {
  const client = useCoffre();
  const shell = useShell();
  const member = memberOf(principal);
  const ways = waysFor(shell, principal.managed !== false);
  const { data: bindings } = useQuery({ ...queries.bindings(client, member, ways.workloads), enabled: !adding });
  const { data: credentials } = useQuery({ ...queries.credentials(client, member, ways.tokens), enabled: !adding });

  const platforms = new Map<string, number>();
  const bindingList = bindings?.ok === true ? bindings.bindings : [];
  for (const binding of bindingList) {
    const platform = profilePlatform(binding.profile);
    platforms.set(platform, (platforms.get(platform) ?? 0) + 1);
  }
  const [now] = useState(() => Date.now());
  const tokenList = credentials?.ok === true ? credentials.tokens : [];
  const activeTokens = tokenList.filter((token) => new Date(token.expiresAt).getTime() > now).length;
  const lastUsed = [...bindingList, ...tokenList]
    .map((credential) => credential.lastUsedAt)
    .filter((at): at is string => at !== null)
    .sort()
    .at(-1);

  const places = [...new Set((principal.grants ?? []).map(({ project, environment }) => (environment === null ? project : `${project}/${environment}`)))];
  const projects = new Set((principal.grants ?? []).map((grant) => grant.project));
  const loaded = bindings !== undefined && credentials !== undefined;

  return (
    <>
      <td className="col-signin" data-label="Signs in with">
        {!loaded ? null : platforms.size === 0 && activeTokens === 0 ? (
          <span className="cell-muted">Nothing yet</span>
        ) : (
          <span className="signin-list">
            {[...platforms].map(([platform, count]) => (
              <span key={platform} className="signin-item">
                {platform === 'GitHub' && <GitHub size={12} />}
                {platform}
                {count > 1 && ` ×${count}`}
              </span>
            ))}
            {activeTokens > 0 && (
              <span className="signin-item">
                <Key size={12} />
                {activeTokens} token{activeTokens === 1 ? '' : 's'}
              </span>
            )}
          </span>
        )}
      </td>
      <td className="col-access" data-label="Access" title={places.join(', ')}>
        {places.length === 0 ? (
          <span className="cell-muted">None</span>
        ) : places.length <= 2 ? (
          <span className="mono">{places.join(', ')}</span>
        ) : (
          `${projects.size} project${projects.size === 1 ? '' : 's'}`
        )}
      </td>
      <td className="col-used cell-muted" data-label="Last used">
        {!loaded ? null : lastUsed === undefined ? 'Never' : <Timestamp iso={lastUsed} display="relative" />}
      </td>
    </>
  );
}

export function InstanceRole({ principal }: { principal: DirectoryPrincipal }) {
  const { capabilities } = useShell();
  const { instanceRoles } = useRoles();
  if (principal.tampered === true) {
    return (
      <Toggletip label="Their record was changed outside coffre, so the vault refuses them everything. To start over, remove them and add them again.">
        <button type="button" className="tag tag-red tag-button">
          <Lock size={11} />
          Integrity check failed
        </button>
      </Toggletip>
    );
  }
  const name = roleNameOf(instanceRoles, principal.instanceRole);
  return (
    <>
      {setByDeployment(principal, capabilities) ? (
        <Toggletip label="Set by deployment">
          <button type="button" className="tag tag-button" aria-label={`${name}, set by deployment`}>{name}</button>
        </Toggletip>
      ) : (
        <span className={`tag${principal.instanceRole === 'member' ? '' : ' tag-violet'}`}>{name}</span>
      )}
      {principal.instanceRole !== 'member' && principal.scope !== null && !unscoped(principal.scope) && (
        <span className="role-scope">{scopeInWords(principal.scope)}</span>
      )}
    </>
  );
}

export function PrincipalActions({ principal, trigger = 'act act-quiet act-menu' }: {
  principal: DirectoryPrincipal;
  trigger?: string;
}) {
  type Dialog = { kind: 'role'; role: RoleVars } | { kind: 'remove' } | null;
  const [dialog, show] = useState<Dialog>(null);
  const close = () => show(null);
  const role = dialog?.kind === 'role' ? dialog.role : roleOf(principal);
  const confirming = dialog?.kind === 'remove';
  const { capabilities, principal: me } = useShell();
  const coffre = useCoffre();
  const saveRole = useChange(changeRole(coffre));
  const remove = useChange(removeMember(coffre));
  const { status } = useChangeStatus(directoryList.queryKey);
  const pending = status(memberOf(principal)).state === 'pending';
  const kind = KIND[principal.principalType];

  const self = me?.type === principal.principalType && me.id === principal.principalId;
  const yours = principal.principalType === 'service' && principal.managed === true;
  if (!(capabilities.runsInstance || yours)) return null;
  const locked = principal.declared === true
    ? 'Owner defined by the deployment configuration.'
    : principal.instanceRole === 'owner' && !capabilities.ownsInstance
      ? 'Only an Owner of the whole instance changes or removes an Owner.'
      : null;
  if (locked !== null) {
    return (
      <Toggletip label={locked} align="end">
        <button type="button" className={trigger} aria-label={`Why ${principal.principalId} can't be changed`}>
          <Lock size={14} />
        </button>
      </Toggletip>
    );
  }

  return (
    <>
      <Menu.Root>
        <Menu.Trigger className={trigger} aria-label={`Actions for ${principal.principalId}`} disabled={pending}>
          {pending ? <Spinner size={13} /> : <MoreHorizontal size={16} />}
        </Menu.Trigger>
        <MenuPopup align="end">
          {principal.principalType === 'user' && (!self || capabilities.ownsInstance) && capabilities.runsInstance && (
            <>
              <MenuAction icon={Pencil} onClick={() => show({ kind: 'role', role: roleOf(principal) })}>Change role</MenuAction>
              <Menu.Separator className="menu-sep" />
            </>
          )}
          <MenuAction icon={X} danger onClick={() => show({ kind: 'remove' })}>Remove {kind}…</MenuAction>
        </MenuPopup>
      </Menu.Root>

      {principal.principalType === 'user' && (
        <Modal open={dialog?.kind === 'role'} onOpenChange={close} title={<>Role of <span className="mono">{principal.principalId}</span></>}>
          <Form onSubmit={() => {
            saveRole({ principalId: principal.principalId, ...role });
            close();
          }}>
            <RoleField value={role} onChange={(next) => show({ kind: 'role', role: next })} />
            <FormActions cancel={close} disabled={!scopeComplete(role)}>Save</FormActions>
          </Form>
        </Modal>
      )}

      <ConfirmDialog
        open={confirming}
        onOpenChange={close}
        title={<>Remove <span className="mono">{principal.principalId}</span>?</>}
        body={<RemovalPreview principal={principal} open={confirming} />}
        confirmLabel={`Remove ${kind}`}
        onConfirm={() => remove(principal)}
      />
    </>
  );
}

const plural = (count: number, one: string) => `${count} ${one}${count === 1 ? '' : 's'}`;

function RemovalPreview({ principal, open }: { principal: DirectoryPrincipal; open: boolean }) {
  const { capabilities, features } = useShell();
  const person = principal.principalType === 'user';
  const { data, isPending } = useQuery({
    ...queries.report(useCoffre(), memberOf(principal), capabilities.runsInstance),
    enabled: open,
  });
  const report = data?.ok === true ? data.report : null;
  if (isPending) {
    return <><Spinner size={13} /> Reading what {person ? 'they hold' : 'it holds'}…</>;
  }
  if (report === null) {
    return person
      ? 'They are signed out everywhere, and their sign-in accounts and project access are revoked at once.'
      : 'Its bearer tokens and trust bindings stop working, and its project access is revoked at once.';
  }
  const { live } = report;
  const issued = report.totals.issuedTokens ?? report.issuedTokens?.length ?? 0;
  const apps = `${plural(live.apps, 'connected app')}${report.apps !== null && report.apps.length > 0 ? ` (${report.apps.map((app) => app.name).join(', ')})` : ''}`;
  const revokes = person
    ? [
        plural(live.grants, 'grant'),
        plural(live.sessions, 'session'),
        ...(live.tokens > 0 ? [plural(live.tokens, 'personal token')] : []),
        plural(live.identities, 'linked sign-in account'),
        ...(features.mcp ? [apps] : []),
      ]
    : [plural(live.grants, 'grant'), plural(live.tokens, 'bearer token')];
  return (
    <>
      Removing revokes {revokes.join(', ')} at once
      {person ? '' : ', and its trust bindings, including for anything running as it now'}.{' '}
      {report.exposed.length === 0
        ? `No value ${person ? 'they' : 'it'} saw is still current.`
        : `${plural(report.exposed.length, 'value')} ${person ? 'they' : 'it'} saw ${report.exposed.length === 1 ? 'is' : 'are'} still current: ${person ? 'their' : 'its'} page lists them, to rotate.`}
      {issued > 0 && ` ${plural(issued, 'bearer token')} ${person ? 'they' : 'it'} issued still ${issued === 1 ? 'works' : 'work'}.`}{' '}
      {person ? 'Their' : 'Its'} past actions stay in the audit log.
    </>
  );
}

export function PrincipalField({ principalType, value, onChange, hint }: {
  principalType: PrincipalType; value: string; onChange: (value: string) => void; hint?: string;
}) {
  const user = principalType === 'user';
  return (
    <TextField label={user ? 'Email' : 'Service account name'} className="input input-mono"
      autoFocus spellCheck={false} autoComplete="off" placeholder={user ? 'someone@acme.example' : 'ci-deploy'}
      value={value} onChange={onChange} hint={hint} />
  );
}

export function AddPrincipal({ principalType }: { principalType: PrincipalType }) {
  const [{ principalId, role }, edit] = useForm({ principalId: '', role: MEMBER });
  const add = useChange(invite(useCoffre()));
  const kind = KIND[principalType];

  return (
    <AddDialog trigger={`Add ${kind}`} action={`Add ${kind}`} title={`Add a ${kind}`}
      description={principalType === 'user' ? undefined
        : "This gives the service account no project access. Grant it afterwards, from its page or a project's."}
      reset={() => edit({ principalId: '', role: MEMBER })}
      disabled={principalId.trim() === '' || !scopeComplete(role)} submit={() => {
        add({ principalType, principalId: principalId.trim(), ...role });
      }}>
      <PrincipalField principalType={principalType} value={principalId} onChange={(principalId) => edit({ principalId })} />
      {principalType === 'user' && <RoleField value={role} onChange={(role) => edit({ role })} />}
    </AddDialog>
  );
}
