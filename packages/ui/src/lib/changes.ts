import type { CoffreClient, ConnectedApp, IdentityRow, MissingKey, OffboardingReport, SecretKey, SessionRow, TokenRow } from '@coffre/client';
import { EVERYWHERE, unscoped, type InstanceRole, type Scope } from '@coffre/core/access';
import { regenerateWrite, type Generation } from '@coffre/core/recipe';
import type { QueryKey } from '@tanstack/react-query';

import { failureMessage, memberRef, Refusal } from './coffre.ts';
import { optimisticAdd, optimisticRemove, optimisticUpdate, removing, saving, type Change, type ListShape, type Words } from './optimistic.ts';
import { projectAccessLabel } from './project-access.ts';
import { affects, keys } from './queries.ts';
import { regeneratedKeys, renamePairs } from './recipes.ts';
import { applySecretEditBatch, companionsOf, patchOf, secretChangeFor, type SecretChange, type SecretDraft, type SecretEditBatchResult } from './secret-edit-batch.ts';
import type { DirectoryPrincipal, GrantRow, ProjectSummary, Sensitivity } from '../shared/models.ts';

type Failure = { ok: false; error: string };
type Place = { project: string; environment: string };

const byId = <T extends { id: string }>(item: T) => item.id;
const words = (pending: string, done: string, failed: string): Words => ({ pending, done, failed });
const ARCHIVING = words('Archiving…', 'archived', 'Not archived.');
const REVOKING = words('Revoking…', 'revoked', 'Not revoked.');
const DISCONNECTING = words('Disconnecting…', 'disconnected', 'Not disconnected.');
const MOVING = words('Moving…', 'moved', 'Not moved.');
const REGENERATING = words('Regenerating…', 'regenerated', 'Not regenerated.');

function listOf<TItem, K extends string, TData extends ({ ok: true } & Record<K, TItem[]>) | Failure | null>(
  queryKey: QueryKey,
  field: K,
  id: (item: TItem) => string,
): ListShape<TData, TItem> {
  return {
    queryKey,
    items: (data) => (data?.ok === true ? (data[field] ?? []) : []),
    withItems: (data, items) => (data?.ok === true ? { ...data, [field]: items } : data),
    id,
  };
}

type Grants = { ok: true; grants: GrantRow[] } | Failure;

export function grantId(grant: Pick<GrantRow, 'principalType' | 'principalId' | 'environmentSlug'> & { scope?: GrantRow['scope'] }): string {
  const member = memberRef(grant.principalType, grant.principalId);
  return grant.scope === 'instance-role' ? `${member}#role` : `${member}@${grant.environmentSlug ?? ''}`;
}

export const grantsList = (project: string) => listOf<GrantRow, 'grants', Grants>(keys.grants(project), 'grants', grantId);
export const grantPlace = (project: string, environmentSlug: string | null) => (environmentSlug === null ? project : `${project}/${environmentSlug}`);

export type GrantVars = {
  principalType: GrantRow['principalType'];
  principalId: string;
  role: string;
  roleName: string;
  environmentSlug: string | null;
  expiresAt: string | null;
  admit?: boolean;
};

export function grantAccess(client: CoffreClient, project: string): Change<Grants, GrantRow, GrantVars, { existed: boolean }> {
  return optimisticAdd({
    list: grantsList(project),
    id: grantId,
    label: (vars) => `${projectAccessLabel(vars)} for ${vars.principalId}`,
    create: (vars, existing) => ({
      id: existing?.id ?? `pending:${grantId(vars)}`,
      principalType: vars.principalType,
      principalId: vars.principalId,
      role: vars.role,
      roleName: vars.roleName,
      permissions: [],
      scope: vars.environmentSlug === null ? 'project' : 'environment',
      environmentSlug: vars.environmentSlug,
      expiresAt: vars.expiresAt,
    }),
    affects: (vars) => {
      const member = memberRef(vars.principalType, vars.principalId);
      return [...affects.access(project, member), ...(vars.admit === true ? affects.admission(member) : [])];
    },
    run: async (vars) => {
      const place = grantPlace(project, vars.environmentSlug);
      const member = memberRef(vars.principalType, vars.principalId);
      const access = { [place]: vars.expiresAt === null ? vars.role : { role: vars.role, until: vars.expiresAt } };
      const { changes } = vars.admit === true ? await client.members.add(member, { access }) : await client.access.set(member, access);
      return { existed: changes?.[place] === 'unchanged' };
    },
  });
}

export const revokeGrant = (client: CoffreClient, project: string) => optimisticRemove({
  list: grantsList(project),
  label: (grant) => `${projectAccessLabel(grant)} for ${grant.principalId}`,
  run: (grant: GrantRow) => client.access.set(memberRef(grant.principalType, grant.principalId), { [grantPlace(project, grant.environmentSlug)]: null }),
  affects: (grant) => affects.access(project, memberRef(grant.principalType, grant.principalId)),
  words: REVOKING,
});

type Directory = { ok: true; principals: DirectoryPrincipal[] } | Failure;
const principalId = (principal: Pick<DirectoryPrincipal, 'principalType' | 'principalId'>) => memberRef(principal.principalType, principal.principalId);

export const directoryList = listOf<DirectoryPrincipal, 'principals', Directory>([...keys.directory, { owner: true }], 'principals', principalId);

export type RoleVars = { role: InstanceRole; scope: Scope };
export type InviteVars = { principalType: DirectoryPrincipal['principalType']; principalId: string } & RoleVars;
const roleInput = ({ role, scope }: RoleVars): RoleVars | { role: InstanceRole } => (role === 'member' || unscoped(scope) ? { role } : { role, scope });

export const invite = (client: CoffreClient): Change<Directory, DirectoryPrincipal, InviteVars, void> => optimisticAdd({
  list: directoryList,
  id: principalId,
  label: (vars) => vars.principalId,
  create: (vars, existing) => existing ? null : {
    principalType: vars.principalType,
    principalId: vars.principalId,
    instanceRole: vars.principalType === 'user' ? vars.role : 'member',
    scope: vars.principalType === 'user' ? vars.scope : EVERYWHERE,
  },
  affects: (vars) => affects.admission(principalId(vars)),
  run: async (vars) => {
    const member = principalId(vars);
    if ((await client.members.list()).members.some((entry) => entry.member === member)) throw new Refusal('That principal already exists.');
    await client.members.add(member, vars.principalType === 'user' ? roleInput(vars) : {});
  },
});

export function changeRole(client: CoffreClient) {
  const id = (vars: { principalId: string }) => memberRef('user', vars.principalId);
  return optimisticUpdate({
    list: directoryList,
    id,
    label: (vars) => `the role of ${vars.principalId}`,
    patch: (principal, vars) => ({ ...principal, instanceRole: vars.role, scope: vars.scope }),
    affects: (vars) => affects.role(id(vars)),
    run: (vars: { principalId: string } & RoleVars) => client.members.add(id(vars), roleInput(vars)),
  });
}

export const removeMember = (client: CoffreClient) => optimisticRemove({
  list: directoryList,
  label: (principal) => principal.principalId,
  run: (principal: DirectoryPrincipal) => client.members.remove(principalId(principal)),
  affects: (principal) => affects.removal(principalId(principal)),
});

type Credentials = { ok: true; tokens: TokenRow[] } | Failure | null;
type Binding = { id: string; label: string | null };
type Bindings = { ok: true; bindings: Binding[] } | Failure | null;
type Sessions = { ok: true; sessions: SessionRow[] } | Failure;
type Apps = { ok: true; apps: ConnectedApp[] } | Failure;
type Identities = { ok: true; identities: IdentityRow[] } | Failure;
type Report = { ok: true; report: OffboardingReport | null } | Failure | null;

function reportList<TItem extends { id: string }>(
  member: string,
  read: (report: OffboardingReport) => TItem[] | null,
  write: (report: OffboardingReport, items: TItem[]) => OffboardingReport,
): ListShape<Report, TItem> {
  return {
    queryKey: [...keys.report(member), { owner: true }],
    items: (data) => (data?.ok === true && data.report !== null ? (read(data.report) ?? []) : []),
    withItems: (data, items) => (data?.ok === true && data.report !== null ? { ...data, report: write(data.report, items) } : data),
    id: byId,
  };
}

export const revokeCredential = (client: CoffreClient, member: string) => optimisticRemove({
  list: listOf<TokenRow, 'tokens', Credentials>([...keys.credentials(member), { allowed: true }], 'tokens', byId),
  label: (token) => `token ${token.hint}`,
  run: (token: TokenRow) => client.tokens.revoke(member, token.id),
  affects: affects.credentials(member),
  words: REVOKING,
});

export function removeBinding(client: CoffreClient, serviceId: string) {
  const member = memberRef('service', serviceId);
  return optimisticRemove({
    list: listOf<Binding, 'bindings', Bindings>([...keys.bindings(member), { allowed: true }], 'bindings', byId),
    label: (binding) => (binding.label === null ? 'the binding' : `binding ${binding.label}`),
    run: (binding: Binding) => client.bindings.remove(member, binding.id),
    affects: affects.bindings(member),
  });
}

export const endSession = (client: CoffreClient) => optimisticRemove({
  list: listOf<SessionRow, 'sessions', Sessions>(keys.sessions, 'sessions', byId),
  label: () => 'the session',
  run: (session: SessionRow) => client.sessions.revoke(session.id),
  affects: affects.sessions(),
  words: words('Ending…', 'ended', 'Not ended.'),
});

export const disconnectApp = (client: CoffreClient) => optimisticRemove({
  list: listOf<ConnectedApp, 'apps', Apps>(keys.apps, 'apps', byId),
  label: (app) => app.name,
  run: (app: ConnectedApp) => client.apps.disconnect(app.id),
  affects: affects.apps(),
  words: DISCONNECTING,
});

export const revokeMemberToken = (client: CoffreClient, member: string) => optimisticRemove({
  list: reportList(member, (report) => report.personalTokens, (report, personalTokens) => ({ ...report, personalTokens })),
  label: (token) => `token ${token.hint}`,
  run: (token: TokenRow) => client.tokens.revoke(member, token.id),
  affects: [keys.report(member), keys.credentials(member)],
  words: REVOKING,
});

export const disconnectMemberApp = (client: CoffreClient, member: string) => optimisticRemove({
  list: reportList(member, (report) => report.apps, (report, apps) => ({ ...report, apps })),
  label: (app) => app.name,
  run: (app: ConnectedApp) => client.apps.disconnect(app.id),
  affects: [keys.report(member), ...affects.apps()],
  words: DISCONNECTING,
});

export const unlinkIdentity = (client: CoffreClient) => optimisticRemove({
  list: listOf<IdentityRow, 'identities', Identities>(keys.identities, 'identities', byId),
  label: (identity) => `the ${identity.label} account`,
  run: (identity: IdentityRow & { label: string }) => client.identities.unlink(identity.id),
  affects: affects.identities(),
  words: words('Unlinking…', 'unlinked', 'Not unlinked.'),
});

type Projects = { ok: true; projects: ProjectSummary[] } | Failure;
type Environment = ProjectSummary['environments'][number];

export const projectsList = listOf<ProjectSummary, 'projects', Projects>(keys.projects, 'projects', (project) => project.slug);
export const environmentId = (project: string, environment: string) => `${project}/${environment}`;

export const createProject = (client: CoffreClient) => optimisticAdd({
  list: projectsList,
  id: (vars) => vars.slug,
  label: (vars) => `project ${vars.slug}`,
  create: (vars) => ({
    slug: vars.slug, name: vars.slug, archivedAt: null, folder: null, environments: [], secretCount: null,
    permissions: ['audit.read', 'environment.manage', 'grant.manage', 'project.manage'] as ProjectSummary['permissions'],
  }),
  affects: affects.places(),
  run: async (vars: { slug: string }) => {
    if (!(await client.projects.create(vars.slug)).created) throw new Refusal(`A project named "${vars.slug}" already exists.`);
  },
});

export const moveProject = (client: CoffreClient) => optimisticUpdate({
  list: projectsList,
  id: (vars) => vars.slug,
  label: (vars) => `project ${vars.slug}`,
  patch: (project, vars) => ({ ...project, folder: vars.folder }),
  affects: affects.places(),
  run: (vars: { slug: string; folder: string | null }) => client.projects.update(vars.slug, { folder: vars.folder }),
});

export function environmentsList(project: string): ListShape<Projects, Environment> {
  return {
    queryKey: keys.projects,
    items: (data) => (data.ok ? (data.projects.find((entry) => entry.slug === project)?.environments ?? []) : []),
    withItems: (data, environments) =>
      data.ok ? { ...data, projects: data.projects.map((entry) => (entry.slug === project ? { ...entry, environments } : entry)) } : data,
    id: (environment) => environmentId(project, environment.slug),
  };
}

export const createEnvironment = (client: CoffreClient, project: string) => optimisticAdd({
  list: environmentsList(project),
  id: (vars) => environmentId(project, vars.slug),
  label: (vars) => `environment ${vars.slug}`,
  create: (vars, _existing, environments) => ({
    slug: vars.slug,
    name: vars.slug,
    accessible: false,
    parent: vars.inherit === true ? (vars.from ?? null) : null,
    protected: vars.from !== undefined && environments.some((environment) => environment.slug === vars.from && environment.protected),
    unprotectable: environments.some((environment) => environment.unprotectable),
    personal: false,
    details: { archivedAt: null, secretCount: 0 },
  }),
  affects: affects.places(),
  run: async (vars: { slug: string; from?: string; references?: boolean; inherit?: boolean }) => {
    const { created } = await client.environments.create(environmentId(project, vars.slug), {
      ...(vars.from === undefined ? {} : { from: vars.from }),
      ...(vars.references === true ? { references: true } : {}),
      ...(vars.inherit === true ? { inherit: true } : {}),
    });
    if (!created) throw new Refusal(`An environment named "${vars.slug}" already exists.`);
  },
});

export type RenameVars = { from: string; slug: string };

export const renameEnvironment = (client: CoffreClient, project: string) => optimisticUpdate({
  list: environmentsList(project),
  id: (vars) => vars.slug === vars.from ? environmentId(project, vars.from) : [environmentId(project, vars.from), environmentId(project, vars.slug)],
  match: (environment, vars) => environment.slug === vars.from,
  label: (vars) => `environment ${vars.from}`,
  patch: (environment, vars) => ({ ...environment, slug: vars.slug }),
  affects: affects.places(),
  run: (vars: RenameVars) => client.environments.update(environmentId(project, vars.from), { slug: vars.slug }),
});

export const protectEnvironment = (client: CoffreClient, project: string) => optimisticUpdate({
  list: environmentsList(project),
  id: (vars) => environmentId(project, vars.slug),
  label: (vars) => `environment ${vars.slug}`,
  patch: (environment, vars) => ({ ...environment, protected: vars.protected }),
  affects: [...affects.places(), ...affects.roles()],
  run: (vars: { slug: string; protected: boolean }) => client.environments.protect(environmentId(project, vars.slug), vars.protected),
});

export function archiveEnvironment(client: CoffreClient, project: string): Change<Projects, Environment, { slug: string; archived: boolean }, unknown> {
  const withArchived = (environment: Environment, archived: boolean): Environment =>
    environment.details === null ? environment : { ...environment, details: { ...environment.details, archivedAt: archived ? new Date().toISOString() : null } };
  return {
    list: environmentsList(project),
    label: (vars) => `environment ${vars.slug}`,
    targets: (vars) => [(vars.archived ? removing : saving)(environmentId(project, vars.slug))],
    removing: ARCHIVING,
    apply: (environments, vars) =>
      vars.archived ? environments : environments.map((environment) => (environment.slug === vars.slug ? withArchived(environment, false) : environment)),
    confirmed: (environments, _vars, archived) =>
      environments.map((environment) => (archived.has(environmentId(project, environment.slug)) ? withArchived(environment, true) : environment)),
    affects: () => affects.places(),
    run: (vars) => client.environments.update(environmentId(project, vars.slug), { archived: vars.archived }),
  };
}

type Secrets = { ok: true; keys: SecretKey[] } | Failure;

export const secretsList = (place: Place) => listOf<SecretKey, 'keys', Secrets>(keys.secrets(place), 'keys', (entry) => entry.key);

export class UnsavedEdits extends Refusal {
  readonly outcome: SecretEditBatchResult;

  constructor(outcome: SecretEditBatchResult) {
    const message = outcome.error instanceof Error ? outcome.error.message : failureMessage(outcome.error);
    super(outcome.applied === 0 ? message : `${message} The renames before it were saved; nothing else was, and the rest is ready to retry.`);
    this.outcome = outcome;
  }
}

export type SaveSecretsVars = { active: SecretKey[]; drafts: SecretDraft[]; changes: Record<string, SecretChange> };

function bumpedSecret(
  entry: SecretKey | undefined,
  key: string,
  meta: { now: string; author: string | null; generated: Generation | null; value: string | null; sensitivity: Sensitivity; readable: boolean },
): SecretKey {
  const inherited = entry?.parent != null && entry.parent.state !== 'overridden' && entry.key === key;
  return {
    key,
    folder: entry?.folder ?? null,
    reference: null,
    archived: false,
    version: inherited ? null : (entry?.version ?? 0) + 1,
    versionId: null,
    secret: null,
    updatedAt: meta.now,
    updatedBy: meta.author,
    generated: meta.generated,
    value: meta.value,
    sensitivity: meta.sensitivity,
    readable: meta.readable,
    parent: entry?.parent == null || entry.key !== key ? null : { ...entry.parent, state: 'overridden', changed: false, reset: false },
  };
}

export function saveSecrets(client: CoffreClient, place: Place, author: string | null): Change<Secrets, SecretKey, SaveSecretsVars, number> {
  const path = environmentId(place.project, place.environment);
  const edits = (vars: SaveSecretsVars) =>
    vars.active.flatMap((entry) => {
      const change = secretChangeFor(vars.changes, entry.key);
      return change === undefined ? [] : [{ entry, change }];
    });
  const written = (vars: SaveSecretsVars) => [...vars.drafts, ...companionsOf(vars.active, vars.drafts, vars.changes)];
  return {
    list: secretsList(place),
    label: (vars) => {
      const named = [...vars.drafts.map((draft) => draft.key.trim()), ...edits(vars).map(({ entry }) => entry.key)];
      return named.length === 1 ? named[0]! : `${named.length} changes`;
    },
    targets: (vars) => [
      ...written(vars).map((draft) => saving(draft.key.trim())),
      ...edits(vars).flatMap(({ entry, change }) =>
        change.archived ? [removing(entry.key)] : change.key.trim() === entry.key ? [saving(entry.key)] : [saving(entry.key), saving(change.key.trim())],
      ),
    ],
    removing: ARCHIVING,
    apply: (entries, vars) => {
      const now = new Date().toISOString();
      const patch = patchOf(vars.active, vars.drafts, vars.changes);
      const bumped = (entry: SecretKey | undefined, key: string): SecretKey => {
        const inherited = entry?.parent != null && entry.parent.state !== 'overridden' && entry.key === key;
        const write = patch[key];
        const sensitivity = write?.sensitivity ?? 'secret';
        const value = write?.sensitivity === 'plain' && 'value' in write ? write.value : null;
        return bumpedSecret(entry, key, {
          now, author, value, sensitivity,
          generated: write && 'generated' in write ? write.generated : null,
          readable: value !== null || (sensitivity === 'secret' && !inherited && entry?.sensitivity === 'secret' && entry.readable),
        });
      };
      const renames = new Map<string, string>();
      for (const entry of entries) {
        const change = secretChangeFor(vars.changes, entry.key);
        if (change && !change.archived && change.key.trim() !== entry.key) renames.set(entry.key, change.key.trim());
      }
      const writes = new Set(written(vars).map((draft) => draft.key.trim()));
      const present = new Set<string>();
      const next = renamePairs(entries, renames).map((entry) => {
        const change = secretChangeFor(vars.changes, entry.key);
        const key = renames.get(entry.key) ?? entry.key;
        if (writes.has(key)) {
          present.add(key);
          return bumped(key === entry.key ? entry : { ...entry, key }, key);
        }
        if (change === undefined || change.archived) return entry;
        if (change.value !== null) return bumped(entry, key);
        return change.sensitivity === undefined
          ? { ...entry, key }
          : { ...entry, key, version: (entry.version ?? 0) + 1, versionId: null, updatedAt: now, updatedBy: author, value: null, sensitivity: change.sensitivity, readable: false };
      });
      return [...[...writes].filter((key) => !present.has(key)).reverse().map((key) => bumped(undefined, key)), ...next];
    },
    confirmed: (entries, _vars, archived) => entries.map((entry) => (archived.has(entry.key) ? { ...entry, archived: true } : entry)),
    affects: () => affects.secrets(place),
    run: async (vars) => {
      const outcome = await applySecretEditBatch({
        active: vars.active,
        drafts: vars.drafts,
        changes: vars.changes,
        operations: {
          rename: (key, nextKey) => client.secrets.rename(`${path}/${key}`, nextKey).then(() => undefined, (error: unknown) => { throw new Refusal(`${key}: ${failureMessage(error)}`); }),
          write: (patch) => client.secrets.set(path, patch).then(() => undefined, (error: unknown) => { throw new Refusal(failureMessage(error)); }),
        },
      });
      if (outcome.error !== null) throw new UnsavedEdits(outcome);
      return outcome.applied;
    },
  };
}

export const moveSecret = (client: CoffreClient, place: Place) => optimisticUpdate({
  list: secretsList(place),
  id: (vars) => vars.key,
  label: (vars) => vars.key,
  patch: (entry, vars) => ({ ...entry, folder: vars.folder }),
  affects: affects.secrets(place),
  words: MOVING,
  run: (vars: { key: string; folder: string | null }) => client.secrets.update(`${place.project}/${place.environment}/${vars.key}`, { folder: vars.folder }),
});

export type RegenerateVars = { key: string; generated: Generation; versions: Readonly<Record<string, string>> };

export function regenerateSecret(client: CoffreClient, place: Place, author: string | null) {
  const path = environmentId(place.project, place.environment);
  return optimisticUpdate({
    list: secretsList(place),
    id: (vars) => regeneratedKeys(vars.key, vars.generated),
    label: (vars) => regeneratedKeys(vars.key, vars.generated).join(' and '),
    patch: (entry, vars) => bumpedSecret(entry, entry.key, {
      now: new Date().toISOString(), author, generated: vars.generated, value: null,
      sensitivity: entry.sensitivity === 'sensitive' ? 'sensitive' : 'secret', readable: entry.readable,
    }),
    affects: affects.secrets(place),
    words: REGENERATING,
    run: async (vars: RegenerateVars) =>
      client.secrets.set(path, await regenerateWrite(vars.key, vars.generated, (key) => (Object.hasOwn(vars.versions, key) ? vars.versions[key]! : null))),
  });
}

export const restoreSecret = (client: CoffreClient, place: Place) => optimisticUpdate({
  list: secretsList(place),
  id: (vars) => vars.key,
  label: (vars) => vars.key,
  patch: (entry) => ({ ...entry, archived: false }),
  affects: affects.secrets(place),
  run: (vars: { key: string }) => client.secrets.update(`${place.project}/${place.environment}/${vars.key}`, { archived: false }),
});

export const archiveSecret = (client: CoffreClient, place: Place) => optimisticRemove({
  list: secretsList(place),
  id: (vars) => vars.key,
  label: (vars) => vars.key,
  confirmed: (entries, _vars, archived) => entries.map((entry) => (archived.has(entry.key) ? { ...entry, archived: true } : entry)),
  affects: affects.secrets(place),
  words: ARCHIVING,
  run: (vars: { key: string }) => client.secrets.update(`${place.project}/${place.environment}/${vars.key}`, { archived: true }),
});

export type ForkAction = 'remove' | 'restore' | 'reset' | 'override';

const FORK_WORDS: Record<ForkAction, Words> = {
  remove: words('Removing…', 'removed', 'Not removed.'),
  restore: words('Restoring…', 'restored', 'Not restored.'),
  reset: words('Resetting…', 'reset', 'Not reset.'),
  override: words('Overriding…', 'overridden', 'Not overridden.'),
};

export function forkKey(client: CoffreClient, place: Place, action: ForkAction) {
  const path = environmentId(place.project, place.environment);
  return optimisticUpdate({
    list: secretsList(place),
    id: (vars) => vars.key,
    label: (vars) => vars.key,
    words: FORK_WORDS[action],
    patch: (entry): SecretKey | null => {
      if (action === 'restore' && entry.parent?.held === false) return null;
      if (entry.parent === null) return entry;
      switch (action) {
        case 'remove':
          return { ...entry, reference: null, version: null, updatedAt: null, updatedBy: null, parent: { ...entry.parent, state: 'removed' } };
        case 'restore':
        case 'reset':
          return { ...entry, parent: { ...entry.parent, state: 'inherited', changed: false, reset: action === 'reset' || entry.parent.reset } };
        case 'override':
          return { ...entry, parent: { ...entry.parent, state: 'overridden', changed: false, reset: false } };
      }
    },
    affects: affects.secrets(place),
    run: async (vars: { key: string }): Promise<void> => {
      if (action === 'remove' || action === 'restore') await client.environments.dismiss(path, { [vars.key]: action === 'remove' ? true : null });
      else await client.secrets.inherit(`${path}/${vars.key}`, action === 'reset');
    },
  });
}

type Missing = { ok: true; missing: MissingKey[] } | Failure;
export const missingList = (place: Place) => listOf<MissingKey, 'missing', Missing>(keys.missing(place), 'missing', (entry) => entry.key);
export const dismissMissing = (client: CoffreClient, place: Place) => missingChange(client, place, true);
export const restoreMissing = (client: CoffreClient, place: Place) => missingChange(client, place, false);

function missingChange(client: CoffreClient, place: Place, dismissed: boolean): Change<Missing, MissingKey, MissingKey[], unknown> {
  return {
    list: missingList(place),
    saving: dismissed ? words('Dismissing…', 'dismissed', 'Not dismissed.') : words('Restoring…', 'restored', 'Not restored.'),
    label: (entries) => (entries.length === 1 ? entries[0]!.key : `${entries.length} missing keys`),
    targets: (entries) => entries.map((entry) => saving(entry.key)),
    apply: (entries, named) => {
      const names = new Set(named.map((entry) => entry.key));
      const others = entries.filter((entry) => !names.has(entry.key));
      return dismissed ? others : [...others, ...named].sort((a, b) => (a.key < b.key ? -1 : 1));
    },
    affects: () => [],
    run: (entries) =>
      client.environments.dismiss(environmentId(place.project, place.environment), Object.fromEntries(entries.map((entry) => [entry.key, dismissed ? true : null]))),
  };
}
