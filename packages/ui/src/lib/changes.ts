import type { CoffreClient, ConnectedApp, IdentityRow, JsonObject, MissingKey, OffboardingReport, SecretKey, SessionRow, TokenRow } from '@coffre/client';
import { EVERYWHERE, unscoped, type InstanceRole, type Scope } from '@coffre/core/access';
import { regenerateWrite, type Generation } from '@coffre/core/recipe';
import type { QueryKey } from '@tanstack/react-query';

import { failureMessage, memberRef, Refusal } from './coffre.ts';
import { collection, fieldCollection, removing, saving, verb, type Change, type Failure, type ListShape, type Words } from './optimistic.ts';
import { projectAccessLabel } from './project-access.ts';
import { affects, keys } from './queries.ts';
import { regeneratedKeys, renamePairs } from './recipes.ts';
import { applySecretEditBatch, companionsOf, patchOf, secretChangeFor, type SecretChange, type SecretDraft, type SecretEditBatchResult } from './secret-edit-batch.ts';
import type { DirectoryPrincipal, GrantRow, ProjectSummary, Sensitivity } from '../shared/models.ts';

type Place = { project: string; environment: string };
const byId = <T extends { id: string }>(item: T) => item.id;
const byKey = (vars: { key: string }) => vars.key;
const ARCHIVING = verb('Archiving', 'archived');
const REVOKING = verb('Revoking', 'revoked');
const DISCONNECTING = verb('Disconnecting', 'disconnected');

const isObj = (v: unknown): v is JsonObject => typeof v === 'object' && v !== null;
export const isSlugVars = (v: unknown): v is { slug: string } => isObj(v) && typeof v.slug === 'string';
export const isInviteVars = (v: unknown): v is InviteVars =>
  isObj(v) && (v.principalType === 'user' || v.principalType === 'service') && typeof v.principalId === 'string';
export const isGrantVars = (v: unknown): v is GrantVars =>
  isObj(v) && (v.principalType === 'user' || v.principalType === 'service') && typeof v.principalId === 'string'
  && typeof v.role === 'string' && typeof v.roleName === 'string' && 'environmentSlug' in v;

type Grants = { ok: true; grants: GrantRow[] } | Failure;
export const grantId = (grant: Pick<GrantRow, 'principalType' | 'principalId' | 'environmentSlug'> & { scope?: GrantRow['scope'] }): string =>
  `${memberRef(grant.principalType, grant.principalId)}${grant.scope === 'instance-role' ? '#role' : `@${grant.environmentSlug ?? ''}`}`;

const grantsCollection = (project: string) => fieldCollection<GrantRow, 'grants', Grants>(keys.grants(project), 'grants', grantId);
export const grantsList = (project: string) => grantsCollection(project).list;
export const grantPlace = (project: string, environmentSlug: string | null) => (environmentSlug === null ? project : `${project}/${environmentSlug}`);

export type GrantVars = {
  principalType: GrantRow['principalType']; principalId: string; role: string; roleName: string;
  environmentSlug: string | null; expiresAt: string | null; admit?: boolean;
};

export const grantAccess = (client: CoffreClient, project: string): Change<Grants, GrantRow, GrantVars, { existed: boolean }> =>
  grantsCollection(project).add({
    id: grantId,
    label: (vars) => `${projectAccessLabel(vars)} for ${vars.principalId}`,
    create: (vars, existing) => ({
      id: existing?.id ?? `pending:${grantId(vars)}`, principalType: vars.principalType, principalId: vars.principalId,
      role: vars.role, roleName: vars.roleName, permissions: [], scope: vars.environmentSlug === null ? 'project' : 'environment',
      environmentSlug: vars.environmentSlug, expiresAt: vars.expiresAt,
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

export const revokeGrant = (client: CoffreClient, project: string) =>
  grantsCollection(project).remove({
    label: (grant) => `${projectAccessLabel(grant)} for ${grant.principalId}`,
    run: (grant) => client.access.set(memberRef(grant.principalType, grant.principalId), { [grantPlace(project, grant.environmentSlug)]: null }),
    affects: (grant) => affects.access(project, memberRef(grant.principalType, grant.principalId)),
    words: REVOKING,
  });

type Directory = { ok: true; principals: DirectoryPrincipal[] } | Failure;
const principalId = (p: Pick<DirectoryPrincipal, 'principalType' | 'principalId'>) => memberRef(p.principalType, p.principalId);
const directoryCollection = fieldCollection<DirectoryPrincipal, 'principals', Directory>([...keys.directory, { owner: true }], 'principals', principalId);
export const directoryList = directoryCollection.list;

export type RoleVars = { role: InstanceRole; scope: Scope };
export type InviteVars = { principalType: DirectoryPrincipal['principalType']; principalId: string } & RoleVars;
const roleInput = ({ role, scope }: RoleVars): RoleVars | { role: InstanceRole } => (role === 'member' || unscoped(scope) ? { role } : { role, scope });

export const invite = (client: CoffreClient): Change<Directory, DirectoryPrincipal, InviteVars, void> =>
  directoryCollection.add({
    id: principalId,
    label: (vars) => vars.principalId,
    create: (vars, existing) => existing ? null : {
      principalType: vars.principalType, principalId: vars.principalId,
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

export const changeRole = (client: CoffreClient) => {
  const id = (vars: { principalId: string }) => memberRef('user', vars.principalId);
  return directoryCollection.update({
    id, label: (vars) => `the role of ${vars.principalId}`,
    patch: (principal, vars) => ({ ...principal, instanceRole: vars.role, scope: vars.scope }),
    affects: (vars) => affects.role(id(vars)),
    run: (vars: { principalId: string } & RoleVars) => client.members.add(id(vars), roleInput(vars)),
  });
};

export const removeMember = (client: CoffreClient) =>
  directoryCollection.remove({
    label: (p) => p.principalId,
    run: (p) => client.members.remove(principalId(p)),
    affects: (p) => affects.removal(principalId(p)),
  });

type Credentials = { ok: true; tokens: TokenRow[] } | Failure | null;
type Binding = { id: string; label: string | null };
type Bindings = { ok: true; bindings: Binding[] } | Failure | null;
type Sessions = { ok: true; sessions: SessionRow[] } | Failure;
type Apps = { ok: true; apps: ConnectedApp[] } | Failure;
type Identities = { ok: true; identities: IdentityRow[] } | Failure;
type Report = { ok: true; report: OffboardingReport | null } | Failure | null;

function reportCollection<K extends 'personalTokens' | 'apps'>(member: string, field: K, defaultAffects: QueryKey[]) {
  type TItem = NonNullable<OffboardingReport[K]>[number];
  return collection<Report, TItem>({
    queryKey: [...keys.report(member), { owner: true }],
    items: (data) => (data?.ok === true && data.report !== null ? (data.report[field] ?? []) : []),
    withItems: (data, items) => (data?.ok === true && data.report !== null ? { ...data, report: { ...data.report, [field]: items } } : data),
    id: byId,
  }, defaultAffects);
}

export const revokeCredential = (client: CoffreClient, member: string) =>
  fieldCollection<TokenRow, 'tokens', Credentials>([...keys.credentials(member), { allowed: true }], 'tokens', byId, affects.credentials(member)).remove({
    label: (t) => `token ${t.hint}`, run: (t) => client.tokens.revoke(member, t.id), words: REVOKING,
  });

export const removeBinding = (client: CoffreClient, serviceId: string) => {
  const member = memberRef('service', serviceId);
  return fieldCollection<Binding, 'bindings', Bindings>([...keys.bindings(member), { allowed: true }], 'bindings', byId, affects.bindings(member)).remove({
    label: (b) => (b.label === null ? 'the binding' : `binding ${b.label}`), run: (b) => client.bindings.remove(member, b.id),
  });
};

export const endSession = (client: CoffreClient) =>
  fieldCollection<SessionRow, 'sessions', Sessions>(keys.sessions, 'sessions', byId, affects.sessions()).remove({
    label: () => 'the session', run: (s) => client.sessions.revoke(s.id), words: verb('Ending', 'ended'),
  });

export const disconnectApp = (client: CoffreClient) =>
  fieldCollection<ConnectedApp, 'apps', Apps>(keys.apps, 'apps', byId, affects.apps()).remove({
    label: (a) => a.name, run: (a) => client.apps.disconnect(a.id), words: DISCONNECTING,
  });

export const revokeMemberToken = (client: CoffreClient, member: string) =>
  reportCollection(member, 'personalTokens', [keys.report(member), keys.credentials(member)]).remove({
    label: (t) => `token ${t.hint}`, run: (t) => client.tokens.revoke(member, t.id), words: REVOKING,
  });

export const disconnectMemberApp = (client: CoffreClient, member: string) =>
  reportCollection(member, 'apps', [keys.report(member), ...affects.apps()]).remove({
    label: (a) => a.name, run: (a) => client.apps.disconnect(a.id), words: DISCONNECTING,
  });

export const unlinkIdentity = (client: CoffreClient) =>
  fieldCollection<IdentityRow, 'identities', Identities>(keys.identities, 'identities', byId, affects.identities()).remove({
    label: (i: IdentityRow & { label: string }) => `the ${i.label} account`,
    run: (i: IdentityRow & { label: string }) => client.identities.unlink(i.id),
    words: verb('Unlinking', 'unlinked'),
  });

type Projects = { ok: true; projects: ProjectSummary[] } | Failure;
type Environment = ProjectSummary['environments'][number];

const projectsCollection = fieldCollection<ProjectSummary, 'projects', Projects>(keys.projects, 'projects', (p) => p.slug, affects.places());
export const projectsList = projectsCollection.list;
export const environmentId = (project: string, environment: string) => `${project}/${environment}`;

const OWNER_PERMISSIONS: ProjectSummary['permissions'] = ['audit.read', 'environment.manage', 'grant.manage', 'project.manage'];

export const createProject = (client: CoffreClient) =>
  projectsCollection.add({
    id: (v) => v.slug, label: (v) => `project ${v.slug}`,
    create: (v) => ({ slug: v.slug, name: v.slug, archivedAt: null, folder: null, environments: [], secretCount: null, permissions: OWNER_PERMISSIONS }),
    run: async (v: { slug: string }) => { if (!(await client.projects.create(v.slug)).created) throw new Refusal(`A project named "${v.slug}" already exists.`); },
  });

export const moveProject = (client: CoffreClient) =>
  projectsCollection.update({
    id: (v) => v.slug, label: (v) => `project ${v.slug}`,
    patch: (project, v) => ({ ...project, folder: v.folder }),
    run: (v: { slug: string; folder: string | null }) => client.projects.update(v.slug, { folder: v.folder }),
  });

export const environmentsList = (project: string): ListShape<Projects, Environment> => ({
  queryKey: keys.projects,
  items: (data) => (data.ok ? (data.projects.find((e) => e.slug === project)?.environments ?? []) : []),
  withItems: (data, environments) => data.ok ? { ...data, projects: data.projects.map((e) => (e.slug === project ? { ...e, environments } : e)) } : data,
  id: (environment) => environmentId(project, environment.slug),
});

const environmentsCollection = (project: string) => collection(environmentsList(project), affects.places());

export const createEnvironment = (client: CoffreClient, project: string) =>
  environmentsCollection(project).add({
    id: (v) => environmentId(project, v.slug),
    label: (v) => `environment ${v.slug}`,
    create: (v, _existing, environments) => ({
      slug: v.slug, name: v.slug, accessible: false, parent: v.inherit === true ? (v.from ?? null) : null,
      protected: v.from !== undefined && environments.some((e) => e.slug === v.from && e.protected),
      unprotectable: environments.some((e) => e.unprotectable), personal: false, details: { archivedAt: null, secretCount: 0 },
    }),
    run: async (v: { slug: string; from?: string; references?: boolean; inherit?: boolean }) => {
      const { created } = await client.environments.create(environmentId(project, v.slug), {
        ...(v.from === undefined ? {} : { from: v.from }), ...(v.references === true ? { references: true } : {}), ...(v.inherit === true ? { inherit: true } : {}),
      });
      if (!created) throw new Refusal(`An environment named "${v.slug}" already exists.`);
    },
  });

export type RenameVars = { from: string; slug: string };

export const renameEnvironment = (client: CoffreClient, project: string) =>
  environmentsCollection(project).update({
    id: (v) => v.slug === v.from ? environmentId(project, v.from) : [environmentId(project, v.from), environmentId(project, v.slug)],
    match: (e, v) => e.slug === v.from, label: (v) => `environment ${v.from}`,
    patch: (e, v) => ({ ...e, slug: v.slug }),
    run: (v: RenameVars) => client.environments.update(environmentId(project, v.from), { slug: v.slug }),
  });

export const protectEnvironment = (client: CoffreClient, project: string) =>
  environmentsCollection(project).update({
    id: (v) => environmentId(project, v.slug), label: (v) => `environment ${v.slug}`,
    patch: (e, v) => ({ ...e, protected: v.protected }),
    affects: [...affects.places(), ...affects.roles()],
    run: (v: { slug: string; protected: boolean }) => client.environments.protect(environmentId(project, v.slug), v.protected),
  });

export function archiveEnvironment(client: CoffreClient, project: string): Change<Projects, Environment, { slug: string; archived: boolean }, unknown> {
  const withArchived = (e: Environment, archived: boolean): Environment =>
    e.details === null ? e : { ...e, details: { ...e.details, archivedAt: archived ? new Date().toISOString() : null } };
  return environmentsCollection(project).change({
    label: (v) => `environment ${v.slug}`,
    targets: (v) => [(v.archived ? removing : saving)(environmentId(project, v.slug))],
    removing: ARCHIVING,
    apply: (envs, v) => v.archived ? envs : envs.map((e) => (e.slug === v.slug ? withArchived(e, false) : e)),
    confirmed: (envs, _v, archived) => envs.map((e) => (archived.has(environmentId(project, e.slug)) ? withArchived(e, true) : e)),
    run: (v) => client.environments.update(environmentId(project, v.slug), { archived: v.archived }),
  });
}

type Secrets = { ok: true; keys: SecretKey[] } | Failure;
const secretsCollection = (place: Place) => fieldCollection<SecretKey, 'keys', Secrets>(keys.secrets(place), 'keys', byKey, affects.secrets(place));
export const secretsList = (place: Place) => secretsCollection(place).list;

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
  entry: SecretKey | undefined, key: string,
  meta: { now: string; author: string | null; generated: Generation | null; value: string | null; sensitivity: Sensitivity; readable: boolean },
): SecretKey {
  const inherited = entry?.parent != null && entry.parent.state !== 'overridden' && entry.key === key;
  return {
    key, folder: entry?.folder ?? null, reference: null, archived: false, version: inherited ? null : (entry?.version ?? 0) + 1,
    versionId: null, secret: null, updatedAt: meta.now, updatedBy: meta.author, generated: meta.generated, value: meta.value,
    sensitivity: meta.sensitivity, readable: meta.readable,
    parent: entry?.parent == null || entry.key !== key ? null : { ...entry.parent, state: 'overridden', changed: false, reset: false },
  };
}

export function saveSecrets(client: CoffreClient, place: Place, author: string | null): Change<Secrets, SecretKey, SaveSecretsVars, number> {
  const path = environmentId(place.project, place.environment);
  const edits = (vars: SaveSecretsVars) =>
    vars.active.flatMap((entry) => { const change = secretChangeFor(vars.changes, entry.key); return change === undefined ? [] : [{ entry, change }]; });
  const written = (vars: SaveSecretsVars) => [...vars.drafts, ...companionsOf(vars.active, vars.drafts, vars.changes)];
  return secretsCollection(place).change({
    label: (vars) => {
      const named = [...vars.drafts.map((d) => d.key.trim()), ...edits(vars).map(({ entry }) => entry.key)];
      const [only] = named;
      return named.length === 1 && only !== undefined ? only : `${named.length} changes`;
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
          now, author, value, sensitivity, generated: write && 'generated' in write ? write.generated : null,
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
        if (writes.has(key)) { present.add(key); return bumped(key === entry.key ? entry : { ...entry, key }, key); }
        if (change === undefined || change.archived) return entry;
        if (change.value !== null) return bumped(entry, key);
        return change.sensitivity === undefined
          ? { ...entry, key }
          : { ...entry, key, version: (entry.version ?? 0) + 1, versionId: null, updatedAt: now, updatedBy: author, value: null, sensitivity: change.sensitivity, readable: false };
      });
      return [...[...writes].filter((key) => !present.has(key)).reverse().map((key) => bumped(undefined, key)), ...next];
    },
    confirmed: (entries, _vars, archived) => entries.map((entry) => (archived.has(entry.key) ? { ...entry, archived: true } : entry)),
    run: async (vars) => {
      const outcome = await applySecretEditBatch({
        active: vars.active, drafts: vars.drafts, changes: vars.changes,
        operations: {
          rename: (key, nextKey) => client.secrets.rename(`${path}/${key}`, nextKey).then(() => undefined, (error: unknown) => { throw new Refusal(`${key}: ${failureMessage(error)}`); }),
          write: (patch) => client.secrets.set(path, patch).then(() => undefined, (error: unknown) => { throw new Refusal(failureMessage(error)); }),
        },
      });
      if (outcome.error !== null) throw new UnsavedEdits(outcome);
      return outcome.applied;
    },
  });
}

export const moveSecret = (client: CoffreClient, place: Place) =>
  secretsCollection(place).update({
    id: byKey, label: byKey, patch: (entry, vars) => ({ ...entry, folder: vars.folder }), words: verb('Moving', 'moved'),
    run: (vars: { key: string; folder: string | null }) => client.secrets.update(`${place.project}/${place.environment}/${vars.key}`, { folder: vars.folder }),
  });

export type RegenerateVars = { key: string; generated: Generation; versions: Readonly<Record<string, string>> };

export const regenerateSecret = (client: CoffreClient, place: Place, author: string | null) =>
  secretsCollection(place).update({
    id: (v) => regeneratedKeys(v.key, v.generated),
    label: (v) => regeneratedKeys(v.key, v.generated).join(' and '),
    patch: (entry, v) => bumpedSecret(entry, entry.key, {
      now: new Date().toISOString(), author, generated: v.generated, value: null,
      sensitivity: entry.sensitivity === 'sensitive' ? 'sensitive' : 'secret', readable: entry.readable,
    }),
    words: verb('Regenerating', 'regenerated'),
    run: async (v: RegenerateVars) =>
      client.secrets.set(environmentId(place.project, place.environment), await regenerateWrite(v.key, v.generated, (key) => (Object.hasOwn(v.versions, key) ? (v.versions[key] ?? null) : null))),
  });

export const restoreSecret = (client: CoffreClient, place: Place) =>
  secretsCollection(place).update({
    id: byKey, label: byKey, patch: (entry) => ({ ...entry, archived: false }),
    run: (vars: { key: string }) => client.secrets.update(`${place.project}/${place.environment}/${vars.key}`, { archived: false }),
  });

export const archiveSecret = (client: CoffreClient, place: Place) =>
  secretsCollection(place).remove({
    id: byKey, label: byKey, words: ARCHIVING,
    confirmed: (entries, _vars, archived) => entries.map((entry) => (archived.has(entry.key) ? { ...entry, archived: true } : entry)),
    run: (vars: { key: string }) => client.secrets.update(`${place.project}/${place.environment}/${vars.key}`, { archived: true }),
  });

export type ForkAction = 'remove' | 'restore' | 'reset' | 'override';

const FORK_WORDS: Record<ForkAction, Words> = {
  remove: verb('Removing', 'removed'), restore: verb('Restoring', 'restored'),
  reset: verb('Resetting', 'reset'), override: verb('Overriding', 'overridden'),
};

export function forkKey(client: CoffreClient, place: Place, action: ForkAction) {
  const path = environmentId(place.project, place.environment);
  return secretsCollection(place).update({
    id: byKey, label: byKey, words: FORK_WORDS[action],
    patch: (entry): SecretKey | null => {
      if (action === 'restore' && entry.parent?.held === false) return null;
      if (entry.parent === null) return entry;
      switch (action) {
        case 'remove': return { ...entry, reference: null, version: null, updatedAt: null, updatedBy: null, parent: { ...entry.parent, state: 'removed' } };
        case 'restore':
        case 'reset': return { ...entry, parent: { ...entry.parent, state: 'inherited', changed: false, reset: action === 'reset' || entry.parent.reset } };
        case 'override': return { ...entry, parent: { ...entry.parent, state: 'overridden', changed: false, reset: false } };
      }
    },
    run: async (vars: { key: string }): Promise<void> => {
      if (action === 'remove' || action === 'restore') await client.environments.dismiss(path, { [vars.key]: action === 'remove' ? true : null });
      else await client.secrets.inherit(`${path}/${vars.key}`, action === 'reset');
    },
  });
}

type Missing = { ok: true; missing: MissingKey[] } | Failure;
const missingCollection = (place: Place) => fieldCollection<MissingKey, 'missing', Missing>(keys.missing(place), 'missing', byKey);
export const missingList = (place: Place) => missingCollection(place).list;
export const dismissMissing = (client: CoffreClient, place: Place) => missingChange(client, place, true);
export const restoreMissing = (client: CoffreClient, place: Place) => missingChange(client, place, false);

const missingChange = (client: CoffreClient, place: Place, dismissed: boolean): Change<Missing, MissingKey, MissingKey[], unknown> =>
  missingCollection(place).change({
    saving: dismissed ? verb('Dismissing', 'dismissed') : verb('Restoring', 'restored'),
    label: (entries) => { const [only] = entries; return entries.length === 1 && only !== undefined ? only.key : `${entries.length} missing keys`; },
    targets: (entries) => entries.map((entry) => saving(entry.key)),
    apply: (entries, named) => {
      const names = new Set(named.map(byKey));
      const others = entries.filter((entry) => !names.has(entry.key));
      return dismissed ? others : [...others, ...named].sort((a, b) => (a.key < b.key ? -1 : 1));
    },
    run: (entries) =>
      client.environments.dismiss(environmentId(place.project, place.environment), Object.fromEntries(entries.map((entry) => [entry.key, dismissed ? true : null]))),
  });
