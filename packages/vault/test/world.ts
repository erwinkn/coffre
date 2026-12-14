import { createHash, randomUUID } from 'node:crypto';

import type { Permission } from '@coffre/core/access';
import {
  asBindingId,
  asCredentialId,
  asEnrollmentId,
  asEnvironmentId,
  asIdentityId,
  asPrincipalId,
  asProjectId,
  asSecretId,
  asServicePrincipalId,
  asUserPrincipalId,
  newBindingId,
  newCredentialId,
  newEnvironmentId,
  newGrantId,
  newIdentityId,
  newOAuthClientId,
  newProjectId,
  newSecretId,
  newSecretVersionId,
} from '@coffre/core/brands';
import { bindings, credentials, enrollmentCodes, deviceLogins, dismissedKeys, environments, grants, identities, oauthClients, policy, principals, projects, proxyRoutes, roles, secrets } from '@coffre/db/schema';
import { eq, sql, type SQL } from 'drizzle-orm';

import { change, put, part, type Value, type Write } from '../src/change.ts';
import type { Fresh } from '../src/rows.ts';
import type { Ask } from '../src/use.ts';
import type { TestVault } from './database.ts';

const at = new Date(Date.UTC(2026, 10, 13, 9));
const root = asUserPrincipalId('user:root@acme.example');

export const user = (name: string): string => `user:${name}@acme.example`;
export const tokenOf = (label: string) => createHash('sha256').update(label).digest();

export function project(slug: string, more: Omit<Partial<Fresh<typeof projects>>, 'id'> & { id?: string } = {}): Fresh<typeof projects> {
  const { id, ...rest } = more;
  return { id: id === undefined ? newProjectId() : asProjectId(id), slug, name: slug, createdAt: at, archivedAt: null, folder: null, ...rest };
}

export function environment(
  of: { id: string },
  slug: string,
  more: Omit<Partial<Fresh<typeof environments>>, 'id' | 'projectId' | 'parentId' | 'owner'> & { id?: string; projectId?: string; parentId?: string | null; owner?: string | null } = {},
): Fresh<typeof environments> {
  const { id, projectId, parentId, owner, ...rest } = more;
  return {
    id: id === undefined ? newEnvironmentId() : asEnvironmentId(id),
    projectId: projectId === undefined ? asProjectId(of.id) : asProjectId(projectId),
    slug,
    name: slug,
    createdAt: at,
    archivedAt: null,
    parentId: parentId == null ? null : asEnvironmentId(parentId),
    owner: owner == null ? null : asUserPrincipalId(owner),
    protected: false,
    frozenCredentials: [],
    ...rest,
  };
}

export function secret(
  of: { id: string; projectId: string },
  key: string,
  more: Omit<Partial<Fresh<typeof secrets>>, 'id' | 'projectId' | 'environmentId' | 'sourceId'> & { id?: string; projectId?: string; environmentId?: string; sourceId?: string | null } = {},
): Fresh<typeof secrets> {
  const { id, projectId, environmentId, sourceId, ...rest } = more;
  const pointed = sourceId == null ? { sourceSetAt: null, sourceSetBy: null } : { sourceSetAt: at, sourceSetBy: root };
  return {
    id: id === undefined ? newSecretId() : asSecretId(id),
    projectId: projectId === undefined ? asProjectId(of.projectId) : asProjectId(projectId),
    environmentId: environmentId === undefined ? asEnvironmentId(of.id) : asEnvironmentId(environmentId),
    key,
    createdAt: at,
    updatedAt: at,
    versions: 0,
    currentVersion: null,
    minVersion: null,
    archivedAt: null,
    folder: null,
    sourceId: sourceId == null ? null : asSecretId(sourceId),
    ...pointed,
    nature: null,
    recipe: null,
    pairId: null,
    pairHalf: null,
    ...rest,
  };
}

export function principal(id: string, more: Omit<Partial<Fresh<typeof principals>>, 'id'> & { id?: string } = {}): Fresh<typeof principals> {
  const { id: overrideId, ...rest } = more;
  return { id: asPrincipalId(overrideId ?? id), passkeys: null, passkeysResetAt: null, status: 'active', role: 'member', scope: null, generation: 0, createdAt: at, createdBy: root, statusChangedAt: at, statusChangedBy: root, frozenAt: null, ...rest };
}

export function grant(to: string, role: string, on: { project?: { id: string }; environment?: { id: string } }, more: Partial<Fresh<typeof grants>> = {}): Fresh<typeof grants> {
  return { id: newGrantId(), principal: asPrincipalId(to), generation: 0, projectId: on.project ? asProjectId(on.project.id) : null, environmentId: on.environment ? asEnvironmentId(on.environment.id) : null, role, expiresAt: null, grantedAt: at, grantedBy: root, ...more };
}

export function role(instance: boolean, id: string, permissions: readonly string[], guarded: readonly string[] = permissions): Fresh<typeof roles> {
  return { instance, id, name: id, description: '', permissions: [...permissions] as Permission[], protected: [...guarded] as Permission[] };
}

export function credential(
  label: string,
  of: string,
  more: Omit<Partial<Fresh<typeof credentials>>, 'id' | 'principal' | 'identityId' | 'enrollmentId'> & { id?: string; principal?: string; identityId?: string | null; enrollmentId?: string | null } = {},
): Fresh<typeof credentials> {
  const { id, principal: overridePrincipal, identityId, enrollmentId, ...rest } = more;
  return {
    id: id === undefined ? newCredentialId() : asCredentialId(id),
    kind: of.startsWith('token:') ? 'service' : 'cli',
    tokenHash: tokenOf(label),
    tokenHint: null,
    confirmedAt: null,
    previousTokenHash: null,
    codeHash: null,
    generation: 0,
    principal: asPrincipalId(overridePrincipal ?? of),
    identityId: identityId == null ? null : asIdentityId(identityId),
    scope: null,
    places: null,
    label,
    createdAt: at,
    createdBy: of,
    expiresAt: new Date(Date.UTC(2027, 0, 1)),
    lastUsedAt: null,
    lastUsedIp: null,
    frozenAt: null,
    revokedAt: null,
    revokedBy: null,
    jkt: null,
    notAfter: null,
    ancestors: null,
    constraints: null,
    enrollmentId: enrollmentId == null ? null : asEnrollmentId(enrollmentId),
    approvedAt: null,
    approvedBy: null,
    run: null,
    client: null,
    challenge: null,
    ...rest,
  };
}

export function binding(of: string, more: Omit<Partial<Fresh<typeof bindings>>, 'id' | 'principal'> & { id?: string; principal?: string } = {}): Fresh<typeof bindings> {
  const { id, principal: overridePrincipal, ...rest } = more;
  return {
    id: id === undefined ? newBindingId() : asBindingId(id),
    principal: asServicePrincipalId(overridePrincipal ?? of),
    generation: 0,
    profile: 'github',
    issuer: 'https://token.actions.githubusercontent.com',
    jwksUri: 'https://token.actions.githubusercontent.com/.well-known/jwks',
    jwks: null,
    claims: '{}',
    scope: null,
    policy: null,
    label: null,
    createdAt: at,
    createdBy: root,
    lastUsedAt: null,
    frozenAt: null,
    revokedAt: null,
    revokedBy: null,
    ...rest,
  };
}

export function session(label: string, by: Fresh<typeof bindings>, more: Parameters<typeof credential>[2] = {}): Fresh<typeof credentials> {
  return credential(label, by.principal, { kind: 'workload', createdBy: `binding:${by.id}`, jkt: label, notAfter: new Date(Date.UTC(2027, 0, 1)), ...more });
}

export function instance(more: Partial<Fresh<typeof policy>> = {}): Fresh<typeof policy> {
  return { onlyRow: true, serviceAccounts: '{"projects":"all","environments":"all"}', workloadsFrozenAt: null, changedAt: at, changedBy: root, ...more };
}

export function identity(of: string, more: Partial<Fresh<typeof identities>> = {}): Fresh<typeof identities> {
  return { id: newIdentityId(), provider: 'github', subject: randomUUID(), issuerHash: 'x', generation: 0, principal: asUserPrincipalId(of), email: null, createdAt: at, createdBy: of, lastSignInAt: null, revokedAt: null, revokedBy: null, ...more };
}

export function dismissed(of: { id: string }, key: string): Fresh<typeof dismissedKeys> {
  return { environmentId: asEnvironmentId(of.id), key, dismissedAt: at, dismissedBy: root, restoredAt: null, restoredBy: null };
}

export function oauthClient(name: string, more: Partial<Fresh<typeof oauthClients>> = {}): Fresh<typeof oauthClients> {
  return { id: newOAuthClientId(), name, redirectUris: '["http://127.0.0.1/callback"]', createdAt: at, createdIp: null, revokedAt: null, ...more };
}

export const TABLES = { proxyRoutes, projects, environments, secrets, principals, grants, roles, credentials, identities, dismissedKeys, bindings, policy, deviceLogins, enrollmentCodes, oauthClients };

export const rows = <K extends keyof typeof TABLES>(table: K, ...of: Fresh<(typeof TABLES)[K]>[]): Write[] => of.map((row) => put(TABLES[table], row as never));

const values: { value: Value; environment: string }[] = [];

export async function write(vault: TestVault, ...writes: Write[]): Promise<void> {
  const queued = values.splice(0);
  const result = await change(vault, {
    read: { places: part(environments, sql`${environments.id} = ANY(${sql.param(queued.map((item) => item.environment))}::uuid[])`) },
    decide: () => ({ writes, values: queued.map((item) => item.value), entry: { kept: true, action: 'test.write', actor: null, credential: null, request: null, ip: null, objects: [], detail: {} }, answer: null }),
  });
  if ('refused' in result) throw new Error(result.refused);
}

export async function amend<K extends keyof typeof TABLES>(vault: TestVault, table: K, where: SQL, more: Partial<Fresh<(typeof TABLES)[K]>>): Promise<void> {
  const result = await change(vault, {
    read: { found: part(TABLES[table], where) },
    decide: ({ found }) => ({ writes: found.map((row) => put(TABLES[table], { ...row, ...more } as never, row as never)), entry: { kept: true, action: 'test.write', actor: null, credential: null, request: null, ip: null, objects: [], detail: {} }, answer: null }),
  });
  if ('refused' in result) throw new Error(result.refused);
}

export function value(_vault: TestVault, of: Fresh<typeof secrets>, text: string, more: { sensitive?: boolean; plain?: boolean } = {}): Fresh<typeof secrets> {
  const version = of.versions + 1;
  values.push({
    value: { version: { id: newSecretVersionId(), secretId: of.id, version, createdAt: at, firstWrittenAt: at, createdBy: root, plaintext: more.plain === true ? text : null, sensitive: more.sensitive === true }, text: Buffer.from(text) },
    environment: of.environmentId,
  });
  return { ...of, versions: version, currentVersion: version, nature: more.sensitive === true ? 'sensitive' : more.plain === true ? 'plain' : 'secret', recipe: null, pairId: null, pairHalf: null };
}

export async function rewrite(vault: TestVault, of: { id: string }, text: string): Promise<Fresh<typeof secrets>> {
  let written!: Fresh<typeof secrets>;
  const result = await change(vault, {
    read: { found: part(secrets, eq(secrets.id, asSecretId(of.id))), place: part(environments, sql`${environments.id} = (SELECT s.environment_id FROM secrets s WHERE s.id = ${of.id})`) },
    decide: ({ found: [was] }) => {
      const { mac: _, ...kept } = was!;
      const version = kept.versions + 1;
      written = { ...kept, versions: version, currentVersion: version, nature: 'secret', recipe: null, pairId: null, pairHalf: null };
      const row = { id: newSecretVersionId(), secretId: kept.id, version, createdAt: at, firstWrittenAt: at, createdBy: root, plaintext: null, sensitive: false };
      return { writes: [put(secrets, written, was!)], values: [{ version: row, text: Buffer.from(text) }], entry: { kept: true, action: 'test.write', actor: null, credential: null, request: null, ip: null, objects: [], detail: {} }, answer: null };
    },
  });
  if ('refused' in result) throw new Error(result.refused);
  return written;
}

export const ask = (label: string, place: string, keys: readonly string[] | null, more: Partial<Ask> = {}): Ask => {
  const [projectSlug, environmentSlug] = place.split('/') as [string, string];
  return { token: tokenOf(label), bound: null, project: projectSlug, environment: environmentSlug, mine: false, keys, purpose: 'reveal', upstream: null, proof: null, request: 'req-1', ip: '192.0.2.7', ...more };
};
