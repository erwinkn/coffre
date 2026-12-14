import { randomUUID } from 'node:crypto';
import { z } from 'zod';

export type Brand<T, Name extends string> = T & { readonly __coffreBrand__: Name };

export type ProjectId = Brand<string, 'ProjectId'>;
export type EnvironmentId = Brand<string, 'EnvironmentId'>;
export type SecretId = Brand<string, 'SecretId'>;
export type SecretVersionId = Brand<string, 'SecretVersionId'>;
export type GrantId = Brand<string, 'GrantId'>;
export type IdentityId = Brand<string, 'IdentityId'>;
export type BindingId = Brand<string, 'BindingId'>;
export type CredentialId = Brand<string, 'CredentialId'>;
export type EnrollmentId = Brand<string, 'EnrollmentId'>;
export type DeviceLoginId = Brand<string, 'DeviceLoginId'>;
export type McpApprovalId = Brand<string, 'McpApprovalId'>;
export type OAuthClientId = Brand<string, 'OAuthClientId'>;
export type PasskeyId = Brand<string, 'PasskeyId'>;
export type PairId = Brand<string, 'PairId'>;
export type OperationId = Brand<string, 'OperationId'>;

export type UserPrincipalId = Brand<`user:${string}`, 'UserPrincipalId'>;
export type ServicePrincipalId = Brand<`token:${string}`, 'ServicePrincipalId'>;
export type PrincipalId = UserPrincipalId | ServicePrincipalId;

export type Slug = Brand<string, 'Slug'>;
export type EnvironmentSlug = Brand<string, 'EnvironmentSlug'>;
export type TombstoneSlug = Brand<string, 'TombstoneSlug'>;
export type SecretKey = Brand<string, 'SecretKey'>;
export type PlacePath = Brand<string, 'PlacePath'>;
export type RoleId = Brand<string, 'RoleId'>;
export type ProxyRouteName = Brand<string, 'ProxyRouteName'>;
export type ProviderSlug = Brand<string, 'ProviderSlug'>;
export type TokenHashHex = Brand<string, 'TokenHashHex'>;
export type Sha256Hex = Brand<string, 'Sha256Hex'>;
export type JwkThumbprint = Brand<string, 'JwkThumbprint'>;
export type IsoTimestamp = Brand<string, 'IsoTimestamp'>;

export type PrincipalStatus = 'active' | 'removed';
export type CredentialKind = 'browser' | 'cli' | 'service' | 'personal' | 'handle' | 'workload' | 'mcp';
export type DeviceDecision = 'approved' | 'denied';
export type PairHalf = 'private' | 'public';
export type McpApprovalStatus = 'pending' | 'approved' | 'denied' | 'cancelled' | 'failed';

export const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/;
export const USER_PRINCIPAL_PATTERN = /^user:[^\s:]\S*$/;
export const SERVICE_PRINCIPAL_PATTERN = /^token:[^\s:]\S*$/;
export const PRINCIPAL_PATTERN = /^(user|token):[^\s:]\S*$/;
export const PROXY_ROUTE_NAME_PATTERN = /^[a-z][a-z0-9-]{0,31}$/;
export const PROVIDER_SLUG_PATTERN = /^[a-z0-9][a-z0-9-]{0,31}$/;

export function asProjectId(value: string): ProjectId {
  return value as ProjectId;
}
export function asEnvironmentId(value: string): EnvironmentId {
  return value as EnvironmentId;
}
export function asSecretId(value: string): SecretId {
  return value as SecretId;
}
export function asSecretVersionId(value: string): SecretVersionId {
  return value as SecretVersionId;
}
export function asGrantId(value: string): GrantId {
  return value as GrantId;
}
export function asIdentityId(value: string): IdentityId {
  return value as IdentityId;
}
export function asBindingId(value: string): BindingId {
  return value as BindingId;
}
export function asCredentialId(value: string): CredentialId {
  return value as CredentialId;
}
export function asEnrollmentId(value: string): EnrollmentId {
  return value as EnrollmentId;
}
export function asDeviceLoginId(value: string): DeviceLoginId {
  return value as DeviceLoginId;
}
export function asMcpApprovalId(value: string): McpApprovalId {
  return value as McpApprovalId;
}
export function asOAuthClientId(value: string): OAuthClientId {
  return value as OAuthClientId;
}
export function asPasskeyId(value: string): PasskeyId {
  return value as PasskeyId;
}
export function asPairId(value: string): PairId {
  return value as PairId;
}
export function asOperationId(value: string): OperationId {
  return value as OperationId;
}

export function asUserPrincipalId(value: string): UserPrincipalId {
  return value as UserPrincipalId;
}
export function asServicePrincipalId(value: string): ServicePrincipalId {
  return value as ServicePrincipalId;
}
export function asPrincipalId(value: string): PrincipalId {
  return value as PrincipalId;
}

export function asSlug(value: string): Slug {
  return value as Slug;
}
export function asEnvironmentSlug(value: string): EnvironmentSlug {
  return value as EnvironmentSlug;
}
export function asTombstoneSlug(value: string): TombstoneSlug {
  return value as TombstoneSlug;
}
export function asSecretKey(value: string): SecretKey {
  return value as SecretKey;
}
export function asPlacePath(value: string): PlacePath {
  return value as PlacePath;
}
export function asRoleId(value: string): RoleId {
  return value as RoleId;
}
export function asProxyRouteName(value: string): ProxyRouteName {
  return value as ProxyRouteName;
}
export function asProviderSlug(value: string): ProviderSlug {
  return value as ProviderSlug;
}
export function asTokenHashHex(value: string): TokenHashHex {
  return value as TokenHashHex;
}
export function asSha256Hex(value: string): Sha256Hex {
  return value as Sha256Hex;
}
export function asJwkThumbprint(value: string): JwkThumbprint {
  return value as JwkThumbprint;
}
export function asIsoTimestamp(value: string): IsoTimestamp {
  return value as IsoTimestamp;
}

export function newProjectId(): ProjectId {
  return randomUUID() as ProjectId;
}
export function newEnvironmentId(): EnvironmentId {
  return randomUUID() as EnvironmentId;
}
export function newSecretId(): SecretId {
  return randomUUID() as SecretId;
}
export function newSecretVersionId(): SecretVersionId {
  return randomUUID() as SecretVersionId;
}
export function newGrantId(): GrantId {
  return randomUUID() as GrantId;
}
export function newIdentityId(): IdentityId {
  return randomUUID() as IdentityId;
}
export function newBindingId(): BindingId {
  return randomUUID() as BindingId;
}
export function newCredentialId(): CredentialId {
  return randomUUID() as CredentialId;
}
export function newEnrollmentId(): EnrollmentId {
  return randomUUID() as EnrollmentId;
}
export function newDeviceLoginId(): DeviceLoginId {
  return randomUUID() as DeviceLoginId;
}
export function newMcpApprovalId(): McpApprovalId {
  return randomUUID() as McpApprovalId;
}
export function newOAuthClientId(): OAuthClientId {
  return randomUUID() as OAuthClientId;
}
export function newPasskeyId(): PasskeyId {
  return randomUUID() as PasskeyId;
}
export function newPairId(): PairId {
  return randomUUID() as PairId;
}
export function newOperationId(): OperationId {
  return randomUUID() as OperationId;
}

export function isUserPrincipal(principal: string): principal is UserPrincipalId {
  return principal.startsWith('user:') && USER_PRINCIPAL_PATTERN.test(principal);
}

export function isServicePrincipal(principal: string): principal is ServicePrincipalId {
  return principal.startsWith('token:') && SERVICE_PRINCIPAL_PATTERN.test(principal);
}

export function isPrincipalId(principal: string): principal is PrincipalId {
  return PRINCIPAL_PATTERN.test(principal);
}

export function isUuid(value: string): boolean {
  return UUID_PATTERN.test(value);
}

export function parseProjectId(value: string): ProjectId | null {
  return UUID_PATTERN.test(value) ? (value as ProjectId) : null;
}

export function parseEnvironmentId(value: string): EnvironmentId | null {
  return UUID_PATTERN.test(value) ? (value as EnvironmentId) : null;
}

export function parseSecretId(value: string): SecretId | null {
  return UUID_PATTERN.test(value) ? (value as SecretId) : null;
}

export function parseBindingId(value: string): BindingId | null {
  return UUID_PATTERN.test(value) ? (value as BindingId) : null;
}

export function parseCredentialId(value: string): CredentialId | null {
  return UUID_PATTERN.test(value) ? (value as CredentialId) : null;
}

export function parseUserPrincipalId(value: string): UserPrincipalId | null {
  return isUserPrincipal(value) ? value : null;
}

export function parseServicePrincipalId(value: string): ServicePrincipalId | null {
  return isServicePrincipal(value) ? value : null;
}

export function parsePrincipalId(value: string): PrincipalId | null {
  return isPrincipalId(value) ? value : null;
}

function brandSchema<B extends string>(schema: z.ZodType<string>): z.ZodType<B> {
  return schema.transform((value) => value as B);
}

const loweredUuid = z.uuid().transform((value) => value.toLowerCase());

export const projectIdSchema = brandSchema<ProjectId>(loweredUuid);
export const environmentIdSchema = brandSchema<EnvironmentId>(loweredUuid);
export const secretIdSchema = brandSchema<SecretId>(loweredUuid);
export const secretVersionIdSchema = brandSchema<SecretVersionId>(loweredUuid);
export const grantIdSchema = brandSchema<GrantId>(loweredUuid);
export const identityIdSchema = brandSchema<IdentityId>(loweredUuid);
export const bindingIdSchema = brandSchema<BindingId>(loweredUuid);
export const credentialIdSchema = brandSchema<CredentialId>(loweredUuid);
export const enrollmentIdSchema = brandSchema<EnrollmentId>(loweredUuid);
export const deviceLoginIdSchema = brandSchema<DeviceLoginId>(loweredUuid);
export const mcpApprovalIdSchema = brandSchema<McpApprovalId>(loweredUuid);
export const oauthClientIdSchema = brandSchema<OAuthClientId>(loweredUuid);
export const passkeyIdSchema = brandSchema<PasskeyId>(loweredUuid);
export const pairIdSchema = brandSchema<PairId>(loweredUuid);
export const operationIdSchema = brandSchema<OperationId>(loweredUuid);

export const userPrincipalIdSchema = brandSchema<UserPrincipalId>(z.string().max(256).regex(USER_PRINCIPAL_PATTERN));
export const servicePrincipalIdSchema = brandSchema<ServicePrincipalId>(z.string().max(256).regex(SERVICE_PRINCIPAL_PATTERN));
export const principalIdSchema = brandSchema<PrincipalId>(z.string().max(256).regex(PRINCIPAL_PATTERN));
export const tokenHashHexSchema = brandSchema<TokenHashHex>(z.string().regex(SHA256_HEX_PATTERN));
export const sha256HexSchema = brandSchema<Sha256Hex>(z.string().regex(SHA256_HEX_PATTERN));
export const proxyRouteNameSchema = brandSchema<ProxyRouteName>(z.string().regex(PROXY_ROUTE_NAME_PATTERN));
export const providerSlugSchema = brandSchema<ProviderSlug>(z.string().regex(PROVIDER_SLUG_PATTERN));
