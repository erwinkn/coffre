import type { Permission } from '@coffre/core/access';
import type {
  BindingId,
  CredentialId,
  CredentialKind,
  DeviceDecision,
  DeviceLoginId,
  EnrollmentId,
  EnvironmentId,
  GrantId,
  IdentityId,
  McpApprovalId,
  McpApprovalStatus,
  OAuthClientId,
  OperationId,
  PairHalf,
  PairId,
  PasskeyId,
  PrincipalId,
  PrincipalStatus,
  ProjectId,
  ProxyRouteName,
  SecretId,
  SecretVersionId,
  ServicePrincipalId,
  Sha256Hex,
  UserPrincipalId,
} from '@coffre/core/brands';
import type { WorkloadProfile } from '@coffre/core/workloads';
import { getTableName, sql, type BuildExtraConfigColumns } from 'drizzle-orm';
import {
  bigint,
  boolean,
  check,
  customType,
  foreignKey,
  index,
  integer,
  pgTable,
  primaryKey,
  smallint,
  text,
  timestamp,
  unique,
  uniqueIndex,
  uuid,
  type AnyPgColumn, type PgColumnBuilderBase, type PgTableExtraConfigValue,
} from 'drizzle-orm/pg-core';

import { ACTIVE_SUBJECT, relationsOf } from './relations.ts';

const bytea = customType<{ data: Buffer }>({
  dataType: () => 'bytea',
});

const at = (name: string) => timestamp(name, { withTimezone: true, precision: 3 });

const mac = () => bytea().notNull().default(sql`'\\x'::bytea`);

function sealedTable<Columns extends Record<string, PgColumnBuilderBase>>(
  columns: Columns,
  constraints: (table: BuildExtraConfigColumns<string, Columns, 'pg'>) => PgTableExtraConfigValue[],
  options: { macFirst?: true; macName?: string } = {},
) {
  const sealed = { ...columns, mac: mac() };
  return [sealed, (table: BuildExtraConfigColumns<string, typeof sealed, 'pg'>) => {
    const name = getTableName(table.mac.table);
    const macCheck = check(options.macName ?? `${name}_mac_check`, sql`octet_length(${table.mac}) IN (0, 36)`);
    const rest = constraints(table);
    return options.macFirst ? [macCheck, ...rest] : [...rest, macCheck];
  }] as const;
}

const slugCheck = (name: string, column: AnyPgColumn) => check(`${name}_slug_check`, sql`${column} ~ ${PLACE_SLUG}`);
const keyCheck = (name: string, column: AnyPgColumn) => check(`${name}_key_check`, sql`${column} ~ '^[A-Za-z_][A-Za-z0-9_]{0,127}$'`);
const principalCheck = (name: string, column: AnyPgColumn, kind: 'user' | 'token' | 'either') => {
  const user = sql`${column} LIKE 'user:%'`;
  const token = sql`${column} LIKE 'token:%'`;
  return check(`${name}_principal_check`, kind === 'user' ? user : kind === 'token' ? token : sql`${user} OR ${token}`);
};

const PLACE_SLUG = sql.raw(`'^[a-z0-9][a-z0-9-]{0,62}(~[a-z0-9-]{1,40})?$'`);

const ROLE_ID = sql.raw(`'^[a-z][a-z0-9-]{1,31}$'`);

const folderCheck = (name: string, column: AnyPgColumn) =>
  check(name, sql`${column} IS NULL OR (char_length(${column}) BETWEEN 1 AND 64 AND ${column} !~ '[/[:cntrl:]]' AND ${column} = btrim(${column}))`);

const restrict = (name: string, column: AnyPgColumn, target: AnyPgColumn) =>
  foreignKey({ name, columns: [column], foreignColumns: [target] }).onDelete('restrict');

const created = () => ({
  createdAt: at('created_at').notNull(),
  createdBy: text('created_by').notNull(),
});

const revoked = () => ({
  revokedAt: at('revoked_at'),
  revokedBy: text('revoked_by'),
});

const placeColumns = () => ({
  slug: text().notNull(),
  name: text().notNull(),
  createdAt: at('created_at').notNull(),
  archivedAt: at('archived_at'),
});

const expiryIndex = (table: string, { expiresAt }: { expiresAt: AnyPgColumn }) => index(`${table}_expiry_idx`).on(expiresAt);

export const projects = pgTable('projects', ...sealedTable({
  id: uuid().$type<ProjectId>().primaryKey(),
  ...placeColumns(),
  folder: text(),
}, (table) => [
  unique('projects_slug_key').on(table.slug),
  slugCheck('projects', table.slug),
  folderCheck('projects_folder_check', table.folder),
]));

export const environments = pgTable('environments', ...sealedTable({
  id: uuid().$type<EnvironmentId>().primaryKey(),
  projectId: uuid('project_id').$type<ProjectId>().notNull(),
  ...placeColumns(),
  parentId: uuid('parent_id').$type<EnvironmentId>(),
  owner: text().$type<UserPrincipalId>(),
  protected: boolean().notNull(),
  frozenCredentials: text('frozen_credentials').array().notNull(),
}, (table) => [
  unique('environments_project_id_slug_key').on(table.projectId, table.slug),
  unique('environments_project_scoped').on(table.id, table.projectId),
  slugCheck('environments', table.slug),
  check('environments_parent_check', sql`${table.parentId} IS NULL OR ${table.parentId} <> ${table.id}`),
  check('environments_owner_check', sql`${table.owner} IS NULL OR (${table.parentId} IS NOT NULL AND ${table.owner} LIKE 'user:_%')`),
  uniqueIndex('environments_parent_id_owner_key').on(table.parentId, table.owner).where(sql`strpos(${table.slug}, '~') = 0`),
  restrict('environments_project_id_fkey', table.projectId, projects.id),
  foreignKey({
    name: 'environments_parent_in_project',
    columns: [table.parentId, table.projectId],
    foreignColumns: [table.id, table.projectId],
  }).onDelete('no action'),
  index('environments_parent_idx').on(table.parentId),
]));

export const secrets = pgTable('secrets', ...sealedTable({
  id: uuid().$type<SecretId>().primaryKey(),
  projectId: uuid('project_id').$type<ProjectId>().notNull(),
  environmentId: uuid('environment_id').$type<EnvironmentId>().notNull(),
  key: text().notNull(),
  createdAt: at('created_at').notNull(),
  updatedAt: at('updated_at').notNull(),
  versions: integer().notNull(),
  currentVersion: integer('current_version'),
  minVersion: integer('min_version'),
  archivedAt: at('archived_at'),
  folder: text(),
  sourceId: uuid('source_id').$type<SecretId>(),
  sourceSetAt: at('source_set_at'),
  sourceSetBy: text('source_set_by'),
  nature: text({ enum: ['plain', 'secret', 'sensitive'] }),
  recipe: text(),
  pairId: uuid('pair_id').$type<PairId>(),
  pairHalf: text('pair_half').$type<PairHalf>(),
}, (table) => [
  unique('secrets_project_id_environment_id_key_key').on(table.projectId, table.environmentId, table.key),
  keyCheck('secrets', table.key),
  check('secrets_versions_check', sql`${table.versions} >= 0 AND (${table.currentVersion} IS NULL OR (${table.currentVersion} = ${table.versions} AND ${table.versions} > 0))`),
  check('secrets_min_version_check', sql`${table.minVersion} IS NULL OR (${table.minVersion} >= 1 AND ${table.minVersion} <= ${table.versions})`),
  check('secrets_source_check', sql`${table.sourceId} IS NULL OR (${table.sourceId} <> ${table.id} AND ${table.currentVersion} IS NULL)`),
  check('secrets_source_set_check', sql`(${table.sourceSetAt} IS NULL) = (${table.sourceId} IS NULL) AND (${table.sourceSetBy} IS NULL) = (${table.sourceId} IS NULL)`),
  check('secrets_nature_check', sql`(${table.nature} IS NULL) = (${table.currentVersion} IS NULL) AND (${table.nature} IS NULL OR ${table.nature} IN ('plain', 'secret', 'sensitive'))`),
  check('secrets_recipe_check', sql`(${table.recipe} IS NULL AND ${table.pairId} IS NULL) OR ${table.currentVersion} IS NOT NULL`),
  check('secrets_pair_check', sql`(${table.pairId} IS NULL) = (${table.pairHalf} IS NULL) AND (${table.pairHalf} IS NULL OR ${table.pairHalf} IN ('private', 'public'))`),
  folderCheck('secrets_folder_check', table.folder),
  restrict('secrets_project_id_fkey', table.projectId, projects.id),
  restrict('secrets_environment_id_fkey', table.environmentId, environments.id),
  foreignKey({
    name: 'secrets_environment_in_project',
    columns: [table.environmentId, table.projectId],
    foreignColumns: [environments.id, environments.projectId],
  }),
  restrict('secrets_source_id_fkey', table.sourceId, table.id),
  index('secrets_source_idx').on(table.sourceId).where(sql`${table.sourceId} IS NOT NULL`),
]));

export const secretVersions = pgTable(
  'secret_versions',
  {
    id: uuid().$type<SecretVersionId>().primaryKey(),
    secretId: uuid('secret_id').$type<SecretId>().notNull(),
    version: integer().notNull(),
    envelopeVersion: integer('envelope_version').notNull(),
    ciphertext: bytea().notNull(),
    iv: bytea().notNull(),
    authTag: bytea('auth_tag').notNull(),
    wrappedDek: bytea('wrapped_dek').notNull(),
    kekProvider: text('kek_provider').notNull(),
    kekId: text('kek_id').notNull(),
    kekVersion: text('kek_version').notNull(),
    ...created(),
    firstWrittenAt: at('first_written_at').notNull(),
    plaintext: text(),
    sensitive: boolean().notNull(),
  },
  (table) => [
    unique('secret_versions_secret_id_version_key').on(table.secretId, table.version),
    check('secret_versions_version_check', sql`${table.version} > 0`),
    check('secret_versions_iv_check', sql`octet_length(${table.iv}) = 12`),
    check('secret_versions_auth_tag_check', sql`octet_length(${table.authTag}) = 16`),
    check('secret_versions_plain_check', sql`${table.plaintext} IS NULL OR NOT ${table.sensitive}`),
    restrict('secret_versions_secret_id_fkey', table.secretId, secrets.id),
    index('secret_versions_created_by_idx').on(table.createdBy, table.secretId),
  ],
);

export const dismissedKeys = pgTable('dismissed_keys', ...sealedTable({
  environmentId: uuid('environment_id').$type<EnvironmentId>().notNull(),
  key: text().notNull(),
  dismissedAt: at('dismissed_at').notNull(),
  dismissedBy: text('dismissed_by').notNull(),
  restoredAt: at('restored_at'),
  restoredBy: text('restored_by'),
}, (table) => [
  primaryKey({ name: 'dismissed_keys_pkey', columns: [table.environmentId, table.key] }),
  keyCheck('dismissed_keys', table.key),
  restrict('dismissed_keys_environment_id_fkey', table.environmentId, environments.id),
], { macFirst: true }));

export const principals = pgTable('principals', ...sealedTable({
  id: text().$type<PrincipalId>().primaryKey(),
  status: text().$type<PrincipalStatus>().notNull(),
  role: text().notNull(),
  scope: text(),
  passkeys: integer(),
  passkeysResetAt: at('passkeys_reset_at'),
  generation: integer().notNull(),
  ...created(),
  statusChangedAt: at('status_changed_at').notNull(),
  statusChangedBy: text('status_changed_by').notNull(),
  frozenAt: at('frozen_at'),
}, (table) => [
  check('principals_id_check', sql`${table.id} ~ '^(user|token):[^[:space:]:][^[:space:]]*$'`),
  check('principals_user_lowercase', sql`${table.id} NOT LIKE 'user:%' OR ${table.id} = lower(${table.id})`),
  check('principals_status_check', sql`${table.status} IN ('active', 'removed')`),
  check('principals_role_check', sql`${table.role} ~ ${ROLE_ID}`),
  check('principals_passkeys_check', sql`${table.passkeys} IS NULL OR ${table.passkeys} BETWEEN 1 AND 10`),
  check('principals_generation_check', sql`${table.generation} >= 0`),
  check('principals_frozen_check', sql`${table.frozenAt} IS NULL OR ${table.id} LIKE 'token:%'`),
  index('principals_services_idx').on(table.id).where(sql`${table.status} = 'active' AND ${table.id} LIKE 'token:%'`),
]));

export const grants = pgTable('grants', ...sealedTable({
  id: uuid().$type<GrantId>().primaryKey(),
  principal: text().$type<PrincipalId>().notNull(),
  generation: integer().notNull(),
  projectId: uuid('project_id').$type<ProjectId>(),
  environmentId: uuid('environment_id').$type<EnvironmentId>(),
  role: text().notNull(),
  expiresAt: at('expires_at'),
  grantedAt: at('granted_at').notNull(),
  grantedBy: text('granted_by').notNull(),
}, (table) => [
  check('grants_one_place', sql`(${table.projectId} IS NULL) <> (${table.environmentId} IS NULL)`),
  check('grants_role_check', sql`${table.role} ~ ${ROLE_ID}`),
  unique('grants_on_project').on(table.principal, table.projectId),
  unique('grants_on_environment').on(table.principal, table.environmentId),
  restrict('grants_principal_fkey', table.principal, principals.id),
  restrict('grants_project_id_fkey', table.projectId, projects.id),
  restrict('grants_environment_id_fkey', table.environmentId, environments.id),
  index('grants_project_idx').on(table.projectId),
  index('grants_environment_idx').on(table.environmentId),
]));

export const roles = pgTable('roles', ...sealedTable({
  instance: boolean().notNull(),
  id: text().notNull(),
  name: text().notNull(),
  description: text().notNull(),
  permissions: text().array().$type<Permission[]>().notNull(),
  protected: text().array().$type<Permission[]>().notNull(),
}, (table) => [
  primaryKey({ name: 'roles_pkey', columns: [table.instance, table.id] }),
  check('roles_id_check', sql`${table.id} ~ ${ROLE_ID}`),
]));

export const policy = pgTable('policy', ...sealedTable({
  onlyRow: boolean('only_row').primaryKey().default(true),
  serviceAccounts: text('service_accounts').notNull(),
  workloadsFrozenAt: at('workloads_frozen_at'),
  changedAt: at('changed_at').notNull(),
  changedBy: text('changed_by').notNull(),
}, (table) => [
  check('policy_only_row_check', sql`${table.onlyRow}`),
  check('policy_service_accounts_check', sql`${table.serviceAccounts}::jsonb IS NOT NULL`),
]));

export const identities = pgTable('identities', ...sealedTable({
  id: uuid().$type<IdentityId>().primaryKey(),
  provider: text().notNull(),
  subject: text().notNull(),
  issuerHash: text('issuer_hash').notNull(),
  generation: integer().notNull(),
  principal: text().$type<UserPrincipalId>().notNull(),
  email: text(),
  ...created(),
  lastSignInAt: at('last_sign_in_at'),
  ...revoked(),
  activeSubject: text('active_subject').generatedAlwaysAs(ACTIVE_SUBJECT),
}, (table) => [
  principalCheck('identities', table.principal, 'user'),
  check('identities_provider_check', sql`${table.provider} ~ '^[a-z0-9][a-z0-9-]{0,31}$'`),
  unique('identities_member_generation_key').on(table.id, table.principal, table.generation),
  restrict('identities_principal_fkey', table.principal, principals.id),
  uniqueIndex('identities_active_subject').on(table.provider, table.issuerHash, table.activeSubject),
  index('identities_principal_idx').on(table.principal, table.generation),
]));

export const bindings = pgTable('bindings', ...sealedTable({
  id: uuid().$type<BindingId>().primaryKey(),
  principal: text().$type<ServicePrincipalId>().notNull(),
  generation: integer().notNull(),
  profile: text().$type<WorkloadProfile>().notNull(),
  issuer: text().notNull(),
  jwksUri: text('jwks_uri').notNull(),
  jwks: text(),
  claims: text().notNull(),
  scope: text(),
  policy: text(),
  label: text(),
  ...created(),
  lastUsedAt: at('last_used_at'),
  frozenAt: at('frozen_at'),
  ...revoked(),
}, (table) => [
  principalCheck('bindings', table.principal, 'token'),
  check('bindings_claims_check', sql`${table.claims}::jsonb IS NOT NULL`),
  restrict('bindings_principal_fkey', table.principal, principals.id),
  index('bindings_live_idx')
    .on(table.principal, table.issuer, table.generation, table.createdAt, table.id)
    .where(sql`${table.revokedAt} IS NULL`),
]));

export const credentials = pgTable('credentials', ...sealedTable({
  id: uuid().$type<CredentialId>().primaryKey(),
  kind: text().$type<CredentialKind>().notNull(),
  tokenHash: bytea('token_hash').notNull(),
  tokenHint: text('token_hint'),
  confirmedAt: at('confirmed_at'),
  previousTokenHash: bytea('previous_token_hash'),
  codeHash: bytea('code_hash'),
  generation: integer().notNull(),
  principal: text().$type<PrincipalId>().notNull(),
  identityId: uuid('identity_id').$type<IdentityId>(),
  scope: text(),
  places: text(),
  label: text(),
  ...created(),
  expiresAt: at('expires_at').notNull(),
  lastUsedAt: at('last_used_at'),
  lastUsedIp: text('last_used_ip'),
  frozenAt: at('frozen_at'),
  ...revoked(),
  jkt: text(),
  notAfter: at('not_after'),
  ancestors: text(),
  constraints: text(),
  enrollmentId: uuid('enrollment_id').$type<EnrollmentId>(),
  approvedAt: at('approved_at'),
  approvedBy: text('approved_by'),
  run: text(),
  client: text(),
  challenge: text(),
}, (table) => [
  unique('credentials_token_hash_key').on(table.tokenHash),
  check('credentials_confirmed_check', sql`${table.confirmedAt} IS NULL OR ${table.kind} = 'browser'`),
  check('credentials_kind_check', sql`${table.kind} IN ('browser', 'cli', 'service', 'personal', 'handle', 'workload', 'mcp')`),
  principalCheck('credentials', table.principal, 'either'),
  check('credentials_kind_matches_principal', sql`(${table.kind} IN ('service', 'workload')) = (${table.principal} LIKE 'token:%')`),
  check('credentials_workload_jkt_check', sql`${table.kind} <> 'workload' OR ${table.jkt} IS NOT NULL`),
  check('credentials_mcp_client_check', sql`(${table.kind} = 'mcp') = (${table.client} IS NOT NULL) AND (${table.challenge} IS NULL OR ${table.kind} = 'mcp')`),
  check('credentials_token_hash_check', sql`octet_length(${table.tokenHash}) = 32`),
  check('credentials_previous_token_hash_check', sql`${table.previousTokenHash} IS NULL OR octet_length(${table.previousTokenHash}) = 32`),
  unique('credentials_code_hash_key').on(table.codeHash),
  check('credentials_code_hash_check', sql`${table.codeHash} IS NULL OR (${table.kind} = 'mcp' AND octet_length(${table.codeHash}) = 32)`),
  restrict('credentials_principal_fkey', table.principal, principals.id),
  foreignKey({
    name: 'credentials_identity_id_fkey',
    columns: [table.identityId, table.principal, table.generation],
    foreignColumns: [identities.id, identities.principal, identities.generation],
  }).onDelete('restrict'),
  restrict('credentials_enrollment_id_fkey', table.enrollmentId, enrollmentCodes.id),
  index('credentials_live_idx').on(table.principal, table.expiresAt).where(sql`${table.revokedAt} IS NULL`),
  index('credentials_issued_by_idx').on(table.principal, table.createdBy, table.createdAt),
  index('credentials_enrollment_roots_idx')
    .on(table.enrollmentId, table.createdAt)
    .where(sql`${table.kind} = 'workload' AND ${table.ancestors} IS NULL`),
  index('credentials_previous_token_idx').on(table.previousTokenHash).where(sql`${table.previousTokenHash} IS NOT NULL`),
  index('credentials_client_idx').on(sql`(${table.client}::jsonb ->> 'id')`).where(sql`${table.client} IS NOT NULL`),
  expiryIndex('credentials', table),
]));

export const deviceLogins = pgTable('device_logins', ...sealedTable({
  id: uuid().$type<DeviceLoginId>().primaryKey(),
  deviceCodeHash: bytea('device_code_hash').notNull(),
  userCode: text('user_code').notNull(),
  clientLabel: text('client_label'),
  clientIp: text('client_ip'),
  createdAt: at('created_at').notNull(),
  expiresAt: at('expires_at').notNull(),
  decidedAt: at('decided_at'),
  decision: text().$type<DeviceDecision>(),
  generation: integer().notNull().default(0),
  principal: text().$type<UserPrincipalId>(),
  consumedAt: at('consumed_at'),
}, (table) => [
  unique('device_logins_device_code_hash_key').on(table.deviceCodeHash),
  unique('device_logins_user_code_key').on(table.userCode),
  check('device_logins_decision_check', sql`${table.decision} IS NULL OR ${table.decision} IN ('approved', 'denied')`),
  check(
    'device_logins_approval_names_principal',
    sql`(${table.decision} IS NULL AND ${table.decidedAt} IS NULL AND ${table.principal} IS NULL AND ${table.generation} = 0 AND ${table.consumedAt} IS NULL)
        OR (${table.decision} IS NOT NULL AND ${table.decidedAt} IS NOT NULL AND (
          (${table.decision} = 'denied' AND ${table.principal} IS NULL AND ${table.generation} = 0 AND ${table.consumedAt} IS NULL)
          OR (${table.decision} = 'approved' AND ${table.principal} IS NOT NULL AND ${table.principal} LIKE 'user:%')
        ))`,
  ),
  restrict('device_logins_principal_fkey', table.principal, principals.id),
  expiryIndex('device_logins', table),
], { macFirst: true }));

export const enrollmentCodes = pgTable('enrollment_codes', ...sealedTable({
  id: uuid().$type<EnrollmentId>().primaryKey(),
  bindingId: uuid('binding_id').$type<BindingId>().notNull(),
  codeHash: bytea('code_hash').notNull(),
  codeHint: text('code_hint').notNull(),
  scope: text().notNull(),
  ...created(),
  createdWith: uuid('created_with').$type<CredentialId>(),
  expiresAt: at('expires_at').notNull(),
  supersededAt: at('superseded_at'),
}, (table) => [
  unique('enrollment_codes_code_hash_key').on(table.codeHash),
  check('enrollment_codes_code_hash_check', sql`octet_length(${table.codeHash}) = 32`),
  check('enrollment_codes_scope_check', sql`${table.scope}::jsonb IS NOT NULL`),
  restrict('enrollment_codes_binding_id_fkey', table.bindingId, bindings.id),
  index('enrollment_codes_binding_idx').on(table.bindingId, table.createdAt.desc()),
]));

export const spentIdTokens = pgTable(
  'spent_id_tokens',
  {
    hash: bytea('hash').primaryKey(),
    spentAt: at('spent_at').notNull(),
  },
  (table) => [
    check('spent_id_tokens_hash_check', sql`octet_length(${table.hash}) = 32`),
    index('spent_id_tokens_spent_idx').on(table.spentAt),
  ],
);

export const oauthClients = pgTable('oauth_clients', ...sealedTable({
  id: uuid().$type<OAuthClientId>().primaryKey(),
  name: text().notNull(),
  redirectUris: text('redirect_uris').notNull(),
  createdAt: at('created_at').notNull(),
  createdIp: text('created_ip'),
  revokedAt: at('revoked_at'),
}, (table) => [
  check('oauth_clients_redirect_uris_check', sql`${table.redirectUris}::jsonb IS NOT NULL`),
]));

export const mcpApprovals = pgTable(
  'mcp_approvals',
  {
    id: uuid().$type<McpApprovalId>().primaryKey(),
    connectionId: uuid('connection_id').$type<CredentialId>().notNull(),
    tool: text().notNull(),
    arguments: text().notNull(),
    digest: bytea().notNull(),
    status: text().$type<McpApprovalStatus>().notNull(),
    outcome: text(),
    createdAt: at('created_at').notNull(),
    expiresAt: at('expires_at').notNull(),
    decidedAt: at('decided_at'),
  },
  (table) => [
    check('mcp_approvals_status_check', sql`${table.status} IN ('pending', 'approved', 'denied', 'cancelled', 'failed')`),
    check('mcp_approvals_digest_check', sql`octet_length(${table.digest}) = 32`),
    check('mcp_approvals_arguments_check', sql`${table.arguments}::jsonb IS NOT NULL`),
    foreignKey({
      name: 'mcp_approvals_connection_fkey',
      columns: [table.connectionId],
      foreignColumns: [credentials.id],
    }).onDelete('cascade'),
    index('mcp_approvals_open_idx').on(table.connectionId, table.digest),
  ],
);

export const logPending = pgTable(
  'log_pending',
  {
    id: bigint({ mode: 'bigint' }).primaryKey().generatedAlwaysAsIdentity(),
    kept: boolean().notNull(),
    body: text().notNull(),
    mac: bytea().notNull(),
  },
  (table) => [check('log_pending_mac_check', sql`octet_length(${table.mac}) = 36`)],
);

export const log = pgTable(
  'log',
  {
    seq: bigint({ mode: 'bigint' }).primaryKey(),
    kept: boolean().notNull(),
    leaf: bigint({ mode: 'bigint' }).notNull(),
    body: text().notNull(),
  },
  (table) => [
    unique('log_leaf_key').on(table.kept, table.leaf),
    check('log_seq_check', sql`${table.seq} >= 0 AND ${table.leaf} >= 0 AND ${table.leaf} <= ${table.seq}`),
  ],
);

export const logIndex = pgTable(
  'log_index',
  {
    object: text().notNull(),
    seq: bigint({ mode: 'bigint' }).notNull(),
  },
  (table) => [primaryKey({ name: 'log_index_pkey', columns: [table.object, table.seq] })],
);

export const logTiles = pgTable(
  'log_tiles',
  {
    kept: boolean().notNull(),
    level: smallint().notNull(),
    number: bigint({ mode: 'bigint' }).notNull(),
    hashes: bytea().notNull(),
  },
  (table) => [
    primaryKey({ name: 'log_tiles_pkey', columns: [table.kept, table.level, table.number] }),
    check('log_tiles_hashes_check', sql`octet_length(${table.hashes}) BETWEEN 32 AND 8192 AND octet_length(${table.hashes}) % 32 = 0`),
    check('log_tiles_place_check', sql`${table.level} >= 0 AND ${table.number} >= 0`),
  ],
);

export const logHead = pgTable(
  'log_head',
  {
    onlyRow: boolean('only_row').primaryKey().default(true),
    size: bigint({ mode: 'bigint' }).notNull(),
    keptSize: bigint('kept_size', { mode: 'bigint' }).notNull(),
    keptRoot: bytea('kept_root').notNull(),
    agingSize: bigint('aging_size', { mode: 'bigint' }).notNull(),
    agingRoot: bytea('aging_root').notNull(),
    agingFrom: bigint('aging_from', { mode: 'bigint' }).notNull(),
    signedAt: at('signed_at').notNull(),
    mac: bytea().notNull(),
  },
  (table) => [
    check('log_head_only_row_check', sql`${table.onlyRow}`),
    check('log_head_sizes_check', sql`${table.keptSize} >= 0 AND ${table.agingSize} >= 0 AND ${table.size} = ${table.keptSize} + ${table.agingSize} AND ${table.agingFrom} BETWEEN 0 AND ${table.agingSize}`),
    check('log_head_roots_check', sql`octet_length(${table.keptRoot}) = 32 AND octet_length(${table.agingRoot}) = 32`),
    check('log_head_mac_check', sql`octet_length(${table.mac}) = 36`),
  ],
);

export const exposures = pgTable(
  'exposures',
  {
    principal: text().$type<PrincipalId>().notNull(),
    secretId: uuid('secret_id').$type<SecretId>().notNull(),
    seenAt: at('seen_at').notNull(),
  },
  (table) => [
    primaryKey({ name: 'exposures_pkey', columns: [table.principal, table.secretId] }),
    index('exposures_secret_idx').on(table.secretId),
  ],
);

export const auditArchive = pgTable(
  'audit_archive',
  {
    seq: bigint({ mode: 'bigint' }).primaryKey(),
    author: text().notNull(),
    keyId: text('key_id').notNull(),
    occurredAt: bigint('occurred_at', { mode: 'number' }).notNull(),
    actor: text().notNull(),
    action: text().notNull(),
    decision: text().notNull(),
    code: text(),
    subjectPrincipal: text('subject_principal'),
    projectId: uuid('project_id').$type<ProjectId>(),
    environmentId: uuid('environment_id').$type<EnvironmentId>(),
    secretId: uuid('secret_id').$type<SecretId>(),
    secretVersionId: uuid('secret_version_id').$type<SecretVersionId>(),
    operationId: uuid('operation_id').$type<OperationId>(),
    requestId: text('request_id'),
    sourceIp: text('source_ip'),
    relatedSeq: bigint('related_seq', { mode: 'bigint' }),
    metadata: text().notNull(),
    prevHash: bytea('prev_hash').notNull(),
    mac: bytea().notNull(),
    hash: bytea().notNull(),
  },
  (table) => [index('audit_archive_action_idx').on(table.author, table.action, table.seq)],
);

export const {
  environmentsRelations,
  secretsRelations,
} = relationsOf({ projects, environments, secrets, secretVersions });

export const proxyRoutes = pgTable('proxy_routes', ...sealedTable({
  name: text().$type<ProxyRouteName>().primaryKey(),
  definition: text().notNull(),
  digest: text().$type<Sha256Hex>().notNull(),
  savedBy: text('saved_by').notNull(),
  savedAt: at('saved_at').notNull(),
}, (t) => [
  check('proxy_routes_name', sql`${t.name} ~ '^[a-z][a-z0-9-]{0,31}$'`),
  check('proxy_routes_definition', sql`octet_length(${t.definition}) <= 8192`),
  check('proxy_routes_digest', sql`${t.digest} ~ '^[0-9a-f]{64}$'`),
], { macName: 'proxy_routes_mac' }));

export const passkeys = pgTable('passkeys', ...sealedTable({
  id: uuid().$type<PasskeyId>().primaryKey(),
  principal: text().$type<UserPrincipalId>().notNull().references(() => principals.id),
  generation: integer().notNull(),
  credentialId: bytea('credential_id').notNull().unique(),
  publicKey: bytea('public_key').notNull(),
  algorithm: integer().notNull(),
  name: text().notNull(),
  ...created(),
  lastTouchedAt: at('last_touched_at'),
  removedAt: at('removed_at'),
  removedBy: text('removed_by'),
}, (t) => [
  check('passkeys_credential_length', sql`octet_length(${t.credentialId}) BETWEEN 16 AND 1023`),
  check('passkeys_key_length', sql`octet_length(${t.publicKey}) BETWEEN 1 AND 600`),
  check('passkeys_algorithm', sql`${t.algorithm} IN (-8, -7, -257)`),
  check('passkeys_name', sql`char_length(${t.name}) BETWEEN 1 AND 64`),
  check('passkeys_removed', sql`(${t.removedAt} IS NULL) = (${t.removedBy} IS NULL)`),
  index('passkeys_principal_live_idx').on(t.principal, t.generation).where(sql`${t.removedAt} IS NULL`),
], { macName: 'passkeys_mac' }));
