import { sql } from 'drizzle-orm';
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
  type AnyPgColumn,
} from 'drizzle-orm/pg-core';

import { ACTIVE_SUBJECT, relationsOf } from './relations.ts';

const bytea = customType<{ data: Buffer }>({
  dataType: () => 'bytea',
});

const at = (name: string) => timestamp(name, { withTimezone: true, precision: 3 });

const mac = () => bytea().notNull().default(sql`'\\x'::bytea`);

const macCheck = (name: string, column: AnyPgColumn) => check(name, sql`octet_length(${column}) IN (0, 36)`);

const PLACE_SLUG = sql.raw(`'^[a-z0-9][a-z0-9-]{0,62}(~[a-z0-9-]{1,40})?$'`);

const ROLE_ID = sql.raw(`'^[a-z][a-z0-9-]{1,31}$'`);

const folderCheck = (name: string, column: AnyPgColumn) =>
  check(name, sql`${column} IS NULL OR (char_length(${column}) BETWEEN 1 AND 64 AND ${column} !~ '[/[:cntrl:]]' AND ${column} = btrim(${column}))`);

export const projects = pgTable(
  'projects',
  {
    id: uuid().primaryKey(),
    slug: text().notNull(),
    name: text().notNull(),
    createdAt: at('created_at').notNull(),
    archivedAt: at('archived_at'),
    folder: text(),
    mac: mac(),
  },
  (table) => [
    unique('projects_slug_key').on(table.slug),
    check('projects_slug_check', sql`${table.slug} ~ ${PLACE_SLUG}`),
    folderCheck('projects_folder_check', table.folder),
    macCheck('projects_mac_check', table.mac),
  ],
);

export const environments = pgTable(
  'environments',
  {
    id: uuid().primaryKey(),
    projectId: uuid('project_id').notNull(),
    slug: text().notNull(),
    name: text().notNull(),
    createdAt: at('created_at').notNull(),
    archivedAt: at('archived_at'),
    parentId: uuid('parent_id'),
    owner: text(),
    protected: boolean().notNull(),
    frozenCredentials: text('frozen_credentials').array().notNull(),
    mac: mac(),
  },
  (table) => [
    unique('environments_project_id_slug_key').on(table.projectId, table.slug),
    unique('environments_project_scoped').on(table.id, table.projectId),
    check('environments_slug_check', sql`${table.slug} ~ ${PLACE_SLUG}`),
    check('environments_parent_check', sql`${table.parentId} IS NULL OR ${table.parentId} <> ${table.id}`),
    check('environments_owner_check', sql`${table.owner} IS NULL OR (${table.parentId} IS NOT NULL AND ${table.owner} LIKE 'user:_%')`),
    macCheck('environments_mac_check', table.mac),
    uniqueIndex('environments_parent_id_owner_key').on(table.parentId, table.owner).where(sql`strpos(${table.slug}, '~') = 0`),
    foreignKey({
      name: 'environments_project_id_fkey',
      columns: [table.projectId],
      foreignColumns: [projects.id],
    }).onDelete('restrict'),
    foreignKey({
      name: 'environments_parent_in_project',
      columns: [table.parentId, table.projectId],
      foreignColumns: [table.id, table.projectId],
    }).onDelete('no action'),
    index('environments_parent_idx').on(table.parentId),
  ],
);

export const secrets = pgTable(
  'secrets',
  {
    id: uuid().primaryKey(),
    projectId: uuid('project_id').notNull(),
    environmentId: uuid('environment_id').notNull(),
    key: text().notNull(),
    createdAt: at('created_at').notNull(),
    updatedAt: at('updated_at').notNull(),
    versions: integer().notNull(),
    currentVersion: integer('current_version'),
    minVersion: integer('min_version'),
    archivedAt: at('archived_at'),
    folder: text(),
    sourceId: uuid('source_id'),
    sourceSetAt: at('source_set_at'),
    sourceSetBy: text('source_set_by'),
    nature: text({ enum: ['plain', 'secret', 'sensitive'] }),
    recipe: text(),
    pairId: uuid('pair_id'),
    pairHalf: text('pair_half'),
    mac: mac(),
  },
  (table) => [
    unique('secrets_project_id_environment_id_key_key').on(table.projectId, table.environmentId, table.key),
    check('secrets_key_check', sql`${table.key} ~ '^[A-Za-z_][A-Za-z0-9_]{0,127}$'`),
    check('secrets_versions_check', sql`${table.versions} >= 0 AND (${table.currentVersion} IS NULL OR (${table.currentVersion} = ${table.versions} AND ${table.versions} > 0))`),
    check('secrets_min_version_check', sql`${table.minVersion} IS NULL OR (${table.minVersion} >= 1 AND ${table.minVersion} <= ${table.versions})`),
    check('secrets_source_check', sql`${table.sourceId} IS NULL OR (${table.sourceId} <> ${table.id} AND ${table.currentVersion} IS NULL)`),
    check('secrets_source_set_check', sql`(${table.sourceSetAt} IS NULL) = (${table.sourceId} IS NULL) AND (${table.sourceSetBy} IS NULL) = (${table.sourceId} IS NULL)`),
    check('secrets_nature_check', sql`(${table.nature} IS NULL) = (${table.currentVersion} IS NULL) AND (${table.nature} IS NULL OR ${table.nature} IN ('plain', 'secret', 'sensitive'))`),
    check('secrets_recipe_check', sql`(${table.recipe} IS NULL AND ${table.pairId} IS NULL) OR ${table.currentVersion} IS NOT NULL`),
    check('secrets_pair_check', sql`(${table.pairId} IS NULL) = (${table.pairHalf} IS NULL) AND (${table.pairHalf} IS NULL OR ${table.pairHalf} IN ('private', 'public'))`),
    folderCheck('secrets_folder_check', table.folder),
    macCheck('secrets_mac_check', table.mac),
    foreignKey({
      name: 'secrets_project_id_fkey',
      columns: [table.projectId],
      foreignColumns: [projects.id],
    }).onDelete('restrict'),
    foreignKey({
      name: 'secrets_environment_id_fkey',
      columns: [table.environmentId],
      foreignColumns: [environments.id],
    }).onDelete('restrict'),
    foreignKey({
      name: 'secrets_environment_in_project',
      columns: [table.environmentId, table.projectId],
      foreignColumns: [environments.id, environments.projectId],
    }),
    foreignKey({
      name: 'secrets_source_id_fkey',
      columns: [table.sourceId],
      foreignColumns: [table.id],
    }).onDelete('restrict'),
    index('secrets_source_idx').on(table.sourceId).where(sql`${table.sourceId} IS NOT NULL`),
  ],
);

export const secretVersions = pgTable(
  'secret_versions',
  {
    id: uuid().primaryKey(),
    secretId: uuid('secret_id').notNull(),
    version: integer().notNull(),
    envelopeVersion: integer('envelope_version').notNull(),
    ciphertext: bytea().notNull(),
    iv: bytea().notNull(),
    authTag: bytea('auth_tag').notNull(),
    wrappedDek: bytea('wrapped_dek').notNull(),
    kekProvider: text('kek_provider').notNull(),
    kekId: text('kek_id').notNull(),
    kekVersion: text('kek_version').notNull(),
    createdAt: at('created_at').notNull(),
    createdBy: text('created_by').notNull(),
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
    foreignKey({
      name: 'secret_versions_secret_id_fkey',
      columns: [table.secretId],
      foreignColumns: [secrets.id],
    }).onDelete('restrict'),
    index('secret_versions_created_by_idx').on(table.createdBy, table.secretId),
  ],
);

export const dismissedKeys = pgTable(
  'dismissed_keys',
  {
    environmentId: uuid('environment_id').notNull(),
    key: text().notNull(),
    dismissedAt: at('dismissed_at').notNull(),
    dismissedBy: text('dismissed_by').notNull(),
    restoredAt: at('restored_at'),
    restoredBy: text('restored_by'),
    mac: mac(),
  },
  (table) => [
    primaryKey({ name: 'dismissed_keys_pkey', columns: [table.environmentId, table.key] }),
    macCheck('dismissed_keys_mac_check', table.mac),
    check('dismissed_keys_key_check', sql`${table.key} ~ '^[A-Za-z_][A-Za-z0-9_]{0,127}$'`),
    foreignKey({
      name: 'dismissed_keys_environment_id_fkey',
      columns: [table.environmentId],
      foreignColumns: [environments.id],
    }).onDelete('restrict'),
  ],
);

export const principals = pgTable(
  'principals',
  {
    id: text().primaryKey(),
    status: text().notNull(),
    role: text().notNull(),
    scope: text(),
    passkeys: integer(),
    passkeysResetAt: at('passkeys_reset_at'),
    generation: integer().notNull(),
    createdAt: at('created_at').notNull(),
    createdBy: text('created_by').notNull(),
    statusChangedAt: at('status_changed_at').notNull(),
    statusChangedBy: text('status_changed_by').notNull(),
    frozenAt: at('frozen_at'),
    mac: mac(),
  },
  (table) => [
    check('principals_id_check', sql`${table.id} ~ '^(user|token):[^[:space:]:][^[:space:]]*$'`),
    check('principals_user_lowercase', sql`${table.id} NOT LIKE 'user:%' OR ${table.id} = lower(${table.id})`),
    check('principals_status_check', sql`${table.status} IN ('active', 'removed')`),
    check('principals_role_check', sql`${table.role} ~ ${ROLE_ID}`),
    check('principals_passkeys_check', sql`${table.passkeys} IS NULL OR ${table.passkeys} BETWEEN 1 AND 10`),
    check('principals_generation_check', sql`${table.generation} >= 0`),
    check('principals_frozen_check', sql`${table.frozenAt} IS NULL OR ${table.id} LIKE 'token:%'`),
    macCheck('principals_mac_check', table.mac),
    index('principals_services_idx').on(table.id).where(sql`${table.status} = 'active' AND ${table.id} LIKE 'token:%'`),
  ],
);

export const grants = pgTable(
  'grants',
  {
    id: uuid().primaryKey(),
    principal: text().notNull(),
    generation: integer().notNull(),
    projectId: uuid('project_id'),
    environmentId: uuid('environment_id'),
    role: text().notNull(),
    expiresAt: at('expires_at'),
    grantedAt: at('granted_at').notNull(),
    grantedBy: text('granted_by').notNull(),
    mac: mac(),
  },
  (table) => [
    check('grants_one_place', sql`(${table.projectId} IS NULL) <> (${table.environmentId} IS NULL)`),
    check('grants_role_check', sql`${table.role} ~ ${ROLE_ID}`),
    macCheck('grants_mac_check', table.mac),
    unique('grants_on_project').on(table.principal, table.projectId),
    unique('grants_on_environment').on(table.principal, table.environmentId),
    foreignKey({
      name: 'grants_principal_fkey',
      columns: [table.principal],
      foreignColumns: [principals.id],
    }).onDelete('restrict'),
    foreignKey({
      name: 'grants_project_id_fkey',
      columns: [table.projectId],
      foreignColumns: [projects.id],
    }).onDelete('restrict'),
    foreignKey({
      name: 'grants_environment_id_fkey',
      columns: [table.environmentId],
      foreignColumns: [environments.id],
    }).onDelete('restrict'),
    index('grants_project_idx').on(table.projectId),
    index('grants_environment_idx').on(table.environmentId),
  ],
);

export const roles = pgTable(
  'roles',
  {
    instance: boolean().notNull(),
    id: text().notNull(),
    name: text().notNull(),
    description: text().notNull(),
    permissions: text().array().notNull(),
    protected: text().array().notNull(),
    mac: mac(),
  },
  (table) => [
    primaryKey({ name: 'roles_pkey', columns: [table.instance, table.id] }),
    check('roles_id_check', sql`${table.id} ~ ${ROLE_ID}`),
    macCheck('roles_mac_check', table.mac),
  ],
);

export const policy = pgTable(
  'policy',
  {
    onlyRow: boolean('only_row').primaryKey().default(true),
    serviceAccounts: text('service_accounts').notNull(),
    workloadsFrozenAt: at('workloads_frozen_at'),
    changedAt: at('changed_at').notNull(),
    changedBy: text('changed_by').notNull(),
    mac: mac(),
  },
  (table) => [
    check('policy_only_row_check', sql`${table.onlyRow}`),
    check('policy_service_accounts_check', sql`${table.serviceAccounts}::jsonb IS NOT NULL`),
    macCheck('policy_mac_check', table.mac),
  ],
);

export const identities = pgTable(
  'identities',
  {
    id: uuid().primaryKey(),
    provider: text().notNull(),
    subject: text().notNull(),
    issuerHash: text('issuer_hash').notNull(),
    generation: integer().notNull(),
    principal: text().notNull(),
    email: text(),
    createdAt: at('created_at').notNull(),
    createdBy: text('created_by').notNull(),
    lastSignInAt: at('last_sign_in_at'),
    revokedAt: at('revoked_at'),
    revokedBy: text('revoked_by'),
    activeSubject: text('active_subject').generatedAlwaysAs(ACTIVE_SUBJECT),
    mac: mac(),
  },
  (table) => [
    check('identities_principal_check', sql`${table.principal} LIKE 'user:%'`),
    check('identities_provider_check', sql`${table.provider} ~ '^[a-z0-9][a-z0-9-]{0,31}$'`),
    macCheck('identities_mac_check', table.mac),
    unique('identities_member_generation_key').on(table.id, table.principal, table.generation),
    foreignKey({
      name: 'identities_principal_fkey',
      columns: [table.principal],
      foreignColumns: [principals.id],
    }).onDelete('restrict'),
    uniqueIndex('identities_active_subject').on(table.provider, table.issuerHash, table.activeSubject),
    index('identities_principal_idx').on(table.principal, table.generation),
  ],
);

export const bindings = pgTable(
  'bindings',
  {
    id: uuid().primaryKey(),
    principal: text().notNull(),
    generation: integer().notNull(),
    profile: text().notNull(),
    issuer: text().notNull(),
    jwksUri: text('jwks_uri').notNull(),
    jwks: text(),
    claims: text().notNull(),
    scope: text(),
    policy: text(),
    label: text(),
    createdAt: at('created_at').notNull(),
    createdBy: text('created_by').notNull(),
    lastUsedAt: at('last_used_at'),
    frozenAt: at('frozen_at'),
    revokedAt: at('revoked_at'),
    revokedBy: text('revoked_by'),
    mac: mac(),
  },
  (table) => [
    check('bindings_principal_check', sql`${table.principal} LIKE 'token:%'`),
    check('bindings_claims_check', sql`${table.claims}::jsonb IS NOT NULL`),
    macCheck('bindings_mac_check', table.mac),
    foreignKey({
      name: 'bindings_principal_fkey',
      columns: [table.principal],
      foreignColumns: [principals.id],
    }).onDelete('restrict'),
    index('bindings_live_idx')
      .on(table.principal, table.issuer, table.generation, table.createdAt, table.id)
      .where(sql`${table.revokedAt} IS NULL`),
  ],
);

export const credentials = pgTable(
  'credentials',
  {
    id: uuid().primaryKey(),
    kind: text().notNull(),
    tokenHash: bytea('token_hash').notNull(),
    tokenHint: text('token_hint'),
    confirmedAt: at('confirmed_at'),
    previousTokenHash: bytea('previous_token_hash'),
    codeHash: bytea('code_hash'),
    generation: integer().notNull(),
    principal: text().notNull(),
    identityId: uuid('identity_id'),
    scope: text(),
    places: text(),
    label: text(),
    createdAt: at('created_at').notNull(),
    createdBy: text('created_by').notNull(),
    expiresAt: at('expires_at').notNull(),
    lastUsedAt: at('last_used_at'),
    lastUsedIp: text('last_used_ip'),
    frozenAt: at('frozen_at'),
    revokedAt: at('revoked_at'),
    revokedBy: text('revoked_by'),
    jkt: text(),
    notAfter: at('not_after'),
    ancestors: text(),
    constraints: text(),
    enrollmentId: uuid('enrollment_id'),
    approvedAt: at('approved_at'),
    approvedBy: text('approved_by'),
    run: text(),
    client: text(),
    challenge: text(),
    mac: mac(),
  },
  (table) => [
    unique('credentials_token_hash_key').on(table.tokenHash),
    check('credentials_confirmed_check', sql`${table.confirmedAt} IS NULL OR ${table.kind} = 'browser'`),
    check('credentials_kind_check', sql`${table.kind} IN ('browser', 'cli', 'service', 'personal', 'handle', 'workload', 'mcp')`),
    check('credentials_principal_check', sql`${table.principal} LIKE 'user:%' OR ${table.principal} LIKE 'token:%'`),
    check('credentials_kind_matches_principal', sql`(${table.kind} IN ('service', 'workload')) = (${table.principal} LIKE 'token:%')`),
    check('credentials_workload_jkt_check', sql`${table.kind} <> 'workload' OR ${table.jkt} IS NOT NULL`),
    check('credentials_mcp_client_check', sql`(${table.kind} = 'mcp') = (${table.client} IS NOT NULL) AND (${table.challenge} IS NULL OR ${table.kind} = 'mcp')`),
    check('credentials_token_hash_check', sql`octet_length(${table.tokenHash}) = 32`),
    check('credentials_previous_token_hash_check', sql`${table.previousTokenHash} IS NULL OR octet_length(${table.previousTokenHash}) = 32`),
    unique('credentials_code_hash_key').on(table.codeHash),
    check('credentials_code_hash_check', sql`${table.codeHash} IS NULL OR (${table.kind} = 'mcp' AND octet_length(${table.codeHash}) = 32)`),
    macCheck('credentials_mac_check', table.mac),
    foreignKey({
      name: 'credentials_principal_fkey',
      columns: [table.principal],
      foreignColumns: [principals.id],
    }).onDelete('restrict'),
    foreignKey({
      name: 'credentials_identity_id_fkey',
      columns: [table.identityId, table.principal, table.generation],
      foreignColumns: [identities.id, identities.principal, identities.generation],
    }).onDelete('restrict'),
    foreignKey({
      name: 'credentials_enrollment_id_fkey',
      columns: [table.enrollmentId],
      foreignColumns: [enrollmentCodes.id],
    }).onDelete('restrict'),
    index('credentials_live_idx').on(table.principal, table.expiresAt).where(sql`${table.revokedAt} IS NULL`),
    index('credentials_issued_by_idx').on(table.principal, table.createdBy, table.createdAt),
    index('credentials_enrollment_roots_idx')
      .on(table.enrollmentId, table.createdAt)
      .where(sql`${table.kind} = 'workload' AND ${table.ancestors} IS NULL`),
    index('credentials_previous_token_idx').on(table.previousTokenHash).where(sql`${table.previousTokenHash} IS NOT NULL`),
    index('credentials_client_idx').on(sql`(${table.client}::jsonb ->> 'id')`).where(sql`${table.client} IS NOT NULL`),
    index('credentials_expiry_idx').on(table.expiresAt),
  ],
);

export const deviceLogins = pgTable(
  'device_logins',
  {
    id: uuid().primaryKey(),
    deviceCodeHash: bytea('device_code_hash').notNull(),
    userCode: text('user_code').notNull(),
    clientLabel: text('client_label'),
    clientIp: text('client_ip'),
    createdAt: at('created_at').notNull(),
    expiresAt: at('expires_at').notNull(),
    decidedAt: at('decided_at'),
    decision: text(),
    generation: integer().notNull().default(0),
    principal: text(),
    consumedAt: at('consumed_at'),
    mac: mac(),
  },
  (table) => [
    unique('device_logins_device_code_hash_key').on(table.deviceCodeHash),
    unique('device_logins_user_code_key').on(table.userCode),
    macCheck('device_logins_mac_check', table.mac),
    check('device_logins_decision_check', sql`${table.decision} IS NULL OR ${table.decision} IN ('approved', 'denied')`),
    check(
      'device_logins_approval_names_principal',
      sql`(${table.decision} IS NULL AND ${table.decidedAt} IS NULL AND ${table.principal} IS NULL AND ${table.generation} = 0 AND ${table.consumedAt} IS NULL)
        OR (${table.decision} IS NOT NULL AND ${table.decidedAt} IS NOT NULL AND (
          (${table.decision} = 'denied' AND ${table.principal} IS NULL AND ${table.generation} = 0 AND ${table.consumedAt} IS NULL)
          OR (${table.decision} = 'approved' AND ${table.principal} IS NOT NULL AND ${table.principal} LIKE 'user:%')
        ))`,
    ),
    foreignKey({
      name: 'device_logins_principal_fkey',
      columns: [table.principal],
      foreignColumns: [principals.id],
    }).onDelete('restrict'),
    index('device_logins_expiry_idx').on(table.expiresAt),
  ],
);

export const enrollmentCodes = pgTable(
  'enrollment_codes',
  {
    id: uuid().primaryKey(),
    bindingId: uuid('binding_id').notNull(),
    codeHash: bytea('code_hash').notNull(),
    codeHint: text('code_hint').notNull(),
    scope: text().notNull(),
    createdAt: at('created_at').notNull(),
    createdBy: text('created_by').notNull(),
    createdWith: uuid('created_with'),
    expiresAt: at('expires_at').notNull(),
    supersededAt: at('superseded_at'),
    mac: mac(),
  },
  (table) => [
    unique('enrollment_codes_code_hash_key').on(table.codeHash),
    check('enrollment_codes_code_hash_check', sql`octet_length(${table.codeHash}) = 32`),
    check('enrollment_codes_scope_check', sql`${table.scope}::jsonb IS NOT NULL`),
    macCheck('enrollment_codes_mac_check', table.mac),
    foreignKey({
      name: 'enrollment_codes_binding_id_fkey',
      columns: [table.bindingId],
      foreignColumns: [bindings.id],
    }).onDelete('restrict'),
    index('enrollment_codes_binding_idx').on(table.bindingId, table.createdAt.desc()),
  ],
);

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

export const oauthClients = pgTable(
  'oauth_clients',
  {
    id: uuid().primaryKey(),
    name: text().notNull(),
    redirectUris: text('redirect_uris').notNull(),
    createdAt: at('created_at').notNull(),
    createdIp: text('created_ip'),
    revokedAt: at('revoked_at'),
    mac: mac(),
  },
  (table) => [
    check('oauth_clients_redirect_uris_check', sql`${table.redirectUris}::jsonb IS NOT NULL`),
    macCheck('oauth_clients_mac_check', table.mac),
  ],
);

export const mcpApprovals = pgTable(
  'mcp_approvals',
  {
    id: uuid().primaryKey(),
    connectionId: uuid('connection_id').notNull(),
    tool: text().notNull(),
    arguments: text().notNull(),
    digest: bytea().notNull(),
    status: text().notNull(),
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
    principal: text().notNull(),
    secretId: uuid('secret_id').notNull(),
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
    projectId: uuid('project_id'),
    environmentId: uuid('environment_id'),
    secretId: uuid('secret_id'),
    secretVersionId: uuid('secret_version_id'),
    operationId: uuid('operation_id'),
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

export const proxyRoutes = pgTable('proxy_routes', {
  name: text().primaryKey(),
  definition: text().notNull(),
  digest: text().notNull(),
  savedBy: text('saved_by').notNull(),
  savedAt: at('saved_at').notNull(),
  mac: mac(),
}, (t) => [
  check('proxy_routes_name', sql`${t.name} ~ '^[a-z][a-z0-9-]{0,31}$'`),
  check('proxy_routes_definition', sql`octet_length(${t.definition}) <= 8192`),
  check('proxy_routes_digest', sql`${t.digest} ~ '^[0-9a-f]{64}$'`),
  macCheck('proxy_routes_mac', t.mac),
]);

export const passkeys = pgTable('passkeys', {
  id: uuid().primaryKey(),
  principal: text().notNull().references(() => principals.id),
  generation: integer().notNull(),
  credentialId: bytea('credential_id').notNull().unique(),
  publicKey: bytea('public_key').notNull(),
  algorithm: integer().notNull(),
  name: text().notNull(),
  createdAt: at('created_at').notNull(),
  createdBy: text('created_by').notNull(),
  lastTouchedAt: at('last_touched_at'),
  removedAt: at('removed_at'),
  removedBy: text('removed_by'),
  mac: mac(),
}, (t) => [
  check('passkeys_credential_length', sql`octet_length(${t.credentialId}) BETWEEN 16 AND 1023`),
  check('passkeys_key_length', sql`octet_length(${t.publicKey}) BETWEEN 1 AND 600`),
  check('passkeys_algorithm', sql`${t.algorithm} IN (-8, -7, -257)`),
  check('passkeys_name', sql`char_length(${t.name}) BETWEEN 1 AND 64`),
  check('passkeys_removed', sql`(${t.removedAt} IS NULL) = (${t.removedBy} IS NULL)`),
  macCheck('passkeys_mac', t.mac),
  index('passkeys_principal_live_idx').on(t.principal, t.generation).where(sql`${t.removedAt} IS NULL`),
]);
