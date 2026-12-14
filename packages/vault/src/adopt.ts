import { asEnvironmentId, asUserPrincipalId } from '@coffre/core/brands';
import { parseJson, type JsonObject } from '@coffre/core/schemas';
import { createHash, createHmac, hkdfSync, timingSafeEqual } from 'node:crypto';

import { definitionProblem, EVERYWHERE, INSTANCE_ROLES, isInstanceRole, isScope, ROLES, type RoleDefinition } from '@coffre/core/access';
import { decrypt, ownerKey } from '@coffre/core/envelope';
import type { Database, Transaction } from '@coffre/db';
import { rowsOf, tombstone } from '@coffre/db/dialect';
import { auditArchive, environments, passkeys, policy, principals, projects, proxyRoutes, roles, secrets, secretVersions } from '@coffre/db/schema';
import { and, desc, eq, inArray, not, notInArray, sql } from 'drizzle-orm';

import type { ResolvedVaultConfig } from './config.ts';
import { CHANGE_LOCK, type Running } from './change.ts';
import { pending } from './entry.ts';
import { checked, fromWire, seal, shapeOf, toWire, type Key, type Wire } from './rows.ts';
import { ADOPTION, HEAD_SIGNED, MIRRORED, type Signer } from './signer.ts';
import { natureOf } from './value.ts';

const VAULT = 'system:vault';

export type Adopting = Pick<ResolvedVaultConfig, 'keks' | 'owners' | 'signingKeys'>;

export async function adopt(signer: Signer, vault: Pick<Running, 'db' | 'keys' | 'now'>, config: Adopting): Promise<number | false> {
  const entry = await vault.db.transaction(async (tx) => {
    await tx.execute(sql`SELECT pg_advisory_xact_lock(${sql.raw(String(CHANGE_LOCK))})`);
    const [row] = await rowsOf<{ begun: boolean }>(tx, sql`SELECT EXISTS (SELECT FROM log_head WHERE kept_size > 0) OR EXISTS (SELECT FROM log) OR EXISTS (SELECT FROM log_pending) AS begun`);
    if (row?.begun) return null;
    if (!signer.blank) throw new Error('the database shows no log, and its signer has signed one or is told of one: someone emptied it; it is not adopted again');
    const newest = async (action: (typeof LEGACY_ACTIONS)[number]) =>
      (await tx.select().from(auditArchive).where(and(eq(auditArchive.author, 'vault'), eq(auditArchive.action, action), eq(auditArchive.decision, 'allow'))).orderBy(desc(auditArchive.seq)).limit(1))[0] ?? null;
    const { edits, settings } = legacyPolicy(config.signingKeys, { policy: await newest('policy.change'), settings: await newest('settings.change') });
    const [freeze] = await tx
      .select({ action: auditArchive.action, at: auditArchive.occurredAt })
      .from(auditArchive)
      .where(and(eq(auditArchive.author, 'app'), inArray(auditArchive.action, ['workload.freeze', 'workload.unfreeze']), eq(auditArchive.decision, 'allow'), sql`${auditArchive.metadata}::jsonb ->> 'target' = 'instance'`))
      .orderBy(desc(auditArchive.seq))
      .limit(1);
    const wrapped = await wrapAgain(tx, config.keks);

    const at = new Date(vault.now());
    const written = [...roleRows(false, { ...ROLES, ...edits.roles }), ...roleRows(true, { ...INSTANCE_ROLES, ...edits.instanceRoles })];
    await tx.insert(roles).values(written);
    await tx.insert(policy).values({ onlyRow: true, serviceAccounts: JSON.stringify(settings), workloadsFrozenAt: freeze?.action === 'workload.freeze' ? new Date(freeze.at) : null, changedAt: at, changedBy: VAULT });
    if (edits.protected.length > 0) {
      const deleted = tx.select({ id: projects.id }).from(projects).where(tombstone(projects.slug));
      await tx.update(environments).set({ protected: true }).where(and(inArray(environments.id, edits.protected.map(asEnvironmentId)), not(tombstone(environments.slug)), notInArray(environments.projectId, deleted)));
    }
    if (config.owners.length > 0) {
      const named = config.owners.map((email) => ({ id: asUserPrincipalId(`user:${email}`), status: 'active' as const, role: 'owner', scope: null, generation: 0, passkeys: null, passkeysResetAt: null, createdAt: at, createdBy: VAULT, statusChangedAt: at, statusChangedBy: VAULT, frozenAt: null }));
      const kept = sql`${principals.status} = 'active'`;
      await tx.insert(principals).values(named).onConflictDoUpdate({
        target: principals.id,
        set: { role: 'owner', scope: null, status: 'active', statusChangedAt: sql`CASE WHEN ${kept} THEN ${principals.statusChangedAt} ELSE excluded.status_changed_at END`, statusChangedBy: sql`CASE WHEN ${kept} THEN ${principals.statusChangedBy} ELSE excluded.status_changed_by END` },
      });
    }
    if (wrapped.length > 0) {
      await tx.execute(sql`UPDATE secret_versions v SET envelope_version = 2, wrapped_dek = decode(j.dek, 'hex'), kek_provider = j.provider, kek_id = j.kek, kek_version = j.version
        FROM jsonb_to_recordset(${JSON.stringify(wrapped)}::jsonb) AS j(id uuid, dek text, provider text, kek text, version text) WHERE v.id = j.id`);
    }
    const opened = new Map(wrapped.map(({ secret, number, nature }) => [`${secret} ${number}`, nature]));
    const natures: Amend = {
      columns: ['nature'],
      row: (row) => ({
        ...row,
        nature:
          row.currentVersion === null
            ? null
            : typeof row.id === 'string' && typeof row.currentVersion === 'number'
              ? (opened.get(`${row.id} ${row.currentVersion}`) ?? 'sensitive')
              : 'sensitive',
      }),
    };
    const counts: Record<string, number> = { secret_versions: wrapped.length };
    for (const table of MIRRORED) counts[shapeOf(table).name] = await sealAll(tx, vault.keys[0]!, table, table === secrets ? natures : undefined);
    const [last] = await tx.select({ seq: auditArchive.seq, hash: auditArchive.hash }).from(auditArchive).orderBy(desc(auditArchive.seq)).limit(1);
    const first = pending(
      vault.keys[0]!,
      { kept: true, action: ADOPTION, actor: null, credential: null, request: null, ip: null, objects: [], detail: { archive: last === undefined ? null : { seq: Number(last.seq), hash: last.hash.toString('hex') }, rows: counts } },
      vault.now(),
      [],
    );
    await tx.execute(sql`INSERT INTO log_pending (kept, body, mac) VALUES (true, ${first.body}, decode(${first.mac.toString('hex')}, 'hex'))`);
    const all = Object.values(counts).reduce((sum, n) => sum + n, 0);
    return { first, found: all - written.length - 1 - config.owners.length };
  });
  if (entry === null) return false;
  await signer.wake(entry.first.hash);
  return entry.found;
}

export async function adopted(db: Database, keys: readonly Key[]): Promise<boolean> {
  const [head] = await rowsOf<{ signed: unknown[]; mac: Uint8Array }>(db, sql`SELECT ${HEAD_SIGNED} AS signed, mac FROM log_head WHERE kept_size > 0`);
  return head !== undefined && checked(keys, (key) => key.entries, `head\n${JSON.stringify(head.signed)}`, head.mac) !== undefined;
}

type Amend = { columns: readonly string[]; row: (row: JsonObject) => JsonObject };

async function sealAll(tx: Transaction, key: Running['keys'][number], table: (typeof MIRRORED)[number], amend?: Amend): Promise<number> {
  const shape = shapeOf(table);
  const written = shape.columns.filter(({ name }) => amend?.columns.includes(name) === true);
  const found = await rowsOf<{ row: Wire }>(tx, sql`SELECT to_jsonb(${table}) AS row FROM ${table}`);
  if (found.length === 0) return 0;
  if (table === passkeys) throw new Error('a database awaiting adoption already contains passkeys');
  if (table === proxyRoutes) throw new Error('a database awaiting adoption already contains proxy routes');
  const macs = found.map(({ row: wire }) => {
    const read: object = fromWire(table, wire);
    const row = amend === undefined ? read : amend.row(read as JsonObject);
    return { ...toWire(table, row, [...shape.key, ...written]), mac: `\\x${seal(key, table, row).toString('hex')}` };
  });
  const onKey = sql.join(shape.key.map(({ name }) => sql`${table}.${sql.identifier(name)} = j.${sql.identifier(name)}`), sql` AND `);
  const set = sql.join([sql`mac = j.mac`, ...written.map(({ name }) => sql`${sql.identifier(name)} = j.${sql.identifier(name)}`)], sql`, `);
  await tx.execute(sql`UPDATE ${table} SET ${set} FROM jsonb_populate_recordset(null::${table}, ${JSON.stringify(macs)}::jsonb) j WHERE ${onKey}`);
  return found.length;
}

async function wrapAgain(tx: Transaction, keks: Adopting['keks']) {
  const versions = await tx
    .select({ version: secretVersions, projectId: secrets.projectId, environmentId: secrets.environmentId, owner: environments.owner })
    .from(secretVersions)
    .innerJoin(secrets, eq(secrets.id, secretVersions.secretId))
    .innerJoin(environments, eq(environments.id, secrets.environmentId))
    .where(and(eq(secretVersions.envelopeVersion, 1), sql`octet_length(${secretVersions.ciphertext}) + octet_length(${secretVersions.wrappedDek}) > 0`));
  return Promise.all(
    versions.map(async ({ version, projectId, environmentId, owner }) => {
      const { dek, named, plain } = await openedFrom014(keks, version, { projectId, environmentId, owner });
      try {
        const again = await keks.wrap(dek, { ...named, version: version.version, ...(plain ? { plain: true as const } : {}) });
        return { id: version.id, dek: again.bytes.toString('hex'), provider: again.kekProvider, kek: again.kekId, version: again.kekVersion, secret: version.secretId, number: version.version, nature: natureOf(version) };
      } finally {
        dek.fill(0);
      }
    }),
  );
}

export type Version014 = Pick<typeof secretVersions.$inferSelect, 'secretId' | 'version' | 'sensitive' | 'kekProvider' | 'kekId' | 'kekVersion' | 'wrappedDek' | 'iv' | 'authTag' | 'ciphertext' | 'plaintext'>;

export async function openedFrom014(keks: Adopting['keks'], version: Version014, { projectId, environmentId, owner }: { projectId: string; environmentId: string; owner: string | null }) {
  const ids = { projectId, environmentId, secretId: version.secretId };
  const named = { ...ids, ...(owner === null ? {} : { owner: ownerKey(owner) }), ...(version.sensitive ? { sensitive: true as const } : {}) };
  const what = `version ${version.version} of secret ${version.secretId}`;
  const dek = await keks.unwrap({ kekProvider: version.kekProvider, kekId: version.kekId, kekVersion: version.kekVersion, bytes: version.wrappedDek }, named).catch((error: unknown) => {
    throw new Error(`${what} does not open: ${String(error)}`, { cause: error });
  });
  try {
    const plain = version.plaintext !== null;
    let value: Buffer;
    try {
      value = decrypt(version, ids, dek);
    } catch (error) {
      throw new Error(`${what} does not open: ${String(error)}`, { cause: error });
    }
    const same = !plain || value.equals(Buffer.from(version.plaintext!, 'utf8'));
    value.fill(0);
    if (!same) throw new Error(`${what} is marked plain, and its value is not its plaintext column: someone wrote the row behind 0.14`);
    return { dek, named, plain };
  } catch (error) {
    dek.fill(0);
    throw error;
  }
}

function roleRows(instance: boolean, definitions: Readonly<Record<string, RoleDefinition>>) {
  return Object.entries(definitions).map(([id, definition]) => ({ instance, id, name: definition.name, description: definition.description, permissions: [...definition.permissions], protected: [...definition.protected] }));
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function editsOf(metadata: JsonObject | null): { roles: Record<string, RoleDefinition>; instanceRoles: Record<string, RoleDefinition>; protected: string[] } {
  if (metadata === null) return { roles: {}, instanceRoles: {}, protected: [] };
  const { roles: edited, instanceRoles, protected: places } = (metadata.policy ?? {}) as { roles?: unknown; instanceRoles?: unknown; protected?: unknown };
  const definitions = (table: unknown): table is Record<string, RoleDefinition> => typeof table === 'object' && table !== null && Object.values(table).every((definition) => definitionProblem(definition as RoleDefinition) === null);
  if (!definitions(edited) || !definitions(instanceRoles) || !Object.keys(instanceRoles).every(isInstanceRole) || !Array.isArray(places)) throw new Error("0.14's newest policy.change holds no policy");
  const ids = places.map((place) => (place as { environmentId?: unknown } | null)?.environmentId);
  if (!ids.every((id): id is string => typeof id === 'string' && UUID.test(id))) throw new Error("0.14's newest policy.change names a protected environment by no id");
  return { roles: edited, instanceRoles, protected: ids };
}

function legacyKey(seed: Uint8Array): { id: string; key: Buffer } {
  const key = Buffer.from(hkdfSync('sha256', seed, new Uint8Array(0), 'coffre.audit.vault.v2', 32));
  return { id: `vault:${createHash('sha256').update(key).digest('hex').slice(0, 16)}`, key };
}

const FIELDS = ['seq', 'author', 'keyId', 'occurredAt', 'actor', 'action', 'decision', 'code', 'subjectPrincipal', 'projectId', 'environmentId', 'secretId', 'secretVersionId', 'operationId', 'requestId', 'sourceIp', 'relatedSeq', 'metadata'] as const;

export const LEGACY_ACTIONS = ['policy.change', 'settings.change'] as const;

export type Archived = Record<(typeof FIELDS)[number], string | number | bigint | Date | null> & { keyId: string; metadata: string; prevHash: Uint8Array; mac: Uint8Array };

export function legacyPolicy(signingKeys: readonly Uint8Array[], newest: { policy: Archived | null; settings: Archived | null }) {
  const keys = signingKeys.map(legacyKey);
  const edits = editsOf(vouched(keys, 'policy.change', newest.policy));
  const stored = vouched(keys, 'settings.change', newest.settings);
  const settings = stored === null ? EVERYWHERE : stored.serviceAccounts;
  if (!isScope(settings)) throw new Error("0.14's newest settings.change holds no service account setting");
  return { edits, settings };
}

function vouched(keys: { id: string; key: Buffer }[], action: string, entry: Archived | null): JsonObject | null {
  if (entry === null) return null;
  const key = keys.find((candidate) => candidate.id === entry.keyId);
  const mac = createHmac('sha256', key?.key ?? Buffer.alloc(32)).update('coffre.audit.mac.v2').update(entry.prevHash);
  for (const field of FIELDS) {
    const value = entry[field] === null ? null : Buffer.from(String(entry[field]), 'utf8');
    const length = Buffer.alloc(4);
    length.writeInt32BE(value === null ? -1 : value.length);
    mac.update(length);
    if (value !== null) mac.update(value);
  }
  if (key === undefined || entry.mac.length !== 32 || !timingSafeEqual(mac.digest(), entry.mac)) {
    throw new Error(`0.14's newest ${action}, entry ${String(entry.seq)} of audit_archive, does not carry its vault's MAC: it was written behind 0.14, or the vault is given another signing key than 0.14's`);
  }
  return parseJson(entry.metadata) as JsonObject;
}
