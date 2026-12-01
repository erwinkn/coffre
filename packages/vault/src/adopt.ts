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

/**
 * The vault's adoption of a database: what the upgrade needs the vault's
 * keys for, which `coffre migrate` does not hold, in one transaction. The migration left 0.14's rows
 * reshaped, every starred one with an empty MAC; a fresh install's are
 * empty. The adoption
 *
 * 1. writes the roles, the policy row, which environments are protected and
 *    whether the instance is frozen, from 0.14's newest `policy.change` and
 *    `settings.change`, each held to 0.14's vault MAC, and makes the Owners
 *    the configuration names;
 * 2. wraps each version's data key again, as envelope format 2, which names
 *    its number and whether it is plain;
 * 3. MACs every starred row, writing on each secret's row, in the same
 *    statement, the nature its current value opened as;
 * 4. writes the log's first entry, which pins 0.14's chain and counts what
 *    it adopted.
 *
 * Then the signer, taking that first entry, fills its mirror from the rows
 * (`sign` in signer.ts). Until it has, the database is not `adopted`.
 *
 * The signer's object calls it, for the signer, at the vault's first call
 * (`adopt` in signer-host.ts): what says the database is new is that signer,
 * which has signed nothing, and not the database, whose writer could empty
 * its log and have rows they planted adopted.
 */

/** Who wrote what the vault writes of itself, as 0.14 named it. */
const VAULT = 'system:vault';

/** What the adoption needs of the vault's configuration: its keys, and its Owners. */
export type Adopting = Pick<ResolvedVaultConfig, 'keks' | 'owners' | 'signingKeys'>;

/**
 * Adopt the database for `signer`, unless it began a log already: then
 * nothing is done, and the answer is false. Otherwise how many rows it found
 * there, which it did not write: none on a fresh install. Taken under the change lock,
 * so two calls at once adopt once: the second waits, then finds the first's
 * entry. Throws, having written nothing, on anything it cannot vouch for,
 * and on a database that shows no log to a signer that has signed one.
 */
export async function adopt(signer: Signer, vault: Pick<Running, 'db' | 'keys' | 'now'>, config: Adopting): Promise<number | false> {
  const entry = await vault.db.transaction(async (tx) => {
    await tx.execute(sql`SELECT pg_advisory_xact_lock(${sql.raw(String(CHANGE_LOCK))})`);
    // An entry waiting is a log begun, as much as a head that holds one: one adopted and not yet signed. A head
    // alone, of no entry, is the signer's refusal of what waited before anything was adopted.
    const [{ begun }] = await rowsOf<{ begun: boolean }>(tx, sql`SELECT EXISTS (SELECT FROM log_head WHERE kept_size > 0) OR EXISTS (SELECT FROM log) OR EXISTS (SELECT FROM log_pending) AS begun`);
    if (begun) return null;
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
    // One deleted, or in a project deleted, stays as 0.14 held it: protecting nothing.
    if (edits.protected.length > 0) {
      const deleted = tx.select({ id: projects.id }).from(projects).where(tombstone(projects.slug));
      await tx.update(environments).set({ protected: true }).where(and(inArray(environments.id, edits.protected), not(tombstone(environments.slug)), notInArray(environments.projectId, deleted)));
    }
    if (config.owners.length > 0) {
      const named = config.owners.map((email) => ({ id: `user:${email}`, status: 'active', role: 'owner', scope: null, generation: 0, passkeys: null, passkeysResetAt: null, createdAt: at, createdBy: VAULT, statusChangedAt: at, statusChangedBy: VAULT, frozenAt: null }));
      // One the deployment names is an Owner of the whole instance, brought back if removed, as 0.14 made one at each start.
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
    // A secret's row says what its current value is as the value opened, whatever the migration or a writer since left
    // there, written in the statement that writes its MAC (`sealAll`). One it did not open, erased or never 0.14's, is
    // taken as sensitive, the nature that hands it to the fewest.
    const opened = new Map(wrapped.map(({ secret, number, nature }) => [`${secret} ${number}`, nature]));
    const natures: Amend = { columns: ['nature'], row: (row) => ({ ...row, nature: row.currentVersion === null ? null : (opened.get(`${String(row.id)} ${String(row.currentVersion)}`) ?? 'sensitive') }) };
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
    // What it counts and did not write: the roles, the policy row and the Owners are its own.
    const all = Object.values(counts).reduce((sum, n) => sum + n, 0);
    return { first, found: all - written.length - 1 - config.owners.length };
  });
  if (entry === null) return false;
  await signer.wake(entry.first.hash);
  return entry.found;
}

/**
 * Whether the vault may serve: the adoption's entry is signed, and the
 * signer's mirror filled. Its head says so, under the MAC of one of `keys`:
 * a head a writer of the database planted is no word of the vault's.
 */
export async function adopted(db: Database, keys: readonly Key[]): Promise<boolean> {
  const [head] = await rowsOf<{ signed: unknown[]; mac: Uint8Array }>(db, sql`SELECT ${HEAD_SIGNED} AS signed, mac FROM log_head WHERE kept_size > 0`);
  return head !== undefined && checked(keys, (key) => key.entries, `head\n${JSON.stringify(head.signed)}`, head.mac) !== undefined;
}

/** What the adoption writes on each row of a table as it seals it: those columns, by name, as `row` gives them. */
type Amend = { columns: readonly string[]; row: (row: Record<string, unknown>) => Record<string, unknown> };

/**
 * MAC every row of `table` as it stands, with what `amend` writes on it: how
 * many. One statement to read them, one to write their MACs and those
 * columns. A row a writer changes between the two is left with a MAC over
 * what was read, which it no longer holds: no row.
 */
async function sealAll(tx: Transaction, key: Running['keys'][number], table: (typeof MIRRORED)[number], amend?: Amend): Promise<number> {
  const shape = shapeOf(table);
  const written = shape.columns.filter(({ name }) => amend?.columns.includes(name) === true);
  const found = await rowsOf<{ row: Wire }>(tx, sql`SELECT to_jsonb(${table}) AS row FROM ${table}`);
  if (found.length === 0) return 0;
  // No legacy database had proxy routes. Only an authenticated save may seal one.
  if (table === passkeys) throw new Error('a database awaiting adoption already contains passkeys');
  if (table === proxyRoutes) throw new Error('a database awaiting adoption already contains proxy routes');
  const macs = found.map(({ row: wire }) => {
    const read: object = fromWire(table, wire);
    const row = amend === undefined ? read : amend.row(read as Record<string, unknown>);
    return { ...toWire(table, row, [...shape.key, ...written]), mac: `\\x${seal(key, table, row).toString('hex')}` };
  });
  const onKey = sql.join(shape.key.map(({ name }) => sql`${table}.${sql.identifier(name)} = j.${sql.identifier(name)}`), sql` AND `);
  const set = sql.join([sql`mac = j.mac`, ...written.map(({ name }) => sql`${sql.identifier(name)} = j.${sql.identifier(name)}`)], sql`, `);
  await tx.execute(sql`UPDATE ${table} SET ${set} FROM jsonb_populate_recordset(null::${table}, ${JSON.stringify(macs)}::jsonb) j WHERE ${onKey}`);
  return found.length;
}

/**
 * Each version 0.14 wrote, its data key wrapped again as format 2: opened
 * under what 0.14's wrap names (its secret, a personal config's owner,
 * whether it is sensitive), its value decrypted, and wrapped under its
 * number and, for one 0.14 marked plain, as plain. 0.14 knew a plain value
 * only by its `plaintext` column, which nothing protects, so one is taken as
 * plain only if its value is that column's. A version 0.14 erased, with no
 * ciphertext and no key, has nothing to wrap, and keeps its label. With
 * each, its nature as it opened, which its secret's row takes when it is
 * the current one.
 */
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

/** A version as 0.14 wrote it: what its wrap and its value are bound to. */
export type Version014 = Pick<typeof secretVersions.$inferSelect, 'secretId' | 'version' | 'sensitive' | 'kekProvider' | 'kekId' | 'kekVersion' | 'wrappedDek' | 'iv' | 'authTag' | 'ciphertext' | 'plaintext'>;

/**
 * A version 0.14 wrote, opened as the adoption opens it: its data key
 * unwrapped under what 0.14's wrap names, its value decrypted, and one
 * marked plain held to its `plaintext` column. The data key, for the caller
 * to wrap again and wipe; it throws, naming the version, on one that does
 * not open. `coffre verify backup --keys` opens them so too, on a database
 * the vault has not adopted yet.
 */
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

/**
 * What 0.14's `policy.change` keeps (`PolicyEdits` in its vault): the roles
 * an Owner edited or made, each whole, and the protected environments. A
 * role as it ships is in none: its definition is the code's. None, for an
 * instance whose policy nobody changed.
 */
function editsOf(metadata: Record<string, unknown> | null): { roles: Record<string, RoleDefinition>; instanceRoles: Record<string, RoleDefinition>; protected: string[] } {
  if (metadata === null) return { roles: {}, instanceRoles: {}, protected: [] };
  const { roles: edited, instanceRoles, protected: places } = (metadata.policy ?? {}) as { roles?: unknown; instanceRoles?: unknown; protected?: unknown };
  const definitions = (table: unknown): table is Record<string, RoleDefinition> => typeof table === 'object' && table !== null && Object.values(table).every((definition) => definitionProblem(definition as RoleDefinition) === null);
  if (!definitions(edited) || !definitions(instanceRoles) || !Object.keys(instanceRoles).every(isInstanceRole) || !Array.isArray(places)) throw new Error("0.14's newest policy.change holds no policy");
  const ids = places.map((place) => (place as { environmentId?: unknown } | null)?.environmentId);
  if (!ids.every((id): id is string => typeof id === 'string' && UUID.test(id))) throw new Error("0.14's newest policy.change names a protected environment by no id");
  return { roles: edited, instanceRoles, protected: ids };
}

// 0.14's audit chain (its @coffre/core/audit), as much of it as checks that an entry is its vault's.

/** 0.14's vault log key from one of the vault's signing keys, and the id its entries record. */
function legacyKey(seed: Uint8Array): { id: string; key: Buffer } {
  const key = Buffer.from(hkdfSync('sha256', seed, new Uint8Array(0), 'coffre.audit.vault.v2', 32));
  return { id: `vault:${createHash('sha256').update(key).digest('hex').slice(0, 16)}`, key };
}

/** What an entry's MAC covers, in its order, after its previous hash. */
const FIELDS = ['seq', 'author', 'keyId', 'occurredAt', 'actor', 'action', 'decision', 'code', 'subjectPrincipal', 'projectId', 'environmentId', 'secretId', 'secretVersionId', 'operationId', 'requestId', 'sourceIp', 'relatedSeq', 'metadata'] as const;

/** The entries of 0.14's the adoption takes its policy from: the newest its vault allowed with each action. */
export const LEGACY_ACTIONS = ['policy.change', 'settings.change'] as const;

/** An entry of 0.14's audit chain, as `audit_archive` holds it: what its MAC covers, each field as its text reads (`String`). */
export type Archived = Record<(typeof FIELDS)[number], unknown> & { keyId: string; metadata: string; prevHash: Uint8Array; mac: Uint8Array };

/**
 * The policy the adoption writes, from 0.14's newest `policy.change` and
 * `settings.change` (`LEGACY_ACTIONS`), each null for none: each held to its
 * vault's MAC under one of `signingKeys`, the vault's, then read. Throws on
 * one it cannot vouch for or read, as the adoption stops on it. `coffre
 * verify backup --keys` holds a database the vault has not adopted yet to
 * it too.
 */
export function legacyPolicy(signingKeys: readonly Uint8Array[], newest: { policy: Archived | null; settings: Archived | null }) {
  const keys = signingKeys.map(legacyKey);
  const edits = editsOf(vouched(keys, 'policy.change', newest.policy));
  const stored = vouched(keys, 'settings.change', newest.settings);
  const settings = stored === null ? EVERYWHERE : stored.serviceAccounts;
  if (!isScope(settings)) throw new Error("0.14's newest settings.change holds no service account setting");
  return { edits, settings };
}

/**
 * 0.14's newest entry with `action`, by what it holds, once held to its
 * MAC: HMAC-SHA256 over a domain, the previous hash, then each field, its
 * length first (-1 for null), numbers in decimal. One in the vault's name it
 * did not write stops the adoption: a tripwire for a vault given another
 * signing key than 0.14's, not a defence, since a writer can delete the
 * entry instead.
 */
function vouched(keys: { id: string; key: Buffer }[], action: string, entry: Archived | null): Record<string, unknown> | null {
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
  return JSON.parse(entry.metadata) as Record<string, unknown>;
}
