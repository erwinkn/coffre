import { EVERYWHERE, INSTANCE_ROLES, ROLES, type RoleDefinition } from '@coffre/core/access';
import { asUserPrincipalId } from '@coffre/core/brands';
import { ENVELOPE_VERSION } from '@coffre/core/envelope';
import type { Database, Transaction } from '@coffre/db';
import { rowsOf } from '@coffre/db/dialect';
import { passkeys, policy, principals, proxyRoutes, roles } from '@coffre/db/schema';
import { sql } from 'drizzle-orm';

import type { ResolvedVaultConfig } from './config.ts';
import { CHANGE_LOCK, type Running } from './change.ts';
import { pending } from './entry.ts';
import { checked, fromWire, seal, shapeOf, toWire, type Key, type Wire } from './rows.ts';
import { ADOPTION, HEAD_SIGNED, MIRRORED, type Signer } from './signer.ts';

const VAULT = 'system:vault';

export const UNFINISHED_UPGRADE_SQL = `SELECT EXISTS (SELECT FROM audit_archive) OR EXISTS (SELECT FROM secret_versions WHERE envelope_version <> ${ENVELOPE_VERSION}) AS unfinished`;
export const UNFINISHED_UPGRADE = 'finish the upgrade from 0.14 with a 0.16 vault before using 0.17';

export type Adopting = Pick<ResolvedVaultConfig, 'keks' | 'owners' | 'signingKeys'>;

export async function adopt(signer: Signer, vault: Pick<Running, 'db' | 'keys' | 'now'>, config: Adopting): Promise<number | false> {
  const entry = await vault.db.transaction(async (tx) => {
    await tx.execute(sql`SELECT pg_advisory_xact_lock(${sql.raw(String(CHANGE_LOCK))})`);
    const [row] = await rowsOf<{ begun: boolean }>(tx, sql`SELECT EXISTS (SELECT FROM log_head WHERE kept_size > 0) OR EXISTS (SELECT FROM log) OR EXISTS (SELECT FROM log_pending) AS begun`);
    if (row?.begun) return null;
    if (!signer.blank) throw new Error('the database shows no log, and its signer has signed one or is told of one: someone emptied it; it is not adopted again');
    const [upgrade] = await rowsOf<{ unfinished: boolean }>(tx, sql.raw(UNFINISHED_UPGRADE_SQL));
    if (upgrade?.unfinished) throw new Error(UNFINISHED_UPGRADE);

    const at = new Date(vault.now());
    const written = [...roleRows(false, ROLES), ...roleRows(true, INSTANCE_ROLES)];
    await tx.insert(roles).values(written);
    await tx.insert(policy).values({ onlyRow: true, serviceAccounts: JSON.stringify(EVERYWHERE), workloadsFrozenAt: null, changedAt: at, changedBy: VAULT });
    if (config.owners.length > 0) {
      const named = config.owners.map((email) => ({ id: asUserPrincipalId(`user:${email}`), status: 'active' as const, role: 'owner', scope: null, generation: 0, passkeys: null, passkeysResetAt: null, createdAt: at, createdBy: VAULT, statusChangedAt: at, statusChangedBy: VAULT, frozenAt: null }));
      const kept = sql`${principals.status} = 'active'`;
      await tx.insert(principals).values(named).onConflictDoUpdate({
        target: principals.id,
        set: { role: 'owner', scope: null, status: 'active', statusChangedAt: sql`CASE WHEN ${kept} THEN ${principals.statusChangedAt} ELSE excluded.status_changed_at END`, statusChangedBy: sql`CASE WHEN ${kept} THEN ${principals.statusChangedBy} ELSE excluded.status_changed_by END` },
      });
    }
    await tx.execute(sql`UPDATE secrets SET nature = 'sensitive' WHERE current_version IS NOT NULL`);
    const [key] = vault.keys;
    if (key === undefined) throw new Error('adoption requires a signing key');
    const sealed = await Promise.all(MIRRORED.map(async (table) => [shapeOf(table).name, await sealAll(tx, key, table)] as const));
    const counts = { secret_versions: 0, ...Object.fromEntries(sealed) };
    const first = pending(
      key,
      { kept: true, action: ADOPTION, actor: null, credential: null, request: null, ip: null, objects: [], detail: { archive: null, rows: counts } },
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

async function sealAll(tx: Transaction, key: Running['keys'][number], table: (typeof MIRRORED)[number]): Promise<number> {
  const shape = shapeOf(table);
  const found = await rowsOf<{ row: Wire }>(tx, sql`SELECT to_jsonb(${table}) AS row FROM ${table}`);
  if (found.length === 0) return 0;
  if (table === passkeys) throw new Error('a database awaiting adoption already contains passkeys');
  if (table === proxyRoutes) throw new Error('a database awaiting adoption already contains proxy routes');
  const macs = found.map(({ row: wire }) => {
    const row = fromWire(table, wire);
    return { ...toWire(table, row, shape.key), mac: `\\x${seal(key, table, row).toString('hex')}` };
  });
  const onKey = sql.join(shape.key.map(({ name }) => sql`${table}.${sql.identifier(name)} = j.${sql.identifier(name)}`), sql` AND `);
  await tx.execute(sql`UPDATE ${table} SET mac = j.mac FROM jsonb_populate_recordset(null::${table}, ${JSON.stringify(macs)}::jsonb) j WHERE ${onKey}`);
  return found.length;
}

function roleRows(instance: boolean, definitions: Readonly<Record<string, RoleDefinition>>) {
  return Object.entries(definitions).map(([id, definition]) => ({ instance, id, name: definition.name, description: definition.description, permissions: [...definition.permissions], protected: [...definition.protected] }));
}
