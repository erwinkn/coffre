// What the vault's keys vouch for in a database at rest, with no vault or
// signer running: `coffre verify backup` and `coffre restore` hold a restored
// copy to it (docs/restore.md, "What a backup holds, and what the checks prove"). Pure: the caller reads the rows,
// and nothing here opens a connection. Each rule is the vault's own, not a
// copy: its keys as its configuration takes them (`kek`, `signingKeys`), the
// head's text (`headText`, `HEAD_SIGNED_SQL`), an entry's leaf (`leafSql`),
// the rows sealed (`sealedBy`), an entry's MAC (`entryOf`), a value's
// context (`contextOf`), and a 0.14 value and policy as the adoption opens
// and reads them.
import { KekRegistry } from '@coffre/core/kek';

import { key32, kek, signingKeys } from './config.ts';
import { type Archived, legacyPolicy } from './adopt.ts';
import { entryOf } from './entry.ts';
import { checked, fromWire, keyOf, nameOf, sealedBy, shapeOf, type Key, type Sealed, type Wire } from './rows.ts';
import { headText, MIRRORED } from './signer.ts';

export { LEGACY_ACTIONS, openedFrom014, type Archived, type Version014 } from './adopt.ts';
export { leafSql } from './entry.ts';
export { ADOPTION, HEAD_SIGNED_SQL } from './signer.ts';
export { contextOf } from './value.ts';

/**
 * The vault's own keys, as its configuration names them (`VaultConfig`):
 * each vault key it holds, by its ID, the current one and those in
 * `previousKeks`, and its `signingKey` if it has one. A key a key service
 * holds is not among them: it never leaves the service.
 */
export type Given = { keks: readonly { id: string; key: string }[]; signingKey?: string };

/** What the vault does with the keys given: the keys its MACs are under, each with what it is, and the vault keys that open values. */
export type VaultKeys = {
  macs: readonly { key: Key; what: string }[];
  /** Its signing keys, as its configuration resolves them (`signingKeys` in config.ts): what 0.14's vault MACed its entries under. */
  signingKeys: readonly Uint8Array[];
  /** The vault keys given, by the IDs the rows name; null with none given, and once wiped. */
  readonly keks: KekRegistry | null;
  /**
   * Zero the keys this holds as bytes, and let go of the vault keys, which
   * Node holds as KeyObjects that no code can zero: they go with the last
   * reference to them, and with the process.
   */
  wipe(): void;
};

/**
 * The keys a vault configured with `given` holds, by the configuration's
 * own rules (config.ts): its MACs are under `signingKey` and the key each
 * vault key derives, and each vault key opens what its ID wrapped. A key
 * given as one is never taken as the other, as the vault takes neither.
 */
export function vaultKeys(given: Given): VaultKeys {
  const keks = given.keks.map((entry) => kek(entry));
  const own = given.signingKey === undefined ? null : key32(given.signingKey, 'the signing key');
  const seeds = keks.length > 0 ? signingKeys(given.signingKey, keks) : own === null ? [] : [own];
  const macs = seeds.map((seed) => {
    const of = keks.find((entry) => entry.signingKey?.equals(seed));
    return { key: keyOf(seed), what: own?.equals(seed) ? 'its signingKey' : `the key derived from vault key ${of!.provider.keyId}` };
  });
  const [current, ...previous] = keks.map((entry) => entry.provider);
  let registry = current === undefined ? null : new KekRegistry(current, previous);
  return {
    macs,
    signingKeys: seeds,
    get keks() {
      return registry;
    },
    wipe() {
      for (const buffer of [own, ...seeds, ...keks.map((entry) => entry.signingKey), ...macs.flatMap(({ key }) => [key.id, key.rows, key.entries])]) buffer?.fill(0);
      registry = null;
      keks.length = 0;
    },
  };
}

/** `log_head` as the signer writes it: sizes, roots in hex, the first use kept, when it signed (ms, null for no number) and its MAC in hex. */
export type Head = { size: number; keptSize: number; keptRoot: string; agingSize: number; agingRoot: string; agingFrom: number; signedAt: number | null; mac: string };

/** `log_head` from what `HEAD_SIGNED_SQL` reads of it, and its MAC in hex. */
export function headOf(signed: readonly unknown[], mac: string): Head {
  const [size, keptSize, keptRoot, agingSize, agingRoot, agingFrom, signedAt] = signed as [number, number, string, number, string, number, number | null];
  return { size, keptSize, keptRoot, agingSize, agingRoot, agingFrom, signedAt, mac };
}

/** Which of the vault's keys the head's MAC is under, as `VaultKeys` names it, or null: none, so a vault deployed with them takes nothing from this database. */
export function headSignedBy(keys: VaultKeys, head: Head): string | null {
  // A time with no number reads as null, as the signer's own read gives it (`HEAD_SIGNED`): not the one signed, like any other.
  const { mac, ...signed } = head as Head & { signedAt: number };
  const key = checked(keys.macs.map((given) => given.key), (key) => key.entries, headText(signed), Buffer.from(mac, 'hex'));
  return key === undefined ? null : keys.macs.find((given) => given.key === key)!.what;
}

/** Every table whose rows carry the vault's MAC, by its name: those the signer mirrors. */
export const SEALED: ReadonlyMap<string, Sealed> = new Map(MIRRORED.map((table) => [shapeOf(table).name, table]));

/** A sealed row, as `to_jsonb` gives it: its name, as the log and the signer's mirror name it, and whether its MAC is the vault's. */
export function sealedRow(keys: VaultKeys, table: Sealed, wire: Wire): { name: string; sealed: boolean } {
  const row = fromWire(table, wire);
  return { name: nameOf(table, row), sealed: sealedBy(keys.macs.map((given) => given.key), table, row as never) !== undefined };
}

/** Whether an entry that waits in `log_pending` carries the vault's MAC: the signer signs it, or refuses it as `forged`. */
export function entrySigned(keys: VaultKeys, row: { kept: boolean; body: string; mac: Uint8Array }): boolean {
  return entryOf(keys.macs.map((given) => given.key), row) !== undefined;
}

/**
 * 0.14's newest entry its vault allowed with the action `$1` (`LEGACY_ACTIONS`),
 * as the adoption reads it: each field its MAC covers as text, as it reads them.
 */
export const NEWEST_014_SQL = `SELECT seq::text, author, key_id AS "keyId", occurred_at::text AS "occurredAt", actor, action, decision, code,
  subject_principal AS "subjectPrincipal", project_id::text AS "projectId", environment_id::text AS "environmentId", secret_id::text AS "secretId",
  secret_version_id::text AS "secretVersionId", operation_id::text AS "operationId", request_id AS "requestId", source_ip AS "sourceIp",
  related_seq::text AS "relatedSeq", metadata, prev_hash AS "prevHash", mac
  FROM audit_archive WHERE author = 'vault' AND action = $1 AND decision = 'allow' ORDER BY seq DESC LIMIT 1`;

/**
 * Whether the vault, given `keys`, adopts the policy 0.14 left: its newest
 * `policy.change` and `settings.change` (`NEWEST_014_SQL`), each null for
 * none, carry its vault's MAC under one of the signing keys and read as a
 * policy, as the adoption requires (`legacyPolicy`). Throws its reason
 * otherwise: the adoption would stop there.
 */
export function legacyPolicyHolds(keys: VaultKeys, newest: { policy: Archived | null; settings: Archived | null }): void {
  legacyPolicy(keys.signingKeys, newest);
}
