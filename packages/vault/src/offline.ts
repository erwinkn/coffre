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

export type Given = { keks: readonly { id: string; key: string }[]; signingKey?: string };

export type VaultKeys = {
  macs: readonly { key: Key; what: string }[];
  signingKeys: readonly Uint8Array[];
  readonly keks: KekRegistry | null;
  wipe(): void;
};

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

export type Head = { size: number; keptSize: number; keptRoot: string; agingSize: number; agingRoot: string; agingFrom: number; signedAt: number | null; mac: string };

export function headOf(signed: readonly unknown[], mac: string): Head {
  const [size, keptSize, keptRoot, agingSize, agingRoot, agingFrom, signedAt] = signed as [number, number, string, number, string, number, number | null];
  return { size, keptSize, keptRoot, agingSize, agingRoot, agingFrom, signedAt, mac };
}

export function headSignedBy(keys: VaultKeys, head: Head): string | null {
  const { mac, ...signed } = head as Head & { signedAt: number };
  const key = checked(keys.macs.map((given) => given.key), (key) => key.entries, headText(signed), Buffer.from(mac, 'hex'));
  return key === undefined ? null : keys.macs.find((given) => given.key === key)!.what;
}

export const SEALED: ReadonlyMap<string, Sealed> = new Map(MIRRORED.map((table) => [shapeOf(table).name, table]));

export function sealedRow(keys: VaultKeys, table: Sealed, wire: Wire): { name: string; sealed: boolean } {
  const row = fromWire(table, wire);
  return { name: nameOf(table, row), sealed: sealedBy(keys.macs.map((given) => given.key), table, row as never) !== undefined };
}

export function entrySigned(keys: VaultKeys, row: { kept: boolean; body: string; mac: Uint8Array }): boolean {
  return entryOf(keys.macs.map((given) => given.key), row) !== undefined;
}

export const NEWEST_014_SQL = `SELECT seq::text, author, key_id AS "keyId", occurred_at::text AS "occurredAt", actor, action, decision, code,
  subject_principal AS "subjectPrincipal", project_id::text AS "projectId", environment_id::text AS "environmentId", secret_id::text AS "secretId",
  secret_version_id::text AS "secretVersionId", operation_id::text AS "operationId", request_id AS "requestId", source_ip AS "sourceIp",
  related_seq::text AS "relatedSeq", metadata, prev_hash AS "prevHash", mac
  FROM audit_archive WHERE author = 'vault' AND action = $1 AND decision = 'allow' ORDER BY seq DESC LIMIT 1`;

export function legacyPolicyHolds(keys: VaultKeys, newest: { policy: Archived | null; settings: Archived | null }): void {
  legacyPolicy(keys.signingKeys, newest);
}
