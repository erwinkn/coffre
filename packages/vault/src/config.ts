import { isPasskeyPolicy, type PasskeyPolicy } from '@coffre/core/passkeys';
import { derivedSigningKey, KekRegistry, LocalKekProvider, type KekProvider } from '@coffre/core/kek';

import type { Workloads } from './caller.ts';
import type { SignerAlert } from './signer-host.ts';

export type BulkLimit = { count: number; windowMs: number };

export const DEFAULT_BULK_LIMIT: BulkLimit = { count: 1000, windowMs: 15 * 60_000 };

export const MAX_BULK_WINDOW_MINUTES = 24 * 60;

export const DEFAULT_MEMORY_SECONDS = 2;
export const MAX_MEMORY_SECONDS = 600;
export const MAX_OUTAGE_SECONDS = 3600;

export type ResolvedVaultConfig = {
  passkeys: PasskeyPolicy;
  keks: KekRegistry;
  owners: readonly string[];
  signingKeys: readonly Uint8Array[];
  bulkLimit: BulkLimit;
  memorySeconds: number;
  outageSeconds: number;
  workloads: Workloads;
  keepUsesDays: number | null;
};

export type Kek = { id: string; key: string } | KekProvider;

export type VaultConfig = {
  passkeys?: PasskeyPolicy;
  kek: Kek;
  previousKeks?: readonly Kek[];
  signingKey?: string;
  bulkLimit?: { count: number; windowMinutes: number };
  memorySeconds?: number;
  outageSeconds?: number;
  workloads: { noReads?: boolean; useOnly?: boolean } | null;
  log?: { keepUsesDays?: number | null };
  alert?: (alert: SignerAlert) => void | Promise<void>;
  people?: 'gone in 0.10: mark keys sensitive (coffre mark <env> sensitive), and let roles say who reads the rest';
} & Owners;

type Owners =
  | { owners: readonly string[]; bootstrapOwners?: never; rootAdmins?: never }
  | {
      bootstrapOwners: readonly string[];
      owners?: never;
      rootAdmins?: never;
    }
  | {
      rootAdmins: readonly string[];
      owners?: never;
      bootstrapOwners?: never;
    };

export function key32(value: string, what: string): Buffer {
  const raw = Buffer.from(value, 'base64');
  if (raw.length !== 32) throw new Error(`${what} must be 32 bytes, base64; got ${raw.length} bytes`);
  return raw;
}

const KEK_ID = /^[A-Za-z0-9._-]{1,64}$/;
const KEK_PROVIDER = /^[a-z0-9][a-z0-9-]{0,31}$/;
const KEK_NAME = /^[\x21-\x7e]{1,255}$/;

export { derivedSigningKey };

export function kek(entry: Kek): { provider: KekProvider; signingKey: Buffer | null } {
  if (!('wrap' in entry)) {
    const { id, key } = entry;
    if (!KEK_ID.test(id)) throw new Error(`the vault key's ID "${id}" (kek.id) must be 1-64 letters, digits, dots, dashes or underscores`);
    const raw = key32(key, `the vault key ${id}`);
    try {
      return { provider: new LocalKekProvider(raw, id), signingKey: derivedSigningKey(raw) };
    } finally {
      raw.fill(0);
    }
  }
  const { provider, keyId, keyVersion } = entry;
  if (typeof provider !== 'string' || !KEK_PROVIDER.test(provider)) {
    throw new Error(`a key service's name (kek.provider) must be 1-32 lowercase letters, digits or dashes; got "${String(provider)}"`);
  }
  if (typeof keyId !== 'string' || !KEK_NAME.test(keyId) || typeof keyVersion !== 'string' || !KEK_NAME.test(keyVersion)) {
    throw new Error(`vault key ${provider}: keyId and keyVersion must be 1-255 visible ASCII characters`);
  }
  if (typeof entry.wrap !== 'function' || typeof entry.unwrap !== 'function') {
    throw new Error(`vault key ${provider}:${keyId} needs wrap() and unwrap()`);
  }
  return { provider: entry, signingKey: null };
}

export function resolveVaultConfig(config: VaultConfig): ResolvedVaultConfig {
  if ('people' in config && config.people !== undefined) {
    throw new Error(
      `people is gone in 0.10 (it was ${JSON.stringify(config.people)}): each key says who sees it now. Remove people, mark the keys no person may read sensitive ` +
        '(coffre mark <env> sensitive, or coffre set <env>/<KEY> --sensitive), and let roles say who reads the rest',
    );
  }
  const { passkeys = 'off' } = config;
  if (!isPasskeyPolicy(passkeys)) throw new TypeError('passkeys must be off, optional or required');
  const primary = kek(config.kek);
  const previousEntries = (config.previousKeks ?? []).map(kek);
  const keks = [primary, ...previousEntries];
  const current = primary.provider;
  const previous = previousEntries.map((entry) => entry.provider);
  const refs = [current, ...previous].map(({ provider, keyId }) => `${provider}:${keyId}`);
  const twice = refs.find((ref, i) => refs.indexOf(ref) !== i);
  if (twice !== undefined) throw new Error(`two vault keys share an id: ${twice}`);
  return {
    passkeys,
    keks: new KekRegistry(current, previous),
    owners: checkOwners(config.owners ?? config.bootstrapOwners ?? config.rootAdmins ?? []),
    signingKeys: signingKeys(config.signingKey, keks),
    bulkLimit: config.bulkLimit === undefined ? DEFAULT_BULK_LIMIT : checkBulkLimit(config.bulkLimit),
    memorySeconds: checkMemory(config.memorySeconds ?? DEFAULT_MEMORY_SECONDS),
    outageSeconds: checkOutage(config.outageSeconds ?? 0),
    workloads: config.workloads == null ? null : { noReads: config.workloads.noReads === true, useOnly: config.workloads.useOnly === true },
    keepUsesDays: checkKeepUsesDays(config.log?.keepUsesDays),
  };
}

export function signingKeys(given: string | undefined, keks: { provider: KekProvider; signingKey: Buffer | null }[]): Buffer[] {
  const derived = keks.flatMap((entry) => (entry.signingKey === null ? [] : [entry.signingKey]));
  const first = keks[0];
  let signing: Buffer;
  if (given !== undefined) signing = key32(given, 'the signing key');
  else if (first !== undefined && first.signingKey !== null) signing = first.signingKey;
  else {
    const { provider, keyId } = first !== undefined ? first.provider : { provider: 'unknown', keyId: 'unknown' };
    throw new Error(
      `signingKey is required with the ${provider} vault key ${keyId}: the vault derives its signing key only from a vault key it holds, ` +
        'and a key service never hands its key over. Set signingKey to 32 random bytes, base64 (openssl rand -base64 32), and keep it with the vault key.',
    );
  }
  return [signing, ...derived].filter((key, i, all) => all.findIndex((other) => other.equals(key)) === i);
}

function checkKeepUsesDays(days: number | null | undefined): number | null {
  if (days === undefined) return 90;
  if (days !== null && !(Number.isFinite(days) && days > 0)) throw new Error(`log.keepUsesDays must be a number of days above 0, or null to keep every use; got ${String(days)}`);
  return days;
}

function checkBulkLimit({ count, windowMinutes }: { count: number; windowMinutes: number }): BulkLimit {
  if (!Number.isInteger(count) || count < 1 || !(windowMinutes > 0) || windowMinutes > MAX_BULK_WINDOW_MINUTES) {
    throw new Error(`bulkLimit needs a whole count of at least 1 and a window above 0 minutes, a day (${MAX_BULK_WINDOW_MINUTES}) at most`);
  }
  return { count, windowMs: windowMinutes * 60_000 };
}

function checkMemory(seconds: number): number {
  if (!(seconds >= 0 && seconds <= MAX_MEMORY_SECONDS)) throw new Error(`memorySeconds is 0 to ${MAX_MEMORY_SECONDS} seconds`);
  return seconds;
}

function checkOutage(seconds: number): number {
  if (!(seconds >= 0 && seconds <= MAX_OUTAGE_SECONDS)) throw new Error(`outageSeconds is 0 to ${MAX_OUTAGE_SECONDS} seconds`);
  return seconds;
}

function isHumanEmail(value: string): boolean {
  if (value.length > 254) return false;

  const parts = value.split('@');
  if (parts.length !== 2) return false;
  const [local, domain] = parts;
  if (
    local === undefined ||
    domain === undefined ||
    local.length === 0 ||
    local.length > 64 ||
    local.startsWith('.') ||
    local.endsWith('.') ||
    local.includes('..') ||
    !/^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+$/.test(local)
  ) {
    return false;
  }

  const labels = domain.split('.');
  if (labels.length < 2) return false;
  return labels.every(
    (label) =>
      label.length > 0 &&
      label.length <= 63 &&
      /^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/.test(label),
  );
}

export function checkOwners(emails: readonly string[]): string[] {
  const owners = [...new Set(emails.map((entry) => entry.trim()).filter((entry) => entry.length > 0))];
  if (owners.length === 0) {
    throw new Error('owners must name at least one email, or nobody can manage coffre');
  }
  const invalid = owners.find((entry) => !isHumanEmail(entry));
  if (invalid) {
    throw new Error(`owners must be human email identities; invalid: ${invalid}`);
  }
  return [...new Set(owners.map((entry) => entry.toLowerCase()))];
}
