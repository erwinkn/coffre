import type { Vault } from '@coffre/core/vault';
import type { Database } from '@coffre/db';

import { openVault, type PreparedVault, type VaultOptions } from './vault.ts';

export const METHODS = ['use', 'peek', 'caller', 'change', 'weigh', 'about'] as const satisfies readonly (keyof Vault)[];
export type AllCalls = Exclude<keyof Vault, (typeof METHODS)[number]> extends never ? true : never;
const _all: AllCalls = true;
void _all;

export type LocalVault = Vault & { close(): Promise<void> };

export function openLocalVault(db: Database, prepared: PreparedVault, options: VaultOptions, close: () => Promise<void> = async () => {}): LocalVault {
  const vault = openVault(db, prepared, options);
  const local = Object.fromEntries(
    METHODS.map((name) => [
      name,
      async (...args: unknown[]) =>
        json(await (vault[name] as (...args: unknown[]) => Promise<unknown>)(...(json(args) as unknown[]))),
    ]),
  ) as unknown as Vault;
  return Object.assign(local, { close });
}

function json(value: unknown): unknown {
  return value === undefined ? undefined : JSON.parse(JSON.stringify(value));
}
