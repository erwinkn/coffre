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
  return {
    use: async (...args) => json(await vault.use(...json(args))),
    peek: async (...args) => json(await vault.peek(...json(args))),
    caller: async (...args) => json(await vault.caller(...json(args))),
    change: async (...args) => json(await vault.change(...json(args))),
    weigh: async (...args) => json(await vault.weigh(...json(args))),
    about: async (...args) => json(await vault.about(...json(args))),
    close,
  };
}

function json<T>(value: T): T {
  return value === undefined ? value : JSON.parse(JSON.stringify(value));
}
