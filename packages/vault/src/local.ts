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
    use: async (input) => json(await vault.use(json(input))),
    peek: async (input) => json(await vault.peek(json(input))),
    caller: async (input) => json(await vault.caller(json(input))),
    change: async (input) => json(await vault.change(json(input))),
    weigh: async (input) => json(await vault.weigh(json(input))),
    about: async () => json(await vault.about()),
    close,
  };
}

function json<T>(value: T): T {
  return value === undefined ? value : JSON.parse(JSON.stringify(value));
}
