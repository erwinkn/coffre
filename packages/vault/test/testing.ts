import type { Vault } from '@coffre/core/vault';

import { adopt } from '../src/adopt.ts';
import { resolveVaultConfig, type VaultConfig } from '../src/config.ts';
import { virtualClockEnv } from '../src/env.ts';
import { openLocalVault } from '../src/local.ts';
import { Signer } from '../src/signer.ts';
import { prepareVault } from '../src/vault.ts';
import { memoryStore, openTestVault, type TestVault } from './database.ts';

export { APP_URL, emptyDatabase, slowPostgres, VAULT_URL, type TestVault } from './database.ts';
export * from './world.ts';
export { openLocalVault };
export { softwareAuthenticator } from './passkeys-software.ts';

export async function openConfiguredVault(config: VaultConfig): Promise<{ world: TestVault; vault: Vault }> {
  const prepared = prepareVault(resolveVaultConfig(config));
  const world = await openTestVault({ ...prepared, now: Date.now });
  return { world, vault: openLocalVault(world.db, prepared, { wake: world.wake, now: world.now }) };
}

export async function signerOf(
  world: TestVault,
  { resume = false, keepUsesDays = null, now = world.now }: { resume?: boolean; keepUsesDays?: number | null; now?: () => number } = {},
): Promise<{ sign(full?: boolean): Promise<void> }> {
  const signer = await Signer.open({
    db: world.db,
    keys: world.keys,
    now,
    ...(now !== world.now ? { env: virtualClockEnv(now) } : {}),
    store: memoryStore(),
    keepUsesDays,
  });
  if (resume && !(await signer.resume())) throw new Error('the database has no head to go on from');
  return {
    async sign(full = false) {
      for (const hash of world.woken.splice(0)) await signer.wake(hash);
      for (let again = await signer.run(full); again; again = await signer.run(false));
    },
  };
}

export async function adoptFresh(world: TestVault, owners: readonly string[]): Promise<void> {
  const signer = await Signer.open({ db: world.db, keys: world.keys, now: world.now, store: memoryStore(), keepUsesDays: null });
  if ((await adopt(signer, world, { keks: world.keks, owners: [...owners], signingKeys: [] })) === false) throw new Error('the database has a log already');
}
