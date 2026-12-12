import type { Asked, Change, McpUnasked, Presented, Refused, Unasked, UseInput, Vault, WorkloadsUnasked } from '@coffre/core/vault';
import { createDatabase } from '@coffre/db';
import { HyperdrivePool, type PostgresDatabase } from '@coffre/db/hyperdrive';
import { logged } from '@coffre/db/dialect';
import { WorkerEntrypoint } from 'cloudflare:workers';

import { SIGNER, signerObject, signerOf, type SignerNamespace } from './cloudflare-signer.ts';
import { resolveVaultConfig, type VaultConfig } from './config.ts';
import { about, openVault, prepareVault, type PreparedVault } from './vault.ts';

export type { Vault, VaultConfig };
export { postgres, type PostgresDatabase } from '@coffre/db/hyperdrive';
export * from './index.ts';

export type WorkersVaultConfig = VaultConfig & {
  database: PostgresDatabase;
  signerName?: string;
  ping?: boolean;
};

function signerNameOf({ signerName = SIGNER }: WorkersVaultConfig): string {
  if (typeof signerName !== 'string' || signerName === '' || new TextEncoder().encode(signerName).length > 1024) throw new Error(`signerName names the signer's object, a text of 1 to 1,024 bytes; got ${JSON.stringify(signerName)}`);
  return signerName;
}

let configure: ((env: never) => WorkersVaultConfig) | null = null;

const ready = new WeakMap<object, Ready>();
type Ready = { database: PostgresDatabase; prepared: PreparedVault; signer: string; ping: boolean; adopted: boolean };

const ADOPTION_WAIT_MS = 2000;
const ADOPTING: Refused = { refused: 'adopting' };

export class VaultEntrypoint extends WorkerEntrypoint implements Vault {
  async #call<T>(run: (vault: Vault) => Promise<T>): Promise<T | Refused> {
    const entry = this.#ready();
    const { prepared, database, ping } = entry;
    const { SIGNER: namespace } = this.env as { SIGNER?: SignerNamespace };
    if (namespace === undefined) throw new Error('the vault Worker binds its signer: a durable_objects binding SIGNER to CoffreSigner, which it exports');
    if (!entry.adopted) {
      if (!(await this.#adopted(signerOf(namespace, entry.signer)))) return ADOPTING;
      entry.adopted = true;
    }
    const pool = new HyperdrivePool(database.hyperdrive.connectionString);
    const wake = (hash: Buffer) =>
      this.ctx.waitUntil(
        (async () => {
          try {
            await signerOf(namespace, entry.signer).wake(Uint8Array.from(hash));
          } catch (error) {
            console.error('coffre: the signer was not told of an entry', logged(error));
          }
        })(),
      );
    try {
      return await run(openVault(createDatabase(pool), prepared, { wake }));
    } finally {
      this.ctx.waitUntil(
        pool.end({ ping }).then((timing) => {
          if (timing !== null) console.log(`coffre: database ${JSON.stringify(timing)}`);
        }),
      );
    }
  }

  async #adopted(signer: ReturnType<typeof signerOf>): Promise<boolean> {
    const asked = signer
      .adopt()
      .catch((error: unknown) => {
        console.error('coffre: the signer did not say whether the database is adopted', logged(error));
        return false;
      });
    this.ctx.waitUntil(asked);
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      return await Promise.race([asked, new Promise<false>((resolve) => (timer = setTimeout(() => resolve(false), ADOPTION_WAIT_MS)))]);
    } finally {
      clearTimeout(timer);
    }
  }

  #ready(): Ready {
    const env = this.env as object;
    let entry = ready.get(env);
    if (entry === undefined) {
      if (configure === null) throw new Error('the vault Worker must export default vault(…)');
      const config = configure(env as never);
      entry = { database: config.database, prepared: prepareVault(resolveVaultConfig(config)), signer: signerNameOf(config), ping: config.ping === true, adopted: false };
      ready.set(env, entry);
    }
    return entry;
  }

  async use(input: UseInput) { return this.#call((vault) => vault.use(input)); }
  async peek(input: UseInput) { return this.#call((vault) => vault.peek(input)); }
  async caller(input: Presented & { head?: boolean }) { return this.#call((vault) => vault.caller(input)); }
  async change<O extends Change['op']>(input: Asked<O>) { return this.#call((vault) => vault.change(input)); }
  async weigh<O extends Exclude<Change['op'], Unasked | WorkloadsUnasked | McpUnasked>>(input: Asked<O>) { return this.#call((vault) => vault.weigh(input)); }
  async about() { return about(this.#ready().prepared); }

  fetch() {
    return new Response('not found', { status: 404 });
  }
}

export const CoffreSigner = signerObject((env: object) => {
  if (configure === null) throw new Error('the vault Worker must export default vault(…)');
  const config = configure(env as never);
  const { signingKeys, keks, owners, keepUsesDays } = resolveVaultConfig(config);
  return { database: config.database, signingKeys, keks, owners, keepUsesDays, alert: config.alert, name: signerNameOf(config) };
});

export function vault<Env>(configure_: (env: Env) => WorkersVaultConfig): typeof VaultEntrypoint {
  configure = configure_ as (env: never) => WorkersVaultConfig;
  return VaultEntrypoint;
}
