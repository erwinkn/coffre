import { createDatabase } from '@coffre/db';
import { HyperdrivePool, type PostgresDatabase } from '@coffre/db/hyperdrive';
import { DurableObject, type DurableObjectState } from 'cloudflare:workers';

import type { Adopting } from './adopt.ts';
import { keyOf } from './rows.ts';
import { SignerHost, type SignerAlert, type SignerStatus } from './signer-host.ts';

export type SignerConfig = Adopting & {
  database: PostgresDatabase;
  name?: string | undefined;
  keepUsesDays: number | null;
  alert?: ((alert: SignerAlert) => void | Promise<void>) | undefined;
};

const IDLE_DATABASE_MS = 5000;

export const SIGNER = 'signer';

export type SignerNamespace<Id = unknown> = {
  idFromName(name: string): Id;
  get(id: Id): { adopt(): Promise<boolean>; wake(hash: Uint8Array): Promise<void>; status(): Promise<SignerStatus> };
};

export const signerOf = (namespace: SignerNamespace, name: string) => namespace.get(namespace.idFromName(name));

export function signerObject<Env>(configure: (env: Env) => SignerConfig) {
  return class CoffreSigner extends DurableObject<Env> {
    readonly #host: SignerHost;
    readonly #name: string;

    constructor(ctx: DurableObjectState, env: Env) {
      super(ctx, env);
      const { database, signingKeys, keks, owners, keepUsesDays, alert, name = SIGNER } = configure(env);
      this.#name = name;
      this.#host = new SignerHost({
        storage: ctx.storage,
        alone: (run) => ctx.blockConcurrencyWhile(run),
        keys: signingKeys.map(keyOf),
        db: createDatabase(new HyperdrivePool(database.hyperdrive.connectionString, { closeIdleMs: IDLE_DATABASE_MS })),
        now: Date.now,
        keepUsesDays,
        alert,
        adopting: { signingKeys, keks, owners },
      });
    }

    async #named(): Promise<void> {
      if (this.ctx.id.name === this.#name) return;
      await this.ctx.storage.deleteAlarm();
      throw new Error(`this signer's object is ${JSON.stringify(this.ctx.id.name)}, and the deployment names ${JSON.stringify(this.#name)} (signerName): it touches nothing`);
    }

    async adopt(): Promise<boolean> {
      await this.#named();
      return this.#host.adopt();
    }

    async wake(hash: Uint8Array): Promise<void> {
      await this.#named();
      return this.#host.wake(hash);
    }

    async status(): Promise<SignerStatus> {
      await this.#named();
      return this.#host.status();
    }

    alarm(): Promise<void> {
      return this.#named().then(() => this.#host.alarm(), (error: unknown) => console.error('coffre: an alarm of a signer the deployment no longer names; it is not set again', error));
    }
  };
}
