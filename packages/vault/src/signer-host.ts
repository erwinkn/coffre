import type { Database } from '@coffre/db';
import { logged } from '@coffre/db/dialect';

import { adopt, type Adopting } from './adopt.ts';
import { defaultEnv, type RuntimeEnv, type TimerHandle } from './env.ts';
import type { Key } from './rows.ts';
import {
  ADOPT_AGAIN_MS,
  ALERT_MS,
  alertOf,
  canRetryAdoption,
  CHECK_MS,
  KEEP,
  nextCheckDue,
  shouldDropUndelivered,
  shouldRunFullCheck,
  STOPPED_MS,
  stoppedFindings,
  TICK_MS,
  type Alerted,
  type SignerAlert,
  type SignerStatus,
  type Took,
} from './signer-core.ts';
import { Signer, type Store } from './signer.ts';

export { ADOPT_AGAIN_MS, ALERT_MS, alertOf, CHECK_MS, KEEP, STOPPED_MS, TICK_MS, type Alerted, type SignerAlert, type SignerStatus, type Took };

export type Storage<Value = unknown> = {
  kv: {
    get(key: string): Value | undefined;
    list(): Iterable<[string, unknown]>;
    put(key: string, value: unknown): void;
    delete(key: string): boolean;
  };
  transactionSync<T>(run: () => T): T;
  sync(): Promise<void>;
  getAlarm(): Promise<number | null>;
  setAlarm(at: number): Promise<void>;
};

export type Hosting = {
  storage: Storage;
  alone<T>(run: () => Promise<T>): Promise<T>;
  keys: readonly Key[];
  db: Database;
  now(): number;
  env?: RuntimeEnv;
  keepUsesDays: number | null;
  alert?: ((alert: SignerAlert) => void | Promise<void>) | undefined;
  adopting: Adopting;
};

export const storeOf = (storage: Storage): Store => ({
  read: async () => new Map(storage.kv.list()),
  async write(changes) {
    storage.transactionSync(() => {
      for (const [key, value] of changes) {
        if (value === undefined) storage.kv.delete(key);
        else storage.kv.put(key, value);
      }
    });
    await storage.sync();
  },
});

const STOPPED = 'stopped said';
const ADOPTING = 'adopting since';
const TOOK = 'took';

function readTook(value: unknown): Took | null {
  if (typeof value !== 'object' || value === null || !('at' in value) || !('said' in value)) return null;
  if (typeof value.at !== 'number' || typeof value.said !== 'string') return null;
  return { at: value.at, said: value.said };
}

export class SignerHost {
  readonly #on: Hosting;
  readonly #store: Store;
  #signer: Signer | null = null;
  #asked = 0;
  #alarm: number | null = null;
  #adopted = false;
  #failed: { at: number; error: string } | null = null;

  constructor(on: Hosting) {
    this.#on = on;
    this.#store = storeOf(on.storage);
  }

  async #open(): Promise<Signer> {
    if (this.#signer === null || this.#signer.dead) return this.#on.alone(() => this.#load());
    return this.#signer;
  }

  async #load(): Promise<Signer> {
    if (this.#signer !== null && !this.#signer.dead) return this.#signer;
    const signer = await Signer.open({
      db: this.#on.db,
      keys: this.#on.keys,
      now: this.#on.now,
      ...(this.#on.env === undefined ? {} : { env: this.#on.env }),
      store: this.#store,
      keepUsesDays: this.#on.keepUsesDays,
    });
    this.#alarm = await this.#on.storage.getAlarm();
    const since = this.#on.storage.kv.get(ADOPTING);
    if (typeof since === 'number') {
      const error = `the adoption started at ${new Date(since).toISOString()} never returned: Cloudflare resets the signer's call past 30 s, and 0.16.0 adopts what fits in one call`;
      this.#failed = { at: since, error };
      console.error(`coffre: ${error}`);
      this.#on.storage.kv.delete(ADOPTING);
      await this.#on.storage.sync();
    }
    this.#signer = signer;
    return signer;
  }

  #knows(signer: Signer): boolean {
    return (this.#adopted ||= signer.adopted);
  }

  async #took(at: number, what: string): Promise<void> {
    const said = `the signer's storage was empty: it took the database as it stands, ${what}`;
    console.error(`coffre: ${said}`);
    this.#on.storage.kv.put(TOOK, { at, said } satisfies Took);
    await this.#on.storage.sync();
  }

  async adopt(): Promise<boolean> {
    if (this.#adopted) return true;
    return this.#on.alone(async () => {
      const signer = await this.#load();
      if (this.#knows(signer)) return true;
      const now = this.#on.now();
      if (!canRetryAdoption(this.#failed, now)) return false;
      try {
        await this.#by(now + TICK_MS);
        this.#on.storage.kv.put(ADOPTING, now);
        await this.#on.storage.sync();
        const found = await adopt(signer, { db: this.#on.db, keys: this.#on.keys, now: this.#on.now }, this.#on.adopting);
        if (found !== false && found > 0) await this.#took(now, `adopting ${found} rows it found there`);
        if (found === false) await this.#resume(signer, now);
        await signer.run(false);
        if (!this.#knows(signer)) throw new Error("the database's log is begun, and its signer has signed none of it: it adopts nothing begun, and waits for an entry it may sign");
        this.#failed = null;
      } catch (error) {
        this.#failed = { at: this.#on.now(), error: error instanceof Error ? error.message : String(error) };
        console.error('coffre: the vault did not adopt its database, and every call is answered 503 adopting until it does', logged(error));
      }
      this.#on.storage.kv.delete(ADOPTING);
      await this.#on.storage.sync();
      return this.#adopted;
    });
  }

  async #resume(signer: Signer, now: number): Promise<void> {
    if (signer.blank && (await signer.resume())) await this.#took(now, 'a log begun that it did not sign, from its head');
  }

  async #by(at: number): Promise<void> {
    if (this.#alarm !== null && this.#alarm <= at) return;
    this.#alarm = at;
    try {
      await this.#on.storage.setAlarm(at);
    } catch (error) {
      this.#alarm = null;
      throw error;
    }
  }

  async wake(hash: Uint8Array): Promise<void> {
    await (await this.#open()).wake(hash);
    await this.#by(this.#on.now() + TICK_MS);
  }

  async status(): Promise<SignerStatus> {
    const signer = await this.#open();
    const now = this.#on.now();
    await this.#by(now + CHECK_MS);
    const known = this.#knows(signer);
    const took = readTook(this.#on.storage.kv.get(TOOK));
    return {
      checked: signer.checked,
      standing: [...signer.standing, ...stoppedFindings(known, signer.checked, now)],
      adopted: known,
      adoption: known ? null : this.#failed,
      took,
    };
  }

  async alarm(): Promise<void> {
    this.#alarm = null;
    const now = this.#on.now();
    let next = now + TICK_MS;
    let signer: Signer | null = null;
    try {
      const opened = (signer = await this.#open());
      const run = async () => {
        if (!this.#knows(opened)) await this.#resume(opened, now);
        return this.#run(opened, now);
      };
      next = (await (this.#knows(opened) ? run() : this.#on.alone(run)))
        ? now
        : nextCheckDue(this.#knows(opened), opened.checked, this.#asked, now);
    } catch (error) {
      if (signer !== null && !signer.dead && signer.blank) next = now + ADOPT_AGAIN_MS;
      console.error('coffre: a run of the signer failed, and the next tries again', logged(error));
    }
    await this.#by(next);
    if (signer === null || signer.dead) return;
    try {
      await this.#tell(signer, now);
    } catch (error) {
      console.error('coffre: the signer could not send what it found, and tries again after its next run', logged(error));
    }
  }

  #run(signer: Signer, now: number): Promise<boolean> {
    const full = shouldRunFullCheck(this.#knows(signer), signer.checked, this.#asked, now);
    if (full) this.#asked = now;
    return signer.run(full);
  }

  async #tell(signer: Signer, now: number): Promise<void> {
    const stopped = stoppedFindings(this.#knows(signer), signer.checked, now);
    const said = this.#on.storage.kv.get(STOPPED) === true;
    if (said && stopped.length === 0) await this.#mark(false);
    const news = said ? [] : stopped;
    let reached = true;
    await signer.take(async (found) => {
      const all: Alerted[] = [...found, ...news];
      if (all.length === 0) return true;
      const alert = alertOf(all);
      try {
        await this.#send(alert);
      } catch (error) {
        if (!shouldDropUndelivered(found.length)) throw error;
        console.error(`coffre: an alert could not be sent, and ${found.length} findings waited for it. They are let go, and here is what it said:\n${alert.text}`, alert.findings, logged(error));
        reached = false;
      }
      return reached;
    });
    if (reached && news.length > 0) await this.#mark(true);
  }

  async #mark(said: boolean): Promise<void> {
    if (said) this.#on.storage.kv.put(STOPPED, true);
    else this.#on.storage.kv.delete(STOPPED);
    await this.#on.storage.sync();
  }

  async #send(alert: SignerAlert): Promise<void> {
    const { alert: send } = this.#on;
    if (send === undefined) return console.error(`${alert.text}\n(no alert is configured: the vault's \`alert\`)`);
    const scheduler = (this.#on.env ?? defaultEnv).scheduler;
    let timer: TimerHandle | undefined;
    try {
      await Promise.race([
        Promise.resolve().then(() => send(alert)),
        new Promise<never>((_, reject) => (timer = scheduler.setTimeout(() => reject(new Error(`the alert did not return within ${ALERT_MS} ms`)), ALERT_MS))),
      ]);
    } finally {
      scheduler.clearTimeout(timer);
    }
  }
}
