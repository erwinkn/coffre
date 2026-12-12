import type { Database } from '@coffre/db';
import { logged } from '@coffre/db/dialect';

import { adopt, type Adopting } from './adopt.ts';
import type { Key } from './rows.ts';
import { Signer, type Finding, type Store } from './signer.ts';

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

export type Alerted = Finding | { found: 'stopped'; of: string };

export type SignerAlert = { text: string; findings: Alerted[] };

export type Hosting = {
  storage: Storage;
  alone<T>(run: () => Promise<T>): Promise<T>;
  keys: readonly Key[];
  db: Database;
  now(): number;
  keepUsesDays: number | null;
  alert?: ((alert: SignerAlert) => void | Promise<void>) | undefined;
  adopting: Adopting;
};

export type SignerStatus = { checked: number; standing: Alerted[]; adopted: boolean; adoption: { at: number; error: string } | null; took: Took | null };

export type Took = { at: number; said: string };

export const TICK_MS = 1000;
export const CHECK_MS = 60_000;
export const STOPPED_MS = 5 * CHECK_MS;
export const ALERT_MS = 5000;
export const KEEP = 1000;
export const ADOPT_AGAIN_MS = 10_000;

const SAYS: Record<Alerted['found'], string> = {
  forged: 'an entry that waited to be signed was not the vault\'s. Removed',
  replayed: 'an entry already signed was put back to be signed again. Removed',
  stale: 'an entry of the vault\'s was dated before anything the signer still takes, and it does not remember signing it. Removed',
  missing: 'an entry the vault committed was gone before it was signed',
  rewritten: 'a change replaced this row, or was decided on it, and it was not the row the log says',
  row: 'this row is not what the log says: changed, put back, deleted, or written behind the vault',
  cut: 'this tree of the log does not end with the entry signed last',
  lost: 'an entry signed, or a block of them, is not in the log as it was signed',
  stopped: 'the signer has completed no check of the database since then: its runs fail, or entries keep it waiting',
};
const NAMED = 10;

export function alertOf(findings: Alerted[]): SignerAlert {
  const lines = findings.slice(0, NAMED).map(({ found, of }) => `- ${found} ${of}: ${SAYS[found]}`);
  if (findings.length > NAMED) lines.push(`and ${findings.length - NAMED} more`);
  return { text: `coffre's signer reports (${findings.length}):\n${lines.join('\n')}`, findings };
}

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
    if (this.#signer === null || this.#signer.dead) await this.#on.alone(() => this.#load());
    return this.#signer!;
  }

  async #load(): Promise<Signer> {
    if (this.#signer !== null && !this.#signer.dead) return this.#signer;
    const signer = await Signer.open({ db: this.#on.db, keys: this.#on.keys, now: this.#on.now, store: this.#store, keepUsesDays: this.#on.keepUsesDays });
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
      if (this.#failed !== null && now < this.#failed.at + ADOPT_AGAIN_MS) return false;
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
    const took = this.#on.storage.kv.get(TOOK) as Took | undefined;
    return { checked: signer.checked, standing: [...signer.standing, ...this.#stopped(signer, now)], adopted: known, adoption: known ? null : this.#failed, took: took === undefined ? null : { at: took.at, said: took.said } };
  }

  #stopped(signer: Signer, now: number): Alerted[] {
    return this.#knows(signer) && now - signer.checked > STOPPED_MS ? [{ found: 'stopped', of: new Date(signer.checked).toISOString() }] : [];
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
      next = (await (this.#knows(opened) ? run() : this.#on.alone(run))) ? now : this.#due(opened, now);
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

  #due(signer: Signer, now: number): number {
    return this.#knows(signer) ? Math.max(signer.checked, this.#asked) + CHECK_MS : now + CHECK_MS;
  }

  #run(signer: Signer, now: number): Promise<boolean> {
    const full = now >= this.#due(signer, now);
    if (full) this.#asked = now;
    return signer.run(full);
  }

  async #tell(signer: Signer, now: number): Promise<void> {
    const stopped = this.#stopped(signer, now);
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
        if (found.length <= KEEP) throw error;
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
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      await Promise.race([
        Promise.resolve().then(() => send(alert)),
        new Promise<never>((_, reject) => (timer = setTimeout(() => reject(new Error(`the alert did not return within ${ALERT_MS} ms`)), ALERT_MS))),
      ]);
    } finally {
      clearTimeout(timer);
    }
  }
}
