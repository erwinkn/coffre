import type { Client } from './database.ts';
import { postgresClient, textTypes, type PostgresClient } from './postgres.ts';

export type PostgresDatabase = { readonly engine: 'postgres'; readonly hyperdrive: { readonly connectionString: string } };

export function postgres(hyperdrive: { readonly connectionString: string }): PostgresDatabase {
  if (typeof hyperdrive?.connectionString !== 'string') {
    throw new Error('postgres() takes the Hyperdrive binding, e.g. postgres(env.HYPERDRIVE)');
  }
  return { engine: 'postgres', hyperdrive };
}

export type Timing = { connect: number; statements: number[]; total: number; ping?: number };

type Statement = Promise<unknown> & { values(): Statement; execute(): Statement };

export class HyperdrivePool implements Client {
  readonly #connectionString: string;
  readonly #closeIdleMs: number | undefined;
  #client: PostgresClient | null = null;
  #tail: Promise<unknown> = Promise.resolve();
  #busy = 0;
  readonly #idle: (() => void)[] = [];
  #timing: { connect: number; statements: number[]; first: number; last: number } | null = null;
  #since = 0;
  #ready = false;
  #opening = false;

  constructor(connectionString: string, options: { closeIdleMs?: number } = {}) {
    if (connectionString.trim().length === 0) {
      throw new Error('Hyperdrive returned an empty connection string');
    }
    this.#connectionString = connectionString;
    this.#closeIdleMs = options.closeIdleMs;
  }

  readonly unsafe = ((...args: Parameters<PostgresClient['unsafe']>) => {
    let values = false;
    let answer: Promise<unknown> | undefined;
    const asked = () =>
      (answer ??= this.#turn(() => {
        const query = this.#connected().unsafe(...args);
        return values ? query.values() : query;
      }));
    const statement = {
      values: () => {
        values = true;
        return statement;
      },
      execute: () => {
        void asked().catch(() => {});
        return statement;
      },
      then: (resolve?: (value: unknown) => unknown, reject?: (error: unknown) => unknown) => asked().then(resolve, reject),
      catch: (reject: (error: unknown) => unknown) => asked().catch(reject),
      finally: (done: () => void) => asked().finally(done),
      [Symbol.toStringTag]: 'Statement',
    } as Statement;
    return statement;
  }) as unknown as PostgresClient['unsafe'];

  readonly begin = ((...args: unknown[]) =>
    this.#turn(() => (this.#connected().begin as (...beginArgs: unknown[]) => Promise<unknown>)(...args))) as PostgresClient['begin'];

  async end({ ping = false }: { ping?: boolean } = {}): Promise<Timing | null> {
    await new Promise((resolve) => setTimeout(resolve, 0));
    while (this.#busy > 0) await new Promise<void>((resolve) => this.#idle.push(resolve));
    const [client, timing, ready] = [this.#client, this.#timing, this.#ready];
    [this.#client, this.#timing, this.#ready] = [null, null, false];
    const since = Date.now();
    const pinged = ping && ready && timing !== null ? await client!.unsafe('select 1').then(() => ({ ping: Date.now() - since }), () => ({})) : {};
    await client?.end().catch(() => {});
    return timing && { connect: timing.connect, statements: timing.statements, total: timing.last - timing.first, ...pinged };
  }

  #turn<T>(go: () => PromiseLike<T>): Promise<T> {
    this.#busy += 1;
    const answer = this.#tail.then(() => this.#timed(go));
    this.#tail = answer.then(
      () => this.#done(),
      () => this.#done(),
    );
    return answer;
  }

  async #timed<T>(go: () => PromiseLike<T>): Promise<T> {
    if (this.#closeIdleMs !== undefined) return go();
    this.#since = Date.now();
    this.#opening = !this.#ready;
    const timing = (this.#timing ??= { connect: 0, statements: [], first: this.#since, last: this.#since });
    try {
      return await go();
    } finally {
      timing.last = Date.now();
      if (this.#opening) timing.connect += timing.last - this.#since;
      else timing.statements.push(timing.last - this.#since);
    }
  }

  #opened(client: PostgresClient): void {
    if (this.#client !== client) return;
    this.#ready = true;
    if (this.#timing === null) return;
    const now = Date.now();
    this.#timing.connect += now - this.#since;
    [this.#since, this.#opening] = [now, false];
  }

  #done(): void {
    this.#busy -= 1;
    if (this.#busy === 0) for (const resolve of this.#idle.splice(0)) resolve();
  }

  #connected(): PostgresClient {
    if (this.#client !== null) return this.#client;
    const client: PostgresClient = textTypes(postgresClient(this.#connectionString, {
      max: 1,
      idle_timeout: this.#closeIdleMs === undefined ? undefined : this.#closeIdleMs / 1000,
      max_lifetime: null,
      onconnect: () => this.#opened(client),
      onclose: () => void (this.#client === client && (this.#ready = false)),
    }));
    return (this.#client = client);
  }
}
