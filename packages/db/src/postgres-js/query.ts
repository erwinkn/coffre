import type { RowList } from './index.ts';
import type { Column } from './result.ts';

export interface Statement {
  string: string;
  types: number[];
  columns: Column[] | null;
}

export interface QueryOptions {
  simple: boolean;
  prepare?: boolean;
}

export interface Member {
  text: string;
  args: unknown[];
  arrays: boolean;
  parameters: unknown[];
  statement: Statement | null;
}

let made = 0;

export function started(): number {
  return (made += 1);
}

export class Query<T = unknown> extends Promise<T> {
  readonly text: string;
  readonly args: unknown[];
  readonly options: QueryOptions;
  readonly #handler: (query: Query) => void;
  readonly #origin: Error | null;
  arrays = false;
  executed = false;

  parameters: unknown[] = [];
  statement: Statement | null = null;
  parsing: string | null = null;
  describeFirst = false;
  begin: string | null = null;
  began = false;
  group: Member[] | null = null;
  member = 0;
  later = false;
  unread: Map<number, unknown> | null = null;
  refused = false;
  answered: unknown[] | null = null;

  made = 0;

  readonly resolve: (value: unknown) => void;
  readonly reject: (error: unknown) => void;

  constructor(text: string, args: unknown[], handler: (query: Query) => void, options: QueryOptions, debug: boolean) {
    let resolve!: (value: T) => void;
    let reject!: (error: unknown) => void;
    super((a, b) => {
      resolve = a;
      reject = b;
    });
    this.text = text;
    this.args = args;
    this.options = options;
    this.#handler = handler;
    this.#origin = debug ? new Error() : null;
    this.resolve = resolve as (value: unknown) => void;
    this.reject = reject;
  }

  get origin(): string {
    return this.#origin?.stack ?? '';
  }

  static override get [Symbol.species](): PromiseConstructor {
    return Promise;
  }

  values(): Query<RowList<unknown[][]>> {
    this.arrays = true;
    return this as never;
  }

  execute(): this {
    void this.#handle();
    return this;
  }

  override then<A = T, B = never>(onfulfilled?: ((value: T) => A | PromiseLike<A>) | null, onrejected?: ((reason: unknown) => B | PromiseLike<B>) | null): Promise<A | B> {
    void this.#handle();
    return super.then(onfulfilled, onrejected);
  }

  override catch<B = never>(onrejected?: ((reason: unknown) => B | PromiseLike<B>) | null): Promise<T | B> {
    void this.#handle();
    return super.catch(onrejected);
  }

  override finally(onfinally?: (() => void) | null): Promise<T> {
    void this.#handle();
    return super.finally(onfinally);
  }

  async #handle(): Promise<void> {
    if (this.executed) return;
    this.executed = true;
    this.made = started();
    await Promise.resolve();
    this.#handler(this);
  }
}
