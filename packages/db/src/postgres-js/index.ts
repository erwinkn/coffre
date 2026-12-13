import * as platform from '#postgres/platform';

import { createConnection, type Connection, type Reservation, type Reserved } from './connection.ts';
import * as Errors from './errors.ts';
import { PostgresError, type Notice } from './errors.ts';
import type { Socket, TlsOptions } from './platform.ts';
import { Query, started } from './query.ts';
import { Queue } from './queue.ts';
import type { Column } from './result.ts';
import { defaultTypes, inferType, type Parsers, type Serializers } from './types.ts';

export { PostgresError, Query };
export type { Column, Notice, Socket };

export interface Options {
  host?: string;
  port?: number;
  path?: string | undefined;
  database?: string | undefined;
  user?: string;
  pass?: string;
  ssl?: false | TlsOptions;
  sslnegotiation?: 'direct' | null | undefined;
  max?: number;
  max_pipeline?: number;
  idle_timeout?: number | null | undefined;
  connect_timeout?: number | null | undefined;
  max_lifetime?: number | null | (() => number);
  backoff?: number | ((retries: number) => number);
  keep_alive?: number | null;
  debug?: boolean | ((connection: number, query: string, parameters: unknown[], types: number[]) => void);
  connection?: Record<string, string | number | boolean | undefined>;
  onnotice?: (notice: Notice) => void;
  onclose?: (connectionId: number) => void;
  onconnect?: (connectionId: number) => void;
  socket?: () => Socket | Promise<Socket>;
}

export interface Settings {
  host: string;
  port: number;
  path: string | undefined;
  database: string | undefined;
  user: string;
  pass: string;
  ssl: false | TlsOptions;
  sslnegotiation: 'direct' | null | undefined;
  max: number;
  max_pipeline: number;
  idle_timeout: number | null | undefined;
  connect_timeout: number | null | undefined;
  max_lifetime: number | null | undefined | (() => number);
  backoff: number | ((retries: number) => number);
  keep_alive: number | null | undefined;
  debug: boolean | ((connection: number, query: string, parameters: unknown[], types: number[]) => void);
  connection: Record<string, string | number | boolean | undefined>;
  onnotice: ((notice: Notice) => void) | undefined;
  onclose: ((connectionId: number) => void) | undefined;
  onconnect: ((connectionId: number) => void) | undefined;
  socket: (() => Socket | Promise<Socket>) | undefined;
  parsers: Parsers;
  serializers: Serializers;
  parameters: Record<string, string>;
  shared: { retries: number };
}

export type Row = Record<string, unknown>;

export interface ResultMeta {
  readonly count: number | null;
  readonly command: string;
  readonly state: { readonly pid: number; readonly secret: number };
  readonly columns: Column[] | null;
}

export type RowList<T extends readonly unknown[]> = T & ResultMeta;

export type PendingQuery<T extends readonly unknown[]> = Query<RowList<T>>;

export interface TransactionSql {
  unsafe<T extends readonly unknown[] = Row[]>(query: string, parameters?: unknown[], options?: { simple?: boolean; prepare?: boolean }): PendingQuery<T>;
  savepoint<T>(fn: (sql: TransactionSql) => T | Promise<T>): Promise<Settled<T>>;
}

export interface ReservedSql {
  unsafe<T extends readonly unknown[] = Row[]>(query: string, parameters?: unknown[], options?: { simple?: boolean; prepare?: boolean }): PendingQuery<T>;
  release(): void;
}

export interface Sql {
  unsafe<T extends readonly unknown[] = Row[]>(query: string, parameters?: unknown[], options?: { simple?: boolean; prepare?: boolean }): PendingQuery<T>;
  begin<T>(fn: (sql: TransactionSql) => T | Promise<T>): Promise<Settled<T>>;
  begin<T>(options: string, fn: (sql: TransactionSql) => T | Promise<T>): Promise<Settled<T>>;
  group(statements: readonly { query: string; parameters?: unknown[]; arrays?: boolean }[]): PendingQuery<RowList<Row[]>[]>;
  reserve(): Promise<ReservedSql>;
  end(options?: { timeout?: number | null }): Promise<void>;
  readonly options: Settings;
}

export type Settled<T> = T extends readonly unknown[] ? { -readonly [K in keyof T]: Awaited<T[K]> } : Awaited<T>;

export function plainRead(text: string): boolean {
  return /^\s*select\b/i.test(text);
}

export default function postgres(given: Options): Sql {
  const options = settle(given);

  let ending: Promise<void> | null = null;

  const queries = new Queue<Query | Reservation>();
  const connecting = new Queue<Connection>();
  const reserved = new Queue<Connection>();
  const closed = new Queue<Connection>();
  const ended = new Queue<Connection>();
  const open = new Queue<Connection>();
  const busy = new Queue<Connection>();
  const full = new Queue<Connection>();

  const connections = Array.from({ length: options.max }, () => createConnection(options, closed, { onopen, onend, onclose }));

  return {
    unsafe: unsafeOn(pooled),
    group,
    begin,
    reserve,
    end,
    options,
  };

  function group(statements: readonly { query: string; parameters?: unknown[]; arrays?: boolean }[]): PendingQuery<RowList<Row[]>[]> {
    if (statements.length === 0) throw Errors.generic('EMPTY_GROUP', 'A group needs a statement');
    const write = statements.find((statement) => !plainRead(statement.query));
    if (write !== undefined) throw Errors.generic('GROUP_NOT_READ', `A group holds plain reads alone, select …, not: ${write.query.slice(0, 80)}`);
    const query = new Query(statements.map((statement) => statement.query).join(';\n'), [], pooled, { simple: false }, Boolean(options.debug));
    query.group = statements.map(({ query: text, parameters = [], arrays = false }) => ({ text, args: parameters, arrays, parameters: [], statement: null }));
    return query as never;
  }

  function unsafeOn(handler: (query: Query) => void): Sql['unsafe'] {
    return (text, args = [], { prepare = false, simple = args.length === 0 && !prepare } = {}) => new Query(text, args, handler, { simple, prepare }, Boolean(options.debug)) as never;
  }

  async function hold(): Promise<Connection> {
    if (ending) throw Errors.connection('CONNECTION_ENDED', options);
    const c = open.length
      ? open.pop()!
      : await new Promise<Connection>((resolve, reject) => {
        const query: Reservation = { reserve: resolve, reject };
        if (closed.length) connect(closed.shift()!, query);
        else queries.push(query);
      });
    return move(c, reserved);
  }

  async function reserve(): Promise<ReservedSql> {
    const queue = new Queue<Query>();
    const c = await hold();
    c.reserved = { next: () => (queue.length ? c.execute(queue.shift()!) : move(c, reserved)) };

    return {
      unsafe: unsafeOn(onReserved),
      release: () => c.release(),
    };

    function onReserved(q: Query): void {
      if (c.queue === full) queue.push(q);
      else if (!c.execute(q)) move(c, full);
    }
  }

  async function begin<T>(...args: [fn: (sql: TransactionSql) => T | Promise<T>] | [options: string, fn: (sql: TransactionSql) => T | Promise<T>]): Promise<Settled<T>> {
    const [mode, fn] = args.length === 1 ? ['', args[0]] : args;
    const queries = new Queue<Query>();
    let savepoints = 0;
    let first: Query | null = null;
    const asked = new Set<Query>();
    let decided = false;
    let unfinished: Error | null = null;
    let closing = false;
    let failure: unknown;
    let stopped: Error | null = null;
    const gathered: Query[] = [];
    let sending: unknown = null;
    const unanswered = new Set<Query>();
    let holding = false;
    let committed: ResultMeta | null = null;
    const stop = (error: Error) => {
      stopped ??= error;
      for (const q of gathered.splice(0)) q.reject(stopped);
      while (queries.length) queries.shift()!.reject(stopped);
    };

    const c = await hold();
    const mine: Reserved = {
      next: () => {
        if (first !== null && !first.began) {
          stop(Errors.generic('TRANSACTION_NOT_BEGUN', 'The transaction did not begin, so its statements were not sent'));
          return void move(c, reserved);
        }
        move(c, reserved);
        while (queries.length) if (!c.execute(queries.shift()!)) return void move(c, full);
      },
    };
    c.reserved = mine;
    try {
      return await Promise.race([
        scope(fn),
        new Promise<never>((_, reject) => (c.onclose = (error) => {
          stop(error);
          reject(error);
        })),
      ]);
    } finally {
      stop(Errors.generic('TRANSACTION_ENDED', 'The transaction has ended, so the statement was not sent'));
      c.onclose = null;
      if (c.reserved === mine) c.release();
    }

    async function scope<R>(fn: (sql: TransactionSql) => R | Promise<R>, name?: string): Promise<Settled<R>> {
      let uncaughtError: unknown;
      let result: Settled<R>;
      const sql: TransactionSql = {
        unsafe: unsafeOn(inTransaction),
        savepoint: (fn) => scope(fn, 's' + savepoints++),
      };
      const own = (text: string) => sql.unsafe(text);

      if (name) await own('savepoint ' + quote(name));
      try {
        result = await new Promise<Settled<R>>((resolve, reject) => {
          const x = fn(sql);
          Promise.resolve(Array.isArray(x) ? Promise.all(x) : x).then(resolve as (value: unknown) => void, reject);
        });
        if (!name) await settleWithCommit();
        if (uncaughtError !== undefined) throw uncaughtError instanceof Error ? uncaughtError : new Error(JSON.stringify(uncaughtError), { cause: uncaughtError });
        if (!name && unfinished) throw unfinished;
      } catch (e) {
        if (!name) await settle();
        if (!stopped && (name || first?.began) && (name || committed === null)) await (name ? own('rollback to ' + quote(name)) : last('rollback'));
        if (aborted(e)) throw (uncaughtError !== undefined && !aborted(uncaughtError) ? uncaughtError : failure) ?? e;
        throw e;
      }

      if (!name && first !== null) {
        committed ??= (await last('commit')) as ResultMeta;
        if (committed.command === 'ROLLBACK') {
          throw failure instanceof Error ? failure : Errors.generic('TRANSACTION_ROLLED_BACK', 'Postgres rolled the transaction back at its COMMIT');
        }
      }

      return result;

      function inTransaction(q: Query): void {
        if (decided || (holding && !q.later)) {
          const refused = stopped ?? Errors.generic('TRANSACTION_ENDED', 'The transaction has ended, so the statement was not sent');
          if (!closing) unfinished ??= Errors.generic('TRANSACTION_UNFINISHED', 'The transaction\'s work asked a statement once it had settled, so the transaction rolled back');
          void Promise.allSettled([q]);
          return q.reject(refused);
        }
        q.catch((e: unknown) => {
          uncaughtError ||= e;
          if (e instanceof PostgresError && !aborted(e)) failure = e;
          else failure ??= e;
        });
        asked.add(q);
        if (!q.later) {
          unanswered.add(q);
          const answered = () => void unanswered.delete(q);
          void Promise.prototype.then.call(q, answered, answered);
        }
        send(q);
      }

      async function settleWithCommit(): Promise<void> {
        if (first === null && gathered.length === 0) return settle();
        if (sending !== null) platform.cancelTask(sending);
        sending = null;
        holding = true;
        await new Promise<void>((resolve) => platform.nextTask(resolve));
        holding = false;
        if (gathered.length === 0 || unanswered.size > 0 || gathered.some(alone) || uncaughtError !== undefined || unfinished !== null || stopped !== null) {
          flush();
          return settle();
        }
        decided = true;
        closing = true;
        const commit = new Query('commit', [], () => {}, { simple: false }, Boolean(options.debug));
        commit.executed = true;
        commit.made = started();
        gather(commit);
        await Promise.allSettled(asked);
        try {
          committed = (await commit) as ResultMeta;
          if (committed.command === 'COMMIT') {
            uncaughtError = undefined;
            failure = undefined;
          }
        } catch (e) {
          if (commit.refused) {
            committed = { command: 'COMMIT', count: null, state: { pid: 0, secret: 0 }, columns: null };
            failure = e;
          }
          uncaughtError ??= e;
        }
      }
    }

    async function settle(): Promise<void> {
      decided = true;
      await Promise.allSettled(asked);
    }

    function gather(q: Query): void {
      if (stopped) return q.reject(stopped);
      if (q.text !== 'commit' && (OWN.test(q.text) || (q.options.simple && q.text.includes(';')))) {
        flush();
        return dispatch(q);
      }
      gathered.push(q);
      if (q.text === 'commit' && q.executed && !q.options.simple) return flush();
      if (!holding) sending ??= platform.nextTask(flush);
    }

    function flush(): void {
      if (sending !== null) platform.cancelTask(sending);
      sending = null;
      const members = gathered.splice(0).sort((a, b) => a.made - b.made);
      if (members.length === 0) return;
      if (stopped) {
        members.forEach((q) => q.reject(stopped));
        return;
      }
      if (members.length === 1 || members.some(alone)) {
        members.forEach(dispatch);
        return;
      }
      dispatch(together(members));
    }

    function together(members: Query[]): Query {
      const group = new Query(members.map((q) => q.text).join(';\n'), [], () => {}, { simple: false }, Boolean(options.debug));
      group.executed = true;
      group.group = members.map((q) => ({ text: q.text, args: q.args, arrays: q.arrays, parameters: [], statement: null }));
      group.unread = new Map();
      const unreadOf = (q: Query, i: number) => (q.text === 'commit' && q.executed && !q.options.simple ? undefined : group.unread!.get(i));
      void Promise.prototype.then.call(
        group,
        (answers) => members.forEach((q, i) => (unreadOf(q, i) === undefined ? q.resolve((answers as unknown[])[i]) : q.reject(unreadOf(q, i)))),
        (error: unknown) => {
          const begun = group.begin === null || group.began;
          const failed = !begun || group.answered === null ? 0 : group.answered.length;
          members.forEach((q, i) => {
            if (i < failed) {
              if (unreadOf(q, i) === undefined) q.resolve(group.answered![i]);
              else q.reject(unreadOf(q, i));
            }
            else if (i === failed || !(error instanceof PostgresError) || !begun) {
              q.refused = i === failed && error instanceof PostgresError && begun && group.answered !== null;
              q.reject(error);
            }
            else q.reject(skippedError());
          });
        },
      );
      return group;
    }

    function last(text: string): Query {
      closing = true;
      return new Query(text, [], send, { simple: true }, Boolean(options.debug));
    }

    function send(q: Query): void {
      gather(q);
    }

    function dispatch(q: Query): void {
      if (stopped) return q.reject(stopped);
      if (first === null) {
        first = q;
        q.begin = 'begin ' + mode.replace(/[^a-z ]/gi, '');
      }
      if (c.queue === full) queries.push(q);
      else if (!c.execute(q) || q === first) move(c, full);
    }
  }

  function move(c: Connection, queue: Queue<Connection>): Connection {
    c.queue.remove(c);
    queue.push(c);
    c.queue = queue;
    if (queue === open) c.idleTimer.start();
    else c.idleTimer.cancel();
    return c;
  }

  function pooled(query: Query): void {
    if (ending) return query.reject(Errors.connection('CONNECTION_ENDED', options));

    if (open.length) return void go(open.pop()!, query);

    if (closed.length) return void connect(closed.shift()!, query);

    if (busy.length) go(busy.shift()!, query);
    else queries.push(query);
  }

  function go(c: Connection, query: Query): Connection {
    return c.execute(query) ? move(c, busy) : move(c, full);
  }

  async function end({ timeout = null }: { timeout?: number | null } = {}): Promise<void> {
    if (ending) return ending;

    await Promise.resolve();
    let timer: ReturnType<typeof setTimeout> | undefined;
    return (ending = Promise.race([
      new Promise<void>((resolve) => {
        if (timeout !== null) timer = setTimeout(() => destroy(resolve), timeout * 1000);
      }),
      Promise.all(connections.map((c) => c.end())).then(() => undefined),
    ]).then(() => clearTimeout(timer)));
  }

  function destroy(resolve: () => void): void {
    for (const c of connections) c.terminate(true);
    while (queries.length) queries.shift()!.reject(Errors.connection('CONNECTION_DESTROYED', options));
    resolve();
  }

  function connect(c: Connection, query: Query | Reservation): Connection {
    move(c, connecting);
    c.connect(query);
    return c;
  }

  function onend(c: Connection): void {
    move(c, ended);
  }

  function onopen(c: Connection): void {
    if (queries.length === 0) return void move(c, open);

    let max = Math.ceil(queries.length / (connecting.length + 1));
    let ready = true;

    while (ready && queries.length && max-- > 0) {
      const query = queries.shift()!;
      if ('reserve' in query) {
        query.reserve(move(c, reserved));
        return;
      }

      ready = c.execute(query);
    }

    if (ready) move(c, busy);
    else move(c, full);
  }

  function onclose(c: Connection, e: Error): void {
    move(c, closed);
    c.reserved = null;
    if (c.onclose) {
      c.onclose(e);
      c.onclose = null;
    }
    options.onclose?.(c.id);
    if (ending) {
      while (queries.length) queries.shift()!.reject(Errors.connection('CONNECTION_ENDED', options));
      return;
    }
    if (queries.length) connect(c, queries.shift()!);
  }
}

const OWN = /^\s*(begin|commit|rollback|savepoint|release)\b/i;

function alone(q: Query): boolean {
  return q.args.some((x) => x === undefined || (x !== null && typeof x === 'object' && inferType(x) === 0)) || q.args.length >= 65534;
}

function skippedError(): PostgresError {
  return Errors.postgres({ severity: 'ERROR', code: '25P02', message: 'current transaction is aborted, commands ignored until end of transaction block' });
}

const aborted = (error: unknown): boolean => {
  for (let cause = error; cause instanceof Error; cause = cause.cause) if (cause instanceof PostgresError && cause.code === '25P02') return true;
  return false;
};

function settle(options: Options): Settings {
  return {
    host: options.host ?? 'localhost',
    port: options.port ?? 5432,
    path: options.path,
    database: options.database,
    user: options.user ?? '',
    pass: options.pass ?? '',
    ssl: options.ssl ?? false,
    sslnegotiation: options.sslnegotiation,
    max: options.max ?? 10,
    max_pipeline: options.max_pipeline ?? 100,
    idle_timeout: options.idle_timeout,
    connect_timeout: 'connect_timeout' in options ? options.connect_timeout : 30,
    max_lifetime: 'max_lifetime' in options ? options.max_lifetime : () => 60 * (30 + Math.random() * 30),
    backoff: options.backoff ?? ((retries) => (0.5 + Math.random() / 2) * Math.min(3 ** retries / 100, 20)),
    keep_alive: 'keep_alive' in options ? options.keep_alive : 60,
    debug: options.debug ?? false,
    connection: { application_name: 'postgres.js', ...options.connection },
    onnotice: options.onnotice,
    onclose: options.onclose,
    onconnect: options.onconnect,
    socket: options.socket,
    ...defaultTypes(),
    parameters: {},
    shared: { retries: 0 },
  };
}

function quote(name: string): string {
  return '"' + name.replace(/"/g, '""').replace(/\./g, '"."') + '"';
}
