import type { JsonObject } from '@coffre/client';
import type { Client } from '@coffre/db';
import { postgresClient, type PostgresClient } from '@coffre/db/connect';

export function testPostgresPool(connectionString: string, allowExitOnIdle = false): PostgresClient {
  return postgresClient(connectionString, {
    connect_timeout: 5,
    idle_timeout: allowExitOnIdle ? 1 : 10,
    connection: { statement_timeout: 10_000 },
  });
}

export type Sent = { text: string; values: unknown[]; rows: number; count: number; held: boolean; ms: number };

type Answer = PromiseLike<unknown> & { then: PromiseLike<unknown>['then']; execute?: () => Answer };

const TRANSACTION = /^\s*(begin|commit|rollback|savepoint|release\s+savepoint|prepare\s+transaction)\b/i;

export function watched<C extends Client>(client: C, heard: (sent: Sent) => void): C {
  const statement = (text: string) => heard({ text, values: [], rows: 0, count: 0, held: true, ms: 0 });
  const options = (client as { options?: { debug?: unknown } }).options;
  const hooked = options !== undefined;
  if (hooked) {
    const before = options.debug;
    options.debug = (connection: number, text: string, ...rest: unknown[]) => {
      if (typeof before === 'function') before(connection, text, ...rest);
      if (TRANSACTION.test(text)) statement(text.trim().replace(/\s+/g, ' '));
    };
  }
  const watch = <T extends object>(target: T, held: boolean, first?: () => void): T =>
    new Proxy(target, {
      get(on, key) {
        const value: unknown = on[key as keyof typeof on];
        if (typeof value !== 'function') return value;
        if (key === 'unsafe') {
          return (text: string, values: unknown[] = [], ...rest: unknown[]) => {
            first?.();
            const query = (value as (...args: unknown[]) => Answer).call(on, text, values, ...rest);
            if (hooked && TRANSACTION.test(text)) return query;
            const then = query.then.bind(query);
            const started = performance.now();
            let told = false;
            const hear = (rows: number, count: number) => {
              if (told) return;
              told = true;
              heard({ text, values, rows, count, held, ms: performance.now() - started });
            };
            query.then = ((resolve, reject) =>
              then(
                (answer) => {
                  const rows = Array.isArray(answer) ? answer.length : 0;
                  hear(rows, (answer as { count?: number | null }).count ?? rows);
                  return answer;
                },
                (error: unknown) => {
                  hear(0, 0);
                  throw error;
                },
              ).then(resolve, reject)) as Answer['then'];
            const execute = query.execute?.bind(query);
            if (execute !== undefined) {
              query.execute = () => {
                execute();
                void Promise.allSettled([query]);
                return query;
              };
            }
            return query;
          };
        }
        if (key === 'begin' || key === 'savepoint') {
          return (...args: unknown[]) => {
            const work = args.pop();
            if (typeof work !== 'function') throw new TypeError('expected a transaction callback');
            const options = typeof args[0] === 'string' ? args[0] : '';
            let asked = false;
            const begun = hooked ? undefined : key === 'begin'
              ? () => {
                if (asked) return;
                asked = true;
                statement(`begin ${options}`.trim());
              }
              : first;
            if (!hooked && key === 'savepoint') {
              begun?.();
              statement('savepoint');
            }
            const run = (value as (...beginArgs: unknown[]) => ReturnType<PostgresClient['begin']>).call(on, ...args, (tx: object) => work(watch(tx, true, begun)));
            if (hooked) return run;
            return run.then(
              (result) => {
                if (key === 'begin' && asked) statement('commit');
                return result;
              },
              (error: unknown) => {
                if (key === 'savepoint' || asked) statement(key === 'begin' ? 'rollback' : 'rollback to savepoint');
                throw error;
              },
            );
          };
        }
        return value.bind(on);
      },
    });
  return watch(client, false);
}

export function answering(answer: (text: string, values: unknown[]) => JsonObject[] = () => []): Client {
  const unsafe = (text: string, values: unknown[] = []) => {
    let asArrays = false;
    const statement = {
      values: () => {
        asArrays = true;
        return statement;
      },
      then: (...handlers: Parameters<Answer['then']>) =>
        Promise.resolve()
          .then(() => {
            const rows = answer(text, values);
            return Object.assign(asArrays ? rows.map((row) => Object.values(row)) : rows, { count: rows.length });
          })
          .then(...handlers),
    };
    return statement;
  };
  const begin = async () => {
    throw new Error('no transaction here');
  };
  // Safety: This fixture supports only the thenable and values operations Drizzle uses for reads.
  return { unsafe: unsafe as Client['unsafe'], begin };
}
