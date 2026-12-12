import type { JsonValue } from '@coffre/core/schemas';
import type { SQLWrapper } from 'drizzle-orm';
import type { PgDialect } from 'drizzle-orm/pg-core';

import type { Transaction } from './database.ts';

export function later(tx: Transaction, statement: SQLWrapper): void {
  void laterRows(tx, statement);
}

type Deferred<Row> = Promise<Row[]> & { later: boolean; execute(): void };
type Internals<Row> = {
  dialect: PgDialect;
  session: { client: { unsafe(text: string, values: unknown[]): Deferred<Row> } };
};

export function laterRows<Row = Record<string, JsonValue | Buffer | Date | bigint>>(tx: Transaction, statement: SQLWrapper): Promise<Row[]> {
  const transaction: object = tx;
  // Safety: Drizzle attaches both to every PgTransaction but declares them protected.
  const { dialect, session } = transaction as Internals<Row>;
  const { sql, params } = dialect.sqlToQuery(statement.getSQL());
  const query = session.client.unsafe(sql, params);
  query.later = true;
  void Promise.resolve().then(() => {
    query.execute();
  });
  const answer = new Promise<Row[]>((resolve, reject) => void Promise.prototype.then.call(query, (rows) => resolve([...(rows as Row[])]), reject));
  void Promise.allSettled([answer]);
  return answer;
}
