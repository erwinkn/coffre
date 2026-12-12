import type { JsonObject } from '@coffre/core/schemas';
import type { SQLWrapper } from 'drizzle-orm';
import type { PgDialect } from 'drizzle-orm/pg-core';

import type { Transaction } from './database.ts';

export function later(tx: Transaction, statement: SQLWrapper): void {
  void laterRows(tx, statement);
}

export function laterRows<Row = JsonObject>(tx: Transaction, statement: SQLWrapper): Promise<Row[]> {
  const transaction: object = tx;
  // Safety: Drizzle attaches both to every PgTransaction but declares them protected.
  const { dialect, session } = transaction as { dialect: PgDialect; session: { client: object } };
  const { sql, params } = dialect.sqlToQuery(statement.getSQL());
  const query = (session.client as { unsafe(text: string, values: unknown[]): Promise<Row[]> & { later: boolean; execute(): void } }).unsafe(sql, params);
  query.later = true;
  void Promise.resolve().then(() => {
    query.execute();
  });
  const answer = new Promise<Row[]>((resolve, reject) => void Promise.prototype.then.call(query, (rows) => resolve([...(rows as Row[])]), reject));
  answer.catch(() => {});
  return answer;
}
