import type { SQLWrapper } from 'drizzle-orm';
import type { PgDialect } from 'drizzle-orm/pg-core';

import type { Transaction } from './database.ts';

export function later(tx: Transaction, statement: SQLWrapper): void {
  void laterRows(tx, statement);
}

export function laterRows<Row = Record<string, unknown>>(tx: Transaction, statement: SQLWrapper): Promise<Row[]> {
  const { sql, params } = (tx as unknown as { dialect: PgDialect }).dialect.sqlToQuery(statement.getSQL());
  const query = (clientOf(tx) as { unsafe(text: string, values: unknown[]): Promise<Row[]> & { later: boolean; execute(): unknown } }).unsafe(sql, params);
  query.later = true;
  void Promise.resolve().then(() => {
    query.execute();
  });
  const answer = new Promise<Row[]>((resolve, reject) => void Promise.prototype.then.call(query, (rows) => resolve([...(rows as Row[])]), reject));
  answer.catch(() => {});
  return answer;
}

function clientOf(tx: Transaction): object {
  return (tx as unknown as { session: { client: object } }).session.client;
}
