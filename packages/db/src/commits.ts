import type { PgTransactionConfig } from 'drizzle-orm/pg-core';

import type { Database, Transaction } from './database.ts';

type Pending = (() => void)[];

const pending = new WeakMap<object, Pending>();

export function afterCommit(tx: object, then: () => void): boolean {
  const list = pending.get(tx);
  if (list === undefined) return false;
  list.push(then);
  return true;
}

export function trackCommits<T extends Database>(db: T, outer: Pending | null = null): T {
  const run = db.transaction.bind(db);
  const transaction = async <R>(work: (tx: Transaction) => Promise<R>, ...rest: [config?: PgTransactionConfig]) => {
    const list: Pending = [];
    const result = await run((tx) => {
      pending.set(tx, list);
      return work(trackCommits(tx, list));
    }, ...rest);
    if (outer !== null) outer.push(...list);
    else for (const then of list) then();
    return result;
  };
  db.transaction = transaction;
  return db;
}
