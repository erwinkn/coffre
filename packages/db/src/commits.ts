type Pending = (() => void)[];

type Transactional = { transaction: (...args: never[]) => Promise<unknown> };

const pending = new WeakMap<object, Pending>();

export function afterCommit(tx: object, then: () => void): boolean {
  const list = pending.get(tx);
  if (list === undefined) return false;
  list.push(then);
  return true;
}

export function trackCommits<T extends Transactional>(db: T, outer: Pending | null = null): T {
  const run = db.transaction.bind(db) as (work: (tx: Transactional) => Promise<unknown>, ...rest: unknown[]) => Promise<unknown>;
  const transaction = async (work: (tx: Transactional) => Promise<unknown>, ...rest: unknown[]) => {
    const list: Pending = [];
    const result = await run((tx) => {
      pending.set(tx, list);
      return work(trackCommits(tx, list));
    }, ...rest);
    if (outer !== null) outer.push(...list);
    else for (const then of list) then();
    return result;
  };
  db.transaction = transaction as T['transaction'];
  return db;
}
