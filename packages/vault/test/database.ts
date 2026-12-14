import { randomBytes } from 'node:crypto';
import { connect, createServer, type Server } from 'node:net';

import { KekRegistry, keyCheckOf, LocalKekProvider } from '@coffre/core/kek';
import type { About } from '@coffre/core/vault';
import type { Database } from '@coffre/db';
import { openDatabase } from '@coffre/db/connect';
import { rowsOf } from '@coffre/db/dialect';
import * as schema from '@coffre/db/schema';
import { getTableName, is, sql } from 'drizzle-orm';
import { PgTable } from 'drizzle-orm/pg-core';

import { virtualClockEnv } from '../src/env.ts';
import { keyOf } from '../src/rows.ts';
import type { Store } from '../src/signer.ts';
import type { Storage } from '../src/signer-host.ts';
import { memoryOf, type Serving } from '../src/use.ts';

const name = process.env.COFFRE_TEST_DATABASE ?? 'coffre_test';
const url = (login: string) => `postgresql://${login}@127.0.0.1:${process.env.COFFRE_POSTGRES_PORT ?? '55432'}/${name}`;

export type TestVault = Serving & {
  owners: readonly string[];
  about: About;
  owner: Database;
  woken: Buffer[];
  tick(ms: number): void;
  close(): Promise<void>;
};

export const VAULT_URL = url('coffre_vault_runtime:local-vault-only');
export const APP_URL = url('coffre_runtime:local-runtime-only');

export async function openTestVault(more: Partial<Serving & { owners: readonly string[] }> = {}): Promise<TestVault> {
  const [owner, vault] = await Promise.all([openDatabase(url('coffre_owner:local-dev-only')), openDatabase(VAULT_URL)]);
  const woken: Buffer[] = [];
  let now = Date.UTC(2026, 10, 13, 12);
  const virtualClock = () => now;
  const env = more.now === undefined ? virtualClockEnv(virtualClock) : undefined;
  const seed = randomBytes(32);
  return {
    db: vault.db,
    owner: owner.db,
    keys: [keyOf(seed)],
    keks: new KekRegistry(LocalKekProvider.generate('test')),
    about: { kek: { provider: 'local', id: 'test' }, previous: [], checks: [keyCheckOf(seed)] },
    cap: { count: 1000, windowMs: 15 * 60_000 },
    passkeys: 'off', workloads: { noReads: false, useOnly: false },
    memory: memoryOf(2),
    refused: new Map(),
    owners: [],
    now: virtualClock,
    ...(env === undefined ? {} : { env }),
    tick: (ms) => void (now += ms),
    wake: (hash) => void woken.push(hash),
    woken,
    ...more,
    close: async () => void (await Promise.all([owner.close(), vault.close()])),
  };
}

export function memoryStore() {
  const kept = new Map<string, unknown>();
  return {
    kept,
    down: false as boolean,
    read: async () => structuredClone(kept),
    async write(changes: ReadonlyMap<string, unknown>) {
      if (this.down) throw new Error('storage is down');
      for (const [key, value] of structuredClone(changes)) if (value === undefined) kept.delete(key);
      else kept.set(key, value);
    },
  } satisfies Store & { kept: typeof kept; down: boolean };
}

export function objectStorage() {
  const kept = new Map<string, unknown>();
  const storage = {
    kept,
    down: false as boolean,
    refuses: null as string | null,
    noAlarm: false,
    alarm: null as number | null,
    sets: 0,
    syncs: 0,
    kv: {
      get: (key: string) => structuredClone(kept.get(key)),
      list: (): [string, unknown][] => structuredClone([...kept]),
      put(key: string, value: unknown): void {
        if (key === storage.refuses) throw new Error(`storage refuses ${key}`);
        kept.set(key, structuredClone(value));
      },
      delete: (key: string): boolean => kept.delete(key),
    },
    transactionSync<T>(run: () => T): T {
      if (storage.down) throw new Error('storage is down');
      const before = new Map(kept);
      try {
        return run();
      } catch (error) {
        kept.clear();
        for (const [key, value] of before) kept.set(key, value);
        throw error;
      }
    },
    async sync(): Promise<void> {
      if (storage.down) throw new Error('storage is down');
      storage.syncs += 1;
    },
    getAlarm: async (): Promise<number | null> => storage.alarm,
    async setAlarm(at: number): Promise<void> {
      if (storage.noAlarm) throw new Error('the alarm cannot be set');
      storage.alarm = at;
      storage.sets += 1;
    },
  };
  return storage satisfies Storage;
}

const TABLES = (Object.values(schema) as unknown[]).filter((value): value is PgTable => is(value, PgTable));

export async function emptyDatabase(owner: Database): Promise<void> {
  await owner.execute(sql`TRUNCATE ${sql.join(TABLES.map((table) => sql.identifier(getTableName(table))), sql`, `)} RESTART IDENTITY CASCADE`);
}

export async function backupOf(owner: Database): Promise<() => Promise<void>> {
  const names = TABLES.map((table) => getTableName(table));
  const tables = await rowsOf<{ name: string; columns: string; counted: string | null }>(owner, sql`
    SELECT table_name AS name, string_agg(quote_ident(column_name), ', ') FILTER (WHERE is_generated = 'NEVER') AS columns,
      max(column_name) FILTER (WHERE is_identity = 'YES' OR column_default LIKE 'nextval(%') AS counted
    FROM information_schema.columns WHERE table_schema = current_schema() AND table_name IN (${sql.join(names.map((name) => sql`${name}`), sql`, `)}) GROUP BY 1`);
  await owner.execute(sql`DROP SCHEMA IF EXISTS backup CASCADE`);
  await owner.execute(sql`CREATE SCHEMA backup`);
  for (const { name } of tables) await owner.execute(sql`CREATE TABLE backup.${sql.identifier(name)} AS TABLE ${sql.identifier(name)}`);
  return async () => {
    await emptyDatabase(owner);
    for (let left = tables; left.length > 0; ) {
      const failed: typeof tables = [];
      for (const table of left) {
        const columns = sql.raw(table.columns);
        await owner.execute(sql`INSERT INTO ${sql.identifier(table.name)} (${columns}) OVERRIDING SYSTEM VALUE SELECT ${columns} FROM backup.${sql.identifier(table.name)}`).catch(() => failed.push(table));
      }
      if (failed.length === left.length) throw new Error(`the backup could not be put back: ${failed.map(({ name }) => name).join(', ')}`);
      left = failed;
    }
    for (const { name, counted } of tables) {
      if (counted !== null) await owner.execute(sql`SELECT setval(pg_get_serial_sequence(${name}, ${counted}), coalesce(max(${sql.identifier(counted)}), 0) + 1, false) FROM ${sql.identifier(name)}`);
    }
  };
}

export async function slowPostgres(ms: number, to: string = VAULT_URL): Promise<{ url: string; readonly opened: number; close(): Promise<void> }> {
  const target = new URL(to);
  let opened = 0;
  const server: Server = createServer((client) => {
    opened += 1;
    const upstream = connect(Number(target.port), target.hostname);
    const relay = (from: NodeJS.ReadableStream, to: NodeJS.WritableStream) =>
      from.on('data', (chunk) => setTimeout(() => to.write(chunk), ms));
    relay(client, upstream);
    relay(upstream, client);
    const end = () => {
      client.destroy();
      upstream.destroy();
    };
    client.on('close', end).on('error', end);
    upstream.on('close', end).on('error', end);
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address() as { port: number };
  const url = new URL(to);
  url.port = String(address.port);
  return {
    url: url.href,
    get opened() {
      return opened;
    },
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}
