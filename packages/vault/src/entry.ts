import { parseJson } from '@coffre/core/schemas';
import type { JsonObject } from '@coffre/core/schemas';
import { randomUUID } from 'node:crypto';

import { leafHash } from '@coffre/core/log';
import type { LogAction } from '@coffre/core/vault';

import { checked, macOf, type Key } from './rows.ts';

export type Entry = {
  id: string;
  at: number;
  databaseClock?: true;
  action: LogAction | `test.${string}`;
  actor: string | null;
  credential: string | null;
  request: string | null;
  ip: string | null;
  objects: readonly string[];
  rows: readonly { row: string; was: string | null; now: string | null }[];
  detail: Readonly<JsonObject>;
};

export type Said = Omit<Entry, 'id' | 'at' | 'rows' | 'databaseClock'> & {
  kept: boolean;
};

export type Pending = { kept: boolean; body: string; mac: Buffer; hash: Buffer };

const covered = (kept: boolean, body: string) => `${kept ? 'kept' : 'aging'}\n${body}`;

export function pending(key: Key, said: Said, at: number, rows: Entry['rows'], databaseClock = false): Pending {
  const { kept, ...rest } = said;
  const entry: Entry = { id: randomUUID(), at, ...(databaseClock && { databaseClock: true as const }), ...rest, rows };
  const body = JSON.stringify(entry);
  return { kept, body, mac: macOf(key, key.entries, covered(kept, body)), hash: leafHash(Buffer.from(body)) };
}

export function entryOf(keys: readonly Key[], row: { kept: boolean; body: string; mac: Uint8Array }): Entry | undefined {
  return checked(keys, (key) => key.entries, covered(row.kept, row.body), row.mac) === undefined ? undefined : (parseJson(row.body) as Entry);
}

export const leafSql = (body: string) => `sha256('\\x00'::bytea || convert_to(${body}, 'UTF8'))`;
