import type { JsonObject, JsonValue } from '@coffre/core/schemas';
import { createHmac, hkdfSync, timingSafeEqual } from 'node:crypto';

import { getTableColumns, getTableName, type InferSelectModel } from 'drizzle-orm';
import { getTableConfig, type PgTable } from 'drizzle-orm/pg-core';

export type Sealed = PgTable & { mac: unknown };

export type Row<T extends PgTable> = InferSelectModel<T>;

export type Fresh<T extends PgTable> = Omit<Row<T>, 'mac' | Computed<T>>;

type Computed<T extends PgTable> = { [K in keyof T['_']['columns']]: T['_']['columns'][K]['_']['generated'] extends undefined ? never : K }[keyof T['_']['columns']];

export type Wire = JsonObject;
type Stored = Record<string, JsonValue | Date | Buffer>;

const LAST_SEEN: ReadonlySet<string> = new Set(['last_used_at', 'last_used_ip']);

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

const KINDS = {
  time: (value: unknown) => value instanceof Date && !Number.isNaN(value.getTime()),
  bytes: (value: unknown) => Buffer.isBuffer(value),
  uuid: (value: unknown) => typeof value === 'string' && UUID.test(value),
  integer: (value: unknown) => Number.isSafeInteger(value),
  boolean: (value: unknown) => typeof value === 'boolean',
  text: (value: unknown) => typeof value === 'string',
  texts: (value: unknown) => Array.isArray(value) && value.every((item) => typeof item === 'string'),
};
type Kind = keyof typeof KINDS;

const KIND_OF: Readonly<Record<string, Kind>> = { 'timestamp (3) with time zone': 'time', bytea: 'bytes', uuid: 'uuid', integer: 'integer', boolean: 'boolean', text: 'text', 'text[]': 'texts' };

type Column = {
  key: string;
  name: string;
  prefix: string;
  kind: Kind;
  primary: boolean;
  generated: boolean;
  sealed: boolean;
};

export type Shape = { name: string; prefix: string; columns: readonly Column[]; key: readonly Column[]; sealed: readonly Column[] };

const shapes = new WeakMap<PgTable, Shape>();

export function shapeOf(table: PgTable): Shape {
  let shape = shapes.get(table);
  if (shape === undefined) {
    const config = getTableConfig(table);
    const primary = new Set((config.primaryKeys[0]?.columns ?? config.columns.filter((column) => column.primary)).map((column) => column.name));
    const columns = Object.entries(getTableColumns(table)).map(([key, column]): Column => {
      const kind = KIND_OF[column.getSQLType()];
      if (kind === undefined) throw new Error(`${getTableName(table)}.${column.name}: the vault has no way to carry a ${column.getSQLType()}`);
      const generated = column.generated !== undefined;
      return {
        key,
        name: column.name,
        prefix: `,[${JSON.stringify(column.name)},`,
        kind,
        primary: primary.has(column.name),
        generated,
        sealed: !generated && column.name !== 'mac' && !LAST_SEEN.has(column.name),
      };
    });
    const sealed = columns.filter((column) => column.sealed).sort((a, b) => a.name < b.name ? -1 : 1);
    shape = { name: config.name, prefix: `[${JSON.stringify(config.name)}`, columns, key: columns.filter((column) => column.primary), sealed };
    if (shape.key.length === 0) throw new Error(`${shape.name} has no primary key`);
    shapes.set(table, shape);
  }
  return shape;
}

export function fromWire<T extends PgTable>(table: T, wire: Wire): Row<T> {
  const row: Stored = {};
  for (const column of shapeOf(table).columns) {
    const value = wire[column.name] ?? null;
    if (value === null) row[column.key] = null;
    else if (column.kind === 'time') row[column.key] = new Date(value as string);
    else if (column.kind === 'bytes') row[column.key] = Buffer.from((value as string).slice(2), 'hex');
    else row[column.key] = value;
  }
  return row as Row<T>;
}

export function toWire(table: PgTable, row: object, only?: readonly Column[]): Wire {
  const wire: Wire = {};
  for (const column of only ?? shapeOf(table).columns) {
    if (column.generated) continue;
    const value: unknown = (row as Stored)[column.key] ?? null;
    if (value === null) wire[column.name] = null;
    else if (!KINDS[column.kind](value)) throw new Error(`${shapeOf(table).name}.${column.name}: ${JSON.stringify(value)} is not a ${column.kind} as Postgres stores one`);
    else if (column.kind === 'time') wire[column.name] = (value as Date).toISOString();
    else if (column.kind === 'bytes') wire[column.name] = `\\x${(value as Buffer).toString('hex')}`;
    else wire[column.name] = value as JsonValue;
  }
  return wire;
}

export function nameOf(table: PgTable, row: object): string {
  const shape = shapeOf(table);
  return JSON.stringify([shape.name, ...shape.key.map((column) => (row as Stored)[column.key])]);
}

export type Key = { id: Buffer; rows: Buffer; entries: Buffer };

export function keyOf(seed: Uint8Array): Key {
  const derive = (info: string, bytes: number) => Buffer.from(hkdfSync('sha256', seed, new Uint8Array(0), info, bytes));
  return { id: derive('coffre.vault.key-id.v2', 4), rows: derive('coffre.vault.rows.v2', 32), entries: derive('coffre.vault.entries.v2', 32) };
}

const MAC_BYTES = 36;

export function macOf(key: Key, secret: Buffer, data: string | Uint8Array): Buffer {
  return Buffer.concat([key.id, createHmac('sha256', secret).update(data).digest()]);
}

export function checked(keys: readonly Key[], secret: (key: Key) => Buffer, data: string | Uint8Array, mac: Uint8Array): Key | undefined {
  if (mac.length !== MAC_BYTES) return undefined;
  return keys.find((key) => key.id.equals(mac.subarray(0, 4)) && timingSafeEqual(macOf(key, secret(key), data), mac));
}

function encodedColumn(kind: Kind, value: unknown): string {
  switch (kind) {
    case 'time': {
      const ms = (value as Date).getTime();
      return Number.isFinite(ms) ? String(ms) : 'null';
    }
    case 'bytes':
      return `"${(value as Buffer).toString('hex')}"`;
    case 'integer':
      return typeof value === 'number' && Number.isFinite(value) ? String(value) : JSON.stringify(value);
    case 'boolean':
      return value === true ? 'true' : value === false ? 'false' : JSON.stringify(value);
    case 'uuid':
    case 'text':
    case 'texts':
      return JSON.stringify(value);
  }
}

export function seal(key: Key, table: PgTable, row: object): Buffer {
  const shape = shapeOf(table);
  const hmac = createHmac('sha256', key.rows);
  hmac.update(shape.prefix);
  for (const column of shape.sealed) {
    const value: unknown = (row as Stored)[column.key];
    if (value === null || value === undefined) continue;
    hmac.update(`${column.prefix}${encodedColumn(column.kind, value)}]`);
  }
  hmac.update(']');
  return Buffer.concat([key.id, hmac.digest()]);
}

export function sealedBy<T extends Sealed>(keys: readonly Key[], table: T, row: Row<T>): Key | undefined {
  const mac = (row as { mac: Buffer }).mac;
  if (mac.length !== MAC_BYTES) return undefined;
  return keys.find((key) => key.id.equals(mac.subarray(0, 4)) && timingSafeEqual(seal(key, table, row), mac));
}
