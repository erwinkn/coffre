import { parseJson } from '@coffre/core/schemas';
import { Buffer } from 'node:buffer';

export type Parsers = Record<number, ((text: string) => unknown) | undefined>;
export type Serializers = Record<number, ((value: unknown) => unknown) | undefined>;

const TYPES: { to: number; from: number[]; serialize: (x: unknown) => string; parse?: (x: string) => unknown }[] = [
  { to: 25, from: [], serialize: (x) => String(x) },
  { to: 0, from: [21, 23, 26, 700, 701], serialize: (x) => String(x), parse: (x) => +x },
  { to: 114, from: [114, 3802], serialize: (x) => JSON.stringify(x), parse: (x) => parseJson(x) as unknown },
  { to: 16, from: [16], serialize: (x) => (x === true ? 't' : 'f'), parse: (x) => x === 't' },
  { to: 1184, from: [1082, 1114, 1184], serialize: (x) => (x instanceof Date ? x : new Date(x as string)).toISOString(), parse: (x) => new Date(x) },
  { to: 17, from: [17], serialize: (x) => '\\x' + Buffer.from(x as Uint8Array).toString('hex'), parse: (x) => Buffer.from(x.slice(2), 'hex') },
];

export function defaultTypes(): { parsers: Parsers; serializers: Serializers } {
  const parsers: Parsers = {};
  const serializers: Serializers = {};
  for (const type of TYPES) {
    for (const oid of type.from) parsers[oid] = type.parse;
    serializers[type.to] = type.serialize;
    for (const oid of type.from) serializers[oid] = type.serialize;
  }
  return { parsers, serializers };
}

export function inferType(x: unknown): number {
  return x instanceof Date ? 1184
    : x instanceof Uint8Array ? 17
    : x === true || x === false ? 16
    : typeof x === 'bigint' ? 20
    : Array.isArray(x) ? inferType(x[0])
    : 0;
}
