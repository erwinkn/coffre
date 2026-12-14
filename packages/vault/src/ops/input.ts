import type { BindingPolicy, BindingReads } from '@coffre/core/identity';
import { isLabel as labelled, isServiceMember, isWellFormedText as long, parseJson, ROW_ID, SECRET_KEY, SLUG, type JsonObject, type JsonValue } from '@coffre/core/schemas';
import type { Bound, Presented, Trace } from '@coffre/core/vault';

export { labelled, long, ROW_ID as UUID, SECRET_KEY as KEY, SLUG };
export const HASH = /^[0-9a-f]{64}$/;
export const MOST_KEYS = 2000;

export const text = (value: unknown): value is string => long(value, 256);
export const isHash = (value: unknown): value is string => text(value) && HASH.test(value);
export const isUuid = (value: unknown): value is string => text(value) && ROW_ID.test(value);
export const isSlug = (value: unknown): value is string => typeof value === 'string' && SLUG.test(value);
export const isKey = (value: unknown): value is string => typeof value === 'string' && SECRET_KEY.test(value);
export const isFolder = (value: unknown): value is string | null =>
  value === null || (long(value, 64) && value.length >= 1 && !/[/\p{Cc}]/u.test(value) && value === value.trim());
export const isProjectFolder = (value: unknown): value is string | null =>
  value === null || (typeof value === 'string' && [...value].length >= 1 && [...value].length <= 64 && value === value.trim() && !/[/\p{Cc}]/u.test(value));
export const isIntIn = (value: unknown, min: number, max: number): value is number =>
  typeof value === 'number' && Number.isInteger(value) && value >= min && value <= max;
export const unsealedAny = (unsealed: Readonly<Record<string, number>>): boolean =>
  Object.values(unsealed).some((count) => count > 0);

export function isJsonObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function isPlainObject(value: unknown): value is object {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function stringProp(obj: object, key: string): string | undefined {
  for (const [k, v] of Object.entries(obj)) {
    if (k === key) return typeof v === 'string' ? v : undefined;
  }
  return undefined;
}

export function objectProp(obj: object, key: string): object | undefined {
  for (const [k, v] of Object.entries(obj)) {
    if (k === key) return isPlainObject(v) ? v : undefined;
  }
  return undefined;
}

export function parseJsonSafe(raw: string): JsonValue | undefined {
  try {
    return parseJson(raw);
  } catch {
    return undefined;
  }
}

export function parseBindingPolicy(raw: string | null): BindingPolicy | null {
  if (raw === null) return null;
  let parsed: unknown;
  try {
    parsed = parseJson(raw);
  } catch {
    return null;
  }
  if (!isJsonObject(parsed)) return null;
  let reads: BindingReads | undefined;
  if (parsed.reads !== undefined) {
    if (!isJsonObject(parsed.reads)) return null;
    const entries: [string, { readonly keys?: readonly string[] | '*' }][] = [];
    for (const [envId, spec] of Object.entries(parsed.reads)) {
      if (!isJsonObject(spec)) return null;
      const keys = spec.keys;
      if (keys === undefined) entries.push([envId, {}]);
      else if (keys === '*') entries.push([envId, { keys: '*' }]);
      else if (Array.isArray(keys) && keys.every((k): k is string => typeof k === 'string')) entries.push([envId, { keys }]);
      else return null;
    }
    reads = Object.fromEntries(entries);
  }
  let sources: readonly string[] | undefined;
  if (parsed.sources !== undefined) {
    if (!Array.isArray(parsed.sources) || !parsed.sources.every((s): s is string => typeof s === 'string')) return null;
    sources = parsed.sources;
  }
  return {
    ...(sources === undefined ? {} : { sources }),
    ...(typeof parsed.audience === 'string' ? { audience: parsed.audience } : {}),
    ...(parsed.keyAudience === true ? { keyAudience: true } : {}),
    ...(reads === undefined ? {} : { reads }),
    ...(typeof parsed.sessionHours === 'number' ? { sessionHours: parsed.sessionHours } : {}),
    ...(typeof parsed.replicas === 'number' ? { replicas: parsed.replicas } : {}),
    ...(typeof parsed.sessionDays === 'number' ? { sessionDays: parsed.sessionDays } : {}),
    ...(typeof parsed.overlapMinutes === 'number' ? { overlapMinutes: parsed.overlapMinutes } : {}),
    ...(typeof parsed.mintedBy === 'string' ? { mintedBy: parsed.mintedBy } : {}),
    ...(parsed.approve === true ? { approve: true } : {}),
    ...(parsed.onContention === 'alert' ? { onContention: 'alert' } : {}),
    ...(parsed.unsignedUploads === true ? { unsignedUploads: true } : {}),
    ...(parsed.repeats === true ? { repeats: true } : {}),
    ...(typeof parsed.tokenMinutes === 'number' ? { tokenMinutes: parsed.tokenMinutes } : {}),
  };
}

export function traced({ request, ip }: Trace): Trace {
  if (![request, ip].every((value) => value === null || text(value))) throw new TypeError("a call says where its request came from as text, or not at all");
  return { request, ip };
}

export type ShownInput = Trace & { token: Buffer; proof: string | null };

export function presented(input: Presented): ShownInput {
  const { token, proof } = input;
  if (!isHash(token) || !(proof === null || text(proof))) throw new TypeError('a call names a token by its SHA-256 in lowercase hex, and its proof as text');
  return { ...traced(input), token: Buffer.from(token, 'hex'), proof };
}

export function bound(input: Bound): Trace & { bound: string } {
  const { bound: service } = input;
  if (Object.hasOwn(input, 'token') || Object.hasOwn(input, 'proof') || !isServiceMember(service)) {
    throw new TypeError("a call over a service binding names the service its props name, token:<name>, and no token");
  }
  return { ...traced(input), bound: service };
}
