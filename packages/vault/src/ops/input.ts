import { isServiceMember, ROW_ID, SECRET_KEY, SLUG } from '@coffre/core/schemas';
import type { Bound, Presented, Trace } from '@coffre/core/vault';

export { ROW_ID as UUID, SECRET_KEY as KEY, SLUG };
export const HASH = /^[0-9a-f]{64}$/;

export const long = (value: unknown, most: number): value is string => typeof value === 'string' && value.length <= most && !value.includes('\0') && Buffer.from(value).toString() === value;

export const text = (value: unknown): value is string => long(value, 256);

export function traced({ request, ip }: Trace): Trace {
  if (![request, ip].every((value) => value === null || text(value))) throw new TypeError("a call says where its request came from as text, or not at all");
  return { request, ip };
}

export function presented(input: Presented): Trace & { token: Buffer; proof: string | null } {
  const { token, proof } = input;
  if (!text(token) || !HASH.test(token) || !(proof === null || text(proof))) throw new TypeError('a call names a token by its SHA-256 in lowercase hex, and its proof as text');
  return { ...traced(input), token: Buffer.from(token, 'hex'), proof };
}

export function bound(input: Bound): Trace & { bound: string } {
  const { bound: service } = input;
  if (Object.hasOwn(input, 'token') || Object.hasOwn(input, 'proof') || !isServiceMember(service)) {
    throw new TypeError("a call over a service binding names the service its props name, token:<name>, and no token");
  }
  return { ...traced(input), bound: service };
}

export const MOST_KEYS = 2000;

export const labelled = (value: unknown): value is string => text(value) && value.length <= 120 && value !== '' && value === value.trim() && !/\p{Cc}/u.test(value);
