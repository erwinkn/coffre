import type { JsonObject } from '@coffre/client';
import { fetchMethod, METHOD_TOKEN } from '@coffre/client/dpop';

import { CREDENTIAL_NAME } from './workloads.ts';

export type Constraints = {
  readonly places?: readonly string[];
  readonly credentials?: readonly string[];
  readonly methods?: readonly string[];
  readonly paths?: readonly string[];
};

export const MAX_CONSTRAINTS = 32;

export class ConstraintsInvalid extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ConstraintsInvalid';
  }
}

const PLACE = /^[a-z0-9][a-z0-9-]{0,62}\/[a-z0-9][a-z0-9-]{0,62}(@me)?$/;
const SEGMENT = /^[A-Za-z0-9\-_~!$&'()*+,=:@.]+$/;

const AMBIGUOUS = /%2e|%2f|%5c|%25|%3b|;/i;

function list(value: unknown, what: string, valid: (item: string) => boolean): string[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value) || value.length > MAX_CONSTRAINTS || value.some((item) => typeof item !== 'string' || !valid(item))) {
    throw new ConstraintsInvalid(`${what} lists at most ${MAX_CONSTRAINTS} of them`);
  }
  return [...new Set(value as string[])].sort();
}

function isPrefix(path: string): boolean {
  if (path === '/') return true;
  if (!path.startsWith('/') || path.endsWith('/')) return false;
  return path.slice(1).split('/').every((segment) => SEGMENT.test(segment) && segment !== '.' && segment !== '..');
}

function under(path: string, prefix: string): boolean {
  return prefix === '/' || path === prefix || path.startsWith(`${prefix}/`);
}

export function checkConstraints(input: unknown): Constraints {
  if (typeof input !== 'object' || input === null || Array.isArray(input)) throw new ConstraintsInvalid('constraints are an object');
  const { places, credentials, methods, paths, ...rest } = input as JsonObject;
  if (Object.keys(rest).length > 0) throw new ConstraintsInvalid(`constraints hold places, credentials, methods and paths, not ${Object.keys(rest).join(', ')}`);
  const checked: { -readonly [K in keyof Constraints]: Constraints[K] } = {};
  const placeList = list(places, 'places', (place) => PLACE.test(place));
  const credentialList = list(credentials, 'credentials', (name) => CREDENTIAL_NAME.test(name));
  const methodList = list(Array.isArray(methods) ? methods.map((method) => (typeof method === 'string' && METHOD_TOKEN.test(method) ? fetchMethod(method) : method)) : methods, 'methods', (method) => METHOD_TOKEN.test(method));
  const pathList = list(paths, 'paths', isPrefix);
  if (placeList !== undefined) checked.places = placeList;
  if (credentialList !== undefined) checked.credentials = credentialList;
  if (methodList !== undefined) checked.methods = methodList;
  if (pathList !== undefined) checked.paths = outermost(pathList);
  return checked;
}

function outermost(paths: readonly string[]): string[] {
  return paths.filter((path) => !paths.some((other) => other !== path && under(path, other)));
}

function both(a: readonly string[] | undefined, b: readonly string[] | undefined): readonly string[] | undefined {
  if (a === undefined) return b;
  if (b === undefined) return a;
  return a.filter((item) => b.includes(item));
}

export function intersect(parent: Constraints | null, child: Constraints): Constraints {
  if (parent === null) return child;
  const result: { -readonly [K in keyof Constraints]: Constraints[K] } = {};
  const places = both(parent.places, child.places);
  const credentials = both(parent.credentials, child.credentials);
  const methods = both(parent.methods, child.methods);
  if (places !== undefined) result.places = places;
  if (credentials !== undefined) result.credentials = credentials;
  if (methods !== undefined) result.methods = methods;
  if (parent.paths === undefined || child.paths === undefined) {
    const paths = parent.paths ?? child.paths;
    if (paths !== undefined) result.paths = paths;
  } else {
    const kept = [
      ...child.paths.filter((path) => parent.paths!.some((prefix) => under(path, prefix))),
      ...parent.paths.filter((path) => child.paths!.some((prefix) => under(path, prefix))),
    ];
    result.paths = outermost([...new Set(kept)].sort());
  }
  return result;
}

export function constraintsText(constraints: Constraints): string {
  const { places, credentials, methods, paths } = constraints;
  return JSON.stringify({ places, credentials, methods, paths });
}

export function constraintsAllow(
  constraints: Constraints | null,
  operation: { place: string; credential: string; request?: { method: string; url: string | URL } },
): boolean {
  if (constraints === null) return true;
  if (constraints.places !== undefined && !constraints.places.includes(operation.place)) return false;
  if (constraints.credentials !== undefined && !constraints.credentials.includes(operation.credential)) return false;
  if (constraints.methods === undefined && constraints.paths === undefined) return true;
  if (operation.request === undefined) return false;
  if (constraints.methods !== undefined && !(METHOD_TOKEN.test(operation.request.method) && constraints.methods.includes(fetchMethod(operation.request.method)))) return false;
  if (constraints.paths === undefined) return true;
  let path: string;
  try {
    path = new URL(String(operation.request.url)).pathname;
  } catch {
    return false;
  }
  if (AMBIGUOUS.test(path)) return false;
  return constraints.paths.some((prefix) => under(path, prefix));
}
