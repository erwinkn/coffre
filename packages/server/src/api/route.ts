import { environmentPath, folderName, rowId, secretKey, slug } from '@coffre/core/schemas';
import { z } from 'zod';

import type { ApiContext } from './context.ts';

type ParamNames<Pattern> = Pattern extends `${string}:${infer Name}/${infer Rest}`
  ? Name | ParamNames<`/${Rest}`>
  : Pattern extends `${string}:${infer Name}`
    ? Name
    : never;

export type Params<Key> = { [Name in ParamNames<Key>]: string };

type Schema = z.ZodType | undefined;
type Parsed<S extends Schema> = S extends z.ZodType ? z.output<S> : undefined;

export type Route<Key extends string, S extends Schema, Output, Q extends Schema = undefined> = {
  input?: S;
  query?: Q;
  run: (ctx: ApiContext, call: { params: Params<Key>; input: Parsed<S>; query: Parsed<Q> }) => Promise<Output>;
};

export function route<
  const Key extends string,
  S extends Schema = undefined,
  Output = unknown,
  Q extends Schema = undefined,
>(key: Key, def: Route<Key, S, Output, Q>): { [K in Key]: Route<Key, S, Output, Q> } {
  return { [key]: def } as { [K in Key]: Route<Key, S, Output, Q> };
}

export const dryRunFlag = z.object({ dryRun: z.enum(['1', 'true']).optional() }).strict();
export const dryRunAny = z.object({ dryRun: z.string().optional() });
export const sha256Hex = z.string().regex(/^[0-9a-f]{64}$/);

export const PARAMS: Record<string, z.ZodType<string>> = {
  project: slug,
  environment: environmentPath,
  key: secretKey,
  folder: folderName,
  id: rowId,
  enrollment: rowId,
};
