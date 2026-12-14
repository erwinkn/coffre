import type { Answers, Asked, Change, ForConnection, McpUnasked, Presented, RefusalCode, Refused, Unasked, WorkloadsUnasked } from '@coffre/core/vault';

import type { ApiContext } from './context.ts';
import { refusal, type ApiError } from './errors.ts';

type Refusals = Readonly<Partial<Record<RefusalCode, (what: string) => ApiError>>>;
type Previewable = Exclude<Change['op'], Unasked | WorkloadsUnasked | McpUnasked>;

function answerOf<A>(result: { answer: A } | Refused, what: string, errors?: Refusals): A {
  if (!('refused' in result)) return result.answer;
  const custom = errors?.[result.refused];
  if (custom !== undefined) throw custom(what);
  throw refusal(result.refused, what);
}

export async function changed<O extends Exclude<Change['op'], Unasked>>(ctx: ApiContext, change: Extract<Change, { op: O }>, what: string, errors?: Refusals): Promise<Answers[O]> {
  const answer = await ctx.vault.change<O>({ ...asking(ctx), ...change } as Asked<O>);
  return answerOf(answer, what, errors);
}

export async function weighed<O extends Previewable>(ctx: ApiContext, change: Extract<Change, { op: O }>, what: string, errors?: Refusals): Promise<Answers[O]> {
  const answer = await ctx.vault.weigh<O>({ ...asking(ctx), ...change } as Asked<O>);
  return answerOf(answer, what, errors);
}

export function reviewed<O extends Previewable>(
  ctx: ApiContext, change: Extract<Change, { op: O }>, what: string, dryRun: boolean, errors?: Refusals,
): Promise<Answers[O]> {
  return dryRun ? weighed<O>(ctx, change, what, errors) : changed<O>(ctx, change, what, errors);
}

export function asking(ctx: ApiContext): Presented & ForConnection {
  return ctx.via === undefined ? ctx.shown : { ...ctx.shown, via: ctx.via };
}
