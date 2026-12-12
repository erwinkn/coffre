import type { Answers, Asked, Change, ForConnection, McpUnasked, Presented, Unasked, WorkloadsUnasked } from '@coffre/core/vault';

import type { ApiContext } from './context.ts';
import { refusal } from './errors.ts';

export async function changed<O extends Exclude<Change['op'], Unasked>>(ctx: ApiContext, change: Extract<Change, { op: O }>, what: string): Promise<Answers[O]> {
  const answer = await ctx.vault.change<O>({ ...asking(ctx), ...change } as Asked<O>);
  if ('refused' in answer) throw refusal(answer.refused, what);
  return answer.answer;
}

export async function weighed<O extends Exclude<Change['op'], Unasked | WorkloadsUnasked | McpUnasked>>(ctx: ApiContext, change: Extract<Change, { op: O }>, what: string): Promise<Answers[O]> {
  const answer = await ctx.vault.weigh<O>({ ...asking(ctx), ...change } as Asked<O>);
  if ('refused' in answer) throw refusal(answer.refused, what);
  return answer.answer;
}

export function asking(ctx: ApiContext): Presented & ForConnection {
  return ctx.via === undefined ? ctx.shown : { ...ctx.shown, via: ctx.via };
}
