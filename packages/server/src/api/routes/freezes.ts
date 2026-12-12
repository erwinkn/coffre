import { runsInstance } from '@coffre/core/access';
import { freezeTarget } from '@coffre/core/identity';
import type { Frozen } from '@coffre/core/vault';
import { z } from 'zod';

import { freezes } from '../../db/queries/freezes.ts';
import { changed } from '../change.ts';
import { ApiError, badRequest } from '../errors.ts';
import { route } from '../route.ts';
import { manages, managesAny } from './bindings.ts';
import { wellFormed } from './members.ts';

export const LISTED_MOST = 1000;

export type FreezeView = { target: string; service: string | null; frozenAt: string };

function targetOf(raw: string): string {
  const target = freezeTarget(raw);
  if (target === null) throw badRequest('a freeze names instance, token:<name>, binding:<id>, session:<id> or credential:<environment id>/<name>');
  if (target.startsWith('credential:')) throw new ApiError('not_implemented', "freezing an upstream credential is its environment's (upstream.freeze), and is not served yet");
  return target;
}

export const freezeRoutes = {
  ...route('GET /freezes', {
    run: async (ctx): Promise<{ freezes: FreezeView[] }> => {
      const who = await ctx.caller();
      const runs = runsInstance(who.holds);
      const found = await freezes(ctx.db, { weighed: !runs && managesAny(who), most: LISTED_MOST, now: new Date() });
      if (found.freezes.length > LISTED_MOST || found.held > LISTED_MOST) {
        const what = found.held > LISTED_MOST ? 'grants of the service accounts frozen to weigh' : 'freezes stand';
        throw new ApiError('conflict', `more than ${LISTED_MOST.toLocaleString('en-US')} ${what}: lift some freezes to list them`, 'too_many_to_list');
      }
      const seen = (service: string | null) => {
        if (service === null || runs) return true;
        const of = found.services[service];
        return of !== undefined && manages(who, { ...of, setting: found.setting });
      };
      return { freezes: found.freezes.filter((freeze) => seen(freeze.service)) };
    },
  }),
  ...route('POST /freezes', {
    input: z.object({ target: z.string().max(400), reason: z.string().trim().min(1).max(400).refine((reason) => !reason.includes('\0') && wellFormed(reason), 'a reason is well-formed text, with no NUL') }).strict(),
    run: async (ctx, { input }): Promise<Frozen> => {
      const target = targetOf(input.target);
      return changed(ctx, { op: 'workload.freeze', target, reason: input.reason }, target);
    },
  }),
  ...route('DELETE /freezes/:target', {
    run: async (ctx, { params }): Promise<Frozen> => {
      if (params.target.length > 400) throw badRequest('a freeze names its target in 400 characters at most');
      const target = targetOf(params.target);
      return changed(ctx, { op: 'workload.unfreeze', target }, target);
    },
  }),
};
