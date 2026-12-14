import type { LogAction } from '@coffre/core/vault';
import type { SQL } from 'drizzle-orm';

import { callerParts, refusedTo, type Asking } from '../caller.ts';
import type { Operation, Parts, Plan, Refusal, Seen, Unsealed } from '../change.ts';
import type { Said } from '../entry.ts';
import type { Wire } from '../rows.ts';
import type { Deciding } from '../vault.ts';
import { asking, managing, NOWHERE, ownsAllAsking, said } from './asking.ts';
import type { presented } from './input.ts';
import { runs } from './services.ts';

export type CallerParts = ReturnType<typeof callerParts>;
type Context<P extends Parts, C> = {
  caller: Asking;
  seen: Seen<P>;
  at: number;
  callerAt: number;
  unsealed: Unsealed<P>;
  checked: C;
  beside?: Readonly<Record<string, readonly Wire[]>>;
  audit(objects: string[], detail: Said['detail']): Said;
};

type Spec<E extends Parts, A, C, P extends Parts = CallerParts & E> = Pick<Operation<P, A, C>, 'check' | 'databaseClock' | 'beside'> & {
  action: LogAction;
  guard?: 'asking' | 'managing' | 'owner';
  projects?: SQL;
  read: E;
  denied?: { where?: Record<string, string>; objects?(seen: Seen<P>): string[]; action?(code: string): LogAction | null };
  decide(context: Context<P, C>): Plan<NoInfer<A>> | Refusal;
};

export function authenticatedOp<E extends Parts, A, C = undefined>(
  shown: ReturnType<typeof presented>, vault: Deciding, spec: Spec<E, A, C>,
): Operation<CallerParts & E, A, C> {
  const { action, guard = 'asking', projects = NOWHERE, denied, decide, read, ...hooks } = spec;
  const refuse = refusedTo<Seen<CallerParts & E>>(action, shown, vault, denied);
  return {
    read: { ...callerParts(shown.token, projects), ...read },
    ...hooks,
    denied(seen, at, refusal) {
      const log = denied?.action === undefined ? action : denied.action(refusal.refused);
      if (log === null) return null;
      const entry = refuse(seen, at, refusal);
      return entry === null || log === action ? entry : { ...entry, action: log };
    },
    decide(seen, at, unsealed, checked, beside, clocks) {
      const callerAt = clocks?.caller ?? at;
      const caller = (guard === 'asking' ? asking : managing)(seen, shown, vault, callerAt);
      if ('refused' in caller) return caller;
      if (guard === 'owner' && (!runs(caller) || !ownsAllAsking(caller))) return { refused: 'no_access' };
      return decide({
        caller, seen, at, callerAt, unsealed, checked,
        ...(beside === undefined ? {} : { beside }),
        audit: (objects, detail) => said(action, caller, shown, objects, detail),
      });
    },
  };
}
