import type { LogAction, Presented } from '@coffre/core/vault';
import type { SQL } from 'drizzle-orm';

import { callerParts, refusedTo, type Asking } from '../caller.ts';
import type { Operation, Parts, Plan, Refusal, Seen, Unsealed } from '../change.ts';
import type { Said } from '../entry.ts';
import type { Wire } from '../rows.ts';
import type { Deciding } from '../vault.ts';
import { asking, managing, NOWHERE, ownsAllAsking, said } from './asking.ts';
import { presented, type ShownInput } from './input.ts';
import { runs } from './services.ts';

export type CallerParts = ReturnType<typeof callerParts>;
export type OpContext<P extends Parts, C> = {
  caller: Asking;
  seen: Seen<P>;
  at: number;
  unsealed: Unsealed<P>;
  checked: C;
  beside?: Readonly<Record<string, readonly Wire[]>>;
  audit(objects: string[], detail: Said['detail']): Said;
};

type Spec<E extends Parts, A, C, P extends Parts = CallerParts & E> = Pick<Operation<P, A, C>, 'check' | 'beside'> & {
  action: LogAction;
  guard?: 'asking' | 'managing' | 'owner';
  projects?: SQL;
  read: E;
  denied?: { where?: Record<string, string>; objects?(seen: Seen<P>): string[]; action?(code: string): LogAction | null };
  decide(context: OpContext<P, C>): Plan<NoInfer<A>> | Refusal;
};

export function authenticatedOp<E extends Parts, A, C = undefined>(
  shown: ShownInput, vault: Deciding, spec: Spec<E, A, C>,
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
    decide(seen, at, unsealed, checked, beside) {
      const caller = (guard === 'asking' ? asking : managing)(seen, shown, vault, at);
      if ('refused' in caller) return caller;
      if (guard === 'owner' && (!runs(caller) || !ownsAllAsking(caller))) return { refused: 'no_access' };
      return decide({
        caller, seen, at, unsealed, checked,
        ...(beside === undefined ? {} : { beside }),
        audit: (objects, detail) => said(action, caller, shown, objects, detail),
      });
    },
  };
}

export type DefineOpSpec<Input extends Presented, Parsed, E extends Parts, A, C = undefined> = {
  action: LogAction | ((parsed: NoInfer<Parsed>, input: Input) => LogAction);
  guard?: 'asking' | 'managing' | 'owner';
  parse(input: Input, vault: Deciding, shown: ShownInput): Parsed;
  projects?: (parsed: NoInfer<Parsed>) => SQL;
  read(parsed: NoInfer<Parsed>, shown: ShownInput): E;
  beside?: (parsed: NoInfer<Parsed>) => Operation<CallerParts & NoInfer<E>, A, C>['beside'];
  check?: (seen: Seen<CallerParts & NoInfer<E>>, parsed: NoInfer<Parsed>, vault: Deciding) => Promise<C>;
  denied?: (parsed: NoInfer<Parsed>) => Spec<NoInfer<E>, A, C>['denied'];
  decide(context: OpContext<CallerParts & NoInfer<E>, C> & { parsed: NoInfer<Parsed>; shown: ShownInput; vault: Deciding }): Plan<A> | Refusal;
};

export function defineOp<Input extends Presented, Parsed, E extends Parts, A, C = undefined>(
  spec: DefineOpSpec<Input, Parsed, E, A, C>,
): (input: Input, vault: Deciding) => Operation<Parts, A, C> {
  return (input, vault) => {
    const shown = presented(input);
    const parsed = spec.parse(input, vault, shown);
    const action = typeof spec.action === 'function' ? spec.action(parsed, input) : spec.action;
    const beside = spec.beside?.(parsed);
    const denied = spec.denied?.(parsed);
    const projects = spec.projects?.(parsed);
    const checkHook = spec.check;
    return authenticatedOp<E, A, C>(shown, vault, {
      action,
      ...(spec.guard === undefined ? {} : { guard: spec.guard }),
      ...(projects === undefined ? {} : { projects }),
      read: spec.read(parsed, shown),
      ...(beside === undefined ? {} : { beside }),
      ...(denied === undefined ? {} : { denied }),
      ...(checkHook === undefined ? {} : { check: (seen) => checkHook(seen, parsed, vault) }),
      decide: (ctx) => spec.decide({ ...ctx, parsed, shown, vault }),
    });
  };
}
