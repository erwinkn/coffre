import { ownsInstance } from '@coffre/core/access';
import type { LogAction } from '@coffre/core/vault';
import { sql } from 'drizzle-orm';

import { callerFrom, type Asking, type callerParts, type Shown } from '../caller.ts';
import type { Refusal, Seen } from '../change.ts';
import type { Said } from '../entry.ts';
import type { Deciding } from '../vault.ts';

export const NOWHERE = sql`(SELECT NULL::uuid WHERE false)`;

export function asking(seen: Seen<ReturnType<typeof callerParts>>, shown: Shown, vault: Deciding, at: number): Asking | Refusal {
  const caller = callerFrom(seen, shown, vault, at);
  if (caller === null) return { refused: 'unauthenticated' };
  if (caller.workload?.stop != null) return { refused: caller.workload.stop };
  if (caller.workload?.narrowed === true) return { refused: 'narrowed' };
  return caller;
}

export const ownsAllAsking = (caller: Asking) => caller.holds.credentialScope == null && ownsInstance(caller.holds);

export function managing(seen: Seen<ReturnType<typeof callerParts>>, shown: Shown, vault: Deciding, at: number): Asking | Refusal {
  const caller = asking(seen, shown, vault, at);
  if (!('refused' in caller) && caller.workload !== null) return { refused: 'workload_cannot_issue' };
  return caller;
}

export function said(action: LogAction, caller: Asking, shown: { request: string | null; ip: string | null }, objects: string[], detail: Record<string, unknown>): Said {
  return {
    kept: true,
    action,
    actor: caller.principal,
    credential: caller.credential.id,
    request: shown.request,
    ip: shown.ip,
    objects: [`principal:${caller.principal}`, `credential:${caller.credential.id}`, ...objects],
    detail,
  };
}
