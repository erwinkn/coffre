import { ownsInstance } from '@coffre/core/access';
import type { LogAction, Trace } from '@coffre/core/vault';
import { credentials, policy } from '@coffre/db/schema';
import { sql } from 'drizzle-orm';

import { callerFrom, type Asking, type callerParts, type Shown } from '../caller.ts';
import { amended, part, put, type Refusal, type Seen } from '../change.ts';
import type { Said } from '../entry.ts';
import type { Fresh, Row } from '../rows.ts';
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

export const by = (caller: Asking, shown: Trace) => ({
  kept: true,
  actor: caller.principal,
  credential: caller.credential.id,
  request: shown.request,
  ip: shown.ip,
});

export function said(action: LogAction, caller: Asking, shown: Trace, objects: string[], detail: Said['detail']): Said {
  return {
    action,
    ...by(caller, shown),
    objects: [`principal:${caller.principal}`, `credential:${caller.credential.id}`, ...objects],
    detail,
  };
}

export const instancePart = () => part(policy, sql`${policy.onlyRow}`);

export const adopted = (rows: readonly unknown[], unsealed: number): Refusal | undefined => (rows.length === 0 ? { refused: unsealed > 0 ? 'tampered' : 'adopting' } : undefined);

type Credential = Fresh<typeof credentials>;
type Issued = Pick<Credential, 'id' | 'kind' | 'tokenHash' | 'generation' | 'principal' | 'scope' | 'label' | 'createdAt' | 'createdBy' | 'expiresAt'>;

export function issue(fields: Issued & Partial<Pick<Credential,
  'tokenHint' | 'confirmedAt' | 'codeHash' | 'identityId' | 'places' | 'jkt' | 'notAfter' | 'ancestors' | 'enrollmentId' | 'run' | 'client' | 'challenge'
>>) {
  return put(credentials, {
    tokenHint: null, confirmedAt: null, previousTokenHash: null, codeHash: null, identityId: null, places: null,
    lastUsedAt: null, lastUsedIp: null, frozenAt: null, revokedAt: null, revokedBy: null,
    jkt: null, notAfter: null, ancestors: null, constraints: null, enrollmentId: null, approvedAt: null, approvedBy: null,
    run: null, client: null, challenge: null, ...fields,
  });
}

export function revoke(row: Row<typeof credentials>, revokedAt: Date, revokedBy: string) {
  return amended(credentials, row, { revokedAt, revokedBy });
}
