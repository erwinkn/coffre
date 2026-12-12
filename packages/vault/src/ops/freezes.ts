import { freezeTarget } from '@coffre/core/identity';
import type { Answers, FreezeChanges, Presented, WorkloadFreeze, WorkloadUnfreeze } from '@coffre/core/vault';
import { bindings, credentials, policy, principals } from '@coffre/db/schema';
import { sql } from 'drizzle-orm';

import { callerParts, refusedTo } from '../caller.ts';
import { hasEnrollment, targetAncestors } from '../credential-time.ts';
import { amended, part, WRITE_MS, type Operation, type Parts, type Seen, type Unsealed, type Write } from '../change.ts';
import type { Deciding } from '../vault.ts';
import { managing, ownsAllAsking, said } from './asking.ts';
import type { Operations } from './index.ts';
import { presented } from './input.ts';
import { managesSealed, projectsOf, runs, serviceParts, type ServiceIn } from './services.ts';

const MOST_REASON = 400;

const reasonAsked = (value: unknown, most: number): value is string =>
  typeof value === 'string' && value.length > 0 && value.length <= most && value.trim() === value && !value.includes('\0') && Buffer.from(value).toString() === value;

function freezing(frozen: boolean) {
  return (input: Presented & (WorkloadFreeze | WorkloadUnfreeze), vault: Deciding): Operation<Parts, Answers['workload.freeze']> => {
    const shown = presented(input);
    const { target } = input;
    const reason = frozen ? (input as WorkloadFreeze).reason : null;
    if (typeof target !== 'string' || target.length > MOST_REASON || freezeTarget(target) !== target || target.startsWith('credential:') || (frozen && !reasonAsked(reason, MOST_REASON))) {
      throw new TypeError("a freeze names its target as freezeTarget spells it, the instance, a service account, a binding or a session (an upstream credential's is upstream.freeze), and a freeze says why in 1 to 400 characters");
    }
    const action = frozen ? 'workload.freeze' : 'workload.unfreeze';
    const kind = target === 'instance' ? 'instance' : (target.slice(0, target.indexOf(':')) as 'token' | 'binding' | 'session');
    const id = target.slice(target.indexOf(':') + 1);
    const service: ServiceIn = kind === 'token' ? target
      : kind === 'binding' ? sql`(SELECT b.principal FROM bindings b WHERE b.id = ${id}::uuid)`
      : kind === 'session' ? sql`(SELECT c.principal FROM credentials c WHERE c.id = ${id}::uuid)`
      : null;
    const read = {
      ...callerParts(shown.token, projectsOf(service)),
      ...serviceParts(service),
      instanceRow: part(policy, kind === 'instance' ? sql`${policy.onlyRow}` : sql`false`),
      bindingRow: part(bindings, kind === 'binding' ? sql`${bindings.id} = ${id}::uuid` : sql`false`),
      targetLineage: part(credentials, targetAncestors(kind === 'session' ? id : null)),
      sessionRow: part(credentials, kind === 'session' ? sql`${credentials.id} = ${id}::uuid` : sql`false`),
    };
    type Read = Seen<typeof read>;
    const objects = (seen: Read) => [
      ...seen.account.map((row) => `principal:${row.id}`),
      ...seen.bindingRow.map((row) => `binding:${row.id}`),
      ...seen.sessionRow.map((row) => `credential:${row.id}`),
    ];
    return {
      read,
      databaseClock: (seen: Read) => (kind === 'binding' && seen.bindingRow[0]?.profile === 'enrollment') || hasEnrollment(seen.sessionRow, seen.targetLineage),
      denied: refusedTo(action, shown, vault, { objects }),
      decide(seen: Read, at: number, unsealed: Unsealed<typeof read>, _checked, _beside, { caller: callerAt } = { caller: at, target: at }) {
        const caller = managing(seen, shown, vault, callerAt);
        if ('refused' in caller) return caller;
        const now = new Date(at);
        const made = (was: Date | null, write: (frozenAt: Date | null) => Write) => {
          const detail = { target, ...(frozen ? { reason } : {}) };
          if ((was !== null) === frozen) {
            return { writes: [], entry: said(action, caller, shown, objects(seen), { ...detail, unchanged: true }), answer: { target, frozenAt: was?.toISOString() ?? null } };
          }
          const enrollment = kind === 'binding' && seen.bindingRow[0]?.profile === 'enrollment';
          const lift = enrollment && !frozen;
          return { finishBy: lift ? at + WRITE_MS : undefined, writes: [write(frozen ? now : null)], entry: said(action, caller, shown,
            [...objects(seen), ...(enrollment ? [`binding-transition:${id}`] : [])], { ...detail, ...(lift && { transitionAt: at }) }), answer: { target, frozenAt: frozen ? now.toISOString() : null } };
        };

        if (kind === 'instance') {
          if (!runs(caller) || !ownsAllAsking(caller)) return { refused: 'no_access' };
          const [row] = seen.instanceRow;
          if (row === undefined) return { refused: 'tampered' };
          return made(row.workloadsFrozenAt, (frozenAt) => amended(policy, row, { workloadsFrozenAt: frozenAt, changedAt: now, changedBy: caller.principal }));
        }

        const [account] = seen.account;
        const [bound] = seen.bindingRow;
        const [session] = seen.sessionRow;
        const ofIt = (row: { principal: string; generation: number; revokedAt: Date | null } | undefined) =>
          row !== undefined && row.principal === account!.id && row.generation === account!.generation && row.revokedAt === null;
        const running = session !== undefined && session.kind === 'workload' && session.expiresAt.getTime() > at
          && session.notAfter !== null && session.notAfter.getTime() > at;
        const live = account !== undefined && account.status === 'active' && account.id.startsWith('token:')
          && (kind === 'token' || (kind === 'binding' ? ofIt(bound) : ofIt(session) && running));
        if (!live || !managesSealed(caller, seen, account.id, callerAt)) {
          return runs(caller) && Object.values(unsealed).some((count) => count > 0) ? { refused: 'tampered' } : { refused: 'no_access' };
        }
        if (Object.values(unsealed).some((count) => count > 0)) return { refused: 'tampered' };
        if (kind === 'token') return made(account.frozenAt, (frozenAt) => amended(principals, account, { frozenAt }));
        if (kind === 'binding') return made(bound!.frozenAt, (frozenAt) => amended(bindings, bound!, { frozenAt }));
        return made(session!.frozenAt, (frozenAt) => amended(credentials, session!, { frozenAt }));
      },
    };
  };
}

export const freezeOperations: Operations<FreezeChanges> = {
  'workload.freeze': freezing(true),
  'workload.unfreeze': freezing(false),
};
