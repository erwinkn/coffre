import { freezeTarget } from '@coffre/core/identity';
import type { Answers, FreezeChanges, Presented, WorkloadFreeze, WorkloadUnfreeze } from '@coffre/core/vault';
import { bindings, credentials, policy, principals } from '@coffre/db/schema';
import { sql } from 'drizzle-orm';

import { amended, part, WRITE_MS, type Write } from '../change.ts';
import { targetAncestors } from '../credential-time.ts';
import { ownsAllAsking } from './asking.ts';
import type { Operations } from './index.ts';
import { long, unsealedAny } from './input.ts';
import { defineOp } from './op.ts';
import { managesSealed, projectsOf, runs, serviceParts, type ServiceIn } from './services.ts';

const MOST_REASON = 400;

const reasonAsked = (value: unknown, most: number): value is string =>
  long(value, most) && value.length > 0 && value.trim() === value;

type FreezeKind = 'instance' | 'token' | 'binding' | 'session';

function parseFreezeKind(target: string): FreezeKind | null {
  if (target === 'instance') return 'instance';
  const prefix = target.slice(0, target.indexOf(':'));
  if (prefix === 'token' || prefix === 'binding' || prefix === 'session') return prefix;
  return null;
}

function freezing(frozen: boolean) {
  return defineOp({
    action: frozen ? 'workload.freeze' : 'workload.unfreeze',
    guard: 'managing',
    parse(input: Presented & (WorkloadFreeze | WorkloadUnfreeze)) {
      const { target } = input;
      const reason = 'reason' in input ? input.reason : null;
      const kind = typeof target === 'string' ? parseFreezeKind(target) : null;
      if (typeof target !== 'string' || target.length > MOST_REASON || freezeTarget(target) !== target || kind === null || (frozen && !reasonAsked(reason, MOST_REASON))) {
        throw new TypeError("a freeze names its target as freezeTarget spells it, the instance, a service account, a binding or a session (an upstream credential's is upstream.freeze), and a freeze says why in 1 to 400 characters");
      }
      const id = target.slice(target.indexOf(':') + 1);
      const service: ServiceIn = kind === 'token' ? target
        : kind === 'binding' ? sql`(SELECT b.principal FROM bindings b WHERE b.id = ${id}::uuid)`
        : kind === 'session' ? sql`(SELECT c.principal FROM credentials c WHERE c.id = ${id}::uuid)`
        : null;
      return { target, reason, kind, id, service };
    },
    projects: ({ service }) => projectsOf(service),
    read: ({ service, kind, id }) => ({
      ...serviceParts(service),
      instanceRow: part(policy, kind === 'instance' ? sql`${policy.onlyRow}` : sql`false`),
      bindingRow: part(bindings, kind === 'binding' ? sql`${bindings.id} = ${id}::uuid` : sql`false`),
      targetLineage: part(credentials, targetAncestors(kind === 'session' ? id : null)),
      sessionRow: part(credentials, kind === 'session' ? sql`${credentials.id} = ${id}::uuid` : sql`false`),
    }),
    denied: () => ({
      objects: (seen) => [
        ...seen.account.map((row) => `principal:${row.id}`),
        ...seen.bindingRow.map((row) => `binding:${row.id}`),
        ...seen.sessionRow.map((row) => `credential:${row.id}`),
      ],
    }),
    decide({ parsed: { target, reason, kind, id }, caller, seen, at, unsealed, audit }): {
      writes: Write[];
      finishBy?: number;
      entry: ReturnType<typeof audit>;
      answer: Answers['workload.freeze'];
    } | { refused: 'no_access' | 'tampered' } {
      const objects = [
        ...seen.account.map((row) => `principal:${row.id}`),
        ...seen.bindingRow.map((row) => `binding:${row.id}`),
        ...seen.sessionRow.map((row) => `credential:${row.id}`),
      ];
      const now = new Date(at);
      const made = (was: Date | null, write: (frozenAt: Date | null) => Write) => {
        const detail = { target, ...(frozen ? { reason } : {}) };
        if ((was !== null) === frozen) {
          return { writes: [], entry: audit(objects, { ...detail, unchanged: true }), answer: { target, frozenAt: was?.toISOString() ?? null } };
        }
        const enrollment = kind === 'binding' && seen.bindingRow[0]?.profile === 'enrollment';
        const lift = enrollment && !frozen;
        return {
          ...(lift ? { finishBy: at + WRITE_MS } : {}),
          writes: [write(frozen ? now : null)],
          entry: audit([...objects, ...(enrollment ? [`binding-transition:${id}`] : [])], { ...detail, ...(lift && { transitionAt: at }) }),
          answer: { target, frozenAt: frozen ? now.toISOString() : null },
        };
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
      if (account === undefined || account.status !== 'active' || !account.id.startsWith('token:')) {
        return runs(caller) && unsealedAny(unsealed) ? { refused: 'tampered' } : { refused: 'no_access' };
      }
      const ofAccount = (row: { principal: string; generation: number; revokedAt: Date | null } | undefined) =>
        row !== undefined && row.principal === account.id && row.generation === account.generation && row.revokedAt === null;
      const running = session !== undefined && session.kind === 'workload' && session.expiresAt.getTime() > at
        && session.notAfter !== null && session.notAfter.getTime() > at;
      const liveTarget = kind === 'token' || (kind === 'binding' ? ofAccount(bound) : ofAccount(session) && running);
      if (!liveTarget || !managesSealed(caller, seen, account.id, at)) {
        return runs(caller) && unsealedAny(unsealed) ? { refused: 'tampered' } : { refused: 'no_access' };
      }
      if (unsealedAny(unsealed)) return { refused: 'tampered' };
      if (kind === 'token') return made(account.frozenAt, (frozenAt) => amended(principals, account, { frozenAt }));
      if (kind === 'binding') {
        if (bound === undefined) return { refused: 'no_access' };
        return made(bound.frozenAt, (frozenAt) => amended(bindings, bound, { frozenAt }));
      }
      if (session === undefined) return { refused: 'no_access' };
      return made(session.frozenAt, (frozenAt) => amended(credentials, session, { frozenAt }));
    },
  });
}

export const freezeOperations: Operations<FreezeChanges> = {
  'workload.freeze': freezing(true),
  'workload.unfreeze': freezing(false),
};
