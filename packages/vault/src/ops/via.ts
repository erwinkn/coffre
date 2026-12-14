import type { JsonObject } from '@coffre/core/schemas';
import { credentials, mcpApprovals } from '@coffre/db/schema';
import { sql } from 'drizzle-orm';

import { amended, part, type Operation, type Parts, type Seen } from '../change.ts';
import { heldUntil } from '../credential-time.ts';
import type { Row } from '../rows.ts';
import { HASH, UUID } from './input.ts';

type ViaParts = {
  viaConnection: ReturnType<typeof part<typeof credentials>>;
  viaApproval: ReturnType<typeof part<typeof mcpApprovals>>;
  viaCaller: ReturnType<typeof part<typeof credentials>>;
};

function viaRows(seen: Seen<ViaParts>): { approval: Row<typeof mcpApprovals> | undefined; connection: Row<typeof credentials> | undefined } {
  return { approval: seen.viaApproval[0], connection: seen.viaConnection[0] };
}

export function through<P extends Parts, A, C>(operation: Operation<P, A, C>, via: unknown, token: Buffer): Operation<P & ViaParts, A, C> {
  const { connection, approval, digest } = (typeof via === 'object' && via !== null ? via : {}) as JsonObject;
  if (typeof connection !== 'string' || !UUID.test(connection) || typeof approval !== 'string' || !UUID.test(approval) || typeof digest !== 'string' || !HASH.test(digest)) {
    throw new TypeError("a change names the connection and the approval it is made for by their ids, and the approval's digest");
  }
  const read = {
    ...operation.read,
    viaConnection: part(credentials, sql`${credentials.id} = ${connection}::uuid`),
    viaApproval: part(mcpApprovals, sql`${mcpApprovals.id} = ${approval}::uuid`),
    viaCaller: part(credentials, sql`${credentials.tokenHash} = decode(${token.toString('hex')}, 'hex')`),
  } as P & ViaParts;
  const withVia = <T extends { detail: Readonly<JsonObject>; objects: readonly string[] }>(entry: T): T => ({
    ...entry,
    objects: [...entry.objects, `credential:${connection}`, `mcp_approval:${approval}`],
    detail: { ...entry.detail, via: connection, approval },
  });
  return {
    ...operation,
    read,
    decide(seen, at, unsealed, checked, rode, firstBeside) {
      const plan = operation.decide(seen, at, unsealed, checked, rode, firstBeside);
      if ('refused' in plan) return plan;
      if (!stands(seen, plan.entry.credential, at)) return { refused: 'disconnected' };
      const { approval: row, connection: standing } = viaRows(seen);
      if (row === undefined || !waiting(row, connection, digest, at)) return { refused: 'unknown_approval' };
      if (standing === undefined) return { refused: 'disconnected' };
      return {
        ...plan,
        writes: [...plan.writes, amended(mcpApprovals, row, { status: 'approved', decidedAt: new Date(at) })],
        until: Math.min(plan.until ?? Infinity, Math.min(heldUntil(row), heldUntil(standing))),
        entry: withVia(plan.entry),
      };
    },
    ...(operation.denied === undefined
      ? {}
      : {
          denied(seen, at, refusal) {
            const entry = operation.denied!(seen, at, refusal);
            return entry === null ? null : withVia(entry);
          },
        }),
  };
}

function stands(seen: Seen<ViaParts>, credential: string | null, at: number): boolean {
  const [connection] = seen.viaConnection as Row<typeof credentials>[];
  const [caller] = seen.viaCaller as Row<typeof credentials>[];
  if (connection === undefined || caller === undefined || caller.id !== credential || caller.kind !== 'browser') return false;
  return liveConnection(connection, caller.principal, caller.generation, at);
}

export function liveConnection(connection: Row<typeof credentials>, principal: string, generation: number, at: number): boolean {
  return (
    connection.kind === 'mcp' &&
    connection.ancestors === null &&
    connection.challenge === null &&
    connection.principal === principal &&
    connection.generation === generation &&
    connection.revokedAt === null &&
    connection.frozenAt === null &&
    heldUntil(connection) > at
  );
}

export function waiting(row: Row<typeof mcpApprovals>, connection: string, digest: string, at: number): boolean {
  return row.connectionId === connection && row.status === 'pending' && row.digest.toString('hex') === digest && heldUntil(row) > at;
}
