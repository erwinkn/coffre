import type { JsonObject } from '@coffre/core/schemas';
import { credentials, mcpApprovals } from '@coffre/db/schema';
import { sql } from 'drizzle-orm';

import { amended, part, WRITE_MS, type Operation, type Parts, type Seen } from '../change.ts';
import type { Row } from '../rows.ts';

const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const HASH = /^[0-9a-f]{64}$/;

type ViaParts = {
  viaConnection: ReturnType<typeof part<typeof credentials>>;
  viaApproval: ReturnType<typeof part<typeof mcpApprovals>>;
  viaCaller: ReturnType<typeof part<typeof credentials>>;
};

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
    decide(seen, at, unsealed, checked, rode, clocks) {
      const callerAt = clocks?.caller ?? at;
      const plan = operation.decide(seen, at, unsealed, checked, rode, clocks);
      if ('refused' in plan) return plan;
      if (!stands(seen, plan.entry.credential, callerAt)) return { refused: 'disconnected' };
      const [row] = seen.viaApproval as Row<typeof mcpApprovals>[];
      if (row === undefined || !waiting(row, connection, digest, callerAt)) return { refused: 'unknown_approval' };
      const [standing] = seen.viaConnection as Row<typeof credentials>[];
      return {
        ...plan,
        writes: [...plan.writes, amended(mcpApprovals, row, { status: 'approved', decidedAt: new Date(callerAt) })],
        until: Math.min(plan.until ?? Infinity, at + (Math.min(heldUntil(row), heldUntil(standing!)) - callerAt)),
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

export const heldUntil = (row: { expiresAt: Date }) => row.expiresAt.getTime() - WRITE_MS;
