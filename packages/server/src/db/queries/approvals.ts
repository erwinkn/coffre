import type { Queryable } from '@coffre/db';
import { rowsOf } from '@coffre/db/dialect';
import { sql } from 'drizzle-orm';

export type ApprovalRow = {
  id: string;
  connectionId: string;
  tool: string;
  arguments: string;
  digest: string;
  status: 'pending' | 'approved' | 'denied' | 'cancelled' | 'failed';
  createdAt: Date;
  expiresAt: Date;
  decidedAt: Date | null;
  now: Date;
};

export type ApprovalConnection = { principal: string; label: string | null; client: string; live: boolean };

export type FoundApproval = ApprovalRow & { connection: ApprovalConnection | null; approvedBefore: Date | null };

const COLUMNS = sql`a.id::text AS id, a.connection_id::text AS "connectionId", a.tool, a.arguments, encode(a.digest, 'hex') AS digest, a.status,
  a.created_at AS "createdAt", a.expires_at AS "expiresAt", a.decided_at AS "decidedAt", now() AS now`;

const dateOrNull = (value: Date | string | null) => (value === null ? null : new Date(value));

export async function findApproval(db: Queryable, id: string, since: number): Promise<FoundApproval | null> {
  const [row] = await rowsOf<FoundApproval>(db, sql`
    SELECT ${COLUMNS},
      CASE WHEN c.id IS NOT NULL THEN json_build_object('principal', c.principal, 'label', c.label, 'client', c.client,
        'live', c.kind = 'mcp' AND c.ancestors IS NULL AND c.challenge IS NULL AND c.revoked_at IS NULL AND c.frozen_at IS NULL AND c.expires_at > now()) END AS connection,
      (SELECT max(e.decided_at) FROM mcp_approvals e WHERE e.connection_id = a.connection_id AND e.digest = a.digest AND e.id <> a.id
        AND e.status = 'approved' AND e.decided_at BETWEEN a.created_at - make_interval(secs => ${since}) AND a.created_at) AS "approvedBefore"
    FROM mcp_approvals a LEFT JOIN credentials c ON c.id = a.connection_id
    WHERE a.id = ${id}::uuid`);
  if (row === undefined) return null;
  return { ...row, createdAt: new Date(row.createdAt), expiresAt: new Date(row.expiresAt), decidedAt: dateOrNull(row.decidedAt), approvedBefore: dateOrNull(row.approvedBefore), now: new Date(row.now) };
}

export async function pendingAsk(db: Queryable, connectionId: string, digest: string): Promise<{ id: string; expiresAt: Date } | null> {
  const [row] = await rowsOf<{ id: string; expiresAt: Date | string }>(db, sql`
    SELECT id::text AS id, expires_at AS "expiresAt" FROM mcp_approvals
    WHERE connection_id = ${connectionId}::uuid AND digest = decode(${digest}, 'hex') AND status = 'pending' AND expires_at > now()
    ORDER BY created_at DESC LIMIT 1`);
  return row === undefined ? null : { id: row.id, expiresAt: new Date(row.expiresAt) };
}
