import type { credentials } from '@coffre/db/schema';
import { sql, type SQL } from 'drizzle-orm';

import type { Row } from './rows.ts';

/** A UUID as the vault writes one, for a statement to tell before it casts: a row is read before its MAC is checked. */
export const ID = sql.raw('[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}');

/**
 * When a credential stops standing for age, the instant a use starts refusing it: the earliest of its own end, a
 * workload session's hard end (`notAfter`), and those of the rows it stands under, read with it, the sessions it was
 * narrowed from or an MCP token's connection. What `Used.expiresAt` says. Not a grant's end, a revoke or a freeze.
 */
export function endOf(own: Row<typeof credentials>, above: readonly Row<typeof credentials>[] = []): number {
  return Math.min(...[own, ...above].map((row) => Math.min(row.expiresAt.getTime(), row.notAfter?.getTime() ?? Infinity)));
}

/** An enrolled root and every credential below it use the database clock that counts its slot. */
export function hasEnrollment(credentials?: readonly object[], ancestors?: readonly object[]): boolean {
  const enrolled = (row: object) => 'enrollmentId' in row && row.enrollmentId != null;
  return credentials?.some(enrolled) === true || ancestors?.some(enrolled) === true;
}

/** Management by credential id reads the target's lineage under the same MAC fence as the target. */
export function targetAncestors(id: string | null): SQL {
  return id === null ? sql`false` : sql`credentials.id IN (SELECT above.id::uuid FROM credentials c,
    jsonb_array_elements_text(CASE WHEN c.kind = 'workload' AND c.ancestors ~ '^[[]("${ID}"(,"${ID}")*)?[]]$' THEN c.ancestors::jsonb END) above(id)
    WHERE c.id = ${id}::uuid)`;
}

/** Carry a database timestamp across an isolate's cached decisions. Start measuring before the read so latency can only shorten a session. */
export type DatabaseTime = { timestamp: number; started: number };

export function databaseNow(time: DatabaseTime): number {
  return Math.floor(time.timestamp + Math.max(0, performance.now() - time.started));
}

/** Write-time liveness receipts share the spent-proof table and its two-hour retention.
 * The namespace keeps admissions and departures distinct from each other and from proof hashes.
 */
export function rootReceipt(root: SQL, event: 'admitted' | 'ended'): SQL {
  return sql`sha256(convert_to('enrollment-root:' || ${root}::text || ${':' + event}::text, 'UTF8'))`;
}
