import type { credentials } from '@coffre/db/schema';
import { sql, type SQL } from 'drizzle-orm';

import { defaultEnv } from './env.ts';
import type { Row } from './rows.ts';

export const WRITE_MS = 5000;
export const heldUntil = (row: { expiresAt: Date }) => row.expiresAt.getTime() - WRITE_MS;

export const ID = sql.raw('[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}');

export function endOf(own: Row<typeof credentials>, above: readonly Row<typeof credentials>[] = []): number {
  return Math.min(...[own, ...above].map((row) => Math.min(row.expiresAt.getTime(), row.notAfter?.getTime() ?? Infinity)));
}

export function hasEnrollment(credentials?: readonly object[], ancestors?: readonly object[]): boolean {
  const enrolled = (row: object) => 'enrollmentId' in row && row.enrollmentId != null;
  return credentials?.some(enrolled) === true || ancestors?.some(enrolled) === true;
}

export function targetAncestors(id: string | null): SQL {
  return id === null ? sql`false` : sql`credentials.id IN (SELECT above.id::uuid FROM credentials c,
    jsonb_array_elements_text(CASE WHEN c.kind = 'workload' AND c.ancestors ~ '^[[]("${ID}"(,"${ID}")*)?[]]$' THEN c.ancestors::jsonb END) above(id)
    WHERE c.id = ${id}::uuid)`;
}

export type DatabaseTime = { timestamp: number; started: number };

export function databaseNow(time: DatabaseTime, monotonic: () => number = defaultEnv.monotonic): number {
  return Math.floor(time.timestamp + Math.max(0, monotonic() - time.started));
}
