import type { Queryable } from '@coffre/db';
import { rowsOf } from '@coffre/db/dialect';
import { sql } from 'drizzle-orm';

import {
  atTime,
  grantRow,
  liveCredential,
  liveGrants,
  livePlaceSlugs,
  SCOPE_ID,
  SERVICE_ACCOUNT_SETTING,
  TOKEN_JSON,
  tokenRowOf,
  type RawGrant,
  type RawTokenRow,
  type ServiceGrantRow,
  type TokenRow,
} from './sql.ts';

export { SCOPE_ID, type TokenRow };

export type MemberTokens = {
  member: null | { status: 'active'; admittedBy: string; grants: ServiceGrantRow[] };
  setting: string | null;
  tokens: TokenRow[];
  slugs: Record<string, string>;
};

export async function memberTokens(db: Queryable, member: string, at: Date): Promise<MemberTokens> {
  const service = member.startsWith('token:');
  const now = atTime(at);
  const [row] = await rowsOf<{
    status_changed_by: string | null;
    found: boolean;
    setting: string | null;
    grants: RawGrant[] | null;
    tokens: RawTokenRow[] | null;
    slugs: Record<string, string> | null;
  }>(
    db,
    sql`
      WITH m AS (SELECT id, generation, status_changed_by FROM principals WHERE id = ${member} AND status = 'active'),
      live AS (
        SELECT c.* FROM credentials c JOIN m ON ${liveCredential(sql`c`, now)}
        WHERE c.kind IN ('personal', 'handle') OR (c.kind = 'service' AND c.created_by NOT LIKE 'binding:%') OR c.kind = 'workload'
      ),
      named AS (SELECT DISTINCT (regexp_matches(scope, ${SCOPE_ID}, 'g'))[1]::uuid AS id FROM live WHERE scope IS NOT NULL)
      SELECT
        (SELECT status_changed_by FROM m) AS status_changed_by,
        EXISTS (SELECT 1 FROM m) AS found,
        ${service ? SERVICE_ACCOUNT_SETTING : sql`NULL`} AS setting,
        ${service ? sql`(SELECT ${liveGrants(at)} FROM m)` : sql`NULL`} AS grants,
        (SELECT json_agg(${TOKEN_JSON} ORDER BY c.created_at DESC, c.id) FROM live c) AS tokens,
        (SELECT json_object_agg(id, slug) FROM (${livePlaceSlugs(sql`SELECT id FROM named`)}) places) AS slugs`,
  );
  const found = row!;
  return {
    member: !found.found ? null : { status: 'active', admittedBy: found.status_changed_by ?? '', grants: (found.grants ?? []).map(grantRow) },
    setting: found.setting,
    tokens: (found.tokens ?? []).map(tokenRowOf),
    slugs: found.slugs ?? {},
  };
}
