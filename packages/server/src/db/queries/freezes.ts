import type { Queryable } from '@coffre/db';
import { rowsOf } from '@coffre/db/dialect';
import { sql } from 'drizzle-orm';

import { GRANT_JSON, GRANT_PLACES, grantRow, liveFor, type RawGrant, type ServiceGrantRow } from './bindings.ts';

export type FreezeRow = { target: string; service: string | null; frozenAt: string };

export type FrozenService = { status: string; admittedBy: string; grants: ServiceGrantRow[] };

export type Freezes = {
  freezes: FreezeRow[];
  setting: string | null;
  services: Record<string, FrozenService>;
  held: number;
};

type Raw = {
  freezes: { target: string; service: string | null; frozen_at: string }[];
  setting: string | null;
  services: Record<string, { status: string; status_changed_by: string; grants: RawGrant[] }>;
  held: number | string;
};

export async function freezes(db: Queryable, opts: { weighed: boolean; most: number; now: Date }): Promise<Freezes> {
  const { weighed, most, now } = opts;
  const [row] = await rowsOf<Raw>(db, sql`
    WITH frozen AS (
      SELECT 'instance' AS target, NULL::text AS service, workloads_frozen_at AS frozen_at FROM policy WHERE only_row AND workloads_frozen_at IS NOT NULL
      UNION ALL
      SELECT p.id, p.id, p.frozen_at FROM principals p WHERE p.status = 'active' AND p.id LIKE 'token:%' AND p.frozen_at IS NOT NULL
      UNION ALL
      SELECT 'binding:' || b.id, p.id, b.frozen_at
        FROM bindings b JOIN principals p ON p.id = b.principal AND p.generation = b.generation AND p.status = 'active'
        WHERE b.frozen_at IS NOT NULL AND b.revoked_at IS NULL
      UNION ALL
      -- Each active service account's sessions, by its id: OFFSET 0 keeps the planner from reading every credential to find them.
      SELECT 'session:' || c.id, p.id, c.frozen_at
        FROM principals p CROSS JOIN LATERAL (
          SELECT c.id, c.frozen_at FROM credentials c
          WHERE c.principal = p.id AND c.generation = p.generation AND c.revoked_at IS NULL AND c.expires_at > ${now}
            AND c.frozen_at IS NOT NULL AND c.kind = 'workload' AND c.not_after > ${now}
          OFFSET 0) c
        WHERE p.status = 'active' AND p.id LIKE 'token:%'
    ),
    listed AS (SELECT * FROM frozen ORDER BY service NULLS FIRST, target LIMIT ${most + 1}),
    weighed AS (SELECT m.id, m.status, m.status_changed_by, m.generation FROM principals m WHERE ${weighed} AND m.id IN (SELECT service FROM listed)),
    held AS (
      SELECT g.principal, ${GRANT_JSON} AS one
      FROM weighed m JOIN grants g ON ${liveFor(now)} ${GRANT_PLACES}
      LIMIT ${most + 1}
    )
    SELECT
      (SELECT coalesce(json_agg(json_build_object('target', l.target, 'service', l.service, 'frozen_at', l.frozen_at) ORDER BY l.service NULLS FIRST, l.target), '[]') FROM listed l) AS freezes,
      (SELECT service_accounts FROM policy WHERE only_row) AS setting,
      (SELECT coalesce(json_object_agg(m.id, json_build_object('status', m.status, 'status_changed_by', m.status_changed_by,
          'grants', (SELECT coalesce(json_agg(h.one), '[]') FROM held h WHERE h.principal = m.id))), '{}')
        FROM weighed m) AS services,
      (SELECT count(*) FROM held) AS held
  `);
  return {
    freezes: (row?.freezes ?? []).map((freeze) => ({ target: freeze.target, service: freeze.service, frozenAt: new Date(freeze.frozen_at).toISOString() })),
    setting: row?.setting ?? null,
    services: Object.fromEntries(Object.entries(row?.services ?? {}).map(([id, service]) => [id, {
      status: service.status,
      admittedBy: service.status_changed_by,
      grants: service.grants.map(grantRow),
    }])),
    held: Number(row?.held ?? 0),
  };
}
