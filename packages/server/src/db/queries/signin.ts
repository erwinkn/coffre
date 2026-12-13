import type { PasskeyPolicy } from '@coffre/core/passkeys';
import type { Queryable } from '@coffre/db';
import { rowsOf } from '@coffre/db/dialect';
import { sql } from 'drizzle-orm';

export async function waitingDeviceLogins(db: Queryable, ip: string | null, at: Date): Promise<{ here: number; all: number }> {
  const [counted] = await rowsOf<{ here: number; all: number }>(
    db,
    sql`
      SELECT count(*) FILTER (WHERE client_ip IS NOT DISTINCT FROM ${ip})::int AS here, count(*)::int AS "all"
      FROM device_logins
      WHERE expires_at > ${at.toISOString()}::timestamptz AND decided_at IS NULL`,
  );
  return counted ?? { here: 0, all: 0 };
}

export type DeviceLoginRow = { userCode: string; clientLabel: string | null; clientIp: string | null; createdAt: string; expiresAt: string };

export async function waitingDeviceLogin(db: Queryable, userCode: string, at: Date): Promise<DeviceLoginRow | null> {
  const [row] = await rowsOf<{ user_code: string; client_label: string | null; client_ip: string | null; created_at: Date | string; expires_at: Date | string }>(
    db,
    sql`
      SELECT user_code, client_label, client_ip, created_at, expires_at
      FROM device_logins
      WHERE user_code = ${userCode} AND expires_at > ${at.toISOString()}::timestamptz AND decided_at IS NULL`,
  );
  if (row === undefined) return null;
  return { userCode: row.user_code, clientLabel: row.client_label, clientIp: row.client_ip, createdAt: new Date(row.created_at).toISOString(), expiresAt: new Date(row.expires_at).toISOString() };
}

export type SessionRow = {
  id: string;
  kind: 'browser' | 'cli';
  label: string | null;
  hint: string;
  provider: string | null;
  createdAt: string;
  expiresAt: string;
  lastUsedAt: string | null;
  lastUsedIp: string | null;
  confirmedAt: string | null;
  current: boolean;
};

export type IdentityRow = { id: string; provider: string; email: string | null; createdAt: string; lastSignInAt: string | null };

export const SESSIONS_LISTED = 200;
export const IDENTITIES_LISTED = 50;

const iso = (value: Date | string | null) => (value === null ? null : new Date(value).toISOString());

export async function liveSessions(db: Queryable, principal: string, at: Date, policy: PasskeyPolicy, current: string): Promise<{ sessions: SessionRow[]; more: boolean }> {
  const rows = await rowsOf<{
    id: string; kind: 'browser' | 'cli'; label: string | null; confirmed_at: Date | string | null; token_hint: string | null; provider: string | null;
    created_at: Date | string; expires_at: Date | string; last_used_at: Date | string | null; last_used_ip: string | null;
  }>(
    db,
    sql`
      SELECT c.id, c.kind, c.label, c.token_hint, i.provider, c.confirmed_at, c.created_at, c.expires_at, c.last_used_at, c.last_used_ip
      FROM principals m
      JOIN credentials c ON c.principal = m.id AND c.generation = m.generation
      LEFT JOIN identities i ON i.id = c.identity_id AND i.principal = c.principal AND i.generation = c.generation
      WHERE m.id = ${principal} AND m.status = 'active'
        AND c.revoked_at IS NULL AND c.expires_at > ${at.toISOString()}::timestamptz AND c.frozen_at IS NULL
        AND c.kind IN ('browser', 'cli') AND c.created_by NOT LIKE 'binding:%'
        AND (c.kind <> 'browser' OR m.passkeys_reset_at IS NULL OR c.created_at >= m.passkeys_reset_at)
        AND (c.kind <> 'browser' OR ${policy === 'off'} OR c.confirmed_at IS NOT NULL OR (${policy === 'optional'} AND m.passkeys IS NULL))
        AND (CASE WHEN c.identity_id IS NULL THEN c.kind = 'cli' ELSE i.id IS NOT NULL AND i.revoked_at IS NULL END)
      ORDER BY coalesce(c.last_used_at, c.created_at) DESC, c.id
      LIMIT ${SESSIONS_LISTED + 1}`,
  );
  const sessions = rows.slice(0, SESSIONS_LISTED).map((row) => ({
    id: row.id,
    kind: row.kind,
    label: row.label,
    hint: row.token_hint ?? '',
    confirmedAt: iso(row.confirmed_at),
    provider: row.provider,
    createdAt: iso(row.created_at)!,
    expiresAt: iso(row.expires_at)!,
    lastUsedAt: iso(row.last_used_at),
    lastUsedIp: row.last_used_ip,
    current: row.id === current,
  }));
  return { sessions, more: rows.length > SESSIONS_LISTED };
}

export async function linkedIdentities(db: Queryable, principal: string): Promise<{ identities: IdentityRow[]; more: boolean }> {
  const rows = await rowsOf<{ id: string; provider: string; email: string | null; created_at: Date | string; last_sign_in_at: Date | string | null }>(
    db,
    sql`
      SELECT i.id, i.provider, i.email, i.created_at, i.last_sign_in_at
      FROM principals m
      JOIN identities i ON i.principal = m.id AND i.generation = m.generation
      WHERE m.id = ${principal} AND m.status = 'active' AND i.revoked_at IS NULL
      ORDER BY i.created_at, i.id
      LIMIT ${IDENTITIES_LISTED + 1}`,
  );
  const identities = rows.slice(0, IDENTITIES_LISTED).map((row) => ({ id: row.id, provider: row.provider, email: row.email, createdAt: iso(row.created_at)!, lastSignInAt: iso(row.last_sign_in_at) }));
  return { identities, more: rows.length > IDENTITIES_LISTED };
}

export async function listPasskeys(db: Queryable, principal: string) {
  type Key = { id: string; name: string; algorithm: number; createdAt: string; lastTouchedAt: string | null };
  type Notice = { by: string; at: string };
  const [row] = await rowsOf<{ passkeys: Key[]; resetNotice: Notice | null }>(db, sql`
    SELECT coalesce((
      SELECT jsonb_agg(jsonb_build_object('id', id, 'name', name, 'algorithm', algorithm,
        'createdAt', created_at, 'lastTouchedAt', last_touched_at) ORDER BY created_at, id)
      FROM passkeys WHERE principal = m.id AND generation = m.generation AND removed_at IS NULL
    ), '[]') AS passkeys, (
      SELECT jsonb_build_object('by', removed_by, 'at', removed_at)
      FROM passkeys WHERE m.passkeys_reset_at IS NOT NULL AND principal = m.id AND generation = m.generation AND removed_by <> m.id
      ORDER BY removed_at DESC LIMIT 1
    ) AS "resetNotice" FROM principals m WHERE m.id = ${principal}`);
  return {
    passkeys: (row?.passkeys ?? []).map(key => ({ ...key, createdAt: iso(key.createdAt)!, lastTouchedAt: iso(key.lastTouchedAt) })),
    resetNotice: row?.resetNotice ? { by: row.resetNotice.by, at: iso(row.resetNotice.at)! } : null,
  };
}
