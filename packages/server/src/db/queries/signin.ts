import type { PasskeyPolicy } from '@coffre/core/passkeys';
import type { Queryable } from '@coffre/db';
import { rowsOf } from '@coffre/db/dialect';
import { sql } from 'drizzle-orm';

/**
 * Sign-in's reads of the app's own (`signin.ts`, `api/routes/signin.ts`).
 * Each reads `device_logins` as it is, its MAC unchecked: what it counts or
 * shows decides nothing, which `device.start` and `device.decide` do.
 *
 * Each takes `at`, the app's clock, never the database's `now()`: the vault
 * dates a row's expiry on its own clock, the app's on the same platform, and
 * the database's may be minutes off it. Skew between the app and the vault
 * moves where these reads draw the line by as much, and nothing else:
 * the vault decides on its own clock whatever they show.
 */

/**
 * The device logins still waiting for a decision, those started from
 * `ip` and all of them: one statement, on the expiry index, whatever the
 * table holds. What `POST /api/auth/device` holds a stranger to, before it
 * asks the vault to write anything.
 */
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

/** A device login waiting for a decision, as the person asked to decide it sees it: what it called itself and where it came from. */
export type DeviceLoginRow = { userCode: string; clientLabel: string | null; clientIp: string | null; createdAt: string; expiresAt: string };

/** The device login a user code names, while it waits for a decision: one statement, on the code's unique index. */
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

/** A session of the caller's own, as `GET /sessions` shows it: never its value. `current` is the one the request came on. */
export type SessionRow = {
  id: string;
  kind: 'browser' | 'cli';
  label: string | null;
  hint: string;
  /** The provider of the account it was opened with; null for a CLI session approved from a device login. */
  provider: string | null;
  createdAt: string;
  expiresAt: string;
  lastUsedAt: string | null;
  lastUsedIp: string | null;
  confirmedAt: string | null;
  current: boolean;
};

/** An account of the caller's own, as `GET /identities` shows it. */
export type IdentityRow = { id: string; provider: string; email: string | null; createdAt: string; lastSignInAt: string | null };

/** The most `GET /sessions` lists, the ones last used: a person signing in from a script can hold thousands. */
export const SESSIONS_LISTED = 200;
/** The most `GET /identities` lists, the oldest: sign-in sets no bound on the accounts a person links. */
export const IDENTITIES_LISTED = 50;

const iso = (value: Date | string | null) => (value === null ? null : new Date(value).toISOString());

/**
 * A person's live sessions, browsers' and CLIs', the one last used first:
 * one statement, on the credentials' live index. Live as the vault takes
 * one (`callerOf`): of the person's generation, not revoked, frozen or
 * past `at`, never issued by a trust binding, and opened with an account
 * that is still linked where it names one (a browser's always does). Rows
 * as they are, their MACs unchecked: a list decides nothing, and ending
 * one is the vault's (`credential.end`). The `SESSIONS_LISTED` last used,
 * and whether there are more: the statement reads one past them.
 */
export async function liveSessions(db: Queryable, principal: string, at: Date, policy: PasskeyPolicy): Promise<{ sessions: Omit<SessionRow, 'current'>[]; more: boolean }> {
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
  }));
  return { sessions, more: rows.length > SESSIONS_LISTED };
}

/**
 * A person's linked accounts, the oldest first: one statement, on the
 * identities' member index. Linked: of the person's generation and not
 * revoked. Rows as they are, their MACs unchecked: unlinking one is the
 * vault's (`account.unlink`). The `IDENTITIES_LISTED` oldest, and whether
 * there are more: the statement reads one past them.
 */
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
