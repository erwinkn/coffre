import { parseJson, type JsonObject, type JsonValue } from '@coffre/client';
import type { Sql } from '../database.ts';
import type { Deployment } from '../harness.ts';
import { expect, until } from '../report.ts';

export const TABLES = [
  'projects', 'environments', 'secrets', 'secret_versions', 'principals', 'grants',
  'log_pending', 'log', 'log_head', 'identities', 'credentials', 'device_logins',
] as const;

export async function tables(sql: Sql): Promise<string[]> {
  const rows = await sql.query<{ name: string }>(
    `SELECT table_name AS name FROM information_schema.tables WHERE table_schema = $1 AND table_type = 'BASE TABLE'`, [sql.schema]);
  const names = rows.map((row) => row.name);
  const missing = TABLES.filter((name) => !names.includes(name));
  expect(missing.length === 0, 'shared tables could not be inspected', missing);
  return names;
}

export function quoted(name: string): string {
  return `"${name.replaceAll('"', '""')}"`;
}

export async function scanTables(sql: Sql, names: string[], look: (where: string, bytes: string | Uint8Array) => void): Promise<void> {
  for (const name of names) {
    for (const row of await sql.query(`SELECT * FROM ${quoted(name)}`)) {
      for (const value of Object.values(row)) {
        look(`the database's ${name} table`, value instanceof Uint8Array ? value : JSON.stringify(value) ?? '');
      }
    }
  }
}

export function query<Row = Record<string, JsonValue | Uint8Array | Date>>(sql: Sql, statement: string, params: unknown[] = []): Promise<Row[]> {
  return sql.query<Row>(statement, params);
}

export async function insertRow(sql: Sql, table: string, row: Record<string, JsonValue | Uint8Array | Date>): Promise<void> {
  const fields = Object.keys(row).filter((field) => field !== 'active_subject');
  await query(sql, `INSERT INTO ${quoted(table)} (${fields.map(quoted).join(', ')}) VALUES (${fields.map((_, i) => `$${i + 1}`).join(', ')})`,
    fields.map((field) => row[field]));
}

export async function restoreRow(sql: Sql, table: string, row: Record<string, JsonValue | Uint8Array | Date>, key: string): Promise<void> {
  const fields = Object.keys(row).filter((field) => field !== key && field !== 'active_subject');
  await query(sql, `UPDATE ${quoted(table)} SET ${fields.map((field, i) => `${quoted(field)} = $${i + 1}`).join(', ')} WHERE ${quoted(key)} = $${fields.length + 1}`,
    [...fields.map((field) => row[field]), row[key]]);
}

export async function transaction<T>(sql: Sql, work: () => Promise<T>): Promise<T> {
  await sql.exec('BEGIN');
  try {
    const result = await work();
    await sql.exec('COMMIT');
    return result;
  } catch (error) {
    await sql.exec('ROLLBACK');
    throw error;
  }
}

export const LOG_REFUSAL = 'coffre-conformance: the log refuses writes';

export async function logRefuses<T>(sql: Sql, work: () => Promise<T>, action?: string): Promise<T> {
  const when = action === undefined ? '' : ` WHEN ((NEW.body::jsonb)->>'action' = '${action}')`;
  await sql.exec(`CREATE FUNCTION conformance_refuse() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN RAISE EXCEPTION '${LOG_REFUSAL}' USING CONSTRAINT = '${LOG_REFUSAL}'; END $$;
    CREATE TRIGGER conformance_refuse BEFORE INSERT ON log_pending FOR EACH ROW${when} EXECUTE FUNCTION conformance_refuse();`);
  try {
    return await work();
  } finally {
    await sql.exec('DROP TRIGGER conformance_refuse ON log_pending; DROP FUNCTION conformance_refuse();');
  }
}

export type Body = {
  action: string;
  actor: string | null;
  request: string | null;
  objects: string[];
  detail: JsonObject;
};

export async function logBodies(sql: Sql): Promise<Body[]> {
  const rows = await sql.query<{ body: string }>('SELECT body FROM (SELECT seq, 0 AS waiting, body FROM log UNION ALL SELECT id, 1, body FROM log_pending) entries ORDER BY waiting, seq');
  return rows.map((row) => parseJson(row.body) as Body);
}

function signal() {
  let send!: () => void;
  const received = new Promise<void>((resolve) => (send = resolve));
  return { send, received };
}

export type Hold = () => Promise<void>;

export async function duringAlerts(checks: ((hold: Hold) => Promise<void>)[], cut: () => Promise<void>): Promise<void> {
  const restored = signal();
  const pending: Promise<void>[] = [];
  try {
    for (const check of checks) {
      const waiting = signal();
      const done = check(() => {
        waiting.send();
        return restored.received;
      });
      pending.push(done);
      await Promise.race([waiting.received, done]);
    }
    await cut();
  } finally {
    restored.send();
    await Promise.all(pending);
  }
}

export async function alerted(deployment: Deployment, hold: Hold | undefined, table: string, ...key: unknown[]): Promise<void> {
  const named = `- row ${JSON.stringify([table, ...key])}:`;
  const restored = hold?.();
  try {
    await until(`the signer's alert naming ${named}`, async () => deployment.output().includes(named), 150);
  } finally {
    await restored;
  }
}
