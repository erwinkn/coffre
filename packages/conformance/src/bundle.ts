// What the browser loads, held to holding nothing of the server: the
// client files a deployment's build wrote, read as the browser would get
// them. A page that imports across the line otherwise just grows by the
// database layer, with no error, since a bundler keeps a module whose top
// level has side effects, such as `pgTable(…)`, even when nothing uses its
// exports.
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';

/**
 * The schema's tables whose names could appear in no page: those with an
 * underscore, plus `passkeys` in a SQL table reference. Single words such
 * as `secrets` and `passkeys` also occur in the pages' own copy.
 * A test holds this to the schema (@coffre/db).
 */
export const SERVER_TABLES = [
  'audit_archive',
  'device_logins',
  'dismissed_keys',
  'enrollment_codes',
  'log_head',
  'log_index',
  'log_pending',
  'log_tiles',
  'mcp_approvals',
  'oauth_clients',
  'passkeys',
  'proxy_routes',
  'secret_versions',
  'spent_id_tokens',
];

/** What only server code carries. */
const MARKERS: { label: string; pattern: RegExp }[] = [
  { label: 'drizzle-orm', pattern: /drizzle:[A-Z]/ },
  ...SERVER_TABLES.map((name) => ({ label: `the table ${name}`, pattern: name === 'passkeys' ? /\b(?:FROM|JOIN|INTO|UPDATE)\s+"?passkeys\b/i : new RegExp(`\\b${name}\\b`) })),
  { label: 'pg', pattern: /cloudflare:sockets|pg-protocol|pgpass/ },
  { label: 'a COFFRE_ variable read', pattern: /env\s*(\.|\[\s*['"`])COFFRE_/ },
];

/** Files the browser runs or reads as text, whatever their size or how the build emitted them. */
const TEXT = /\.(m?js|css|html|json|svg|txt|wasm\.js)$/;

/** What each file holds that only the server may: `<file>: <what>`. */
export function serverCodeIn(files: { name: string; code: string }[]): string[] {
  return files.flatMap(({ name, code }) => MARKERS.filter(({ pattern }) => pattern.test(code)).map(({ label }) => `${name}: ${label}`));
}

/** The text files under `dir`, the browser's half of a build, each as the browser reads it. */
export function clientFiles(dir: string): { name: string; code: string }[] {
  const files: { name: string; code: string }[] = [];
  const walk = (at: string) => {
    for (const entry of readdirSync(at, { withFileTypes: true })) {
      const path = join(at, entry.name);
      if (entry.isDirectory()) walk(path);
      else if (TEXT.test(entry.name)) files.push({ name: relative(dir, path), code: new TextDecoder().decode(readFileSync(path)) });
    }
  };
  walk(dir);
  return files;
}
