import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';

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

const MARKERS: { label: string; pattern: RegExp }[] = [
  { label: 'drizzle-orm', pattern: /drizzle:[A-Z]/ },
  ...SERVER_TABLES.map((name) => ({ label: `the table ${name}`, pattern: name === 'passkeys' ? /\b(?:FROM|JOIN|INTO|UPDATE)\s+"?passkeys\b/i : new RegExp(`\\b${name}\\b`) })),
  { label: 'pg', pattern: /cloudflare:sockets|pg-protocol|pgpass/ },
  { label: 'a COFFRE_ variable read', pattern: /env\s*(\.|\[\s*['"`])COFFRE_/ },
];

const TEXT = /\.(m?js|css|html|json|svg|txt|wasm\.js)$/;

export function serverCodeIn(files: { name: string; code: string }[]): string[] {
  return files.flatMap(({ name, code }) => MARKERS.filter(({ pattern }) => pattern.test(code)).map(({ label }) => `${name}: ${label}`));
}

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
