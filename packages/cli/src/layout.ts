import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

export type FileChange = { path: string; was: string | null; becomes: string | null };

export type Move = { changes: FileChange[] } | { problems: string[] };

export function blob(text: string): string {
  const bytes = Buffer.from(text.replace(/\r\n/g, '\n'), 'utf8');
  return createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex');
}

export const CLEAN_BREAK = '0.4.0';

export const ROUTE_FILES: Record<string, string> = {
  ...since(CLEAN_BREAK, [
    '__root.tsx',
    'api.$.ts',
    'auth.$.ts',
    'livez.ts',
    'readyz.ts',
    'mcp.ts',
    '[.]well-known.$.ts',
    '_coffre.tsx',
    '_coffre/index.tsx',
    '_coffre/projects.index.tsx',
    '_coffre/projects.$project.tsx',
    '_coffre/projects.$project.index.tsx',
    '_coffre/projects.$project.users.tsx',
    '_coffre/projects.$project.service-accounts.tsx',
    '_coffre/projects.$project.settings.tsx',
    '_coffre/projects.$project_.$environment.tsx',
    '_coffre/audit.tsx',
    '_coffre/users.index.tsx',
    '_coffre/users.$user.tsx',
    '_coffre/users.$user.index.tsx',
    '_coffre/users.$user.activity.tsx',
    '_coffre/service-accounts.index.tsx',
    '_coffre/service-accounts.$account.tsx',
    '_coffre/service-accounts.$account.index.tsx',
    '_coffre/service-accounts.$account.access.tsx',
    '_coffre/service-accounts.$account.activity.tsx',
    '_coffre/settings.tsx',
    '_coffre/account.tsx',
    '_solo.tsx',
    '_solo/login.tsx',
    '_solo/unregistered.tsx',
    '_solo/auth.device.tsx',
    '_solo/oauth.authorize.tsx',
    '_solo/approvals.$approval.tsx',
  ]),
  ...since('0.4.2', ['_coffre/account.index.tsx', '_coffre/account.sessions.tsx', '_coffre/account.apps.tsx', '_coffre/account.appearance.tsx']),
  ...since('0.5.0', ['_coffre/users.$user.apps.tsx']),
  ...since('0.16.12', ['use.$.ts', 'compute.$.ts', '_coffre/account.passkeys.tsx', '_solo/auth.passkey.tsx']),
};

function since(release: string, files: string[]): Record<string, string> {
  return Object.fromEntries(files.map((file) => [`app/src/routes/${file}`, release]));
}

export const RETIRED_ROUTE_FILES: Record<string, { since: string; blobs: readonly string[] }> = {
  'app/src/routes/_coffre/access.tsx': { since: '0.4.1', blobs: ['d75015bd1e9553986e46bff01b729bd2b29a3a8d'] },
};

export function after(a: string, b: string): boolean {
  const parse = (version: string) => {
    const [core = '', pre] = version.split(/-(.*)/s);
    return { core: core.split('.').map((part) => Number.parseInt(part, 10) || 0), pre: pre === undefined ? null : pre.split('.') };
  };
  const [x, y] = [parse(a), parse(b)];
  for (let i = 0; i < 3; i++) if ((x.core[i] ?? 0) !== (y.core[i] ?? 0)) return (x.core[i] ?? 0) > (y.core[i] ?? 0);
  if (x.pre === null || y.pre === null) return x.pre === null && y.pre !== null;
  for (let i = 0; i < Math.max(x.pre.length, y.pre.length); i++) {
    const [p, q] = [x.pre[i], y.pre[i]];
    if (p === q) continue;
    if (p === undefined || q === undefined) return q === undefined;
    const [m, n] = [Number(p), Number(q)];
    if (!Number.isNaN(m) && !Number.isNaN(n)) return m > n;
    if (!Number.isNaN(m) || !Number.isNaN(n)) return Number.isNaN(m);
    return p > q;
  }
  return false;
}

const LAYOUT_FILES = ['app/src/routes/_coffre.tsx', 'app/src/routes/_solo.tsx'];

export function pageMove(
  dir: string,
  template: string,
  from: string,
  files: { added: Record<string, string>; retired: Record<string, { since: string; blobs: readonly string[] }> } = { added: ROUTE_FILES, retired: RETIRED_ROUTE_FILES },
): Move {
  if (LAYOUT_FILES.every((path) => read(dir, path) === null)) {
    return {
      problems: [
        `${LAYOUT_FILES.join(' and ')}, coffre's layouts as file routes, are both missing: coffre mounts as Start's file routes, as coffre init writes them (docs/deploy.md, "Your own routes")`,
      ],
    };
  }
  const changes: FileChange[] = [];
  const problems: string[] = [];
  for (const [path, added] of Object.entries(files.added)) {
    if (after(added, from) && read(dir, path) === null) changes.push({ path, was: null, becomes: readFileSync(join(template, path), 'utf8') });
  }
  for (const [path, { since: retired, blobs }] of Object.entries(files.retired)) {
    const was = read(dir, path);
    if (!after(retired, from) || was === null) continue;
    if (blobs.includes(blob(was))) changes.push({ path, was, becomes: null });
    else problems.push(`${path} is a page coffre ${retired} no longer has, and is not as coffre wrote it: delete it, or keep it as a page of the deployment's own`);
  }
  return problems.length > 0 ? { problems } : { changes };
}

const read = (dir: string, path: string) => (existsSync(join(dir, path)) ? readFileSync(join(dir, path), 'utf8') : null);

export function applyChanges(dir: string, changes: readonly FileChange[]): void {
  for (const { path, becomes } of changes) {
    const file = join(dir, path);
    if (becomes === null) rmSync(file, { force: true });
    else {
      mkdirSync(dirname(file), { recursive: true });
      writeFileSync(file, becomes);
    }
  }
}

export function shownChange({ path, was, becomes }: FileChange, limit = 12): string[] {
  if (was === null) return [`+ ${path}, new`];
  if (becomes === null) return [`- ${path}`];
  const lines = lineDiff(was.split('\n'), becomes.split('\n'));
  const shown = lines.slice(0, limit).map((line) => `  ${line}`);
  return [`~ ${path}`, ...shown, ...(lines.length > limit ? [`  … and ${lines.length - limit} more lines`] : [])];
}

export function lineDiff(a: string[], b: string[]): string[] {
  const stride = b.length + 1;
  const lengths = new Uint32Array((a.length + 1) * stride);
  const length = (i: number, j: number) => lengths[i * stride + j] ?? 0;
  for (let i = a.length - 1; i >= 0; i--) {
    for (let j = b.length - 1; j >= 0; j--) {
      lengths[i * stride + j] = a[i] === b[j] ? length(i + 1, j + 1) + 1 : Math.max(length(i + 1, j), length(i, j + 1));
    }
  }
  const out: string[] = [];
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    const before = a[i];
    const after = b[j];
    if (before === after) {
      i++;
      j++;
    } else if (before !== undefined && (after === undefined || length(i + 1, j) >= length(i, j + 1))) {
      out.push(`- ${before.trim()}`);
      i++;
    } else if (after !== undefined) {
      out.push(`+ ${after.trim()}`);
      j++;
    }
  }
  return out.filter((line) => line.length > 2);
}
