import { UsageError } from './flags.ts';

export const PROJECT = '<project>';
export const ENVIRONMENT = `${PROJECT}/<environment>`;
export const SECRET = `${ENVIRONMENT}/<KEY>`;

export function pathParts(raw: string) {
  const [project, environment, key, extra] = raw.split('/');
  if (!project || environment === '' || key === '' || extra !== undefined) return null;
  return { project, environment, key };
}

export function place(raw: string, environment: true): { project: string; environment: string };
export function place(raw: string, environment: boolean): { project: string; environment: string | undefined };
export function place(raw: string, environment: boolean) {
  const parts = pathParts(raw);
  if (!parts || (parts.environment !== undefined) !== environment || parts.key !== undefined) {
    throw new UsageError(environment ? `expected ${ENVIRONMENT}, not "${raw}"` : `expected a project, not "${raw}"`);
  }
  return { project: parts.project, environment: parts.environment };
}

export function secret(raw: string): string {
  if (!pathParts(raw)?.key) throw new UsageError(`expected ${SECRET}, not "${raw}"`);
  return raw;
}

export function environmentPaths(positionals: readonly string[]): string[] {
  if (positionals.length === 0) throw new UsageError('name an environment: <project>/<environment>');
  for (const [i, path] of positionals.entries()) {
    place(path, true);
    if (positionals.indexOf(path) !== i) throw new UsageError(`${path} is named twice`);
  }
  return [...positionals];
}

export function keyPatterns(text: string): string[] {
  const patterns = text.split(/\s+/).filter((word) => word !== '');
  if (patterns.length === 0) throw new UsageError('--keys names the keys to export: --keys "DATABASE_URL STRIPE_*"');
  for (const pattern of patterns) {
    if (pattern === '*') throw new UsageError('--keys names keys, or the keys a prefix starts, STRIPE_*, never all of them: `coffre run <project>/<environment> -- <command>` hands every key to one process');
    if (!/^[A-Za-z_][A-Za-z0-9_]{0,127}\*?$/.test(pattern)) throw new UsageError(`--keys takes key names, or a prefix and *, as STRIPE_*, not "${pattern}"`);
  }
  return [...new Set(patterns)];
}

export function keyNamed(pattern: string, key: string): boolean {
  return pattern.endsWith('*') ? key.startsWith(pattern.slice(0, -1)) : key === pattern;
}

export function clash(environments: readonly (readonly [path: string, keys: Iterable<string>])[]): string | null {
  const first = new Map<string, string>();
  const shared = new Map<string, string[]>();
  for (const [path, keys] of environments) {
    for (const key of keys) {
      const at = first.get(key);
      if (at === undefined) {
        first.set(key, path);
        continue;
      }
      const pair = `${at} and ${path}`;
      shared.set(pair, [...(shared.get(pair) ?? []), key]);
    }
  }
  if (shared.size === 0) return null;
  return [...shared].map(([pair, keys]) => `${pair} both define ${listOf(keys.sort())}`).join('; ');
}

export function listOf(items: readonly string[]): string {
  return items.length < 2 ? items.join('') : `${items.slice(0, -1).join(', ')} and ${items.at(-1)}`;
}
