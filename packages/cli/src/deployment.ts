import { parseJson } from '@coffre/client';
import type { JsonObject } from '@coffre/client';
import { spawn } from 'node:child_process';
import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

import { applyEdits, type JSONPath, modify, parse, type ParseError, printParseErrorCode } from 'jsonc-parser';

import { isEmpty, type Kind } from './init.ts';

export function deploymentKind(dir: string): Kind | 'empty' | 'other' {
  if (isEmpty(dir)) return 'empty';
  if (existsSync(join(dir, 'app', 'wrangler.jsonc')) && existsSync(join(dir, 'vault', 'wrangler.jsonc'))) return 'workers';
  if (existsSync(join(dir, 'src', 'vault.ts')) && existsSync(join(dir, 'vault.env.example'))) return 'node';
  return 'other';
}

export function install(dir: string, { purge = false, frozen = false }: { purge?: boolean; frozen?: boolean } = {}): Promise<void> {
  const attempt = (command: string, args: string[]) =>
    new Promise<{ code: number | null; output: string } | null>((resolve) => {
      const child = spawn(command, args, { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, COREPACK_ENABLE_DOWNLOAD_PROMPT: '0' } });
      let output = '';
      child.stdout.setEncoding('utf8').on('data', (chunk: string) => (output += chunk));
      child.stderr.setEncoding('utf8').on('data', (chunk: string) => (output += chunk));
      child.on('error', () => resolve(null));
      child.on('close', (code) => resolve({ code, output }));
    });
  return (async () => {
    const args = [
      'install',
      '--config.update-notifier=false',
      ...(purge ? ['--config.confirm-modules-purge=false'] : []),
      ...(frozen ? ['--frozen-lockfile'] : []),
    ];
    const ran = (await attempt('pnpm', args)) ?? (await attempt('corepack', ['pnpm', ...args]));
    if (ran === null) throw new Error('pnpm is not installed: corepack enable, or npm install -g pnpm, then run setup again');
    if (ran.code !== 0) {
      const held = heldBack(ran.output);
      throw held.length > 0 ? new HeldBack(held, installFailure(ran.output)) : new Error(installFailure(ran.output));
    }
  })();
}

export function installed(dir: string): boolean {
  const lockfile = join(dir, 'pnpm-lock.yaml');
  if (!existsSync(lockfile)) return existsSync(join(dir, 'node_modules'));
  const copy = join(dir, 'node_modules', '.pnpm', 'lock.yaml');
  return existsSync(copy) && projectLockfile(readFileSync(copy, 'utf8')) === projectLockfile(readFileSync(lockfile, 'utf8'));
}

export function projectLockfile(lockfile: string): string {
  return lockfile.split(/^---\n/m).at(-1)!;
}

export async function installAsLocked(dir: string): Promise<boolean> {
  if (installed(dir)) return false;
  await install(dir, { purge: true, frozen: existsSync(join(dir, 'pnpm-lock.yaml')) });
  return true;
}

export const BUILT_APP = 'app/dist/server/wrangler.json';

export const ROUTE_TREE = 'app/src/routeTree.gen.ts';

export function generateRouteTree(dir: string): Promise<boolean> {
  const tree = join(dir, ROUTE_TREE);
  if (!existsSync(join(dir, 'app', 'vite.config.ts'))) return Promise.resolve(false);
  const before = existsSync(tree) ? readFileSync(tree, 'utf8') : null;
  const script = `
    import { createRequire } from 'node:module';
    import { pathToFileURL } from 'node:url';
    const vite = await import(pathToFileURL(createRequire(process.cwd() + '/package.json').resolve('vite')).href);
    await vite.resolveConfig({ root: 'app' }, 'build');
  `;
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--input-type=module', '-e', script], { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, NO_COLOR: '1' } });
    let output = '';
    child.stdout.setEncoding('utf8').on('data', (chunk: string) => (output += chunk));
    child.stderr.setEncoding('utf8').on('data', (chunk: string) => (output += chunk));
    child.on('error', reject);
    child.on('close', (code) => {
      if (code !== 0) return reject(new Error(`resolving the app's Vite config failed: ${output.trim().split('\n').slice(-4).join(' ')}`));
      resolve((existsSync(tree) ? readFileSync(tree, 'utf8') : null) !== before);
    });
  });
}

export function buildApp(dir: string): Promise<void> {
  const vite = join(dir, 'node_modules', '.bin', process.platform === 'win32' ? 'vite.cmd' : 'vite');
  return new Promise((resolve, reject) => {
    if (!existsSync(vite)) return reject(new Error(`${vite} is missing: install the deployment first, with pnpm install`));
    const child = spawn(vite, ['build', 'app'], { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, NO_COLOR: '1' } });
    let output = '';
    child.stdout.setEncoding('utf8').on('data', (chunk: string) => (output += chunk));
    child.stderr.setEncoding('utf8').on('data', (chunk: string) => (output += chunk));
    child.on('error', reject);
    child.on('close', (code) =>
      code === 0 ? resolve() : reject(new Error(`vite build app failed: ${output.trim().split('\n').slice(-4).join(' ')}`)),
    );
  });
}

export function coffrePins(dir: string): Record<string, string> {
  const manifest = parseJson(readFileSync(join(dir, 'package.json'), 'utf8')) as Record<string, Record<string, string> | undefined>;
  const pins: Record<string, string> = {};
  for (const field of ['dependencies', 'devDependencies']) {
    for (const [name, version] of Object.entries(manifest[field] ?? {})) {
      if (name.startsWith('@coffre/')) pins[name] = version;
    }
  }
  return pins;
}

export function bumpPins(dir: string, version: string): void {
  const path = join(dir, 'package.json');
  const manifest = parseJson(readFileSync(path, 'utf8')) as Record<string, Record<string, string> | undefined>;
  for (const field of ['dependencies', 'devDependencies']) {
    for (const name of Object.keys(manifest[field] ?? {})) {
      if (name.startsWith('@coffre/')) manifest[field]![name] = version;
    }
  }
  writeFileSync(path, `${JSON.stringify(manifest, null, 2)}\n`);
}

export type Held = { spec: string; publishedAt: Date };

export class HeldBack extends Error {
  readonly held: Held[];

  constructor(held: Held[], message: string) {
    super(message);
    this.held = held;
  }
}

export function heldBack(output: string): Held[] {
  if (!/MINIMUM_RELEASE_AGE|NO_MATURE_MATCHING_VERSION/.test(output)) return [];
  return [...output.matchAll(/^\s*(\S+@\d\S*) was published at (\S+?),?\s/gm)].map((match) => ({
    spec: match[1]!,
    publishedAt: new Date(match[2]!),
  }));
}

export function minimumReleaseAge(dir: string): number {
  const path = join(dir, 'pnpm-workspace.yaml');
  const match = existsSync(path) ? /^minimumReleaseAge:\s*(\d+)/m.exec(readFileSync(path, 'utf8')) : null;
  return match === null ? 0 : Number(match[1]);
}

const EXCLUDED = /^\s*- '([^']+)' # coffre update: until (\S+)/;

export function excludeUntil(dir: string, held: { spec: string; clears: Date }[], reason: string): void {
  const path = join(dir, 'pnpm-workspace.yaml');
  const lines = (existsSync(path) ? readFileSync(path, 'utf8') : '').replace(/\n*$/, '').split('\n');
  const entries = held.map(({ spec, clears }) => `  - '${spec}' # coffre update: until ${clears.toISOString()}, ${reason}`);
  const key = lines.findIndex((line) => /^minimumReleaseAgeExclude:/.test(line));
  if (key === -1) {
    lines.push('minimumReleaseAgeExclude:', ...entries);
  } else {
    let end = key + 1;
    while (end < lines.length && /^\s+(-|#)/.test(lines[end]!)) end++;
    lines.splice(end, 0, ...entries);
  }
  writeFileSync(path, `${lines.join('\n')}\n`);
}

export function removeCleared(dir: string, now: Date): string[] {
  const path = join(dir, 'pnpm-workspace.yaml');
  if (!existsSync(path)) return [];
  const removed: string[] = [];
  const kept = readFileSync(path, 'utf8')
    .split('\n')
    .filter((line) => {
      const match = EXCLUDED.exec(line);
      if (match === null || new Date(match[2]!.replace(/,$/, '')) > now) return true;
      removed.push(match[1]!);
      return false;
    });
  if (removed.length > 0) writeFileSync(path, kept.join('\n'));
  return removed;
}

export function pinPackageManager(dir: string, wanted: string): string | undefined | null {
  const path = join(dir, 'package.json');
  const manifest = parseJson(readFileSync(path, 'utf8')) as { packageManager?: string } & JsonObject;
  if (manifest.packageManager === wanted) return null;
  const was = manifest.packageManager;
  let next: JsonObject;
  if (was !== undefined) {
    next = { ...manifest, packageManager: wanted };
  } else {
    const after = 'private' in manifest ? 'private' : 'name';
    next = {};
    for (const [field, value] of Object.entries(manifest)) {
      next[field] = value;
      if (field === after) next.packageManager = wanted;
    }
    next.packageManager ??= wanted;
  }
  writeFileSync(path, `${JSON.stringify(next, null, 2)}\n`);
  return was;
}

export function installFailure(output: string): string {
  if (/MINIMUM_RELEASE_AGE|NO_MATURE_MATCHING_VERSION/.test(output)) {
    const held = [...output.matchAll(/^\s*(\S+@\d\S*) was published at/gm)].map((match) => match[1]!);
    return (
      `pnpm held back ${held.length === 0 ? 'packages' : held.join(', ')}: published within this deployment's ` +
      'minimumReleaseAge (pnpm-workspace.yaml), a week. Install again once they are a week old, ' +
      'or add them to minimumReleaseAgeExclude if you trust them'
    );
  }
  if (/OUTDATED_LOCKFILE/.test(output)) {
    return "pnpm-lock.yaml doesn't match package.json, so pnpm won't install from it: run pnpm install here, and commit the lockfile it writes";
  }
  return `pnpm install failed: ${output.trim().split('\n').slice(-3).join(' ')}`;
}

export function lockedVersions(lockfile: string): Map<string, Set<string>> {
  const versions = new Map<string, Set<string>>();
  const section = /^packages:\n([\s\S]*?)(?=^\S|(?![\s\S]))/m.exec(projectLockfile(lockfile))?.[1] ?? '';
  for (const match of section.matchAll(/^  '?(@?[^@\s']+)@([^:('\s]+)/gm)) {
    const set = versions.get(match[1]!) ?? new Set<string>();
    set.add(match[2]!);
    versions.set(match[1]!, set);
  }
  return versions;
}

export type Moved = { name: string; from: string[]; to: string[] };

export async function resolveAgain(dir: string): Promise<Moved[]> {
  const path = join(dir, 'pnpm-lock.yaml');
  const before = existsSync(path) ? readFileSync(path, 'utf8') : null;
  rmSync(path, { force: true });
  rmSync(join(dir, 'node_modules', '.pnpm', 'lock.yaml'), { force: true });
  try {
    await install(dir, { purge: true });
  } catch (error) {
    if (before !== null) writeFileSync(path, before);
    throw error;
  }
  const [was, now] = [lockedVersions(before ?? ''), lockedVersions(existsSync(path) ? readFileSync(path, 'utf8') : '')];
  const moved: Moved[] = [];
  for (const name of [...new Set([...was.keys(), ...now.keys()])].sort()) {
    const [from, to] = [[...(was.get(name) ?? [])].sort(), [...(now.get(name) ?? [])].sort()];
    if (from.join() !== to.join()) moved.push({ name, from, to });
  }
  return moved;
}

export type WorkerConfig = {
  path: string;
  name: string;
  accountId: string | null;
  vars: Record<string, string>;
  hyperdrive: string | null;
  route: string | null;
};

export function placeholder(value: string | null | undefined): boolean {
  return value === undefined || value === null || value === '' || /^replace-with-|example\.com\b/.test(value);
}

export function readWorker(dir: string, path: string): WorkerConfig {
  const errors: ParseError[] = [];
  const config = parse(readFileSync(join(dir, path), 'utf8'), errors, { allowTrailingComma: true }) as {
    name?: string;
    account_id?: string;
    vars?: JsonObject;
    hyperdrive?: { id?: string }[];
    routes?: (string | { pattern?: string })[];
  };
  if (errors.length > 0) throw new Error(`${path} is not valid: ${printParseErrorCode(errors[0]!.error)} at offset ${errors[0]!.offset}`);
  if (typeof config.name !== 'string') throw new Error(`${path} names no Worker`);
  const route = config.routes?.[0];
  return {
    path,
    name: config.name,
    accountId: config.account_id ?? null,
    vars: Object.fromEntries(Object.entries(config.vars ?? {}).filter((entry): entry is [string, string] => typeof entry[1] === 'string')),
    hyperdrive: placeholder(config.hyperdrive?.[0]?.id) ? null : config.hyperdrive![0]!.id!,
    route: typeof route === 'string' ? route : (route?.pattern ?? null),
  };
}

export const START_PACKAGES = [
  'react',
  'react-dom',
  '@tanstack/react-query',
  '@tanstack/react-router',
  '@tanstack/react-router-ssr-query',
  '@tanstack/react-start',
  'vite',
  '@vitejs/plugin-react',
  '@cloudflare/vite-plugin',
  'wrangler',
  '@cloudflare/workers-types',
];

export type PinMove = { name: string; from: string; to: string };

export function startPinMoves(dir: string, template: string): PinMove[] {
  const pins = (path: string) => {
    const manifest = parseJson(readFileSync(join(path, 'package.json'), 'utf8')) as Record<string, Record<string, string> | undefined>;
    return { ...manifest.dependencies, ...manifest.devDependencies };
  };
  const [have, wanted] = [pins(dir), pins(template)];
  return START_PACKAGES.filter((name) => have[name] !== undefined && wanted[name] !== undefined && have[name] !== wanted[name]).map((name) => ({
    name,
    from: have[name]!,
    to: wanted[name]!,
  }));
}

export function movePins(dir: string, moves: readonly PinMove[]): void {
  const path = join(dir, 'package.json');
  const manifest = parseJson(readFileSync(path, 'utf8')) as Record<string, Record<string, string> | undefined>;
  for (const { name, to } of moves) {
    for (const field of ['dependencies', 'devDependencies']) if (manifest[field]?.[name] !== undefined) manifest[field]![name] = to;
  }
  writeFileSync(path, `${JSON.stringify(manifest, null, 2)}\n`);
}

function inline(value: unknown): string {
  return JSON.stringify(value, null, 1).replace(/\n\s*/g, ' ').replace(/\[ /g, '[').replace(/ \]/g, ']');
}

export type Change = { path: JSONPath; value: unknown; after?: string };

export function editWorker(dir: string, path: string, changes: readonly Change[]): boolean[] {
  const MARK = '\u0000coffre\u0000';
  let text = readFileSync(join(dir, path), 'utf8');
  const changed = changes.map((change) => {
    const edits = modify(text, change.path, MARK, {
      formattingOptions: { insertSpaces: true, tabSize: 2, eol: '\n' },
      getInsertionIndex: change.after === undefined ? undefined : (properties) => properties.indexOf(change.after!) + 1,
    });
    const before = text;
    text = applyEdits(text, edits.map((edit) => ({ ...edit, content: edit.content.replace(JSON.stringify(MARK), inline(change.value)) })));
    return text !== before;
  });
  writeFileSync(join(dir, path), text);
  return changed;
}
