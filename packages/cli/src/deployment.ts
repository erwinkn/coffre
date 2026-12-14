import { spawn } from 'node:child_process';
import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

import { isJsonObject, type JsonObject, type JsonValue } from '@coffre/client';
import { applyEdits, type JSONPath, modify, parse, type ParseError, printParseErrorCode } from 'jsonc-parser';

import { isJsonArray } from './boundary.ts';
import { isEmpty, type Kind, parseManifest, setCoffrePins } from './init.ts';

export const WORKER_CONFIG = { app: 'app/wrangler.jsonc', vault: 'vault/wrangler.jsonc' };
export const BUILT_APP = 'app/dist/server/wrangler.json';
export const ROUTE_TREE = 'app/src/routeTree.gen.ts';

export function deploymentKind(dir: string): Kind | 'empty' | 'other' {
  if (isEmpty(dir)) return 'empty';
  if (existsSync(join(dir, 'app', 'wrangler.jsonc')) && existsSync(join(dir, 'vault', 'wrangler.jsonc'))) return 'workers';
  if (existsSync(join(dir, 'src', 'vault.ts')) && existsSync(join(dir, 'vault.env.example'))) return 'node';
  return 'other';
}

export function capture(cwd: string, command: string, args: string[], env: NodeJS.ProcessEnv, streams: 'merged' | 'separate' = 'merged') {
  return new Promise<{ code: number | null; output: string; stderr: string }>((resolve, reject) => {
    const child = spawn(command, args, { cwd, stdio: ['ignore', 'pipe', 'pipe'], env });
    let output = '';
    let stderr = '';
    const append = (chunk: string) => { output += chunk; };
    child.stdout.setEncoding('utf8').on('data', append);
    child.stderr.setEncoding('utf8').on('data', streams === 'merged' ? append : (chunk: string) => { stderr += chunk; });
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, output, stderr }));
  });
}

export async function install(dir: string, { purge = false, frozen = false }: { purge?: boolean; frozen?: boolean } = {}): Promise<void> {
  const args = ['install', '--config.update-notifier=false', ...(purge ? ['--config.confirm-modules-purge=false'] : []), ...(frozen ? ['--frozen-lockfile'] : [])];
  const env = { ...process.env, COREPACK_ENABLE_DOWNLOAD_PROMPT: '0' };
  const ran = await capture(dir, 'pnpm', args, env).catch(() => capture(dir, 'corepack', ['pnpm', ...args], env)).catch(() => {
    throw new Error('pnpm is not installed: corepack enable, or npm install -g pnpm, then run setup again');
  });
  if (ran.code === 0) return;
  const held = heldBack(ran.output);
  throw held.length > 0 ? new HeldBack(held, installFailure(ran.output)) : new Error(installFailure(ran.output));
}

export const projectLockfile = (lockfile: string): string => lockfile.split(/^---\n/m).at(-1) ?? lockfile;

export function installed(dir: string): boolean {
  const lockfile = join(dir, 'pnpm-lock.yaml');
  if (!existsSync(lockfile)) return existsSync(join(dir, 'node_modules'));
  const copy = join(dir, 'node_modules', '.pnpm', 'lock.yaml');
  return existsSync(copy) && projectLockfile(readFileSync(copy, 'utf8')) === projectLockfile(readFileSync(lockfile, 'utf8'));
}

export async function installAsLocked(dir: string): Promise<boolean> {
  if (installed(dir)) return false;
  await install(dir, { purge: true, frozen: existsSync(join(dir, 'pnpm-lock.yaml')) });
  return true;
}

async function viteCommand(dir: string, bin: string, args: string[], task: string): Promise<void> {
  const { code, output } = await capture(dir, bin, args, { ...process.env, NO_COLOR: '1' });
  if (code !== 0) throw new Error(`${task} failed: ${output.trim().split('\n').slice(-4).join(' ')}`);
}

export async function generateRouteTree(dir: string): Promise<boolean> {
  const tree = join(dir, ROUTE_TREE);
  if (!existsSync(join(dir, 'app', 'vite.config.ts'))) return false;
  const before = existsSync(tree) ? readFileSync(tree, 'utf8') : null;
  const script = `
    import { createRequire } from 'node:module';
    import { pathToFileURL } from 'node:url';
    const vite = await import(pathToFileURL(createRequire(process.cwd() + '/package.json').resolve('vite')).href);
    await vite.resolveConfig({ root: 'app' }, 'build');
  `;
  await viteCommand(dir, process.execPath, ['--input-type=module', '-e', script], "resolving the app's Vite config");
  return (existsSync(tree) ? readFileSync(tree, 'utf8') : null) !== before;
}

export async function buildApp(dir: string): Promise<void> {
  const vite = join(dir, 'node_modules', '.bin', process.platform === 'win32' ? 'vite.cmd' : 'vite');
  if (!existsSync(vite)) throw new Error(`${vite} is missing: install the deployment first, with pnpm install`);
  await viteCommand(dir, vite, ['build', 'app'], 'vite build app');
}

export function patchJsonFile<T>(path: string, parseText: (text: string) => T, edit: (current: T) => T | JsonObject | null): boolean {
  const next = edit(parseText(readFileSync(path, 'utf8')));
  if (next === null) return false;
  writeFileSync(path, `${JSON.stringify(next, null, 2)}\n`);
  return true;
}

export function snapshotFiles(dir: string, names: readonly string[]): { restore(): void } {
  const saved = names.map((name) => {
    const path = join(dir, name);
    return { path, text: existsSync(path) ? readFileSync(path, 'utf8') : null };
  });
  return {
    restore() {
      for (const { path, text } of saved) {
        if (text === null) rmSync(path, { force: true });
        else writeFileSync(path, text);
      }
    },
  };
}

function pins(dir: string) {
  const manifest = parseManifest(readFileSync(join(dir, 'package.json'), 'utf8'));
  return { ...manifest.dependencies, ...manifest.devDependencies };
}

export const coffrePins = (dir: string): Record<string, string> =>
  Object.fromEntries(Object.entries(pins(dir)).filter(([name]) => name.startsWith('@coffre/')));

export function bumpPins(dir: string, version: string): void {
  patchJsonFile(join(dir, 'package.json'), parseManifest, (manifest) => {
    setCoffrePins(manifest, version);
    return manifest;
  });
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
  return [...output.matchAll(/^\s*(\S+@\d\S*) was published at (\S+?),?\s/gm)].flatMap(([, spec, date]) => spec && date ? [{ spec, publishedAt: new Date(date) }] : []);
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
  const key = lines.findIndex((line) => line.startsWith('minimumReleaseAgeExclude:'));
  if (key === -1) lines.push('minimumReleaseAgeExclude:', ...entries);
  else {
    let end = key + 1;
    while (end < lines.length && /^\s+(-|#)/.test(lines[end] ?? '')) end++;
    lines.splice(end, 0, ...entries);
  }
  writeFileSync(path, `${lines.join('\n')}\n`);
}

export function removeCleared(dir: string, now: Date): string[] {
  const path = join(dir, 'pnpm-workspace.yaml');
  if (!existsSync(path)) return [];
  const removed: string[] = [];
  const kept = readFileSync(path, 'utf8').split('\n').filter((line) => {
    const match = EXCLUDED.exec(line);
    if (!match?.[1] || !match[2] || new Date(match[2].replace(/,$/, '')) > now) return true;
    removed.push(match[1]);
    return false;
  });
  if (removed.length > 0) writeFileSync(path, kept.join('\n'));
  return removed;
}

export function pinPackageManager(dir: string, wanted: string): string | undefined | null {
  let was: string | undefined | null = null;
  patchJsonFile(join(dir, 'package.json'), parseManifest, (manifest): JsonObject | null => {
    if (manifest.packageManager === wanted) return null;
    was = manifest.packageManager;
    if (was !== undefined) return { ...manifest, packageManager: wanted };
    const after = 'private' in manifest ? 'private' : 'name';
    const next: JsonObject = {};
    for (const [field, value] of Object.entries(manifest)) {
      next[field] = value;
      if (field === after) next.packageManager = wanted;
    }
    next.packageManager ??= wanted;
    return next;
  });
  return was;
}

export function installFailure(output: string): string {
  if (/MINIMUM_RELEASE_AGE|NO_MATURE_MATCHING_VERSION/.test(output)) {
    const held = heldBack(output).map(({ spec }) => spec);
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
  for (const [, name, version] of section.matchAll(/^  '?(@?[^@\s']+)@([^:('\s]+)/gm)) {
    if (!name || !version) continue;
    const set = versions.get(name) ?? new Set<string>();
    set.add(version);
    versions.set(name, set);
  }
  return versions;
}

export type Moved = { name: string; from: string[]; to: string[] };

export async function resolveAgain(dir: string): Promise<Moved[]> {
  const path = join(dir, 'pnpm-lock.yaml');
  const before = existsSync(path) ? readFileSync(path, 'utf8') : null;
  const saved = snapshotFiles(dir, ['pnpm-lock.yaml']);
  rmSync(path, { force: true });
  rmSync(join(dir, 'node_modules', '.pnpm', 'lock.yaml'), { force: true });
  try {
    await install(dir, { purge: true });
  } catch (error) {
    saved.restore();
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

export type WorkerConfig = { path: string; name: string; accountId: string | null; vars: Record<string, string>; hyperdrive: string | null; route: string | null };

export function placeholder(value: string | null | undefined): boolean {
  return value === undefined || value === null || value === '' || /^replace-with-|example\.com\b/.test(value);
}

const isConfig = (value: unknown): value is JsonObject => typeof value === 'object' && value !== null && !Array.isArray(value);

export function readWorker(dir: string, path: string): WorkerConfig {
  const errors: ParseError[] = [];
  const config: unknown = parse(readFileSync(join(dir, path), 'utf8'), errors, { allowTrailingComma: true });
  const [error] = errors;
  if (error) throw new Error(`${path} is not valid: ${printParseErrorCode(error.error)} at offset ${error.offset}`);
  if (!isConfig(config) || typeof config.name !== 'string') throw new Error(`${path} names no Worker`);
  const first = (value: JsonValue | undefined): JsonValue | undefined => isJsonArray(value) ? value[0] : undefined;
  const route = first(config.routes);
  const drive = first(config.hyperdrive);
  const id = isJsonObject(drive) ? drive.id : undefined;
  return {
    path, name: config.name, accountId: typeof config.account_id === 'string' ? config.account_id : null,
    vars: Object.fromEntries(Object.entries(isJsonObject(config.vars) ? config.vars : {}).filter((entry): entry is [string, string] => typeof entry[1] === 'string')),
    hyperdrive: typeof id === 'string' && !placeholder(id) ? id : null,
    route: typeof route === 'string' ? route : isJsonObject(route) && typeof route.pattern === 'string' ? route.pattern : null,
  };
}

export const START_PACKAGES = [
  'react', 'react-dom', '@tanstack/react-query', '@tanstack/react-router', '@tanstack/react-router-ssr-query',
  '@tanstack/react-start', 'vite', '@vitejs/plugin-react', '@cloudflare/vite-plugin', 'wrangler', '@cloudflare/workers-types',
];

export type PinMove = { name: string; from: string; to: string };

export function startPinMoves(dir: string, template: string): PinMove[] {
  const [have, wanted] = [pins(dir), pins(template)];
  return START_PACKAGES.flatMap((name) => {
    const from = have[name], to = wanted[name];
    return from !== undefined && to !== undefined && from !== to ? [{ name, from, to }] : [];
  });
}

export function movePins(dir: string, moves: readonly PinMove[]): void {
  patchJsonFile(join(dir, 'package.json'), parseManifest, (manifest) => {
    for (const { name, to } of moves) {
      for (const deps of [manifest.dependencies, manifest.devDependencies]) if (deps?.[name] !== undefined) deps[name] = to;
    }
    return manifest;
  });
}

const inline = (value: unknown): string => JSON.stringify(value, null, 1).replace(/\n\s*/g, ' ').replace(/\[ /g, '[').replace(/ \]/g, ']');

export type Change = { path: JSONPath; value: unknown; after?: string };

export function editWorker(dir: string, path: string, changes: readonly Change[]): boolean[] {
  const MARK = '\u0000coffre\u0000';
  let text = readFileSync(join(dir, path), 'utf8');
  const changed = changes.map((change) => {
    const after = change.after;
    const edits = modify(text, change.path, MARK, {
      formattingOptions: { insertSpaces: true, tabSize: 2, eol: '\n' },
      ...(after === undefined ? {} : { getInsertionIndex: (properties) => properties.indexOf(after) + 1 }),
    });
    const before = text;
    text = applyEdits(text, edits.map((edit) => ({ ...edit, content: edit.content.replace(JSON.stringify(MARK), inline(change.value)) })));
    return text !== before;
  });
  writeFileSync(join(dir, path), text);
  return changed;
}
