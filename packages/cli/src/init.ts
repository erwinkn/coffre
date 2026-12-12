import type { JsonObject, JsonValue } from '@coffre/client';
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const KINDS = ['workers', 'node'] as const;
export type Kind = (typeof KINDS)[number];

export const UNRELEASED: Partial<Record<Kind, string>> = {
  node: 'coffre 0.16.0 deploys on Cloudflare Workers only: the Node deployment returns in a later release. Keep a Node deployment on coffre 0.14 until it does, or write a Workers one with `coffre init --workers`.',
};

export function templateDir(kind: Kind): string {
  const packed = fileURLToPath(new URL(`./templates/${kind}/`, import.meta.url));
  if (existsSync(packed)) return packed;
  return fileURLToPath(new URL(`../../../examples/${kind}/`, import.meta.url));
}

export function templateFiles(dir: string): string[] {
  const ignoreFile = [join(dir, '.gitignore'), join(dir, 'gitignore')].find((path) => existsSync(path));
  const ignored = (ignoreFile === undefined ? '' : readFileSync(ignoreFile, 'utf8'))
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line !== '' && !line.startsWith('#'))
    .map((glob) => new RegExp(`^${glob.split('*').map((part) => part.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*')}$`));

  const files: string[] = [];
  const walk = (relative: string) => {
    for (const entry of readdirSync(join(dir, relative), { withFileTypes: true })) {
      if (ignored.some((pattern) => pattern.test(entry.name))) continue;
      const path = relative === '' ? entry.name : `${relative}/${entry.name}`;
      if (entry.isDirectory()) walk(path);
      else files.push(path);
    }
  };
  walk('');
  return files.sort();
}

export function projectPath(templatePath: string): string {
  return templatePath === 'gitignore' ? '.gitignore' : templatePath;
}

function packageName(dir: string): string {
  const name = basename(dir)
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^[-._]+|-+$/g, '');
  return name === '' ? 'coffre' : name;
}

type PackageManifest = JsonObject & {
  packageManager?: string;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
};

function isObject(value: JsonValue): value is JsonObject {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isManifest(value: JsonValue): value is PackageManifest {
  if (!isObject(value)) return false;
  if ('packageManager' in value && typeof value.packageManager !== 'string') return false;
  for (const deps of [value.dependencies, value.devDependencies]) {
    if (deps === undefined) continue;
    if (!isObject(deps) || Object.values(deps).some((pin) => typeof pin !== 'string')) return false;
  }
  return true;
}

export function parseManifest(source: string): PackageManifest {
  let value: JsonValue;
  try {
    value = JSON.parse(source);
  } catch (cause) {
    throw new SyntaxError('invalid package.json', { cause });
  }
  if (!isManifest(value)) throw new TypeError('invalid package.json');
  return value;
}

export function setCoffrePins(pkg: PackageManifest, version: string): void {
  for (const deps of [pkg.dependencies, pkg.devDependencies]) {
    if (!deps) continue;
    for (const name of Object.keys(deps)) {
      if (name.startsWith('@coffre/')) deps[name] = version;
    }
  }
}

function manifest(source: string, name: string, version: string): string {
  const pkg = parseManifest(source);
  pkg.name = name;
  setCoffrePins(pkg, version);
  return `${JSON.stringify(pkg, null, 2)}\n`;
}

export function isEmpty(dir: string): boolean {
  return !existsSync(dir) || readdirSync(dir).every((entry) => entry === '.git');
}

export function init(kind: Kind, target: string, version: string): string[] {
  if (!isEmpty(target)) {
    throw new Error(`${target} is not empty; give \`coffre init\` a new directory`);
  }
  const source = templateDir(kind);
  const written: string[] = [];
  for (const file of templateFiles(source)) {
    const path = projectPath(file);
    const content = readFileSync(join(source, file), 'utf8');
    mkdirSync(dirname(join(target, path)), { recursive: true });
    writeFileSync(join(target, path), path === 'package.json' ? manifest(content, packageName(target), version) : content);
    written.push(path);
  }
  return written;
}
