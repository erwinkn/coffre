#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(import.meta.dirname, '..');
const ALLOWED_COMMANDS = new Set(['lint', 'fmt', 'check']);

export function pinnedBunVersion() {
  const toolVersions = join(ROOT, '.tool-versions');
  if (!existsSync(toolVersions)) return undefined;
  for (const line of readFileSync(toolVersions, 'utf8').split('\n')) {
    const [tool, version] = line.trim().split(/\s+/);
    if (tool === 'bun' && version) return version;
  }
  return undefined;
}

export function probeBun(candidate) {
  const probe = spawnSync(candidate, ['lint', '--no-script', '--help'], {
    cwd: tmpdir(),
    encoding: 'utf8',
    timeout: 10_000,
  });
  return probe.status === 0 && typeof probe.stdout === 'string' && probe.stdout.includes('Usage: bun lint');
}

export function bunBinary({ env = process.env, home = homedir() } = {}) {
  const override = env.COFFRE_BUN;
  if (override !== undefined && override !== '') {
    if (probeBun(override)) return override;
    throw new Error(
      `COFFRE_BUN=${override} does not support built-in \`bun lint --no-script\` (pinned in .tool-versions: ${pinnedBunVersion() ?? 'unknown'})`,
    );
  }

  const installDir = env.BUN_INSTALL ? join(env.BUN_INSTALL, 'bin/bun') : undefined;
  const pinnedDir = join(home, '.bun/bin/bun');
  const candidates = [];
  for (const candidate of [installDir, pinnedDir, 'bun']) {
    if (!candidate || candidates.includes(candidate)) continue;
    if (candidate !== 'bun' && !existsSync(candidate)) continue;
    candidates.push(candidate);
  }

  for (const candidate of candidates) {
    if (probeBun(candidate)) return candidate;
  }

  const pinned = pinnedBunVersion();
  throw new Error(
    `bun with built-in \`bun lint\` not found${pinned ? ` (pinned: ${pinned})` : ''}: run \`sh scripts/install-bun.sh\` and put ~/.bun/bin on PATH`,
  );
}

function main() {
  const [command, ...rest] = process.argv.slice(2);
  if (!command || !ALLOWED_COMMANDS.has(command)) {
    console.error(`Usage: node scripts/bun-run.mjs <${[...ALLOWED_COMMANDS].join('|')}> [...args]`);
    process.exit(2);
  }
  const bun = bunBinary();
  const run = spawnSync(bun, [command, '--no-script', ...rest], {
    cwd: process.cwd(),
    stdio: 'inherit',
  });
  if (run.error) {
    console.error(`Failed to run ${bun} ${command}: ${run.error.message}`);
    process.exit(1);
  }
  process.exit(run.status ?? 1);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
