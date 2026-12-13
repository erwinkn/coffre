#!/usr/bin/env node
// The test files the suite runs (scripts/test-suite.sh), and the server's own
// `pnpm test`: every file its globs find, from the current directory, but
// those packages/server/tsconfig.json excludes, 0.14's files that do not build
// on 0.16 yet. A file the list names that no longer exists is an error, so the
// list cannot outlive what it lists, and so is finding no file. Its callers
// stop on its failure.
//
//   node scripts/test-files.mjs <glob>...
//   node scripts/test-files.mjs --suite [--shard k/n]
import { existsSync, globSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const root = resolve(import.meta.dirname, '..');
const server = 'packages/server';

// tsconfig.json is JSON with comments, here each on a line of its own.
const config = readFileSync(join(root, server, 'tsconfig.json'), 'utf8').replace(/^\s*\/\/.*$/gm, '');
const { exclude = [] } = JSON.parse(config);
const gone = exclude.filter((path) => !existsSync(join(root, server, path)));
if (gone.length > 0) {
  console.error(`${server}/tsconfig.json excludes files that do not exist: ${gone.join(', ')}`);
  process.exit(1);
}

const excluded = new Set(exclude.map((path) => join(root, server, path)));
const args = process.argv.slice(2);
const suite = args[0] === '--suite';
const patterns = suite ? ['scripts/*.test.mjs', 'packages/*/test/**/*.test.ts', 'dev/**/test/*.test.ts', 'examples/**/test/*.test.ts'] : args;
const found = patterns.flatMap((pattern) => globSync(pattern, { exclude: (path) => path.endsWith('node_modules') }));
const files = [...new Set(found)].filter((path) => !excluded.has(resolve(path))).sort();
// No file at all is an error too: node --test given none would discover every test, the excluded too.
if (files.length === 0) {
  console.error(`no test file matches ${patterns.join(' ')}`);
  process.exit(1);
}
if (files.some((file) => file.includes('\n'))) throw new Error('test paths must fit on one line');

if (!suite) {
  console.log(files.join('\n'));
} else {
  const proxy = [
    'proxy-use', 'proxy-workload', 'proxy-rules', 'proxy-credential-rules', 'proxy-upstreams', 'proxy-compute',
    'proxy-tunnel', 'proxy-plan', 'credential-proxy-s3', 'credential-proxy-sign', 'credential-proxy-hmac', 'credential-proxy-aes',
  ].map((name) => `${server}/test/${name}.test.ts`);
  for (const file of proxy) {
    if (!files.includes(file)) throw new Error(`missing proxy test: ${file}`);
  }
  const [shard, count] = selection(args.slice(1));
  for (const file of partition(files, shard, count)) console.log(file);
  // Put the longest proxy rerun opposite the longest regular file.
  for (const file of partition(proxy, count + 1 - shard, count)) console.log(`proxy ${file}`);
}

function selection(options) {
  if (options.length === 0) return [1, 1];
  if (options.length === 2 && options[0] === '--shard' && /^[1-9]\d*\/[1-9]\d*$/.test(options[1])) {
    const [shard, count] = options[1].split('/').map(Number);
    if (shard <= count && count <= files.length) return [shard, count];
  }
  throw new Error(`expected --shard k/n with 1 <= k <= n <= ${files.length}`);
}

function partition(paths, shard, count) {
  if (count === 1) return paths;
  // Rough seconds for the longest files in Validate 49154056738. Give the
  // backup and tunnel files extra room: each keeps a single worker busy
  // for minutes. All other files share the same default, including new ones.
  const weights = new Map([
    ['cli/backup', 475], ['server/credential-proxy-tunnel-workers', 310],
    ['cli/run', 110], ['cli/login', 80], ['cli/parity', 75], ['cli/generate', 45],
    ['vault/workers', 40], ['cli/workload-sdk', 40], ['server/audit-sentences', 35],
    ['server/enrollments', 35], ['vault/enrollment', 35], ['server/request-cost', 30],
    ['cli/update', 30], ['cli/serve', 25], ['server/app-workers', 25],
    ['vault/upkeep', 20], ['vault/signer-host', 20], ['server/proxy-tunnel', 20],
  ]);
  const weight = (path) => weights.get(path.replace(/^packages\/(\w+)\/test\/(.*)\.test\.ts$/, '$1/$2')) ?? 4;
  const loads = Array(count).fill(0);
  const selected = [];
  for (const path of paths.toSorted((a, b) => weight(b) - weight(a))) {
    const lightest = loads.indexOf(Math.min(...loads));
    loads[lightest] += weight(path);
    if (lightest === shard - 1) selected.push(path);
  }
  return selected;
}
