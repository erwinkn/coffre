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
  for (const [i, file] of proxy.entries()) {
    if (i % count === shard - 1) console.log(`proxy ${file}`);
  }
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
  if (count !== 4) return paths.filter((_, i) => i % count === shard - 1);

  // The longest files in Validate 49154056738 and 49163926470. Spread
  // Worker launches and CLI subprocesses across runners. The backup file
  // alone runs for over two minutes, so it gets half as many other files.
  const groups = [
    ['cli/backup', 'server/credential-proxy-sign-workers', 'vault/workers'],
    ['cli/workload-sdk', 'server/app-workers', 'server/request-cost', 'vault/enrollment',
      'vault/signer-host', 'server/forks-properties', 'vault/signer-worker'],
    ['server/credential-proxy-tunnel-workers', 'cli/parity', 'cli/update', 'server/enrollments',
      'vault/upkeep', 'cli/generate', 'server/audit'],
    ['cli/login', 'cli/run', 'conformance/chrome', 'server/credential-proxy-egress-workers',
      'server/gates-workers', 'cli/serve', 'cli/setup', 'client/api', 'server/proxy-tunnel'],
  ];
  const assigned = new Map();
  for (const [i, group] of groups.entries()) {
    for (const name of group) {
      const [pkg, file] = name.split('/');
      assigned.set(`packages/${pkg}/test/${file}.test.ts`, i + 1);
    }
  }
  const rotation = [1, 2, 3, 4, 2, 3, 4];
  let next = 0;
  return paths.filter((path) => (assigned.get(path) ?? rotation[next++ % rotation.length]) === shard);
}
