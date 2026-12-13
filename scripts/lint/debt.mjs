#!/usr/bin/env node
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const ROOT = resolve(import.meta.dirname, '../..');
const LINTED = /^packages\/[^/]+\/(?:src|test|scripts)\/.*\.tsx?$/;
const DIRECTIVE = /(?:\/\/|\/\*).*\b(?:eslint|oxlint)-disable\b/;

const pathOf = (header) => {
  const path = header.replace(/\t$/, '');
  return path.startsWith('"')
    ? path
        .slice(1, -1)
        .replace(/\\(.)/g, (_, c) => ({ n: '\n', t: '\t' })[c] ?? c)
    : path;
};

export function addedLines(diff) {
  const added = new Map();
  let file;
  let next = 0;
  let header = true;
  for (const line of diff.split('\n')) {
    if (line.startsWith('diff --git ')) {
      header = true;
    } else if (header && line.startsWith('+++ ')) {
      const path = pathOf(line.slice(4));
      file = path === '/dev/null' ? undefined : new Map();
      if (file) added.set(path.replace(/^b\//, ''), file);
    } else if (line.startsWith('@@ ')) {
      header = false;
      const match = /\+(\d+)(?:,(\d+))?/.exec(line);
      if (match) next = Number(match[1]);
    } else if (header) {
      continue;
    } else if (file && line.startsWith('+')) {
      file.set(next++, line.slice(1));
    } else if (line.startsWith(' ')) {
      next++;
    }
  }
  for (const [path, lines] of added) if (lines.size === 0) added.delete(path);
  return added;
}

export function directiveProblems(added) {
  const problems = [];
  for (const [path, lines] of added) {
    if (!LINTED.test(path)) continue;
    for (const [line, text] of lines) {
      if (DIRECTIVE.test(text)) {
        problems.push(`${path}:${line}: new disable comment is not allowed; fix what the rule refuses instead.`);
      }
    }
  }
  return problems;
}

export function lintProblems(report, added, textOf) {
  const problems = [];
  for (const { filename, code, message, labels } of report.diagnostics ?? []) {
    if (!code && message?.startsWith('Error running JS plugin')) {
      problems.push(`${filename}: lint crashed: ${message}`);
      continue;
    }
    const span = labels?.[0]?.span;
    const lines = added.get(filename);
    if (!code || !span || !lines) continue;
    const text = textOf(filename);
    let last = span.line;
    for (let at = span.offset; at < span.offset + span.length; at++) {
      if (text[at] === 0x0a) last++;
    }
    let hit;
    for (let line = span.line; line <= last; line++) {
      if (lines.has(line)) {
        hit = line;
        break;
      }
    }
    if (hit === undefined) continue;
    const rule = code.replace(/^(.+?)\((.+)\)$/, '$1/$2');
    problems.push(`${filename}:${hit}: ${rule}: ${message}`);
  }
  return problems;
}

export function bunBinary() {
  const pinned = join(homedir(), '.bun/bin/bun');
  for (const candidate of [pinned, 'bun']) {
    if (candidate !== 'bun' && !existsSync(candidate)) continue;
    const probe = spawnSync(candidate, ['lint', '--no-script', '--help'], { encoding: 'utf8' });
    if (probe.status === 0) return candidate;
  }
  throw new Error('bun with built-in `bun lint` not found: run `sh scripts/install-bun.sh` and put ~/.bun/bin on PATH');
}

function main() {
  const started = performance.now();
  const { values } = parseArgs({
    options: {
      staged: { type: 'boolean' },
      base: { type: 'string' },
    },
  });
  const git = (...args) =>
    execFileSync('git', ['-c', 'core.quotePath=false', ...args], {
      cwd: ROOT,
      encoding: 'utf8',
      maxBuffer: 1 << 30,
    });
  const tryGit = (...args) => {
    try {
      return git(...args).trim();
    } catch {
      return undefined;
    }
  };

  const staged = values.staged === true;
  let rev = 'HEAD';
  let untracked = [];
  if (!staged) {
    const base =
      values.base ||
      process.env.DEBT_BASE ||
      tryGit('merge-base', 'origin/main', 'HEAD') ||
      tryGit('rev-parse', '--verify', 'HEAD~1');
    if (!base) {
      console.log('debt: no merge base found; nothing to ratchet.');
      return;
    }
    rev = base;
    untracked = git('ls-files', '--others', '--exclude-standard', '-z')
      .split('\0')
      .filter(Boolean);
  }

  const diffArgs = [
    'diff',
    '-U0',
    '--no-color',
    '--no-ext-diff',
    '--no-relative',
    '--src-prefix=a/',
    '--dst-prefix=b/',
    '--inter-hunk-context=0',
    '-M',
    ...(staged ? ['--cached', rev, '--'] : [rev, '--']),
  ];
  const added = addedLines(git(...diffArgs));
  for (const path of untracked) {
    if (!LINTED.test(path) || !existsSync(join(ROOT, path))) continue;
    const text = readFileSync(join(ROOT, path), 'utf8').split('\n');
    added.set(path, new Map(text.map((line, i) => [i + 1, line])));
  }

  const files = [...added.keys()].filter((path) => LINTED.test(path) && (staged || existsSync(join(ROOT, path))));
  const problems = [...directiveProblems(added)];
  if (files.length > 0) {
    const bun = bunBinary();
    const run = spawnSync(
      bun,
      [
        `--config=${join(ROOT, 'scripts/lint/debt.toml')}`,
        'lint',
        '--no-script',
        '--no-warn-ignored',
        '--no-error-on-unmatched-pattern',
        '-f',
        'json',
        ...(staged ? ['--staged'] : files),
      ],
      { cwd: ROOT, encoding: 'utf8', maxBuffer: 1 << 30 },
    );
    if (run.status !== 0 && run.status !== 1) {
      throw new Error(`bun lint (debt) failed (exit ${run.status}):\n${run.stderr}`);
    }
    problems.push(
      ...lintProblems(
        JSON.parse(run.stdout),
        added,
        (path) => (staged ? execFileSync('git', ['show', `:${path}`], { cwd: ROOT, maxBuffer: 1 << 30 }) : readFileSync(join(ROOT, path))),
      ),
    );
  }

  const addedCount = [...added.values()].reduce((n, lines) => n + lines.size, 0);
  const summary = `debt: ${files.length} linted files, ${addedCount} added lines, ${problems.length} refused, ${Math.round(performance.now() - started)} ms`;
  if (problems.length > 0) {
    console.error(`${problems.sort().join('\n')}\n\nThese rules hold on every added line (scripts/lint/debt.toml).\n${summary}`);
    process.exitCode = 1;
  } else {
    console.log(summary);
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
