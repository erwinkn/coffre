import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { addedLines, bunBinary, directiveProblems, lintProblems } from './lint/debt.mjs';
import { probeBun } from './bun-run.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const CONFIG = join(ROOT, 'bunfig.toml');
const BUN = bunBinary();

const ruleOf = (code) => (code ?? '').replace(/^eslint\((.+)\)$/, '$1').replace(/^(.+?)\((.+)\)$/, '$1/$2');

function lint(code, file = 'core/src/sample.ts', { fix = false, tsconfig = false } = {}) {
  const scratch = mkdtempSync(join(tmpdir(), 'coffre-lint-'));
  try {
    const rel = `packages/${file}`;
    const full = join(scratch, rel);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, code);
    if (tsconfig) {
      writeFileSync(
        join(scratch, 'tsconfig.json'),
        JSON.stringify({ compilerOptions: { strict: true, noEmit: true, target: 'ES2023', module: 'esnext', moduleResolution: 'bundler' }, include: ['packages/**/*'] }),
      );
    }
    const args = [`--config=${CONFIG}`, 'lint', '--no-script', ...(fix ? ['--fix'] : []), '-f', 'json', rel];
    const run = spawnSync(BUN, args, { cwd: scratch, encoding: 'utf8' });
    assert.ok(run.status === 0 || run.status === 1, `bun lint exited ${run.status}: ${run.stderr}`);
    const diagnostics = (JSON.parse(run.stdout).diagnostics ?? []).map((d) => ({
      ruleId: ruleOf(d.code),
      severity: d.severity,
      message: d.message,
    }));
    const output = readFileSync(full, 'utf8');
    return { messages: diagnostics, output: output === code ? undefined : output };
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

test('the configured lint rules reject regressions in package code', () => {
  for (const [rule, source] of Object.entries({
    'anti-slop/no-chained-type-assertions': 'f(value as unknown as string)',
    'anti-slop/no-reduce-accumulator-copy': 'items.reduce((a, x) => Object.assign({}, a, { x }), {})',
    'anti-slop/no-unsafe-dictionary-type': 'export type Data = Record<string, unknown>',
    'anti-slop/no-unknown-returns': 'export type Read = () => Promise<unknown>',
    'anti-slop/no-unknown-type-aliases': 'export type Data = unknown',
    'anti-slop/no-reflect': 'Reflect.get(obj, key)',
    'plain/no-metaprogramming': 'new Proxy(input, {})',
    'plain/plain-classes': 'export class Foo extends Bar {}',
    'plain/no-passthrough-wrapper': 'function f(x) { return x + 1 } export const g = x => f(x)',
    'plain/no-ts-enum': 'export enum State { Ready }',
    'plain/max-use-state': 'export function Page() { useState(1); useState(2); useState(3) }',
    'pitfalls/no-silent-catch': 'try { run() } catch {}',
    'pitfalls/no-nullish-coalescing-arithmetic-precedence': 'read(a ?? 0 + b)',
    'pitfalls/no-path-prefix-containment': 'file.startsWith(root)',
    'pitfalls/no-impure-call-at-module-scope': 'export const start = Date.now()',
    'pitfalls/no-unguarded-throwing-parse-call': 'JSON.parse(payload)',
    'typescript/ban-ts-comment': '// @ts-expect-error reason\nf()',
    'typescript/no-explicit-any': 'export const x: any = 1',
    'no-fallthrough': 'switch (s) { case 1: a(); case 2: b() }',
    'no-unused-vars': 'const unused = 0',
  })) {
    const { messages } = lint(source, 'ui/src/sample.tsx');
    assert.ok(messages.some((message) => message.ruleId === rule && message.severity === 'error'), `${rule}: ${JSON.stringify(messages)}`);
  }
});

test('callback names are type information, and type declarations still have to be used', () => {
  const code = 'export type Callback = (input: string) => number; export type Fields<T> = { [K in keyof T]: string };';
  assert.deepEqual(lint(code).messages, []);
  const { messages } = lint(`${code} type Stale = (input: number) => void;`);
  assert.equal(messages.length, 1);
  assert.match(messages[0].message, /Stale/);
});

test('untrusted parses, fallbacks and negative type checks', () => {
  const good = 'export function parse(text: string) { try { return JSON.parse(text); } catch { return null; } }';
  assert.deepEqual(lint(good).messages, []);
  assert.deepEqual(lint('export const answer = response.json().catch(() => ({}))').messages, []);
  for (const source of ['export const kept = p.catch(function () {})', 'p.catch(() => {})', 'void p.catch(() => undefined)', 'p.then(ok, () => {})']) {
    assert.ok(lint(source).messages.some((m) => m.ruleId === 'pitfalls/no-silent-catch'), source);
  }
  for (const directive of ['ignore', 'nocheck']) {
    assert.ok(lint(`// @ts-${directive}\nf()`, 'core/test/sample.test.ts').messages.some((m) => m.ruleId === 'typescript/ban-ts-comment'));
  }
  assert.deepEqual(lint('// @ts-expect-error invalid input\nf()', 'core/test/sample.test.ts').messages, []);
});

test('comment fixes preserve license headers, directives, assertion evidence and external constraints', () => {
  const keep = [
    '#!/usr/bin/env node',
    '// SPDX-License-Identifier: MIT',
    '/* Copyright (c) 2026 Example */',
    '/// <reference types="node" />',
    '// @ts-check',
    '// Issue: https://github.com/erwinkn/coffre/issues/1',
    '// External(Node): The host sets this value',
    '// before startup.',
    '// Safety: The caller checked the shape.',
    'export const x = payload as string;',
    'export const y = payload as string; // Safety: Checked by the caller.',
    'export const z = /*#__PURE__*/ f();',
    'export const m = import(/* @vite-ignore */ url);',
  ].join('\n');
  const code = `${keep}\n/** prose */\n// Safety: No cast\nexport const mode = 1 as const; // extra\n`;
  const result = lint(code, undefined, { fix: true });
  assert.equal(result.output, `${keep}\nexport const mode = 1 as const;\n`);
  assert.deepEqual(lint(result.output).messages, []);
  const unknown = lint('// External(Other): reason\nf()');
  assert.match(unknown.messages[0].message, /External\(Other\)/);
  const third = lint('// External(Node): first\n// second\n// third\nf()', undefined, { fix: true });
  assert.equal(third.output, '// External(Node): first\n// second\nf()');
});

test('fixes preserve token boundaries, automatic semicolon insertion and JSX children', () => {
  const code = 'export const x = typeof/* prose */input;\nexport const y = <p>{/* a */}<b/>{/* b */}</p>;\n';
  const result = lint(code, 'ui/src/sample.tsx', { fix: true });
  assert.equal(result.output, 'export const x = typeof input;\nexport const y = <p><b/></p>;\n');
  const multiline = lint('export function f() { return /* a\nb */ value }', undefined, { fix: true });
  assert.match(multiline.output, /return\nvalue/);
  const inline = lint('export const y = <p>left{/* a */}right</p>', 'ui/src/sample.tsx', { fix: true });
  assert.equal(inline.output, undefined);
  assert.equal(inline.messages[0].ruleId, 'comments/allowlist');
});

test('driver exceptions do not permit unrelated traps or accessors', () => {
  const code = 'new Proxy(db, {}); Object.setPrototypeOf(db, data); export class Other { get x() { return 1 } }';
  const result = lint(code, 'db/src/database.ts');
  assert.deepEqual(result.messages.map((m) => m.ruleId), ['plain/no-metaprogramming', 'plain/plain-classes']);
});

test('type-aware switch exhaustiveness catches missing union cases including null', () => {
  const code = `
    declare const action: { kind: 'add' } | { kind: 'remove' };
    declare const code: 1 | null;
    export function run() {
      switch (action.kind) { case 'add': break; }
      switch (action.kind) { case 'remove': break; default: break; }
      switch (code) { case 1: break; }
      switch (code) { case 1: case null: break; }
    }
  `;
  const { messages } = lint(code, 'core/src/cases.ts', { tsconfig: true });
  const hits = messages.filter((m) => m.ruleId === 'typescript/switch-exhaustiveness-check');
  assert.equal(hits.length, 2, JSON.stringify(messages));
});

test('debt ratchet flags diagnostics and disable directives only on added lines', () => {
  const diff = [
    'diff --git a/packages/core/src/sample.ts b/packages/core/src/sample.ts',
    '--- a/packages/core/src/sample.ts',
    '+++ b/packages/core/src/sample.ts',
    '@@ -1,0 +2,2 @@',
    '+// oxlint-disable-next-line typescript/consistent-type-assertions',
    '+export const x = y as string;',
  ].join('\n');
  const added = addedLines(diff);
  assert.deepEqual([...added.get('packages/core/src/sample.ts').keys()], [2, 3]);
  assert.equal(directiveProblems(added).length, 1);

  const report = {
    diagnostics: [
      { filename: 'packages/core/src/sample.ts', code: 'typescript(consistent-type-assertions)', message: 'old', labels: [{ span: { line: 1, offset: 0, length: 1 } }] },
      { filename: 'packages/core/src/sample.ts', code: 'typescript(consistent-type-assertions)', message: 'new', labels: [{ span: { line: 3, offset: 4, length: 1 } }] },
    ],
  };
  const found = lintProblems(report, added, () => Buffer.from('a\nb\nc\n'));
  assert.deepEqual(found, ['packages/core/src/sample.ts:3: typescript/consistent-type-assertions: new']);
});

test('bun-run fails closed when pointed at a bun without built-in lint', () => {
  const scratch = mkdtempSync(join(tmpdir(), 'coffre-bun-'));
  try {
    const fake = join(scratch, 'fake-bun.sh');
    writeFileSync(fake, '#!/bin/sh\necho "error: Script not found \\"lint\\"" >&2\nexit 1\n', { mode: 0o755 });
    assert.equal(probeBun(fake), false);
    assert.throws(() => bunBinary({ env: { COFFRE_BUN: fake }, home: scratch }), /does not support built-in `bun lint --no-script`/);
    const run = spawnSync(process.execPath, [join(ROOT, 'scripts/bun-run.mjs'), 'lint'], {
      cwd: ROOT,
      env: { ...process.env, COFFRE_BUN: fake },
      encoding: 'utf8',
    });
    assert.notEqual(run.status, 0);
    assert.match(run.stderr, /does not support built-in `bun lint --no-script`/);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});
