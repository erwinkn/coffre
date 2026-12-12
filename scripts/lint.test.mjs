import assert from 'node:assert/strict';
import test from 'node:test';
import { createRequire } from 'node:module';
import { ESLint } from 'eslint';

import { missingCases } from './lint/switches.mjs';

const check = new ESLint();
const fix = new ESLint({ fix: true });

async function lint(code, file = 'core/src/sample.ts', engine = check) {
  const [result] = await engine.lintText(code, { filePath: `packages/${file}` });
  assert.equal(result.fatalErrorCount, 0, JSON.stringify(result.messages));
  return result;
}

test('the configured lint rules reject regressions in package code', async () => {
  for (const [rule, source] of Object.entries({
    'anti-slop/no-chained-type-assertions': 'f(value as unknown as string)',
    'anti-slop/no-reduce-accumulator-copy': 'items.reduce((a, x) => [...a, x], [])',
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
    'coffre/types': '// @ts-expect-error\nf()',
    'no-fallthrough': 'switch (s) { case 1: a(); case 2: b() }',
    'no-unused-vars': 'const unused = 0',
  })) {
    const { messages } = await lint(source, 'ui/src/sample.tsx');
    assert.ok(messages.some(message => message.ruleId === rule && message.severity === 2), `${rule}: ${JSON.stringify(messages)}`);
  }
});

test('callback names are type information, and type declarations still have to be used', async () => {
  const code = 'export type Callback = (input: string) => number; export type Fields<T> = { [K in keyof T]: string };';
  assert.deepEqual((await lint(code)).messages, []);
  const { messages } = await lint(code + 'type Stale = (input: number) => void;');
  assert.equal(messages.length, 1);
  assert.match(messages[0].message, /Stale/);
});

test('untrusted parses, fallbacks and negative type checks', async () => {
  const good = 'export function parse(text: string) { try { return JSON.parse(text); } catch { return null; } }';
  assert.deepEqual((await lint(good)).messages, []);
  assert.deepEqual((await lint('export const answer = response.json().catch(() => ({}))')).messages, []);
  for (const source of ['const kept = p.catch(function () {})', 'p.catch(() => {})', 'void p.catch(() => undefined)', 'p.then(ok, () => {})']) {
    assert.ok((await lint(source)).messages.some(m => m.ruleId === 'pitfalls/no-silent-catch'));
  }
  for (const directive of ['ignore', 'nocheck']) {
    assert.ok((await lint(`// @ts-${directive}\nf()`, 'core/test/sample.test.ts')).messages.some(m => m.ruleId === 'coffre/types'));
  }
  assert.deepEqual((await lint('// @ts-expect-error invalid input\nf()', 'core/test/sample.test.ts')).messages, []);
});

test('comment fixes preserve license headers, directives, assertion evidence and external constraints', async () => {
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
    'import(/* @vite-ignore */ url);',
  ].join('\n');
  const code = keep + '\n/** prose */\n// Safety: No cast\nexport const mode = 1 as const; // extra\n';
  const result = await lint(code, undefined, fix);
  assert.deepEqual(result.messages, []);
  assert.equal(result.output, keep + '\nexport const mode = 1 as const;\n');
  const unknown = await lint('// External(Other): reason\nf()');
  assert.equal(unknown.messages[0].messageId, 'party');
  const third = await lint('// External(Node): first\n// second\n// third\nf()', undefined, fix);
  assert.equal(third.output, '// External(Node): first\n// second\nf()');
});

test('fixes preserve token boundaries, automatic semicolon insertion and JSX children', async () => {
  const code = 'export const x = typeof/* prose */input;\nexport const y = <p>{/* a */}<b/>{/* b */}</p>;\n';
  const result = await lint(code, 'ui/src/sample.tsx', fix);
  assert.equal(result.output, 'export const x = typeof input;\nexport const y = <p><b/></p>;\n');
  const multiline = await lint('export function f() { return /* a\nb */ value }', undefined, fix);
  assert.match(multiline.output, /return\nvalue/);
  const inline = await lint('export const y = <p>left{/* a */}right</p>', 'ui/src/sample.tsx', fix);
  assert.equal(inline.output, undefined);
  assert.equal(inline.messages[0].ruleId, 'comments/allowlist');
});

test('driver exceptions do not permit unrelated traps, accessors or suppression', async () => {
  const code = 'new Proxy(db, {}); Object.setPrototypeOf(db, data); export class Other { get x() { return 1 } }';
  const result = await lint(code, 'db/src/database.ts');
  assert.deepEqual(result.messages.map(m => m.ruleId), ['plain/no-metaprogramming', 'plain/plain-classes']);
  const suppressed = await lint('// eslint-disable-next-line no-eval\neval(text)');
  assert.ok(suppressed.messages.some(m => m.ruleId === 'no-eval'));
});

test('switch coverage follows the discriminant, including null and an explicit fallback', () => {
  const ts = createRequire(new URL('../packages/client/package.json', import.meta.url))('typescript');
  const source = ts.createSourceFile('cases.ts', `
    declare const action: { kind: 'add' } | { kind: 'remove' };
    declare const code: 1 | null;
    switch (action.kind) { case 'add': break; }
    switch (action.kind) { case 'remove': break; default: break; }
    switch (code) { case 1: break; }
    switch (code) { case 1: case null: break; }
  `, ts.ScriptTarget.Latest, true);
  const options = { strict: true, noLib: true, types: [] };
  const host = ts.createCompilerHost(options);
  host.getSourceFile = name => name === 'cases.ts' ? source : undefined;
  const checker = ts.createProgram(['cases.ts'], options, host).getTypeChecker();
  assert.deepEqual(source.statements.filter(ts.isSwitchStatement).map(node => missingCases(checker, node)), [['"remove"'], [], ['null'], []]);
});
