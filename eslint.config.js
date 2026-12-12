import types from './scripts/lint/types.mjs';
import comments from './scripts/lint/comments.mjs';
import antiSlop from './scripts/lint/anti-slop/index.mjs';
import plain from './scripts/lint/plain.mjs';
import pitfalls from './scripts/lint/pitfalls.mjs';
import path from 'node:path';

import { defineConfig } from 'eslint/config';
import tsParser from '@typescript-eslint/parser';

const noDrizzle = {
  regex: '^drizzle-orm(/|$)',
  message: 'Every query of the server lives in packages/server/src/db; add or extend one there.',
};

const parsing = {
  languageOptions: {
    parser: tsParser,
    parserOptions: {
      ecmaVersion: 'latest',
      sourceType: 'module',
    },
  },
  linterOptions: {
    noInlineConfig: true,
  },
};

const uiBoundaries = {
  paths: [
    {
      name: '@tanstack/react-start',
      importNames: ['createServerFn'],
      message:
        'Pages read and write through the API client (context.client, useCoffre()); add a route to the API instead.',
    },
  ],
  patterns: [noDrizzle],
};

/**
 * What each of the vault's files may import: Drizzle only in its queries, and
 * what opens a database from a URL only in its Node entry, since the Worker
 * cannot load it.
 */
const vaultBoundaries = {
  paths: [
    {
      name: '@coffre/db/connect',
      message: 'Only src/node.ts opens a database from a URL; the Worker builds its own from Hyperdrive.',
    },
  ],
};

/**
 * A relative import stays inside its package: another package is imported by
 * name, `@coffre/core/vault` and not `../../core/src/vault.ts`, so that each
 * one builds, ships and can be internalized on its own. Tests and scripts may
 * also reach the dev tooling beside the packages, such as the seed's
 * config; what ships in `src/` may not.
 */
const packageImports = {
  meta: {
    type: 'problem',
    schema: [],
    messages: {
      otherPackage: "Import another package by name, '@coffre/{{name}}', not by path.",
      outsidePackages: 'What ships in src/ cannot import from outside its package.',
    },
  },
  create(context) {
    const file = path.relative(context.cwd, context.filename).split(path.sep);
    if (file[0] !== 'packages' || file.length < 4) return {};
    const [, own, dir] = file;

    function check(source) {
      if (source?.type !== 'Literal' || typeof source.value !== 'string' || !source.value.startsWith('.')) return;
      const target = path.relative(context.cwd, path.resolve(path.dirname(context.filename), source.value)).split(path.sep);
      if (target[0] === 'packages' && target[1] === own) return;
      if (target[0] === 'packages') {
        context.report({ node: source, messageId: 'otherPackage', data: { name: target[1] } });
      } else if (dir === 'src') {
        context.report({ node: source, messageId: 'outsidePackages' });
      }
    }

    return {
      ImportDeclaration: (node) => check(node.source),
      ExportNamedDeclaration: (node) => check(node.source),
      ExportAllDeclaration: (node) => check(node.source),
      ImportExpression: (node) => check(node.source),
    };
  },
};

const strict = {
  'comments/allowlist': ['error', { parties: ['Cloudflare', 'Workerd', 'Hyperdrive', 'Postgres', 'WebCrypto', 'RFC', 'GitHub', 'React', 'TanStack', 'Vite', 'Node', 'Browser'] }],
  'anti-slop/no-chained-type-assertions': 'error',
  'anti-slop/no-unsafe-dictionary-type': 'error',
  'anti-slop/no-reduce-accumulator-copy': 'error',
  'anti-slop/no-unknown-returns': 'error',
  'anti-slop/no-unknown-type-aliases': 'error',
  'anti-slop/no-reflect': 'error',
  'plain/no-metaprogramming': 'error',
  'plain/plain-classes': 'error',
  'plain/no-passthrough-wrapper': 'error',
  'plain/no-ts-enum': 'error',
  'pitfalls/no-silent-catch': ['error', { catchClause: true, kept: 'empty-block' }],
  'pitfalls/no-nullish-coalescing-arithmetic-precedence': 'error',
  'pitfalls/no-path-prefix-containment': 'error',
  'pitfalls/no-impure-call-at-module-scope': 'error',
  'pitfalls/no-unguarded-throwing-parse-call': 'error',
  'no-unused-vars': ['error', { args: 'all', varsIgnorePattern: '^_', argsIgnorePattern: '^_', caughtErrorsIgnorePattern: '^_', ignoreRestSiblings: true }],
  'no-fallthrough': 'error',
  'no-case-declarations': 'error',
  'no-eval': 'error',
  'no-implied-eval': 'error',
  'no-var': 'error',
  'prefer-const': ['error', { ignoreReadBeforeAssign: true }],
  'no-constant-binary-expression': 'error',
  'no-duplicate-case': 'error',
  'no-dupe-keys': 'error',
  'no-dupe-else-if': 'error',
  'no-unsafe-finally': 'error',
  'no-unsafe-optional-chaining': 'error',
  'no-unreachable': 'error',
  'no-async-promise-executor': 'error',
  'no-self-assign': 'error',
  'use-isnan': 'error',
  'valid-typeof': 'error',
};

export default defineConfig([
  {
    name: 'coffre/package-imports',
    files: ['packages/*/{src,test,scripts}/**/*.{ts,tsx}'],
    ignores: ['packages/ui/src/routeTree.gen.ts'],
    ...parsing,
    plugins: { comments, plain, pitfalls, 'anti-slop': antiSlop, coffre: { rules: { 'package-imports': packageImports, types } } },
    rules: {
      ...strict,
      'coffre/types': 'error',
      'coffre/package-imports': 'error',
    },
  },
  {
    // Drizzle belongs to @coffre/db, the server's queries and the vault's, and nowhere else.
    name: 'coffre/query-boundary',
    files: ['packages/*/src/**/*.{ts,tsx}'],
    ignores: ['packages/db/src/**', 'packages/server/src/db/**', 'packages/vault/src/**', 'packages/ui/src/routeTree.gen.ts'],
    ...parsing,
    rules: {
      'no-restricted-imports': ['error', { patterns: [noDrizzle] }],
    },
  },
  {
    // The vault's Worker cannot load what opens a database on Node. Drizzle
    // is not confined within the vault: an operation names its rows with
    // Drizzle's conditions, and has no database to run a query on
    // (`Operation`, in src/change.ts).
    name: 'coffre/vault-boundaries',
    files: ['packages/vault/src/**/*.ts'],
    ignores: ['packages/vault/src/node.ts'],
    ...parsing,
    rules: {
      'no-restricted-imports': ['error', vaultBoundaries],
    },
  },
  {
    name: 'coffre/ui-boundaries',
    files: ['packages/ui/src/**/*.{ts,tsx}'],
    ignores: ['packages/ui/src/routeTree.gen.ts'],
    ...parsing,
    rules: {
      'plain/max-use-state': 'error',
      'no-restricted-imports': ['error', uiBoundaries],
    },
  },
]);
