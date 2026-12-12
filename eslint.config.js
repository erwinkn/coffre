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

function classes(files, bases, getters = []) {
  return { files, rules: { 'plain/plain-classes': ['error', { bases, getters }] } };
}

function traps(files, ...allow) {
  return { files, rules: { 'plain/no-metaprogramming': ['error', { allow }] } };
}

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
      'no-restricted-imports': ['error', uiBoundaries],
    },
  },
  {
    name: 'coffre/ui-state',
    files: ['packages/ui/src/**/*.{ts,tsx}'],
    // Wave 3 will consolidate the independent state in these existing components.
    ignores: [
      'packages/ui/src/routeTree.gen.ts',
      'packages/ui/src/components/{directory,folders,generate-value,role-editor,service-tokens,trusted-workloads}.tsx',
      'packages/ui/src/pages/{approval,environment,oauth-authorize,passkey,project-access,project-environments}.tsx',
    ],
    rules: { 'plain/max-use-state': 'error' },
  },
  // These public wire types accept arbitrary extension fields. The generated aliases mirror the route schemas.
  {
    files: ['packages/client/src/{api,credential}.ts'],
    rules: { 'anti-slop/no-unsafe-dictionary-type': ['error', ['WireUnknownMap', 'WireJwks', 'JwksKey']] },
  },
  // These public properties compute live values, some of which must stay out of JSON and object spreads.
  classes(['packages/core/src/kek/registry.ts'], [], ['KekRegistry.primary', 'KekRegistry.all']),
  classes(['packages/conformance/src/idp/*.ts'], [], [
    'DevIdp.origin', 'DevIdp.issuer', 'DevIdp.jwksUrl', 'FakeGitHubApp.privateKey', 'FakeGitHubApp.options',
    'WorkloadIssuer.issuer', 'WorkloadIssuer.jwksUrl', 'WorkloadIssuer.requestUrl',
  ]),
  classes(['packages/server/src/api/errors.ts'], [], ['ApiError.status']),
  classes(['packages/vault/src/signer.ts'], [], ['Signer.checked', 'Signer.blank', 'Signer.adopted', 'Signer.standing', 'Signer.dead']),
  classes(['packages/vault/src/use.ts'], ['Map']),
  classes(['packages/ui/src/lib/{changes,webauthn}.ts'], ['Refusal']),
  // Node streams, Drizzle sessions and Workers entrypoints must implement their host's class protocol.
  classes(['packages/client/src/workload-postgres.ts'], ['Duplex'], ['TunnelStream.readyState']),
  classes(['packages/db/src/database.ts'], ['PostgresJsSession']),
  classes(['packages/vault/test/workers/{signer,vault}-worker.ts'], ['Signer', 'signerObject']),
  classes(['packages/cli/test/tunnel-properties.test.ts'], ['EventEmitter']),
  classes(['packages/client/test/credential.test.ts'], [], ['Pinned.version', 'Pinned.purpose']),
  // Guard every driver operation, including nested transactions and reserved connections.
  traps(['packages/db/src/{database,postgres}.ts'], 'Proxy'),
  // Test probes count or fail calls across the entire database and key-provider interfaces.
  traps([
    'packages/server/test/{app-fixture,db/postgres-pool}.ts',
    'packages/vault/test/{about,adopt,secret-write,signer-host,upkeep,use}.test.ts',
  ], 'Proxy'),
  // Replace read-only host globals and construct own properties for arbitrary claim names in property tests.
  traps(['packages/cli/test/libpq.test.ts', 'packages/ui/test/passkeys.test.ts', 'packages/core/test/workload-token-properties.test.ts'], 'Object.defineProperty'),
  // The postgres-js wire driver decodes arbitrary OIDs and returns caller-selected column names and types.
  {
    files: ['packages/db/src/postgres-js/{types,result}.ts'],
    rules: { 'anti-slop/no-unknown-returns': 'off' },
  },
  {
    files: ['packages/db/src/postgres-js/{connection,index}.ts'],
    rules: { 'anti-slop/no-unsafe-dictionary-type': 'off' },
  },
  // Driver queries are lazy promises. Array results and errors carry non-enumerable protocol metadata.
  traps(['packages/db/src/postgres-js/{connection,result}.ts'], 'Object.defineProperty', 'Object.defineProperties'),
  classes(['packages/db/src/postgres-js/platform.workerd.ts'], ['EventEmitter']),
  classes(['packages/db/src/postgres-js/queue.ts'], [], ['Queue.length']),
  classes(['packages/db/src/postgres-js/query.ts'], ['Promise'], ['Query.origin', 'Query.Symbol.species']),
  classes(['packages/db/src/postgres-js/result.ts'], ['Array'], ['Result.Symbol.species']),
]);
