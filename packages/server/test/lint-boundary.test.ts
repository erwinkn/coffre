import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { parseJson } from '@coffre/core/schemas';

const ROOT = fileURLToPath(new URL('../../../', import.meta.url));
const CONFIG = join(ROOT, 'bunfig.toml');

function bunBinary(): string {
  const pinned = join(homedir(), '.bun/bin/bun');
  for (const candidate of [pinned, 'bun']) {
    if (candidate !== 'bun' && !existsSync(candidate)) continue;
    const probe = spawnSync(candidate, ['lint', '--no-script', '--help'], { encoding: 'utf8' });
    if (probe.status === 0) return candidate;
  }
  throw new Error('bun with built-in `bun lint` not found');
}

const BUN = bunBinary();

type Diagnostic = { code?: string; message: string; severity: string };

function lintImport(source: string, filePath: string): Diagnostic[] {
  const scratch = mkdtempSync(join(tmpdir(), 'coffre-boundary-'));
  try {
    const full = join(scratch, filePath);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, `${source}\n`);
    const run = spawnSync(BUN, [`--config=${CONFIG}`, 'lint', '--no-script', '-f', 'json', filePath], {
      cwd: scratch,
      encoding: 'utf8',
    });
    assert.ok(run.status === 0 || run.status === 1, `bun lint exited ${run.status}: ${run.stderr}`);
    const parsed = parseJson(run.stdout) as { diagnostics?: Diagnostic[] };
    return (parsed.diagnostics ?? []).filter((d) => d.severity === 'error');
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

const ruleOf = (code: string | undefined): string =>
  (code ?? '').replace(/^eslint\((.+)\)$/, '$1').replace(/^(.+?)\((.+)\)$/, '$1/$2');

test('bun lint keeps server functions out of the pages', () => {
  const source = "import { createServerFn } from '@tanstack/react-start'; void createServerFn;";
  for (const filePath of ['packages/ui/src/routes/example.tsx', 'packages/ui/src/lib/example.ts']) {
    assert.equal(ruleOf(lintImport(source, filePath)[0]?.code), 'no-restricted-imports', filePath);
  }
  assert.deepEqual(
    lintImport("import { getGlobalStartContext } from '@tanstack/react-start'; void getGlobalStartContext;", 'packages/ui/src/router.tsx'),
    [],
  );
});

test("bun lint keeps drizzle queries in the server's database layer and the vault", () => {
  const source = "import { eq } from 'drizzle-orm'; void eq;";
  for (const filePath of [
    'packages/ui/src/lib/example.ts',
    'packages/server/src/api/example.ts',
    'packages/server/src/handlers/example.ts',
    'packages/core/src/example.ts',
    'packages/client/src/example.ts',
    'packages/cli/src/example.ts',
  ]) {
    assert.equal(ruleOf(lintImport(source, filePath)[0]?.code), 'no-restricted-imports', filePath);
  }
  assert.deepEqual(lintImport(source, 'packages/server/src/db/example.ts'), []);
  for (const filePath of ['packages/vault/src/change.ts', 'packages/vault/src/ops/example.ts']) {
    assert.deepEqual(lintImport(source, filePath), [], filePath);
  }
});

test("bun lint keeps opening a database from a URL in the vault's Node entry, out of the Worker", () => {
  const source = "import { openDatabase } from '@coffre/db/connect'; void openDatabase;";
  for (const filePath of ['packages/vault/src/store.ts', 'packages/vault/src/cloudflare.ts']) {
    assert.equal(ruleOf(lintImport(source, filePath)[0]?.code), 'no-restricted-imports', filePath);
  }
  assert.deepEqual(lintImport(source, 'packages/vault/src/node.ts'), []);
});

test('bun lint has a package import another by name, never by path', () => {
  const across = "import { Vault } from '../../vault/src/vault.ts'; void Vault;";
  for (const filePath of ['packages/server/src/example.ts', 'packages/server/test/example.test.ts']) {
    assert.equal(ruleOf(lintImport(across, filePath)[0]?.code), 'coffre/package-imports', filePath);
  }
  assert.equal(
    ruleOf(lintImport("export * from '../../../core/src/vault.ts';", 'packages/client/src/lib/example.ts')[0]?.code),
    'coffre/package-imports',
  );
  assert.deepEqual(lintImport("import { vault } from '@coffre/vault'; void vault;", 'packages/server/src/example.ts'), []);
  assert.deepEqual(lintImport("import { plan } from '../lib/plan.ts'; void plan;", 'packages/server/src/api/example.ts'), []);

  const seed = "import { LOCAL_SEED_DIRECTORY } from '../../../dev/seed-config.mjs'; void LOCAL_SEED_DIRECTORY;";
  assert.deepEqual(lintImport(seed, 'packages/server/test/example.test.ts'), []);
  assert.equal(ruleOf(lintImport(seed, 'packages/server/src/example.ts')[0]?.code), 'coffre/package-imports');
});
