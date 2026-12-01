import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

test('the published proxy OpenAPI contract matches the definition schema', () => {
  execFileSync(process.execPath, ['--conditions=coffre:source', fileURLToPath(new URL('../scripts/proxy-openapi.ts', import.meta.url)), '--check']);
});
