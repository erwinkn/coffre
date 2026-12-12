import { parseJson } from '@coffre/client';
import type { JsonObject } from '@coffre/client';
import { readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

export function drainingConfig(server: string): string {
  writeFileSync(
    join(server, 'conformance.js'),
    [
      "import app from './index.js';",
      "export * from './index.js';",
      'export default {',
      '  ...app,',
      '  async fetch(request, env, ctx) {',
      '    const response = await app.fetch(request, env, ctx);',
      '    if (request.body !== null && !request.bodyUsed) await request.arrayBuffer().catch(() => {});',
      '    return response;',
      '  },',
      '};',
      '',
    ].join('\n'),
  );
  const config = parseJson(readFileSync(join(server, 'wrangler.json'), 'utf8')) as JsonObject;
  const path = join(server, 'conformance.json');
  writeFileSync(path, JSON.stringify({ ...config, main: 'conformance.js' }));
  return path;
}

if (import.meta.main) console.log(drainingConfig(resolve(process.argv[2]!)));
