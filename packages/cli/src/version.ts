import { readFileSync } from 'node:fs';

import { parseJsonObject } from '@coffre/client';

export function cliVersion(): string {
  const { version } = parseJsonObject(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  if (typeof version !== 'string') throw new Error('missing CLI version');
  return version;
}
