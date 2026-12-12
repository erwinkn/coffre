import { parseJson } from '@coffre/client';
import { readFileSync } from 'node:fs';

export function cliVersion(): string {
  return (parseJson(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string }).version;
}
