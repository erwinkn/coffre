import { urlComponent } from '@coffre/client';
import { readFileSync } from 'node:fs';

import { hiddenLine, type Output, type Style } from './tty.ts';

export class DatabaseUrlError extends Error {}

export type Asking = {
  question: string;
  hint: string;
  command: string;
};

export async function readDatabaseUrl(out: Output, s: Style, asking: Asking): Promise<{ url: URL; secrets: string[] }> {
  let text: string;
  if (process.stdin.isTTY) {
    text = await hiddenLine(process.stdin, out, s, asking.question, asking.hint);
    if (text === '') throw new DatabaseUrlError('no connection string given');
  } else {
    text = readFileSync(0, 'utf8').trim();
    if (text === '') throw new DatabaseUrlError(`no connection string: pipe it in, as \`printenv DATABASE_OWNER_URL | ${asking.command} …\`, or run it on a terminal`);
  }
  const url = databaseUrl(text, asking.command);
  return { url, secrets: urlSecrets(text, url) };
}

export function databaseUrl(text: string, command: string): URL {
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    throw new DatabaseUrlError('that is not a connection string, such as postgresql://user:password@host:5432/database');
  }
  if (url.protocol !== 'postgres:' && url.protocol !== 'postgresql:') {
    throw new DatabaseUrlError(`${command} needs a Postgres connection string, postgresql://…`);
  }
  if (url.username === '' || url.hostname === '' || url.pathname.length <= 1) {
    throw new DatabaseUrlError('the connection string must name a user, a host and a database');
  }
  return url;
}

export function urlSecrets(text: string, url: URL): string[] {
  const query = ['password', 'sslpassword'].map((name) => url.searchParams.get(name)).filter((value) => value !== null && value !== '');
  return [text, ...(url.password === '' ? [] : [url.password, urlComponent(url.password)]), ...(query as string[])];
}
