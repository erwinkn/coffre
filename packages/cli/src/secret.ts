import { readFileSync } from 'node:fs';

import { hiddenLine, style } from './tty.ts';

export type Asked = { label: string; hint: string };

export async function readSecret(asked: Asked): Promise<string> {
  if (process.stdin.isTTY) {
    const value = await hiddenLine(process.stdin, process.stderr, style(process.stderr), `${asked.label}:`, asked.hint);
    if (value === '') throw new Error(`no ${lower(asked.label)} given`);
    return value;
  }
  const value = readFileSync(0, 'utf8').trim();
  if (value === '') throw new Error(`no ${lower(asked.label)}: none came on stdin, and there is no terminal to ask on`);
  return value;
}

function lower(label: string): string {
  return label.charAt(0).toLowerCase() + label.slice(1);
}
