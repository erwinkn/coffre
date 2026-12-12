import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

const MAX_WAIT_MS = 15 * 60_000;

export function replaceFile(file: string, text: string): boolean {
  try {
    if ((statSync(file).mode & 0o077) === 0 && readFileSync(file, 'utf8') === text) return false;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
  }
  const temporary = join(dirname(file), `.${basename(file)}.${randomBytes(6).toString('hex')}`);
  try {
    writeFileSync(temporary, text, { mode: 0o600, flag: 'wx' });
    renameSync(temporary, file);
  } catch (error) {
    rmSync(temporary, { force: true });
    throw error;
  }
  return true;
}

export function interval(text: string): number {
  const match = /^(\d+)([smh]?)$/.exec(text);
  const unit = { '': 1_000, s: 1_000, m: 60_000, h: 3_600_000 }[match?.[2] ?? ''];
  const ms = match === null || unit === undefined ? NaN : Number(match[1]) * unit;
  if (!(ms >= 5_000 && ms <= 86_400_000)) throw new Error(`--interval takes a duration from 5s to 24h, such as 60s or 5m, not "${text}"`);
  return ms;
}

function duration(ms: number): string {
  return ms % 60_000 === 0 ? `${ms / 60_000}m` : `${Math.round(ms / 1_000)}s`;
}

export type Watch = {
  version: () => Promise<string>;
  read: () => Promise<{ text: string; version: string }>;
  file: string;
  intervalMs: number;
  onChange: string | null;
  say: (line: string) => void;
  wait?: (ms: number) => Promise<unknown>;
};

export async function watch({ version, read, file, intervalMs, onChange, say, wait = sleep }: Watch): Promise<never> {
  let seen: string | null = null;
  let pause = intervalMs;
  for (;;) {
    try {
      if ((await version()) !== seen) {
        const got = await read();
        const changed = replaceFile(file, got.text);
        seen = got.version;
        if (changed) {
          say(`wrote ${file}`);
          if (onChange !== null) await hook(onChange, say);
        }
      }
      pause = intervalMs;
    } catch (error) {
      if (seen === null) throw error;
      pause = Math.min(pause * 2, Math.max(MAX_WAIT_MS, intervalMs));
      say(`${error instanceof Error ? error.message : String(error)}; ${file} keeps what it had, and coffre asks again in ${duration(pause)}`);
    }
    await wait(pause);
  }
}

async function hook(command: string, say: (line: string) => void): Promise<void> {
  const code = await new Promise<number | string>((done) => {
    const child = spawn(command, { shell: true, stdio: 'inherit' });
    child.on('error', (error) => done(error.message));
    child.on('exit', (exit, signal) => done(signal ?? exit ?? 0));
  });
  if (code !== 0) say(`--on-change ${typeof code === 'number' ? `exited with ${code}` : `failed: ${code}`}`);
}
