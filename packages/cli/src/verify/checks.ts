import { inspect } from 'node:util';

import { CoffreError, createClient, Unreachable, type CoffreClient } from '@coffre/client';

import { style, type Output } from '../tty.ts';

export class Failure extends Error {
  readonly detail: unknown;

  constructor(message: string, detail?: unknown) {
    super(message);
    this.detail = detail;
  }
}

export class Skip extends Error {}

export function expect(condition: unknown, message: string, detail?: unknown): asserts condition {
  if (!condition) throw new Failure(message, detail);
}

export async function refused(what: string, call: Promise<unknown>): Promise<CoffreError> {
  const outcome = await call.then(
    (value) => ({ value }),
    (error: unknown) => ({ error }),
  );
  if ('value' in outcome) throw new Failure(`${what}, and was let`, outcome.value);
  if (!(outcome.error instanceof CoffreError)) throw outcome.error;
  expect(outcome.error.status >= 400 && outcome.error.status < 500, `${what}, and failed with ${outcome.error.status}`, outcome.error.message);
  return outcome.error;
}

export function stop(code: number, message: string): never {
  (code === 0 ? process.stdout : process.stderr).write(`${message}\n`);
  process.exit(code);
}

export function client(origin: string, headers: () => Record<string, string>, send: typeof fetch): CoffreClient {
  return createClient({
    url: origin,
    headers,
    transport: (request) =>
      send(request).catch((error: unknown) => {
        throw new Unreachable(origin, error);
      }),
  });
}

export function bearer(origin: string, token: string, send: typeof fetch): CoffreClient {
  return client(origin, () => ({ authorization: `Bearer ${token}` }), send);
}

export function sameKeys(value: unknown, keys: string[]): boolean {
  return typeof value === 'object' && value !== null && JSON.stringify(Object.keys(value).sort()) === JSON.stringify(keys);
}

export async function pollDeadline<T>(
  wait: { seconds: number; every: number },
  send: typeof fetch,
  step: (boundedSend: typeof fetch, deadline: AbortSignal) => Promise<{ done: true; value: T } | { done: false }>,
): Promise<T | undefined> {
  const deadline = AbortSignal.timeout(wait.seconds * 1000);
  const bounded: typeof fetch = (input, init) => send(input, { ...init, signal: deadline });
  while (!deadline.aborted) {
    const outcome = await step(bounded, deadline);
    if (outcome.done) return outcome.value;
    if (deadline.aborted) break;
    await new Promise((resolve) => setTimeout(resolve, wait.every * 1000));
  }
  return undefined;
}

type Passed<T> = string | { detail: string; value: T };

export type Status = 'ok' | 'fail' | 'skip';

function ready<N extends Record<string, unknown>>(needs: N): needs is { [K in keyof N]: NonNullable<N[K]> } {
  return Object.values(needs).every((item) => item != null);
}

export class Checks {
  readonly #out: Output;
  readonly #results: { name: string; status: Status; line: string }[] = [];

  constructor(out: Output) {
    this.#out = out;
  }

  results(): readonly { name: string; status: Status; line: string }[] {
    return this.#results;
  }

  failed(): string[] {
    return this.#results.filter(({ status }) => status === 'fail').map(({ name }) => name);
  }

  verdict(ok: boolean, message: string, detail = ''): void {
    const s = style(this.#out);
    this.#out.write(`\n${ok ? s.green('✓') : s.red('✗')} ${s.bold(message)}${detail}\n`);
    process.exitCode = ok ? 0 : 1;
  }

  async check<N extends Record<string, unknown>, T = undefined>(
    name: string,
    needs: N,
    run: (have: { [K in keyof N]: NonNullable<N[K]> }) => Promise<Passed<T>>,
  ): Promise<T | undefined> {
    if (!ready(needs)) {
      const missing = Object.keys(needs).filter((key) => needs[key] == null);
      this.#print(name, 'skip', `no ${missing.join(' or ')}: an earlier check failed`);
      return undefined;
    }
    try {
      const passed = await run(needs);
      this.#print(name, 'ok', typeof passed === 'string' ? passed : passed.detail);
      return typeof passed === 'string' ? undefined : passed.value;
    } catch (error) {
      if (error instanceof Skip) {
        this.#print(name, 'skip', error.message);
        return undefined;
      }
      const detail = error instanceof Failure ? error.detail : error instanceof Unreachable ? undefined : error instanceof Error ? error.stack : error;
      this.#print(name, 'fail', error instanceof Error ? error.message : String(error), detail);
      return undefined;
    }
  }

  #print(name: string, status: Status, line: string, detail?: unknown): void {
    this.#results.push({ name, status, line });
    const s = style(this.#out);
    const mark = { ok: s.green('✓'), fail: s.red('✗'), skip: s.dim('–') }[status];
    const text = status === 'skip' ? s.dim(line) : status === 'fail' ? s.red(line) : line;
    this.#out.write(`  ${mark} ${status === 'skip' ? s.dim(name.padEnd(19)) : name.padEnd(19)} ${text}\n`);
    if (status === 'fail' && detail !== undefined) {
      const shown = typeof detail === 'string' ? detail : inspect(detail, { depth: 6, breakLength: 100, colors: false });
      this.#out.write(`${s.dim(shown.replace(/^/gm, ' '.repeat(24)))}\n`);
    }
  }
}
