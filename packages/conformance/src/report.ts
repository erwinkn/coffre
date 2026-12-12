import { inspect } from 'node:util';
import { setTimeout as sleep } from 'node:timers/promises';

import { CoffreError } from '@coffre/client';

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

export const PUBLISHED_SECONDS = 60 + 30;

export async function until(what: string, probe: () => Promise<boolean>, seconds: number, alive = () => true): Promise<void> {
  for (let i = 0; i < seconds * 10; i++) {
    if (!alive()) throw new Failure(`a process exited while waiting for ${what}`);
    if (await probe().catch(() => false)) return;
    await sleep(100);
  }
  throw new Failure(`timed out waiting for ${what}`);
}

type Passed<T> = string | { detail: string; value: T };

export class Report {
  readonly #results: { name: string; status: 'ok' | 'FAIL' | 'skip' }[] = [];
  readonly #width: number;
  readonly #unserved: Readonly<Record<string, string>>;

  constructor(width = 19, unserved: Readonly<Record<string, string>> = {}) {
    this.#width = width;
    this.#unserved = unserved;
  }

  get failed(): string[] {
    return this.#results.filter((result) => result.status === 'FAIL').map((result) => result.name);
  }

  async check<N extends Record<string, unknown>, T = undefined>(
    name: string,
    needs: N,
    run: (have: { [K in keyof N]: NonNullable<N[K]> }) => Promise<Passed<T>>,
  ): Promise<T | undefined> {
    if (Object.hasOwn(this.#unserved, name)) {
      this.#print(name, 'skip', `not served in 0.16 yet: ${this.#unserved[name]}`);
      return undefined;
    }
    const missing = Object.keys(needs).filter((key) => needs[key] === undefined || needs[key] === null);
    if (missing.length > 0) {
      this.#print(name, 'skip', `no ${missing.join(' or ')}: an earlier check failed`);
      return undefined;
    }
    try {
      const passed = await run(needs as { [K in keyof N]: NonNullable<N[K]> });
      this.#print(name, 'ok', typeof passed === 'string' ? passed : passed.detail);
      return typeof passed === 'string' ? undefined : passed.value;
    } catch (error) {
      if (error instanceof Skip) {
        this.#print(name, 'skip', error.message);
        return undefined;
      }
      const detail = error instanceof Failure ? error.detail : error instanceof Error ? error.stack : error;
      this.#print(name, 'FAIL', error instanceof Error ? error.message : String(error), detail);
      return undefined;
    }
  }

  #print(name: string, status: 'ok' | 'FAIL' | 'skip', line: string, detail?: unknown): void {
    this.#results.push({ name, status });
    const text = `  ${status.padEnd(5)} ${name.padEnd(this.#width)} ${line}`;
    if (status !== 'FAIL') {
      console.log(text);
      return;
    }
    console.error(text);
    if (detail !== undefined) {
      const shown = typeof detail === 'string' ? detail : inspect(detail, { depth: 6, breakLength: 100 });
      console.error(shown.replace(/^/gm, ' '.repeat(this.#width + 9)));
    }
  }
}
