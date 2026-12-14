import { Cancelled, edit, type Keyboard, type Output, readKeys, style, type Style, truncate, width, wrap, yes } from './tty.ts';

const SPINNER = '⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏';
const FRAME_MS = 80;

type State = {
  text: string;
  status: 'pending' | 'running' | 'asking' | 'done' | 'failed';
  details: string[];
  under: string[];
  input: { prompt: string; typed: string; error: string | null } | null;
  choice: { options: readonly string[]; at: number } | null;
};

export type Step = {
  note(text: string): void;
  under(lines: string[]): void;
  ask(question: string): Promise<boolean>;
  choose(question: string, options: readonly string[]): Promise<number>;
  paste(prompt: string, accept: (text: string) => Promise<string | null>, signal: AbortSignal): Promise<string | null>;
};

export async function pasteSecret(
  step: Step, secrets: string[], label: string, invalid: string, check?: (text: string) => Promise<string | null>,
): Promise<string> {
  const pasted = await step.paste(`Paste ${label}, hidden as you paste it:`, async (text) => {
    if (!/^\S{20,}$/.test(text)) return invalid;
    secrets.push(text);
    return check ? check(text) : null;
  }, new AbortController().signal);
  if (pasted === null) throw new Cancelled();
  return pasted;
}

export type UpsertPlan<T> = {
  readonly read: () => Promise<T | null>;
  readonly matches?: (current: T) => boolean;
  readonly create: () => Promise<T>;
  readonly update?: (current: T) => Promise<T>;
};

export async function idempotentUpsert<T>(plan: UpsertPlan<T>): Promise<{ value: T; state: 'created' | 'updated' | 'kept' }> {
  const current = await plan.read();
  if (current === null) return { value: await plan.create(), state: 'created' };
  if (plan.update !== undefined && plan.matches !== undefined && !plan.matches(current)) {
    return { value: await plan.update(current), state: 'updated' };
  }
  return { value: current, state: 'kept' };
}

export async function pollUntil<T>(options: {
  everyMs: number;
  timeoutMs?: number;
  check: (elapsedMs: number) => Promise<{ done: true; value: T } | { done: false }>;
}): Promise<T | undefined> {
  const start = Date.now();
  for (;;) {
    const elapsed = Date.now() - start;
    const outcome = await options.check(elapsed);
    if (outcome.done) return outcome.value;
    if (options.timeoutMs !== undefined && elapsed >= options.timeoutMs) return undefined;
    await new Promise((resolve) => setTimeout(resolve, options.everyMs));
  }
}

export class StepFailed extends Error {}

export type Outcome = string | { text: string; details: string[] };

type Task = [title: string, work: (step: Step, progress: Steps) => Promise<Outcome>, report?: (progress: Steps) => void];

export function stepResult<T>() {
  let result: T | undefined;
  return {
    set(value: T) { result = value; },
    get value(): T {
      if (result === undefined) throw new Error('an earlier setup step did not finish');
      return result;
    },
  };
}

export async function runSteps(
  out: Output, keys: () => Keyboard | null, describe: (error: unknown) => string, ...tasks: (Task | false)[]
): Promise<void> {
  const active = tasks.filter((task) => task !== false);
  const steps = new Steps(out, active.map(([title]) => title), keys, describe);
  try {
    for (const [index, [, work, report]] of active.entries()) {
      await steps.run(index, (step) => work(step, steps));
      report?.(steps);
    }
  } finally {
    steps.end();
  }
}

export class Steps {
  readonly #out: Output;
  readonly #s: Style;
  readonly #steps: State[];
  readonly #keys: () => Keyboard | null;
  readonly #describe: (error: unknown) => string;
  #frame = 0;
  #drawn = 0;
  #from = 0;
  #timer: NodeJS.Timeout | null = null;
  #reported = false;
  readonly #restoreCursor = () => this.#out.write('\x1b[?25h');
  readonly #interrupt = () => {
    this.#stop();
    this.end();
    this.#out.write('\n');
    process.exit(130);
  };

  constructor(out: Output, titles: string[], keys: () => Keyboard | null, describe: (error: unknown) => string) {
    this.#out = out;
    this.#s = style(out);
    this.#keys = keys;
    this.#describe = describe;
    this.#steps = titles.map((text) => ({ text, status: 'pending', details: [], under: [], input: null, choice: null }));
    if (this.#s.ansi) {
      out.write('\x1b[?25l');
      process.once('exit', this.#restoreCursor);
      process.on('SIGINT', this.#interrupt);
      this.#draw();
    }
  }

  async run(i: number, work: (step: Step) => Promise<Outcome>): Promise<void> {
    const state = this.#steps[i];
    if (!state) throw new RangeError(`no step ${i}`);
    state.status = 'running';
    this.#tick();
    const step: Step = {
      note: (text) => {
        state.text = text;
        this.#draw();
      },
      under: (lines) => {
        state.under = lines;
        this.#draw();
      },
      ask: (question) => this.#ask(state, question),
      choose: (question, options) => this.#choose(state, question, options),
      paste: (prompt, accept, signal) => this.#paste(state, prompt, accept, signal),
    };
    try {
      const outcome = await work(step);
      Object.assign(state, typeof outcome === 'string' ? { text: outcome, details: [] } : outcome, { status: 'done', under: [], input: null });
    } catch (error) {
      Object.assign(state, { under: [], input: null, choice: null });
      state.status = 'failed';
      state.details = error instanceof Cancelled ? [] : [this.#describe(error)];
      if (error instanceof Cancelled) state.text = `${state.text}: cancelled`;
      this.#stop();
      throw error instanceof Cancelled ? error : new StepFailed(state.details[0]);
    }
    this.#stop();
    if (!this.#s.ansi) this.#out.write(`✓ ${state.text}\n${state.details.map((line) => `  ${line}\n`).join('')}`);
    else if (this.#steps.every((each) => each.status === 'done')) this.end();
  }

  print(text: string): void {
    if (!this.#s.ansi) {
      this.#out.write(`${text}\n`);
      return;
    }
    const running = this.#steps.findIndex((each, i) => i >= this.#from && each.status !== 'done');
    const settled = this.#lines(this.#from, running === -1 ? this.#steps.length : running);
    this.#from = running === -1 ? this.#steps.length : running;
    const up = this.#drawn > 0 ? `\x1b[${this.#drawn}F` : '';
    this.#out.write(`${up}\x1b[J${settled.map((line) => `${line}\n`).join('')}${text}\n`);
    this.#drawn = 0;
    this.#draw();
  }

  aside(text: string): void {
    this.print(this.#s.dim(wrap(text, Math.max(20, (this.#out.columns ?? 80) - 3)).map((line) => `  ${line}`).join('\n')));
  }

  link(label: string, address: string): void {
    const fits = width(`  ${label} ${address}`) < (this.#out.columns ?? 80);
    this.print(fits ? `  ${this.#s.dim(label)} ${address}` : `  ${this.#s.dim(label)}\n${address}`);
  }

  end(): void {
    this.#stop();
    this.#release();
  }

  #release(): void {
    if (this.#s.ansi) {
      this.#restoreCursor();
      process.off('exit', this.#restoreCursor);
      process.off('SIGINT', this.#interrupt);
    }
  }

  async #ask(state: State, question: string): Promise<boolean> {
    const keys = this.#keys();
    if (keys === null) return false;
    return this.#question(state, `${question} ${this.#s.dim('y/N')}`, () => {
      this.#draw();
      return yes(keys);
    });
  }

  async #question<T>(state: State, text: string, read: () => Promise<T>): Promise<T> {
    this.#stop();
    const before = state.text;
    Object.assign(state, { text, status: 'asking' });
    try {
      return await read();
    } finally {
      Object.assign(state, { text: before, status: 'running', choice: null });
      this.#tick();
    }
  }

  async #choose(state: State, question: string, options: readonly string[]): Promise<number> {
    const keys = this.#keys();
    if (keys === null) return 0;
    return this.#question(state, `${question} ${this.#s.dim('↑↓ then Enter')}`, async () => {
      const choice = { options, at: 0 };
      state.choice = choice;
      let cancelled = false;
      const chosen = readKeys(keys, (key) => {
        if (key.ctrl && key.name === 'c') cancelled = true;
        else if (key.name === 'return' || key.name === 'enter') return true;
        else if (key.name === 'up' || key.name === 'k') choice.at = (choice.at - 1 + options.length) % options.length;
        else if (key.name === 'down' || key.name === 'j' || key.name === 'tab') choice.at = (choice.at + 1) % options.length;
        if (cancelled) return true;
        this.#draw();
        return false;
      });
      this.#draw();
      await chosen;
      if (cancelled) throw new Cancelled();
      return state.choice.at;
    });
  }

  async #paste(state: State, prompt: string, accept: (text: string) => Promise<string | null>, signal: AbortSignal): Promise<string | null> {
    const keys = this.#keys();
    if (keys === null) {
      await new Promise<void>((resolve) => (signal.aborted ? resolve() : signal.addEventListener('abort', () => resolve())));
      return null;
    }
    const input: NonNullable<State['input']> = { prompt, typed: '', error: null };
    state.input = input;
    let taken: string | null = null;
    let cancelled = false;
    try {
      const pasted = readKeys(
        keys,
        async (key, sequence) => {
          const next = edit(input.typed, key, sequence);
          if (next === 'cancel') cancelled = true;
          else if (next === 'submit' && input.typed.trim() !== '') {
            const text = input.typed.trim();
            input.typed = '';
            input.error = await accept(text);
            if (input.error === null) taken = text;
          } else if (next !== 'submit') {
            input.typed = next;
            input.error = null;
          }
          this.#draw();
          return cancelled || taken !== null;
        },
        signal,
      );
      this.#draw();
      await pasted;
    } finally {
      state.input = null;
      this.#draw();
    }
    if (cancelled) throw new Cancelled();
    return taken;
  }

  #tick(): void {
    this.#draw();
    if (this.#s.ansi && this.#timer === null) {
      this.#timer = setInterval(() => {
        this.#frame = (this.#frame + 1) % SPINNER.length;
        this.#draw();
      }, FRAME_MS).unref();
    }
  }

  #stop(): void {
    if (this.#timer !== null) clearInterval(this.#timer);
    this.#timer = null;
    this.#draw();
    if (!this.#s.ansi) {
      const failed = this.#steps.find((each) => each.status === 'failed');
      if (failed !== undefined && !this.#reported) {
        this.#reported = true;
        this.#out.write(`✗ ${failed.text}\n${failed.details.map((line) => `  ${line}\n`).join('')}`);
      }
    } else if (this.#steps.some((each) => each.status === 'failed')) {
      this.#release();
    }
  }

  #draw(): void {
    if (!this.#s.ansi) return;
    const lines = this.#lines(this.#from, this.#steps.length);
    const up = this.#drawn > 0 ? `\x1b[${this.#drawn}F` : '';
    this.#out.write(`${up}${lines.map((line) => `${line}\x1b[K\n`).join('')}\x1b[J`);
    this.#drawn = lines.length;
  }

  #lines(from: number, to: number): string[] {
    const s = this.#s;
    const columns = Math.max(20, (this.#out.columns ?? 80) - 1);
    const lines = this.#steps.slice(from, to).flatMap(({ text, status, details, under, input, choice }) => {
      const icon = {
        pending: s.dim('·'),
        running: s.accent(SPINNER.charAt(this.#frame)),
        asking: s.accent('?'),
        done: s.green('✓'),
        failed: s.red('✗'),
      }[status];
      const line = status === 'pending' ? s.dim(text) : status === 'failed' ? s.red(text) : text;
      const below = status === 'failed' ? details.flatMap((detail) => wrap(detail, columns - 4)) : details.map(s.dim);
      const live = [
        ...under.map((text) => `    ${s.dim(text)}`),
        ...(choice === null ? [] : choice.options.map((option, i) => (i === choice.at ? `    ${s.accent('›')} ${s.accent(option)}` : `      ${option}`))),
        ...(input === null
          ? []
          : [
              `    ${input.prompt}`,
              `    ${s.accent('›')} ${'•'.repeat(input.typed.length)}`,
              ...(input.error === null ? [] : [`    ${s.red(input.error)}`]),
            ]),
      ];
      return [`  ${icon} ${line}`, ...below.map((detail) => `    ${detail}`), ...live];
    });
    return lines.map((line) => truncate(line, columns));
  }
}
