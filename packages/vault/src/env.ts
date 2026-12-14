import { randomUUID } from 'node:crypto';

export type TimerHandle = ReturnType<typeof setTimeout>;
export type Scheduler = { setTimeout(fn: () => void, ms: number): TimerHandle; clearTimeout(handle: TimerHandle | undefined): void };
export type RuntimeEnv = { clock(): number; monotonic(): number; rng(): number; uuid(): string; scheduler: Scheduler; databaseClock?: () => number };

export const defaultEnv: RuntimeEnv = {
  clock: () => Date.now(),
  monotonic: () => performance.now(),
  rng: () => Math.random(),
  uuid: () => randomUUID(),
  scheduler: { setTimeout: (fn, ms) => setTimeout(fn, ms), clearTimeout: (handle) => clearTimeout(handle) },
};

const VIRTUAL_CLOCKS = new WeakMap<() => number, RuntimeEnv>();

export function virtualClockEnv(clock: () => number, overrides: Partial<RuntimeEnv> = {}): RuntimeEnv {
  const env: RuntimeEnv = { ...defaultEnv, ...overrides, clock, monotonic: overrides.monotonic ?? clock, databaseClock: clock };
  VIRTUAL_CLOCKS.set(clock, env);
  return env;
}

export function resolveEnv(holder: { env?: RuntimeEnv; now?: () => number }): RuntimeEnv {
  if (holder.env !== undefined) {
    return holder.env.databaseClock !== undefined && holder.now !== undefined && holder.now !== holder.env.clock
      ? { ...holder.env, clock: holder.now, databaseClock: holder.now }
      : holder.env;
  }
  return (holder.now !== undefined ? VIRTUAL_CLOCKS.get(holder.now) : undefined) ?? defaultEnv;
}
