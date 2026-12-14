import { randomUUID } from 'node:crypto';

export type TimerHandle = ReturnType<typeof setTimeout>;

export type Scheduler = {
  setTimeout(fn: () => void, ms: number): TimerHandle;
  clearTimeout(handle: TimerHandle | undefined): void;
};

export type RuntimeEnv = {
  clock(): number;
  monotonic(): number;
  rng(): number;
  uuid(): string;
  scheduler: Scheduler;
  databaseClock?: () => number;
};

export const defaultEnv: RuntimeEnv = {
  clock: () => Date.now(),
  monotonic: () => performance.now(),
  rng: () => Math.random(),
  uuid: () => randomUUID(),
  scheduler: {
    setTimeout: (fn, ms) => setTimeout(fn, ms),
    clearTimeout: (handle) => clearTimeout(handle),
  },
};

export function createEnv(overrides: Partial<RuntimeEnv> = {}): RuntimeEnv {
  return {
    clock: overrides.clock ?? defaultEnv.clock,
    monotonic: overrides.monotonic ?? defaultEnv.monotonic,
    rng: overrides.rng ?? defaultEnv.rng,
    uuid: overrides.uuid ?? defaultEnv.uuid,
    scheduler: overrides.scheduler ?? defaultEnv.scheduler,
    ...(overrides.databaseClock === undefined ? {} : { databaseClock: overrides.databaseClock }),
  };
}

const VIRTUAL_CLOCKS = new WeakMap<() => number, RuntimeEnv>();

export function virtualClockEnv(clock: () => number, overrides: Partial<RuntimeEnv> = {}): RuntimeEnv {
  const env = createEnv({ ...overrides, clock, monotonic: overrides.monotonic ?? clock, databaseClock: clock });
  VIRTUAL_CLOCKS.set(clock, env);
  return env;
}

export function resolveEnv(holder: { env?: RuntimeEnv; now?: () => number }): RuntimeEnv {
  if (holder.env !== undefined) {
    if (holder.env.databaseClock !== undefined && holder.now !== undefined && holder.now !== holder.env.clock) {
      return { ...holder.env, clock: holder.now, databaseClock: holder.now };
    }
    return holder.env;
  }
  if (holder.now !== undefined) {
    const registered = VIRTUAL_CLOCKS.get(holder.now);
    if (registered !== undefined) return registered;
  }
  return defaultEnv;
}
