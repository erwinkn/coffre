import { base64url } from '@coffre/client/dpop';
import type { Gate, GateAdmission, GateCount } from '@coffre/core/identity';

export const EPOCH_MS = 120_000;
export const GATE_CEILING = 1000;
export const DURABLE_WINDOW_MS = 3_600_000;
export const FLUSH_MS = 10_000;
export const SKEW_MS = 10_000;

export type Gates = (principal: string) => Gate;

export type Count = { start: number; taken: number; refused: boolean };

type Epoch = { nonce: string; seen: Set<string> };

export class GateState {
  #started: number;
  readonly #ceiling: number;
  readonly #durable: boolean;
  #latest: number;
  #n = 0;
  #current: Epoch;
  #previous: Epoch | null = null;
  #second = -1;
  #inSecond = 0;
  readonly #counts = new Map<string, Count>();
  readonly #dirty = new Set<string>();

  constructor(now: number, options: { ceiling?: number; durable?: boolean } = {}) {
    this.#started = now;
    this.#latest = now;
    this.#ceiling = options.ceiling ?? GATE_CEILING;
    this.#durable = options.durable ?? false;
    this.#current = epoch(0);
  }

  nonce(now: number): string {
    this.#rotate(now);
    return this.#current.nonce;
  }

  admit(request: { replay?: { jti: string; nonce: string }; counts?: readonly GateCount[] }, now: number): GateAdmission {
    const { replay, counts = [] } = request;
    const ids = counts.map(countId);
    if (new Set(ids).size !== ids.length) throw new Error(`a request names a count twice: ${ids.join(', ')}`);
    this.#rotate(now);
    const second = Math.floor(now / 1000);
    if (second !== this.#second) {
      this.#second = second;
      this.#inSecond = 0;
    }
    if (this.#inSecond >= this.#ceiling) return { ok: false, reason: 'overloaded' };
    this.#inSecond += 1;

    if (replay !== undefined) {
      const under = replay.nonce === this.#current.nonce ? this.#current : replay.nonce === this.#previous?.nonce ? this.#previous : null;
      if (under === null) return { ok: false, reason: 'use_dpop_nonce', nonce: this.#current.nonce };
      if (this.#current.seen.has(replay.jti) || this.#previous?.seen.has(replay.jti)) return { ok: false, reason: 'replayed' };
      under.seen.add(replay.jti);
    }

    const windows = counts.map((count, i) => {
      const id = ids[i]!;
      const start = Math.floor(now / count.windowMs) * count.windowMs;
      let held = this.#counts.get(id);
      const ahead = held !== undefined && held.start > start && held.start - now <= SKEW_MS;
      if (held === undefined || (held.start !== start && !ahead)) {
        held = { start, taken: 0, refused: false };
        this.#counts.set(id, held);
        this.#touched(id, count.windowMs);
      }
      return { id, count, held, end: held.start + count.windowMs };
    });
    const past = windows.filter(({ count, held }) => held.taken >= count.most).sort((a, b) => b.end - a.end)[0];
    if (past !== undefined) {
      const first = !past.held.refused;
      past.held.refused = true;
      this.#touched(past.id, past.count.windowMs);
      return { ok: false, reason: 'limit', key: past.count.key, retryAfterMs: past.end - now, first };
    }
    for (const { id, count, held } of windows) {
      held.taken += 1;
      this.#touched(id, count.windowMs);
    }
    return { ok: true, nonce: this.#current.nonce };
  }

  flush(): [string, Count][] {
    const changed = [...this.#dirty].map((id): [string, Count] => [id, { ...this.#counts.get(id)! }]);
    this.#dirty.clear();
    return changed;
  }

  unwritten(ids: Iterable<string>) {
    for (const id of ids) this.#dirty.add(id);
  }

  get dirty(): boolean {
    return this.#dirty.size > 0;
  }

  restore(counts: Iterable<[string, Count]>) {
    for (const [id, held] of counts) this.#counts.set(id, { ...held });
  }

  #touched(id: string, windowMs: number) {
    if (this.#durable && windowMs >= DURABLE_WINDOW_MS) this.#dirty.add(id);
  }

  #rotate(now: number) {
    if (now < this.#latest - SKEW_MS) {
      this.#started = now;
      this.#latest = now;
      this.#n = 0;
      this.#current = epoch(0);
      this.#previous = null;
      return;
    }
    if (now > this.#latest) this.#latest = now;
    const n = Math.floor((this.#latest - this.#started) / EPOCH_MS);
    if (n <= this.#n) return;
    this.#previous = n === this.#n + 1 ? this.#current : null;
    this.#n = n;
    this.#current = epoch(n);
  }
}

function epoch(n: number): Epoch {
  return { nonce: `g${n}.${base64url(crypto.getRandomValues(new Uint8Array(16)))}`, seen: new Set() };
}

function countId(count: GateCount): string {
  return `${count.windowMs}:${count.key}`;
}

export function processGates(): Gates {
  const gates = new Map<string, GateState>();
  return (principal) => {
    const gate = gates.get(principal) ?? new GateState(Date.now());
    gates.set(principal, gate);
    return {
      nonce: async () => gate.nonce(Date.now()),
      admit: async (request) => gate.admit(request, Date.now()),
    };
  };
}
