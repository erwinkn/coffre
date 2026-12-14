import assert from 'node:assert/strict';
import test from 'node:test';
import * as hegel from '@hegeldev/hegel';
import * as gs from '@hegeldev/hegel/generators';

import { DURABLE_WINDOW_MS, EPOCH_MS, GateState, SKEW_MS, type Count as Stored } from '../src/gate.ts';
import { propertySettings } from '../../../scripts/property-settings.ts';

const T0 = 1_792_805_400_000;
const CEILING = 4;
const WINDOWS = [1000, 60_000, DURABLE_WINDOW_MS] as const;

type Count = { key: 'stripe' | 'openai'; windowMs: number; most: number };
type Operation =
  | { kind: 'wait'; ms: number }
  | { kind: 'restart' }
  | { kind: 'flush' }
  | { kind: 'evict' }
  | { kind: 'nonce' }
  | { kind: 'admit'; jti: number | null; nonce: number; counts: Count[] };

const count = gs.record({ key: gs.sampledFrom(['stripe', 'openai'] as const), windowMs: gs.sampledFrom(WINDOWS), most: gs.integers({ minValue: 0, maxValue: 3 }) });
const admit = gs.record({
  kind: gs.just('admit' as const),
  jti: gs.oneOf(gs.integers({ minValue: 0, maxValue: 1 }), gs.integers({ minValue: 0, maxValue: 1 }), gs.just(null)),
  nonce: gs.oneOf(gs.just(0), gs.integers({ minValue: 0, maxValue: 3 })),
  counts: gs.arrays(count, { maxSize: 3 }),
});
const operation = gs.oneOf<Operation>(
  admit,
  admit,
  admit,
  admit,
  gs.record({
    kind: gs.just('wait' as const),
    ms: gs.oneOf(
      gs.sampledFrom([0, 1, 999, 1000, EPOCH_MS - 1, EPOCH_MS, 2 * EPOCH_MS, -1, -1000, -SKEW_MS, -SKEW_MS - 1, -DURABLE_WINDOW_MS]),
      gs.integers({ minValue: -2000, maxValue: 3 * EPOCH_MS }),
    ),
  }),
  gs.record({ kind: gs.just('wait' as const), ms: gs.sampledFrom([EPOCH_MS, 2 * EPOCH_MS, DURABLE_WINDOW_MS]) }),
  gs.record({ kind: gs.just('wait' as const), ms: gs.sampledFrom([-1, -999, -SKEW_MS, -SKEW_MS - 1]) }),
  gs.record({ kind: gs.just('nonce' as const) }),
  gs.oneOf<Operation>(gs.record({ kind: gs.just('restart' as const) }), gs.record({ kind: gs.just('flush' as const) }), gs.record({ kind: gs.just('evict' as const) })),
);

type Answer = { ok: true } | { ok: false; reason: string; key?: string; retryAfterMs?: number; first?: boolean } | 'throws';
type Held = { start: number; taken: number; refused: boolean };

const windowOf = (id: string) => Number(id.split('/')[1]);
const startOf = (time: number, windowMs: number) => Math.floor(time / windowMs) * windowMs;

class Reference {
  clock = T0;
  latest = T0;
  life = 0;
  started = T0;
  readonly nonces: { nonce: string; life: number; epoch: number }[] = [];
  readonly taken: { life: number; epoch: number; jti: number; nonce: string }[] = [];
  second = -1;
  inSecond = 0;
  held = new Map<string, Held>();
  written = new Map<string, Held>();
  readonly durable: boolean;

  constructor(durable: boolean) {
    this.durable = durable;
  }

  step(ms: number) {
    this.clock += ms;
  }

  called() {
    if (this.clock < this.latest - SKEW_MS) this.newEpochs();
    else this.latest = Math.max(this.latest, this.clock);
  }

  newEpochs() {
    this.life += 1;
    this.started = this.clock;
    this.latest = this.clock;
  }

  epoch() {
    return Math.floor((this.latest - this.started) / EPOCH_MS);
  }

  current(nonce: string) {
    const known = this.nonces.find((seen) => seen.life === this.life && seen.epoch === this.epoch());
    if (known !== undefined) {
      assert.equal(nonce, known.nonce, 'the nonce changed within an epoch');
      return;
    }
    assert.ok(!this.nonces.some((seen) => seen.nonce === nonce), 'a nonce came back from another epoch or life');
    this.nonces.push({ nonce, life: this.life, epoch: this.epoch() });
  }

  restart() {
    this.newEpochs();
    this.second = -1;
    this.held = new Map();
  }

  flush() {
    if (!this.durable) return;
    for (const [id, held] of this.held) if (windowOf(id) >= DURABLE_WINDOW_MS) this.written.set(id, { ...held });
  }

  evict() {
    this.restart();
    for (const [id, held] of this.written) this.held.set(id, { ...held });
  }

  windowFor(id: string): Held {
    const start = startOf(this.clock, windowOf(id));
    const held = this.held.get(id);
    if (held !== undefined && (held.start === start || (held.start > start && held.start - this.clock <= SKEW_MS))) return held;
    const fresh = { start, taken: 0, refused: false };
    this.held.set(id, fresh);
    return fresh;
  }

  admit(jti: number | null, nonce: string, counts: Count[]): Answer {
    const ids = counts.map((count) => `${count.key}/${count.windowMs}`);
    if (new Set(ids).size !== ids.length) return 'throws';
    this.called();
    const second = Math.floor(this.clock / 1000);
    if (second !== this.second) {
      this.second = second;
      this.inSecond = 0;
    }
    if (this.inSecond >= CEILING) return { ok: false, reason: 'overloaded' };
    this.inSecond += 1;
    if (jti !== null) {
      const named = this.nonces.find((seen) => seen.nonce === nonce);
      const live = (epoch: number) => this.epoch() - epoch <= 1;
      if (named === undefined || named.life !== this.life || !live(named.epoch)) return { ok: false, reason: 'use_dpop_nonce' };
      if (this.taken.some((proof) => proof.life === this.life && proof.jti === jti && live(proof.epoch))) return { ok: false, reason: 'replayed' };
      assert.ok(!this.taken.some((proof) => proof.nonce === nonce && proof.jti === jti), 'a proof was taken twice');
      this.taken.push({ life: this.life, epoch: named.epoch, jti, nonce });
    }
    const windows = counts.map((count, i) => ({ count, held: this.windowFor(ids[i]!) }));
    let past: (typeof windows)[number] | undefined;
    for (const window of windows) {
      const ends = (w: typeof window) => w.held.start + w.count.windowMs;
      if (window.held.taken >= window.count.most && (past === undefined || ends(window) > ends(past))) past = window;
    }
    if (past !== undefined) {
      const first = !past.held.refused;
      past.held.refused = true;
      return { ok: false, reason: 'limit', key: past.count.key, retryAfterMs: past.held.start + past.count.windowMs - this.clock, first };
    }
    for (const { held } of windows) held.taken += 1;
    return { ok: true };
  }
}

const settings = propertySettings(500);

test(`the gate answers as the reference over any requests, clock steps, restarts and evictions, and takes no proof twice, seed ${settings.seed}`, () => hegel.test((tc) => {
  const durable = tc.draw(gs.booleans());
  const operations: Operation[] = tc.draw(gs.arrays(operation, { minSize: 1, maxSize: 60 }));
  const reference = new Reference(durable);
  const make = () => new GateState(reference.clock, { ceiling: CEILING, durable });
  let gate = make();
  const storage = new Map<string, Stored>();
  for (const op of operations) {
    switch (op.kind) {
      case 'wait':
        reference.step(op.ms);
        break;
      case 'restart':
        reference.restart();
        gate = make();
        break;
      case 'flush':
        reference.flush();
        for (const [id, held] of gate.flush()) storage.set(id, held);
        break;
      case 'evict':
        reference.evict();
        gate = make();
        gate.restore(storage);
        break;
      case 'nonce':
        reference.called();
        reference.current(gate.nonce(reference.clock));
        break;
      case 'admit': {
        const seen = reference.nonces;
        const nonce = op.nonce < seen.length ? seen[seen.length - 1 - op.nonce]!.nonce : 'g0.AAAAAAAAAAAAAAAAAAAAAA';
        const replay = op.jti === null ? undefined : { session: 's', jti: `jti-${op.jti}`, nonce };
        const expected = reference.admit(op.jti, nonce, op.counts);
        const context = JSON.stringify({ op, nonce });
        const admitInput = { ...(replay === undefined ? {} : { replay }), counts: op.counts };
        if (expected === 'throws') {
          assert.throws(() => gate.admit(admitInput, reference.clock), /names a count twice/, context);
          break;
        }
        const answer = gate.admit(admitInput, reference.clock);
        if (answer.ok || answer.reason === 'use_dpop_nonce') {
          reference.current(answer.nonce);
          const { nonce: _, ...rest } = answer;
          assert.deepEqual(rest, expected, context);
        } else {
          assert.deepEqual(answer, expected, context);
        }
        break;
      }
    }
  }
}, settings));
