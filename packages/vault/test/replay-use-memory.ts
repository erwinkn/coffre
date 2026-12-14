import assert from 'node:assert/strict';

import { createUseCacheState, stepUseCache, type UseCacheState } from '../src/use-cache.ts';
import { statesOf } from './itf.ts';

type Purpose = 'Use' | 'Reveal';
type Entry = { present: boolean; at: number; order: number; generation: number; used: boolean; rememberable: boolean };
type InFlight = { active: boolean; shape: string; purpose: Purpose; at: number; order: number; generation: number; rememberable: boolean; used: boolean };
type State = {
  actionTaken: string;
  nondetPicks: { r?: string; s?: string; p?: Purpose; rem?: boolean; used?: boolean };
  clock: number;
  generation: number;
  readOrder: number;
  downAt: number;
  cache: Record<string, Entry>;
  retiredOrder: Record<string, number>;
  inFlight: Record<string, InFlight>;
  unlogged: number;
};

type FakeRead = { readonly rememberable: boolean };

const UNIT_MS = 1000;
const TTL = 2;
const OUTAGE_TTL = 4;

let totalSteps = 0;
let reads = 0;
let spares = 0;
let refusals = 0;
let invalidations = 0;

for (const file of process.argv.slice(2)) {
  const states = statesOf<State>(file);
  let state: UseCacheState<FakeRead> = createUseCacheState<FakeRead>(TTL, OUTAGE_TTL, 100);
  const inFlight = new Map<string, { shape: string; purpose: string; at: number; order: number; generation: number; rememberable: boolean; used: boolean }>();

  for (let i = 1; i < states.length; i += 1) {
    const prev = states[i - 1]!;
    const curr = states[i]!;
    const now = curr.clock * UNIT_MS;
    const { r, s, p, rem, used } = curr.nondetPicks;
    const where = `${file} step ${i}: ${curr.actionTaken} r=${r ?? ''} s=${s ?? ''} p=${p ?? ''}`;

    if (curr.actionTaken === 'beginRead' && r !== undefined && s !== undefined && p !== undefined && rem !== undefined && used !== undefined) {
      const stepped = stepUseCache(state, { type: 'begin_read' }, now);
      state = stepped.state;
      assert.equal(stepped.outcome.kind, 'read_token', where);
      if (stepped.outcome.kind === 'read_token') {
        inFlight.set(r, {
          shape: s,
          purpose: p === 'Use' ? 'use' : 'reveal',
          at: now,
          order: stepped.outcome.order,
          generation: stepped.outcome.generation,
          rememberable: rem,
          used,
        });
      }
      reads += 1;
    } else if (curr.actionTaken === 'completeRead' && r !== undefined) {
      const f = inFlight.get(r);
      assert.ok(f !== undefined, `${where}: missing in-flight read`);
      inFlight.delete(r);
      const stepped = stepUseCache(
        state,
        {
          type: 'remember',
          shape: f.shape,
          purpose: f.purpose,
          rememberable: f.rememberable,
          entry: { read: { rememberable: f.rememberable }, at: f.at, order: f.order, generation: f.generation, used: f.used },
        },
        now,
      );
      state = stepped.state;
    } else if (curr.actionTaken === 'refuseShape' && s !== undefined) {
      const stepped = stepUseCache(state, { type: 'refuse', shape: s }, now);
      state = stepped.state;
      refusals += 1;
    } else if (curr.actionTaken === 'invalidateAll') {
      const stepped = stepUseCache(state, { type: 'invalidate_all' }, now);
      state = stepped.state;
      invalidations += 1;
    } else if (curr.actionTaken === 'markDownAndLookup' && s !== undefined && p !== undefined) {
      const stepped = stepUseCache(
        state,
        { type: 'mark_down', shape: s, purpose: p === 'Use' ? 'use' : 'reveal', routeMatches: () => true },
        now,
      );
      state = stepped.state;
      const expectedSpare = curr.unlogged > prev.unlogged;
      assert.equal(stepped.outcome.kind === 'outage_spare', expectedSpare, `${where}: outage spare mismatch`);
      if (stepped.outcome.kind === 'outage_spare') {
        const rec = stepUseCache(state, { type: 'record_unlogged', credentialKey: 'cred-1' }, now);
        state = rec.state;
        spares += 1;
      }
    } else if (curr.actionTaken === 'markUp') {
      const stepped = stepUseCache(state, { type: 'mark_up' }, now);
      state = stepped.state;
    }

    assert.equal(state.generation, curr.generation, `${where}: generation`);
    assert.equal(state.readOrder, curr.readOrder, `${where}: readOrder`);
    assert.equal(state.unlogged.get('cred-1')?.uses ?? 0, curr.unlogged, `${where}: unlogged`);
    for (const [shape, expected] of Object.entries(curr.cache)) {
      const actual = state.entries.get(shape);
      if (expected.present && now < expected.at * UNIT_MS + Math.max(TTL, expected.used ? OUTAGE_TTL : 0) * UNIT_MS) {
        assert.ok(actual !== undefined, `${where}: expected cached entry for ${shape}`);
        assert.equal(actual.order, expected.order, `${where}: entry order for ${shape}`);
        assert.equal(actual.used, expected.used, `${where}: entry used for ${shape}`);
      } else if (!expected.present) {
        assert.equal(actual, undefined, `${where}: unexpected cached entry for ${shape}`);
      }
    }
    totalSteps += 1;
  }
}

console.log(`replayed ${process.argv.length - 2} use_memory runs, ${totalSteps} steps, ${reads} reads, ${spares} outage spares, ${refusals} refusals, ${invalidations} invalidations: UseCacheMachine agrees with use_memory.qnt`);
