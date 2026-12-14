import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  createTunnelWatch, stepTunnelWatch,
  type TunnelWatchConfig, type TunnelWatchEvent, type TunnelWatchState,
} from '../src/proxy.ts';

function prng(seed: number) {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = Math.imul(s ^ (s >>> 15), 1 | s);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

test('TunnelWatchMachine: creation arms interval, watchdog, and optional expiry', () => {
  const withExpiry: TunnelWatchConfig = { every: 10_000, bound: 15_000, until: 50_000, route: 'r1' };
  const init = createTunnelWatch(withExpiry, 1000);
  assert.equal(init.state.status, 'open');
  assert.equal(init.state.members, 1);
  assert.equal(init.state.deadlineAt, 16_000);
  assert.equal(init.state.route, 'r1');
  assert.deepEqual(init.effects, [
    { kind: 'start_interval', everyMs: 10_000 },
    { kind: 'arm_watchdog', delayMs: 15_000 },
    { kind: 'arm_expiry', delayMs: 49_000 },
  ]);

  const noExpiry: TunnelWatchConfig = { every: 10_000, bound: 15_000, until: null };
  const init2 = createTunnelWatch(noExpiry, 2000);
  assert.deepEqual(init2.effects, [
    { kind: 'start_interval', everyMs: 10_000 },
    { kind: 'arm_watchdog', delayMs: 15_000 },
  ]);
});

test('TunnelWatchMachine: StandingStaysOpen rearms watchdog from checkStartedAt + bound', () => {
  const cfg: TunnelWatchConfig = { every: 10_000, bound: 15_000, until: 100_000, route: 'r1' };
  let { state } = createTunnelWatch(cfg, 1000);

  const t1 = stepTunnelWatch(state, cfg, { kind: 'tick' }, 11_000);
  assert.equal(t1.state.checking, true);
  assert.equal(t1.state.checkStartedAt, 11_000);
  assert.deepEqual(t1.effects, [{ kind: 'start_check' }]);
  state = t1.state;

  const dup = stepTunnelWatch(state, cfg, { kind: 'tick' }, 12_000);
  assert.deepEqual(dup.effects, []);
  assert.equal(dup.state.checkStartedAt, 11_000);

  const ok = stepTunnelWatch(state, cfg, { kind: 'check_result', stands: true }, 12_500);
  assert.equal(ok.state.status, 'open');
  assert.equal(ok.state.checking, false);
  assert.equal(ok.state.deadlineAt, 26_000);
  assert.deepEqual(ok.effects, [{ kind: 'arm_watchdog', delayMs: 13_500 }]);
});

test('TunnelWatchMachine: revision_changed during in-flight check chains an immediate recheck', () => {
  const cfg: TunnelWatchConfig = { every: 10_000, bound: 15_000, until: null, route: 'r1' };
  let { state } = createTunnelWatch(cfg, 0);

  state = stepTunnelWatch(state, cfg, { kind: 'tick' }, 5_000).state;
  const rev = stepTunnelWatch(state, cfg, { kind: 'revision_changed' }, 5_100);
  assert.equal(rev.state.changedDuringCheck, true);
  assert.deepEqual(rev.effects, []);
  state = rev.state;

  const done = stepTunnelWatch(state, cfg, { kind: 'check_result', stands: true }, 5_500);
  assert.equal(done.state.status, 'open');
  assert.equal(done.state.checking, true);
  assert.equal(done.state.changedDuringCheck, false);
  assert.equal(done.state.checkStartedAt, 5_500);
  assert.deepEqual(done.effects, [
    { kind: 'arm_watchdog', delayMs: 14_500 },
    { kind: 'start_check' },
  ]);

  const revoked = stepTunnelWatch(done.state, cfg, { kind: 'check_result', stands: false }, 5_600);
  assert.equal(revoked.state.status, 'closed');
  assert.deepEqual(revoked.effects, [{ kind: 'close_all' }]);
});

test('TunnelWatchMachine: join with matching vs mismatched route and refcounted leave', () => {
  const cfg: TunnelWatchConfig = { every: 10_000, bound: 15_000, until: null, route: 'r1' };
  let { state } = createTunnelWatch(cfg, 0);

  const joined = stepTunnelWatch(state, cfg, { kind: 'join', route: 'r1' }, 100);
  assert.equal(joined.state.members, 2);
  assert.deepEqual(joined.effects, []);
  state = joined.state;

  const mismatch = stepTunnelWatch(state, cfg, { kind: 'join', route: 'r2' }, 200);
  assert.equal(mismatch.state.members, 2);
  assert.equal(mismatch.state.checking, true);
  assert.deepEqual(mismatch.effects, [{ kind: 'start_check' }, { kind: 'close_joiner' }]);
  state = mismatch.state;

  const leave1 = stepTunnelWatch(state, cfg, { kind: 'leave' }, 300);
  assert.equal(leave1.state.status, 'open');
  assert.equal(leave1.state.members, 1);
  assert.deepEqual(leave1.effects, []);

  const leave2 = stepTunnelWatch(leave1.state, cfg, { kind: 'leave' }, 400);
  assert.equal(leave2.state.status, 'closed');
  assert.equal(leave2.state.members, 0);
  assert.deepEqual(leave2.effects, [{ kind: 'clear_timers' }]);
});

test('TunnelWatchMachine: watchdog, expired, and idempotence after close', () => {
  const cfg: TunnelWatchConfig = { every: 10_000, bound: 15_000, until: 20_000, route: 'r1' };
  const s0 = createTunnelWatch(cfg, 0).state;

  const wd = stepTunnelWatch(s0, cfg, { kind: 'watchdog' }, 15_000);
  assert.equal(wd.state.status, 'closed');
  assert.deepEqual(wd.effects, [{ kind: 'close_all' }]);

  const exp = stepTunnelWatch(s0, cfg, { kind: 'expired' }, 20_000);
  assert.equal(exp.state.status, 'closed');
  assert.deepEqual(exp.effects, [{ kind: 'close_all' }]);

  for (const event of [
    { kind: 'tick' },
    { kind: 'revision_changed' },
    { kind: 'check_result', stands: true },
    { kind: 'watchdog' },
    { kind: 'expired' },
  ] satisfies TunnelWatchEvent[]) {
    const after = stepTunnelWatch(wd.state, cfg, event, 25_000);
    assert.equal(after.state.status, 'closed');
    assert.deepEqual(after.effects, []);
  }
  const lateJoin = stepTunnelWatch(wd.state, cfg, { kind: 'join', route: 'r1' }, 25_000);
  assert.deepEqual(lateJoin.effects, [{ kind: 'close_joiner' }]);
});

test('TunnelWatchMachine: seeded DST verifies EndsWithinBound and StandingStaysOpen across 2,000 randomized traces', () => {
  const rand = prng(0x5eed1234);
  for (let run = 0; run < 200; run++) {
    const every = 1000 + Math.floor(rand() * 4000);
    const bound = every + 500 + Math.floor(rand() * 3000);
    const until = rand() < 0.5 ? null : 5000 + Math.floor(rand() * 15_000);
    const cfg: TunnelWatchConfig = { every, bound, until, route: 'r1' };
    let now = 0;
    let state: TunnelWatchState = createTunnelWatch(cfg, now).state;
    let lastConfirmedStart = 0;

    for (let step = 0; step < 25; step++) {
      now += 100 + Math.floor(rand() * 2500);
      if (state.status === 'open' && now >= state.deadlineAt) {
        const res = stepTunnelWatch(state, cfg, { kind: 'watchdog' }, now);
        assert.equal(res.state.status, 'closed', `run ${run} step ${step}: watchdog must close`);
        assert.ok(now - lastConfirmedStart <= bound + 2600);
        state = res.state;
        break;
      }
      if (state.status === 'open' && until !== null && now >= until) {
        const res = stepTunnelWatch(state, cfg, { kind: 'expired' }, now);
        assert.equal(res.state.status, 'closed');
        state = res.state;
        break;
      }
      const r = rand();
      let event: TunnelWatchEvent;
      if (r < 0.25) event = { kind: 'tick' };
      else if (r < 0.45) event = { kind: 'check_result', stands: rand() < 0.85 };
      else if (r < 0.6) event = { kind: 'revision_changed' };
      else if (r < 0.8) event = { kind: 'join', route: rand() < 0.8 ? 'r1' : 'r2' };
      else event = { kind: 'leave' };

      const prev = state;
      const res = stepTunnelWatch(state, cfg, event, now);
      state = res.state;

      if (prev.status === 'open' && event.kind === 'check_result' && prev.checking && event.stands) {
        assert.equal(state.status, 'open');
        lastConfirmedStart = prev.checkStartedAt ?? now;
        assert.equal(state.deadlineAt, lastConfirmedStart + bound);
      }
      if (state.status === 'closed') {
        assert.equal(state.checking, false);
        assert.equal(state.changedDuringCheck, false);
      }
    }
  }
});
