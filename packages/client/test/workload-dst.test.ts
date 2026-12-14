import assert from 'node:assert/strict';
import test from 'node:test';

import {
  createWorkloadState,
  EXPIRY_MARGIN_MS,
  FULL_MS,
  PENDING_MS,
  selectCurrent,
  stepWorkload,
  type WorkloadMachineConfig,
  type WorkloadMachineState,
  type WorkloadSession,
} from '../src/workload-machine.ts';

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function int(rng: () => number, min: number, max: number): number {
  return min + Math.floor(rng() * (max - min + 1));
}

function pick<T>(rng: () => number, items: readonly T[]): T {
  if (items.length === 0) throw new Error('empty pick list');
  return items[Math.floor(rng() * items.length)] as T;
}

test('Tier 3A DST: WorkloadSessionMachine invariants hold across 6,000 randomized steps with retries, Retry-After, nonce races, renewals, terminal errors, and close races', () => {
  const envSeed = process.env.COFFRE_DST_SEED;
  const seeds = envSeed !== undefined ? [Number(envSeed)] : [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
  const stepsPerSeed = 1000;
  let totalSteps = 0;

  for (const seed of seeds) {
    const rng = mulberry32(seed);
    const config: WorkloadMachineConfig = {
      service: 'worker',
      enrolled: rng() < 0.5,
      proofName: rng() < 0.5 ? 'enrollment' : 'oidc',
      singleUse: rng() < 0.35,
      fixedCode: rng() < 0.5,
    };
    let now = 5_000_000;
    let state: WorkloadMachineState = createWorkloadState(config, now);
    let nextToken = 1;
    let maxNonceSeq = 0;
    const inflightNonces: { seq: number; sentAt: number }[] = [];

    for (let step = 0; step < stepsPerSeed; step += 1) {
      totalSteps += 1;
      const where = `WorkloadSessionMachine DST seed=${seed} step=${step} now=${now} phase=${state.phase.kind}`;
      const wasTerminal = state.failure?.terminal === true;
      const wasClosed = state.phase.kind === 'closed';
      const op = int(rng, 0, 10);

      if (op === 0) {
        now += int(rng, 0, 45_000);
      } else if (op === 1) {
        const wasExchanging = state.exchanging;
        const stepped = stepWorkload(state, { type: 'exchange_start' }, now);
        state = stepped.state;
        if (wasClosed || wasTerminal) {
          assert.equal(state.exchanging, wasExchanging, `${where}: exchange_start ran after terminal/closed`);
          assert.equal(stepped.effects.length, 0, `${where}: exchange_start emitted effects after terminal/closed`);
        } else if (wasExchanging) {
          assert.equal(stepped.effects.length, 0, `${where}: concurrent exchange_start broke single-owner invariant`);
        } else {
          assert.equal(state.exchanging, true, `${where}: exchange_start did not claim single-owner lock`);
        }
      } else if (op === 2 && state.exchanging) {
        const status = pick(rng, [202, 429, 503, 401]);
        const reason = status === 202 ? 'pending' : status === 429 ? pick(rng, ['full', 'limit']) : status === 401 ? 'expired' : undefined;
        const retryAfterMs = pick(rng, [0, 1000, 5000, 30_000, 299_000, 601_000]);
        const startedAt = state.exchangeStartedAt ?? now;
        const stepped = stepWorkload(state, { type: 'exchange_wait_check', status, reason, retryAfterMs }, now);
        state = stepped.state;
        const waitEffect = stepped.effects.find((e) => e.type === 'wait_exchange');
        if (waitEffect !== undefined && waitEffect.type === 'wait_exchange') {
          const budget = status === 202 ? PENDING_MS : FULL_MS;
          assert.equal(waitEffect.deadline, startedAt + budget, `${where}: wrong wait deadline`);
          assert.ok(now + waitEffect.delayMs <= waitEffect.deadline, `${where}: wait exceeded remaining budget`);
          if (retryAfterMs > 0) {
            assert.equal(waitEffect.delayMs, retryAfterMs, `${where}: shortened Retry-After`);
          }
        }
      } else if (op === 3 && state.exchanging) {
        const ttl = int(rng, 4000, 120_000);
        const session: WorkloadSession = {
          token: `tok-${seed}-${nextToken++}`,
          expiresAt: now + ttl,
          notAfter: now + ttl * 4,
          places: ['p/dev'],
          issuedAt: now,
        };
        const stepped = stepWorkload(state, { type: 'exchange_succeeded', session }, now);
        state = stepped.state;
        if (wasClosed) {
          assert.equal(state.phase.kind, 'closed', `${where}: late exchange reopened closed session`);
          assert.equal(state.session, null, `${where}: late exchange set session after close`);
          const logout = stepped.effects.find((e) => e.type === 'logout');
          assert.ok(logout !== undefined && logout.type === 'logout' && logout.tokens.includes(session.token), `${where}: late exchange token was not scheduled for logout`);
        } else {
          assert.equal(state.exchanging, false, `${where}: exchange_succeeded left exchanging true`);
          assert.equal(state.session?.token, session.token, `${where}: exchange_succeeded did not install session`);
          assert.equal(state.tries, 0, `${where}: exchange_succeeded did not reset tries`);
          assert.equal(state.failure, null, `${where}: exchange_succeeded did not clear failure`);
          assert.ok(stepped.effects.some((e) => e.type === 'schedule_renew'), `${where}: exchange_succeeded did not schedule renewal`);
        }
      } else if (op === 4 && state.exchanging) {
        const reason = pick(rng, [undefined, 'expired', 'replayed', 'superseded', 'full', 'unavailable'] as const);
        const retryAfterMs = pick(rng, [0, 5000, 30_000]);
        const stepped = stepWorkload(
          state,
          { type: 'exchange_failed', error: new Error(reason ?? 'err'), reason, retryAfterMs, jitter1: rng(), jitter2: rng() },
          now,
        );
        state = stepped.state;
        if (!wasClosed) {
          const expectedTerminal =
            (reason === 'replayed' && config.singleUse) ||
            (config.enrolled && config.fixedCode && reason === 'expired') ||
            reason === 'superseded';
          assert.equal(state.failure?.terminal, expectedTerminal, `${where}: wrong terminal classification for reason=${String(reason)}`);
          if (expectedTerminal) {
            assert.equal(state.phase.kind, 'terminal', `${where}: terminal failure did not enter terminal phase`);
            assert.equal(stepped.effects.some((e) => e.type === 'schedule_prove'), false, `${where}: terminal failure scheduled retry`);
          } else {
            assert.equal(state.phase.kind, 'backoff', `${where}: non-terminal failure did not enter backoff`);
            assert.ok(stepped.effects.some((e) => e.type === 'schedule_prove'), `${where}: non-terminal failure did not schedule retry`);
          }
        }
      } else if (op === 5) {
        const prevRenewing = state.renewingToken;
        const stepped = stepWorkload(state, { type: 'renew_start' }, now);
        state = stepped.state;
        if (wasClosed || state.session === null) {
          assert.equal(state.renewingToken, prevRenewing, `${where}: renew_start ran without active session`);
        } else {
          assert.equal(state.renewingToken, state.session.token, `${where}: renew_start did not lock session token`);
        }
      } else if (op === 6) {
        const token = state.session?.token ?? `stale-${nextToken}`;
        const stepped = stepWorkload(state, { type: 'renew_succeeded', token, expiresAt: now + 90_000 }, now);
        state = stepped.state;
        if (wasClosed) {
          assert.equal(stepped.effects.some((e) => e.type === 'schedule_renew'), false, `${where}: renew_succeeded scheduled timer after close`);
        }
      } else if (op === 7) {
        const token = rng() < 0.8 && state.session !== null ? state.session.token : `stale-${nextToken}`;
        const unauthorized = rng() < 0.35;
        const hadMatchingSession = !wasClosed && state.session !== null && state.session.token === token;
        const expiredNow = hadMatchingSession && state.session !== null && now >= state.session.expiresAt;
        const stepped = stepWorkload(state, { type: 'renew_failed', token, unauthorized }, now);
        state = stepped.state;
        if (hadMatchingSession && (unauthorized || expiredNow)) {
          assert.equal(state.session, null, `${where}: unauthorized/expired renew_failed did not drop session`);
          if (wasTerminal) {
            assert.equal(state.phase.kind, 'terminal', `${where}: terminal lost session did not enter terminal phase`);
            assert.equal(stepped.effects.some((e) => e.type === 'start_prove'), false, `${where}: terminal lost session triggered reprove`);
          } else {
            assert.ok(stepped.effects.some((e) => e.type === 'start_prove'), `${where}: lost session did not trigger reprove`);
          }
        }
      } else if (op === 8) {
        if (rng() < 0.5) {
          const stepped = stepWorkload(state, { type: 'nonce_dispatch' }, now);
          state = stepped.state;
          inflightNonces.push({ seq: state.nonces.sent, sentAt: now });
          if (inflightNonces.length > 10) inflightNonces.shift();
        } else if (inflightNonces.length > 0) {
          const idx = int(rng, 0, inflightNonces.length - 1);
          const [sent] = inflightNonces.splice(idx, 1);
          if (sent !== undefined) {
            const prevSeq = state.nonces.seq;
            const prevVal = state.nonces.value;
            const nonce = rng() < 0.8 ? `nonce-${sent.seq}` : null;
            const stepped = stepWorkload(state, { type: 'nonce_received', seq: sent.seq, sentAt: sent.sentAt, nonce }, now);
            state = stepped.state;
            if (nonce !== null && sent.seq <= prevSeq) {
              assert.equal(state.nonces.value, prevVal, `${where}: out-of-order nonce overwrote newer seq`);
            }
          }
        }
      } else if (op === 9) {
        const decision = selectCurrent(state, now);
        if (state.phase.kind === 'closed') assert.equal(decision.kind, 'closed', where);
        else if (state.session !== null && now < state.session.expiresAt - EXPIRY_MARGIN_MS) assert.equal(decision.kind, 'session', where);
        else if (state.exchanging) assert.equal(decision.kind, 'await_exchange', where);
        else if (state.failure !== null) assert.equal(decision.kind, 'error', where);
        else assert.equal(decision.kind, 'need_prove', where);
      } else if (op === 10 && step > stepsPerSeed - 50) {
        const liveRoots = state.roots.filter((r) => r.notAfter > now).map((r) => r.token);
        const stepped = stepWorkload(state, { type: 'close' }, now);
        state = stepped.state;
        assert.equal(state.phase.kind, 'closed', `${where}: close did not enter closed phase`);
        assert.equal(state.session, null, `${where}: close left active session`);
        if (!wasClosed) {
          assert.ok(stepped.effects.some((e) => e.type === 'abort'), `${where}: close did not emit abort`);
          assert.ok(stepped.effects.some((e) => e.type === 'clear_renew'), `${where}: close did not clear renew timer`);
          assert.ok(stepped.effects.some((e) => e.type === 'clear_prove'), `${where}: close did not clear prove timer`);
          if (liveRoots.length > 0) {
            const logout = stepped.effects.find((e) => e.type === 'logout');
            assert.ok(logout !== undefined && logout.type === 'logout', `${where}: close did not log out live roots`);
            assert.deepEqual(logout.tokens, liveRoots, `${where}: close logout tokens mismatch`);
          }
        }
      }

      assert.ok(state.nonces.seq >= maxNonceSeq, `${where}: nonce seq regressed`);
      maxNonceSeq = state.nonces.seq;
      if (wasClosed) {
        assert.equal(state.phase.kind, 'closed', `${where}: escaped closed state`);
        assert.equal(state.session, null, `${where}: session set while closed`);
      }
    }
  }
  assert.equal(totalSteps, seeds.length * stepsPerSeed);
});
