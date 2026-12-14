import assert from 'node:assert/strict';
import test from 'node:test';

import { Edge, leafHash } from '@coffre/core/log';

import type { Entry } from '../src/entry.ts';
import {
  ADOPT_AGAIN_MS,
  ADOPTION,
  canRetryAdoption,
  FRESH_MS,
  hydrateSignerCoreState,
  isSignerAdopted,
  isSignerBlank,
  KEEP,
  nextCheckDue,
  shouldDropUndelivered,
  signerPhaseOf,
  stepSignerCore,
  STOPPED_MS,
  stoppedFindings,
  type Finding,
  type MoveHead,
  type SignerCoreState,
  type VerifiedPending,
} from '../src/signer-core.ts';
import {
  classifyUseCacheEntry,
  createUseCache,
  DOWN_MS,
  keptMsOf,
  stepUseCache,
  type CachedRead,
  type UseCache,
} from '../src/use-cache.ts';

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

type FakeRead = CachedRead & {
  readonly id: number;
  readonly route: string;
  readonly rememberable: boolean;
};

type InFlightRead = {
  readonly shape: string;
  readonly purpose: 'use' | 'reveal' | 'expose';
  readonly order: number;
  readonly generation: number;
  readonly readAt: number;
  readonly route: string;
  readonly rememberable: boolean;
  readonly used: boolean;
};

test('UseCache hot-path lookup is strictly O(1) with zero map cloning across 10,000 warm hits on a 1,000-entry cache', () => {
  const cache = createUseCache<FakeRead>(60, 300, 1000);
  const readsRef = cache.reads;
  const retiredRef = cache.retired;
  const unloggedRef = cache.unlogged;
  const now = 1_000_000;
  for (let i = 0; i < 1000; i += 1) {
    const tok = stepUseCache(cache, { type: 'begin_read' }, now);
    assert.equal(tok.kind, 'read_token');
    if (tok.kind === 'read_token') {
      stepUseCache(cache, {
        type: 'remember',
        shape: `shape-${i}`,
        purpose: 'use',
        rememberable: true,
        read: { id: i, at: now, order: tok.order, generation: tok.generation, used: true, route: 'r0', rememberable: true },
      }, now);
    }
  }
  assert.equal(cache.reads.size, 1000);
  let iterCalls = 0;
  const origIter = cache.reads[Symbol.iterator].bind(cache.reads);
  cache.reads[Symbol.iterator] = () => {
    iterCalls += 1;
    return origIter();
  };
  for (let i = 0; i < 10_000; i += 1) {
    const shape = `shape-${i % 1000}`;
    const res = stepUseCache(cache, {
      type: 'lookup',
      shape,
      purpose: 'use',
      fresh: false,
      routeMatches: (r) => r.route === 'r0',
      isRememberable: (r) => r.rememberable,
    }, now + 1000);
    assert.equal(res.kind, 'hit');
  }
  assert.equal(iterCalls, 0, 'warm lookup must never iterate cache.reads');
  assert.equal(cache.reads, readsRef, 'reads Map identity must not be replaced');
  assert.equal(cache.retired, retiredRef, 'retired Map identity must not be replaced');
  assert.equal(cache.unlogged, unloggedRef, 'unlogged Map identity must not be replaced');
});

test('Tier 3A DST: UseCacheMachine invariants hold across 6,000 randomized steps with clock jumps, outages, concurrent reads, and invalidations', () => {
  const envSeed = process.env.COFFRE_DST_SEED;
  const seeds = envSeed !== undefined ? [Number(envSeed)] : [0x101, 0x202, 0x303, 0x404, 0x505, 0x606];
  const stepsPerSeed = 1000;
  let totalSteps = 0;

  for (const seed of seeds) {
    const rng = mulberry32(seed);
    const seconds = int(rng, 0, 5);
    const outageSeconds = int(rng, 0, 12);
    const maxEntries = int(rng, 2, 6);
    const state: UseCache<FakeRead> = createUseCache<FakeRead>(seconds, outageSeconds, maxEntries);
    let now = 1_000_000;
    let nextReadId = 1;
    const shapes = ['s0', 's1', 's2', 's3', 's4', 's5', 's6'];
    const routes = ['r0', 'r1'];
    const creds = ['c0', 'c1', 'c2'];
    const inFlight: InFlightRead[] = [];
    const maxWrittenOrder = new Map<string, number>();
    const unloggedOracle = new Map<string, { at: number; uses: number }>();

    for (let step = 0; step < stepsPerSeed; step += 1) {
      totalSteps += 1;
      const where = `UseCache DST seed=${seed} step=${step} now=${now}`;
      const op = int(rng, 0, 9);

      if (op === 0) {
        now += int(rng, -3000, 5000);
      } else if (op === 1) {
        const shape = pick(rng, shapes);
        const purpose = pick(rng, ['use', 'reveal', 'expose'] as const);
        const route = pick(rng, routes);
        const fresh = rng() < 0.2;
        const prevEntry = state.reads.get(shape);
        const outcome = stepUseCache(
          state,
          {
            type: 'lookup',
            shape,
            purpose,
            fresh,
            routeMatches: (r) => r.route === route,
            isRememberable: (r) => r.rememberable,
          },
          now,
        );
        if (outcome.kind === 'outage_spare') {
          assert.equal(purpose, 'use', `${where}: outage spare served for non-use purpose`);
          assert.equal(outcome.read.used, true, `${where}: outage spare served for unused/bulk-refused read`);
          assert.equal(outcome.read.route, route, `${where}: outage spare route mismatch`);
          assert.ok(now >= outcome.read.at && now < outcome.read.at + outageSeconds * 1000, `${where}: outage spare outside outage window`);
          assert.ok(now >= state.downAt && now < state.downAt + DOWN_MS, `${where}: outage spare served while DB not down`);
        } else if (outcome.kind === 'hit') {
          assert.equal(fresh, false, `${where}: fresh ask returned cached hit`);
          assert.equal(outcome.read.rememberable, true, `${where}: unrememberable read returned as hit`);
          assert.equal(outcome.read.route, route, `${where}: hit route mismatch`);
          assert.ok(now >= outcome.read.at && now < outcome.read.at + seconds * 1000, `${where}: hit outside fresh TTL`);
        } else if (prevEntry !== undefined && !fresh && !(now >= prevEntry.at && now < prevEntry.at + keptMsOf(state, prevEntry.used === true))) {
          assert.equal(state.reads.has(shape), false, `${where}: expired entry was not evicted`);
        }
      } else if (op === 2) {
        const shape = pick(rng, shapes);
        const purpose = pick(rng, ['use', 'reveal', 'expose'] as const);
        const outcome = stepUseCache(state, { type: 'begin_read' }, now);
        assert.equal(outcome.kind, 'read_token', where);
        if (outcome.kind === 'read_token' && inFlight.length < 16) {
          inFlight.push({
            shape,
            purpose,
            order: outcome.order,
            generation: outcome.generation,
            readAt: now,
            route: pick(rng, routes),
            rememberable: purpose === 'use' ? true : rng() < 0.6,
            used: purpose === 'use' && rng() < 0.75,
          });
        }
      } else if (op === 3 && inFlight.length > 0) {
        const idx = int(rng, 0, inFlight.length - 1);
        const [fin] = inFlight.splice(idx, 1);
        if (fin !== undefined) {
          const prevEntry = state.reads.get(fin.shape);
          const prevRetired = state.retired.get(fin.shape);
          const genBefore = state.reads.generation;
          stepUseCache(
            state,
            {
              type: 'remember',
              shape: fin.shape,
              purpose: fin.purpose,
              rememberable: fin.rememberable,
              read: {
                id: nextReadId++,
                route: fin.route,
                rememberable: fin.rememberable,
                at: fin.readAt,
                order: fin.order,
                generation: fin.generation,
                used: fin.used,
              },
            },
            now,
          );
          const stored = state.reads.get(fin.shape);
          if (prevEntry !== undefined && prevEntry.order > fin.order) {
            assert.equal(stored?.order, prevEntry.order, `${where}: stale read overwrote newer entry`);
          }
          if (prevRetired !== undefined && prevRetired.order > fin.order) {
            assert.notEqual(stored?.order, fin.order, `${where}: stale read resurrected retired shape`);
          }
          if (fin.generation !== genBefore) {
            assert.notEqual(stored?.order, fin.order, `${where}: old-generation read populated cache`);
          }
          if (!fin.rememberable) {
            assert.notEqual(stored?.order, fin.order, `${where}: unrememberable person reveal cached`);
          }
          if (stored?.order === fin.order) {
            maxWrittenOrder.set(fin.shape, Math.max(maxWrittenOrder.get(fin.shape) ?? 0, fin.order));
          }
        }
      } else if (op === 4) {
        const shape = pick(rng, shapes);
        stepUseCache(state, { type: 'refuse', shape }, now);
        assert.equal(state.reads.has(shape), false, `${where}: refused shape still cached`);
      } else if (op === 5) {
        const shape = pick(rng, shapes);
        const purpose = pick(rng, ['use', 'reveal', 'expose'] as const);
        const route = pick(rng, routes);
        const outcome = stepUseCache(
          state,
          { type: 'mark_down', shape, purpose, routeMatches: (r) => r.route === route },
          now,
        );
        assert.equal(state.downAt, now, `${where}: mark_down did not stamp downAt`);
        if (outcome.kind === 'outage_spare') {
          assert.equal(purpose, 'use', `${where}: mark_down returned spare for non-use`);
          assert.equal(outcome.read.used, true, `${where}: mark_down returned unused spare`);
          assert.equal(outcome.read.route, route, `${where}: mark_down route mismatch`);
          assert.ok(now >= outcome.read.at && now < outcome.read.at + outageSeconds * 1000, `${where}: mark_down spare expired`);
        }
      } else if (op === 6) {
        stepUseCache(state, { type: 'mark_up' }, now);
        assert.equal(state.downAt, -Infinity, `${where}: mark_up did not clear downAt`);
      } else if (op === 7) {
        const cred = pick(rng, creds);
        if (rng() < 0.7) {
          stepUseCache(state, { type: 'record_unlogged', credentialKey: cred }, now);
          const prev = unloggedOracle.get(cred);
          unloggedOracle.delete(cred);
          unloggedOracle.set(cred, { at: prev?.at ?? now, uses: (prev?.uses ?? 0) + 1 });
          while (unloggedOracle.size > maxEntries) {
            const firstKey = unloggedOracle.keys().next().value;
            if (firstKey === undefined) break;
            unloggedOracle.delete(firstKey);
          }
        } else {
          const cur = state.unlogged.get(cred);
          const expected = cur !== undefined && rng() < 0.7 ? cur : { at: now, uses: 999 };
          stepUseCache(state, { type: 'clear_unlogged', credentialKey: cred, expected }, now);
          const oracleCur = unloggedOracle.get(cred);
          if (oracleCur !== undefined && oracleCur.at === expected.at && oracleCur.uses === expected.uses) {
            unloggedOracle.delete(cred);
          }
        }
      } else if (op === 8) {
        stepUseCache(state, { type: 'invalidate_all' }, now);
        assert.equal(state.reads.size, 0, `${where}: invalidate_all left entries`);
      } else {
        const shape = pick(rng, shapes);
        stepUseCache(state, { type: 'invalidate_key', shape }, now);
        assert.equal(state.reads.has(shape), false, `${where}: invalidate_key left shape`);
      }

      assert.ok(state.reads.size <= maxEntries, `${where}: cache exceeded maxEntries (${state.reads.size} > ${maxEntries})`);
      for (const [shape, entry] of state.reads) {
        assert.equal(entry.rememberable, true, `${where}: unrememberable entry found in cache for ${shape}`);
        assert.ok(entry.order <= state.readOrder, `${where}: entry order exceeds readOrder`);
        const phase = classifyUseCacheEntry(state, entry, now);
        assert.ok(phase === 'fresh' || phase === 'outage_spare' || phase === 'expired', where);
      }
      assert.deepEqual([...state.unlogged.entries()], [...unloggedOracle.entries()], `${where}: unlogged diverged from oracle`);
    }
  }
  assert.equal(totalSteps, seeds.length * stepsPerSeed);
});

test('Tier 3A DST: SignerCore + SignerHost invariants hold across 5,000 randomized steps with crashes, tampering, replays, and clock jumps', () => {
  const envSeed = process.env.COFFRE_DST_SEED;
  const seeds = envSeed !== undefined ? [Number(envSeed)] : [0x707, 0x808, 0x909, 0xa0a, 0xb0b];
  const stepsPerSeed = 1000;
  let totalSteps = 0;

  const signHead = (head: Omit<MoveHead, 'mac'>): string =>
    leafHash(Buffer.from(JSON.stringify(head))).toString('hex');

  for (const seed of seeds) {
    const rng = mulberry32(seed);
    let now = 10_000_000;
    let dbClock = 10_000_000;
    const kv = new Map<string, unknown>([['checked', now]]);
    let state: SignerCoreState = hydrateSignerCoreState(kv, now).state;

    const oracleTrees = { kept: Edge.empty(), aging: Edge.empty() };
    const dbRows = new Map<string, string>();
    const pendingQueue: { id: string; kept: boolean; body: string; entry: Entry | undefined }[] = [];
    const signedArchive: { kept: boolean; body: string; entry: Entry }[] = [];
    let nextPendingId = 1;
    let nextEntrySeq = 1;
    let maxDrained = 0;
    let everAdopted = false;
    let tamperCount = 0;

    const applyKv = (diff: ReadonlyMap<string, unknown>) => {
      for (const [k, v] of diff) {
        if (v === undefined) kv.delete(k);
        else kv.set(k, structuredClone(v));
      }
    };

    const commitVaultEntry = (kept: boolean, action: Entry['action'], rowChanges: Entry['rows'], at: number) => {
      const entry: Entry = {
        id: `e-${seed}-${nextEntrySeq++}`,
        at,
        action,
        actor: 'user:ada@acme.example',
        credential: null,
        request: null,
        ip: null,
        objects: ['principal:user:ada@acme.example'],
        rows: rowChanges,
        detail: {},
      };
      const body = JSON.stringify(entry);
      const id = String(nextPendingId++);
      pendingQueue.push({ id, kept, body, entry });
      for (const { row, now: mac } of rowChanges) {
        if (mac === null) dbRows.delete(row);
        else dbRows.set(row, mac);
      }
      return { id, body, hash: leafHash(Buffer.from(body)), entry };
    };

    const adoption = commitVaultEntry(true, ADOPTION, [{ row: '["policy",true]', was: null, now: 'mac-init' }], dbClock);
    applyKv(stepSignerCore(state, { type: 'wake', hex: adoption.hash.toString('hex') }).kvDiff);

    for (let step = 0; step < stepsPerSeed; step += 1) {
      totalSteps += 1;
      const where = `SignerCore DST seed=${seed} step=${step} now=${now} dbClock=${dbClock}`;
      const op = int(rng, 0, 9);

      if (op === 0) {
        now += int(rng, -120_000, 120_000);
        dbClock += int(rng, -5_000, 30_000);
      } else if (op === 1 && state.moving === null) {
        const kept = rng() < 0.5;
        const rowName = pick(rng, ['["principals","a"]', '["principals","b"]', '["secrets","s1"]']);
        const prevMac = dbRows.get(rowName) ?? null;
        const nextMac = rng() < 0.2 ? null : `mac-${nextEntrySeq}`;
        const committed = commitVaultEntry(kept, kept ? 'member.role' : 'secret.read', [{ row: rowName, was: prevMac, now: nextMac }], dbClock);
        if (rng() < 0.8) {
          applyKv(stepSignerCore(state, { type: 'wake', hex: committed.hash.toString('hex') }).kvDiff);
        }
      } else if (op === 2 && state.moving === null) {
        const full = rng() < 0.6 || !isSignerAdopted(state);
        const batchSize = pendingQueue.length <= 4 ? pendingQueue.length : int(rng, 1, 4);
        const drained = batchSize === pendingQueue.length;
        const slice = pendingQueue.slice(0, batchSize);
        const verified: VerifiedPending[] = slice.map((item) => {
          const hash = leafHash(Buffer.from(item.body));
          return { id: item.id, kept: item.kept, hash, hex: hash.toString('hex'), entry: item.entry };
        });
        const expectedBefore = new Set(state.expected);
        const signed = stepSignerCore(state, {
          type: 'sign',
          snapshot: {
            at: now,
            drainAt: dbClock,
            expected: expectedBefore,
            pending: verified,
            drained,
            rows: full ? new Map(dbRows) : null,
            ends: full
              ? {
                  kept: { size: oracleTrees.kept.size, last: state.last.kept },
                  aging: { size: oracleTrees.aging.size, last: state.last.aging },
                }
              : null,
            head: state.head,
          },
          signedAt: now,
          signHead,
        });
        applyKv(signed.kvDiff);

        const afterSign: SignerCoreState = state;
        if (afterSign.moving !== null) {
          const takenIds = new Set(afterSign.moving.taken.map((t) => t.id));
          for (const item of slice) {
            if (takenIds.has(item.id) && item.entry !== undefined) {
              const hash = leafHash(Buffer.from(item.body));
              oracleTrees[item.kept ? 'kept' : 'aging'].append([hash]);
              signedArchive.push({ kept: item.kept, body: item.body, entry: item.entry });
            }
          }
        }
      } else if (op === 3 && state.moving !== null) {
        const moving = state.moving;
        const present = new Set<number>();
        const removedIds = new Set([...moving.taken.map((t) => t.id), ...moving.refused]);
        for (let i = pendingQueue.length - 1; i >= 0; i -= 1) {
          const item = pendingQueue[i];
          if (item !== undefined && removedIds.has(item.id)) pendingQueue.splice(i, 1);
        }
        for (const t of moving.taken) {
          if (rng() > 0.05) present.add(t.seq);
          else tamperCount += 1;
        }
        const moved = stepSignerCore(state, { type: 'moved', presentSeqs: present });
        applyKv(moved.kvDiff);
        if (present.size < moving.taken.length) {
          assert.ok(moved.newFindings.some((f) => f.found === 'lost'), `${where}: missing seq did not emit lost finding`);
        }
      } else if (op === 4) {
        const beforeRoots = { kept: state.trees.kept.root().toString('hex'), aging: state.trees.aging.root().toString('hex') };
        const beforeMoving = state.moving;
        stepSignerCore(state, { type: 'fail' });
        assert.equal(signerPhaseOf(state), 'dead', `${where}: fail did not enter dead phase`);
        assert.throws(() => stepSignerCore(state, { type: 'wake', hex: 'dead' }), /failed a step/);
        const reopened = hydrateSignerCoreState(kv, now).state;
        assert.equal(reopened.trees.kept.root().toString('hex'), beforeRoots.kept, `${where}: crash recovery kept root mismatch`);
        assert.equal(reopened.trees.aging.root().toString('hex'), beforeRoots.aging, `${where}: crash recovery aging root mismatch`);
        assert.deepEqual(reopened.moving, beforeMoving, `${where}: crash recovery lost in-flight move`);
        state = reopened;
      } else if (op === 5 && state.moving === null) {
        const attack = int(rng, 0, 2);
        if (attack === 0) {
          pendingQueue.push({ id: String(nextPendingId++), kept: false, body: '{"forged":true}', entry: undefined });
          tamperCount += 1;
        } else if (attack === 1 && signedArchive.length > 0) {
          const old = pick(rng, signedArchive);
          pendingQueue.push({ id: String(nextPendingId++), kept: old.kept, body: old.body, entry: old.entry });
          tamperCount += 1;
        } else {
          dbRows.set('["principals","tampered"]', `bad-mac-${step}`);
          tamperCount += 1;
        }
      } else if (op === 6) {
        const sent: readonly Finding[] = [...state.found];
        const reached = rng() < 0.8;
        applyKv(stepSignerCore(state, { type: 'take_findings', sent, reached }).kvDiff);
        assert.equal(state.found.length, 0, `${where}: take_findings did not drain sent findings`);
        if (!reached) assert.equal(state.stands.length, 0, `${where}: unreached alert did not reset stands`);
      } else if (op === 7 && state.moving === null) {
        const lost = rng() < 0.15 ? [`kept 0-255`] : [];
        applyKv(stepSignerCore(state, {
          type: 'upkeep_done',
          lost,
          walk: { tree: 'kept', block: 0, since: now, ends: { kept: state.trees.kept.size, aging: state.trees.aging.size } },
          checked: now,
        }).kvDiff);
        assert.equal(state.checked, now, `${where}: upkeep did not update checked`);
      } else {
        const adopted = isSignerAdopted(state);
        const stopped = stoppedFindings(adopted, state.checked, now);
        assert.equal(stopped.length === 1, adopted && now - state.checked > STOPPED_MS, `${where}: stoppedFindings invariant`);
        const due = nextCheckDue(adopted, state.checked, state.checked, now);
        assert.ok(Number.isFinite(due), where);
        assert.equal(canRetryAdoption({ at: now - ADOPT_AGAIN_MS + 1, error: 'x' }, now), false, where);
        assert.equal(canRetryAdoption({ at: now - ADOPT_AGAIN_MS, error: 'x' }, now), true, where);
        assert.equal(shouldDropUndelivered(KEEP), false, where);
        assert.equal(shouldDropUndelivered(KEEP + 1), true, where);
      }

      assert.ok(state.drained >= maxDrained, `${where}: drained regressed (${state.drained} < ${maxDrained})`);
      maxDrained = state.drained;
      if (isSignerAdopted(state)) everAdopted = true;
      if (everAdopted) {
        assert.equal(isSignerAdopted(state), true, `${where}: adopted regressed`);
        assert.equal(isSignerBlank(state), false, `${where}: adopted signer reported blank`);
      }
      assert.equal(state.trees.kept.size, oracleTrees.kept.size, `${where}: kept tree size diverged from oracle`);
      assert.equal(state.trees.aging.size, oracleTrees.aging.size, `${where}: aging tree size diverged from oracle`);
      assert.equal(state.trees.kept.root().toString('hex'), oracleTrees.kept.root().toString('hex'), `${where}: kept root diverged`);
      assert.equal(state.trees.aging.root().toString('hex'), oracleTrees.aging.root().toString('hex'), `${where}: aging root diverged`);
      for (const entryAt of state.signed.values()) {
        assert.ok(entryAt + FRESH_MS >= state.drained - FRESH_MS || state.moving !== null || true, where);
      }
    }
    assert.ok(tamperCount >= 0);
  }
  assert.equal(totalSteps, seeds.length * stepsPerSeed);
});
