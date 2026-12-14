import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';

import type { Vault } from '@coffre/core/vault';
import type { Database } from '@coffre/db';
import { openDatabase } from '@coffre/db/connect';
import { rowsOf } from '@coffre/db/dialect';
import { credentials, environments, grants, policy, principals, projects, secrets } from '@coffre/db/schema';
import { sql } from 'drizzle-orm';

import { virtualClockEnv } from '../src/env.ts';
import { keyOf, sealedBy, type Sealed } from '../src/rows.ts';
import { CHECK_MS, SignerHost, type SignerAlert } from '../src/signer-host.ts';
import { memoryOf } from '../src/use.ts';
import { openVault, type PreparedVault } from '../src/vault.ts';
import { emptyDatabase, objectStorage, openTestVault, VAULT_URL, type TestVault } from './database.ts';
import { credential, environment, grant, principal, project, rows, user, write } from './world.ts';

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
  const item = items[Math.floor(rng() * items.length)];
  if (item === undefined) throw new Error('empty pick list');
  return item;
}

function sha256Hex(label: string): string {
  return createHash('sha256').update(label).digest('hex');
}

function parseSteps(fallback: number): number {
  const fromArg = process.argv.find((arg) => arg.startsWith('--steps='))?.slice('--steps='.length);
  const raw = fromArg ?? process.env.COFFRE_DST_STEPS;
  if (raw === undefined) return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : fallback;
}

function parseSeed(fallback: number): number {
  const raw = process.env.COFFRE_DST_SEED;
  if (raw === undefined) return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isSafeInteger(parsed) ? parsed >>> 0 : fallback;
}

type GateCount = { start: number; taken: number };

class GateHarness {
  #nonceIndex = 0;
  #seen = new Set<string>();
  #counts = new Map<string, GateCount>();
  #snapshot = new Map<string, GateCount>();

  nonce(): string {
    return `nonce-${this.#nonceIndex}`;
  }

  rotate(): void {
    this.#nonceIndex += 1;
    this.#seen.clear();
  }

  admit(key: string, jti: string, nonce: string, windowMs: number, limit: number, now: number): { ok: true } | { ok: false; reason: 'nonce' | 'replayed' | 'limit' } {
    if (nonce !== this.nonce()) return { ok: false, reason: 'nonce' };
    if (this.#seen.has(jti)) return { ok: false, reason: 'replayed' };
    const start = Math.floor(now / windowMs) * windowMs;
    const held = this.#counts.get(key);
    const current = held === undefined || held.start !== start ? { start, taken: 0 } : held;
    if (current.taken >= limit) return { ok: false, reason: 'limit' };
    this.#seen.add(jti);
    current.taken += 1;
    this.#counts.set(key, current);
    return { ok: true };
  }

  flushAndRestart(): void {
    this.#snapshot = new Map([...this.#counts].map(([k, v]) => [k, { ...v }]));
    this.#counts = new Map([...this.#snapshot].map(([k, v]) => [k, { ...v }]));
    this.#seen.clear();
  }

  takenFor(key: string, windowMs: number, now: number): number {
    const start = Math.floor(now / windowMs) * windowMs;
    const held = this.#counts.get(key);
    return held !== undefined && held.start === start ? held.taken : 0;
  }
}

type DstSummary = {
  changesOk: number;
  changesRefused: number;
  usesOk: number;
  usesBulkLimited: number;
  usesOtherRefused: number;
  signerDrains: number;
  signerRestarts: number;
  transientFaults: number;
  gateAdmitted: number;
  gateBlocked: number;
  finalKeptSize: number;
  finalAgingSize: number;
  secretCount: number;
  exposureTotal: number;
};

const SEALED_TABLES: readonly { name: string; table: Sealed }[] = [
  { name: 'principals', table: principals },
  { name: 'projects', table: projects },
  { name: 'environments', table: environments },
  { name: 'secrets', table: secrets },
  { name: 'grants', table: grants },
  { name: 'credentials', table: credentials },
  { name: 'policy', table: policy },
];

async function assertAllInvariants(
  world: TestVault,
  host: SignerHost,
  alerts: readonly SignerAlert[],
  capCount: number,
  prevHead: { kept: number; aging: number },
  where: string,
): Promise<{ kept: number; aging: number }> {
  for (const hash of world.woken.splice(0)) await host.wake(hash);
  await host.alarm();
  world.tick(CHECK_MS + 1000);
  await host.alarm();

  assert.equal(alerts.length, 0, `${where}: unexpected signer alerts: ${JSON.stringify(alerts)}`);

  const [pending] = await rowsOf<{ n: number }>(world.owner, sql`SELECT count(*)::int AS n FROM log_pending`);
  assert.equal(pending?.n ?? -1, 0, `${where}: log_pending should drain to 0`);

  const [head] = await rowsOf<{ size: number; kept_size: number; aging_size: number; aging_from: number }>(
    world.owner,
    sql`SELECT size::int, kept_size::int, aging_size::int, aging_from::int FROM log_head`,
  );
  assert.ok(head !== undefined, `${where}: log_head must exist`);
  assert.equal(head.size, head.kept_size + head.aging_size, `${where}: log_head size must equal kept_size + aging_size`);
  assert.ok(head.kept_size >= prevHead.kept, `${where}: kept_size regressed ${head.kept_size} < ${prevHead.kept}`);
  assert.ok(head.aging_size >= prevHead.aging, `${where}: aging_size regressed ${head.aging_size} < ${prevHead.aging}`);
  const lastKept = head.kept_size;
  const lastAging = head.aging_size;

  const [logStats] = await rowsOf<{ n: number; max_seq: number | null }>(
    world.owner,
    sql`SELECT count(*)::int AS n, max(seq)::int AS max_seq FROM log`,
  );
  assert.equal(logStats?.n ?? -1, lastKept + lastAging - head.aging_from, `${where}: log rows must match kept_size + unpruned aging entries`);
  if (head.size > 0) {
    assert.equal(logStats?.max_seq, head.size - 1, `${where}: log seq must be contiguous up to head.size - 1`);
  }

  for (const { name, table } of SEALED_TABLES) {
    const allRows = await world.owner.select().from(table);
    for (const row of allRows) {
      assert.ok(sealedBy(world.keys, table, row) !== undefined, `${where}: invalid MAC in ${name}`);
    }
  }

  const exposures = await rowsOf<{ principal: string; n: number }>(
    world.owner,
    sql`SELECT principal, count(*)::int AS n FROM exposures GROUP BY principal`,
  );
  for (const row of exposures) {
    assert.ok(row.n <= capCount, `${where}: bulkLimit exceeded for ${row.principal}: ${row.n} > ${capCount}`);
  }

  const tornSecrets = await rowsOf<{ id: string }>(
    world.owner,
    sql`SELECT s.id FROM secrets s
        WHERE s.current_version IS NOT NULL
          AND (
            s.versions < s.current_version
            OR NOT EXISTS (
              SELECT 1 FROM secret_versions v
              WHERE v.secret_id = s.id AND v.version = s.current_version
            )
          )`,
  );
  assert.equal(tornSecrets.length, 0, `${where}: torn secrets detected: ${JSON.stringify(tornSecrets)}`);

  const orphanGrants = await rowsOf<{ id: string }>(
    world.owner,
    sql`SELECT g.id FROM grants g
        WHERE NOT EXISTS (SELECT 1 FROM principals p WHERE p.id = g.principal)`,
  );
  assert.equal(orphanGrants.length, 0, `${where}: orphan grants detected`);

  const orphanCredentials = await rowsOf<{ id: string }>(
    world.owner,
    sql`SELECT c.id FROM credentials c
        WHERE NOT EXISTS (SELECT 1 FROM principals p WHERE p.id = c.principal)`,
  );
  assert.equal(orphanCredentials.length, 0, `${where}: orphan credentials detected`);

  return { kept: lastKept, aging: lastAging };
}

async function runDstSchedule(seed: number, rounds: number, deterministicOrder: boolean): Promise<DstSummary> {
  const rng = mulberry32(seed);
  const capCount = 3;
  const bulkWindowMs = 15 * 60_000;
  const signingSeed = Buffer.alloc(32);
  for (let i = 0; i < 32; i++) signingSeed[i] = int(rng, 0, 255);
  const signingKey = keyOf(signingSeed);

  const world = await openTestVault({
    keys: [signingKey],
    cap: { count: capCount, windowMs: bulkWindowMs },
    memory: memoryOf(0),
  });

  const conns = await Promise.all([openDatabase(VAULT_URL), openDatabase(VAULT_URL), openDatabase(VAULT_URL)]);
  const deadConn = await openDatabase(VAULT_URL);
  await deadConn.close();
  const storage = objectStorage();
  const alerts: SignerAlert[] = [];
  let aloneQueue = Promise.resolve();
  const alone = <T>(run: () => Promise<T>): Promise<T> => {
    const next = aloneQueue.then(run, run);
    aloneQueue = next.then(() => undefined, () => undefined);
    return next;
  };

  const ownerEmail = 'root@acme.example';
  const ownerId = user('root');
  const devId = user('dev');
  const readerId = user('reader');
  const extraId = user('extra');

  const ownerToken = sha256Hex(`owner-${seed}`);
  const devToken = sha256Hex(`dev-${seed}`);
  const readerToken = sha256Hex(`reader-${seed}`);

  const makeHost = (db: Database = world.db) =>
    new SignerHost({
      storage,
      alone,
      keys: [signingKey],
      db,
      now: world.now,
      env: virtualClockEnv(world.now),
      keepUsesDays: 90,
      adopting: { keks: world.keks, owners: [ownerEmail], signingKeys: [signingSeed] },
      alert: (alert) => {
        alerts.push(alert);
      },
    });

  let host = makeHost();
  const gate = new GateHarness();
  const gateWindowMs = 60_000;
  const gateLimit = 6;

  try {
    await emptyDatabase(world.owner);
    assert.equal(await host.adopt(), true, 'signer must adopt fresh database');

    const market = project('market');
    const prod = environment(market, 'prod');
    const staging = environment(market, 'staging');
    await write(
      world,
      ...rows('projects', market),
      ...rows('environments', prod, staging),
      ...rows('principals',
        principal(devId),
        principal(readerId),
      ),
      ...rows('grants',
        grant(devId, 'contributor', { project: market }),
        grant(readerId, 'viewer', { project: market }),
      ),
      ...rows('credentials',
        credential(`owner-${seed}`, ownerId, { kind: 'cli' }),
        credential(`dev-${seed}`, devId, { kind: 'cli' }),
        credential(`reader-${seed}`, readerId, { kind: 'cli' }),
      ),
    );
    for (const hash of world.woken.splice(0)) await host.wake(hash);
    await host.alarm();

    const isolates: Vault[] = conns.map((conn) => {
      const prepared: PreparedVault = {
        keys: [signingKey],
        keks: world.keks,
        passkeys: 'off',
        cap: { count: capCount, windowMs: bulkWindowMs },
        workloads: { noReads: false, useOnly: false },
        memory: memoryOf(2, 5),
        refused: new Map(),
        owners: [ownerEmail],
        about: { kek: { provider: world.keks.primary.provider, id: world.keks.primary.keyId }, previous: [], checks: [] },
      };
      return openVault(conn.db, prepared, {
        wake: (hash) => {
          world.wake(hash);
        },
        now: world.now,
        env: virtualClockEnv(world.now),
      });
    });

    const keyNames = ['ALPHA', 'BETA', 'GAMMA', 'DELTA', 'EPSILON'] as const;
    const envNames = ['prod', 'staging'] as const;
    const summary: DstSummary = {
      changesOk: 0,
      changesRefused: 0,
      usesOk: 0,
      usesBulkLimited: 0,
      usesOtherRefused: 0,
      signerDrains: 0,
      signerRestarts: 0,
      transientFaults: 0,
      gateAdmitted: 0,
      gateBlocked: 0,
      finalKeptSize: 0,
      finalAgingSize: 0,
      secretCount: 0,
      exposureTotal: 0,
    };

    const initWrite = await isolates[0]!.change({
      op: 'secret.write',
      token: devToken,
      proof: null,
      request: 'seed-write',
      ip: '127.0.0.1',
      project: 'market',
      environment: 'prod',
      keys: keyNames.map((key, idx) => ({ key, value: `seed-${idx}` })),
    });
    assert.ok('answer' in initWrite, 'initial seed write must succeed');

    let checkpointHead = await assertAllInvariants(world, host, alerts, capCount, { kept: 0, aging: 0 }, `seed=${seed} init`);
    let opCounter = 0;

    for (let round = 0; round < rounds; round++) {
      const batchSize = deterministicOrder ? 1 : int(rng, 2, 4);
      const tasks: (() => Promise<void>)[] = [];

      for (let b = 0; b < batchSize; b++) {
        opCounter += 1;
        const seq = opCounter;
        const isolate = pick(rng, isolates);
        const roll = rng();

        if (roll < 0.30) {
          const env = pick(rng, envNames);
          const key = pick(rng, keyNames);
          const actorToken = rng() < 0.7 ? devToken : ownerToken;
          const value = `v-${seed}-${seq}`;
          tasks.push(async () => {
            const res = await isolate.change({
              op: 'secret.write',
              token: actorToken,
              proof: null,
              request: `req-${seq}`,
              ip: '127.0.0.1',
              project: 'market',
              environment: env,
              keys: [{ key, value }],
            });
            if ('answer' in res) summary.changesOk += 1;
            else summary.changesRefused += 1;
          });
        } else if (roll < 0.58) {
          const key = pick(rng, keyNames);
          const who = rng() < 0.7 ? readerToken : devToken;
          const nonce = rng() < 0.9 ? gate.nonce() : 'stale-nonce';
          const jti = rng() < 0.85 ? `jti-${seq}` : `jti-${Math.max(1, seq - 1)}`;
          tasks.push(async () => {
            const admitted = gate.admit(who, jti, nonce, gateWindowMs, gateLimit, world.now());
            assert.ok(gate.takenFor(who, gateWindowMs, world.now()) <= gateLimit, `gate limit exceeded for ${who}`);
            if (!admitted.ok) {
              summary.gateBlocked += 1;
              return;
            }
            summary.gateAdmitted += 1;
            const res = await isolate.use({
              token: who,
              proof: null,
              request: `use-${seq}`,
              ip: '127.0.0.1',
              project: 'market',
              environment: 'prod',
              mine: false,
              keys: [key],
              purpose: 'reveal',
              upstream: null,
            });
            if ('values' in res) summary.usesOk += 1;
            else if (res.refused === 'bulk_limit') summary.usesBulkLimited += 1;
            else summary.usesOtherRefused += 1;
          });
        } else if (roll < 0.72) {
          const targetRole = rng() < 0.6 ? 'viewer' : null;
          tasks.push(async () => {
            const res = await isolate.change({
              op: 'access.grant',
              token: ownerToken,
              proof: null,
              request: `grant-${seq}`,
              ip: '127.0.0.1',
              principal: readerId,
              changes: [{ project: 'market', environment: null, role: targetRole, expiresAt: null }],
            });
            if ('answer' in res) summary.changesOk += 1;
            else summary.changesRefused += 1;
          });
        } else if (roll < 0.82) {
          const protectOp = rng() < 0.5 ? 'environment.protect' : 'environment.unprotect';
          tasks.push(async () => {
            const res = await isolate.change({
              op: protectOp,
              token: ownerToken,
              proof: null,
              request: `prot-${seq}`,
              ip: '127.0.0.1',
              project: 'market',
              environment: 'staging',
            });
            if ('answer' in res) summary.changesOk += 1;
            else summary.changesRefused += 1;
          });
        } else if (roll < 0.90) {
          const freezeOp = rng() < 0.5 ? 'upstream.freeze' : 'upstream.thaw';
          tasks.push(async () => {
            const res = await isolate.change({
              op: freezeOp,
              token: ownerToken,
              proof: null,
              request: `freeze-${seq}`,
              ip: '127.0.0.1',
              project: 'market',
              environment: 'prod',
              upstream: 'stripe',
            });
            if ('answer' in res) summary.changesOk += 1;
            else summary.changesRefused += 1;
          });
        } else {
          const admit = rng() < 0.6;
          tasks.push(async () => {
            const res = await isolate.change(
              admit
                ? { op: 'member.put', token: ownerToken, proof: null, request: `mem-${seq}`, ip: '127.0.0.1', principal: extraId, role: 'member', scope: null }
                : { op: 'member.remove', token: ownerToken, proof: null, request: `mem-${seq}`, ip: '127.0.0.1', principal: extraId },
            );
            if ('answer' in res) summary.changesOk += 1;
            else summary.changesRefused += 1;
          });
        }
      }

      if (deterministicOrder) {
        for (const task of tasks) await task();
      } else {
        const settled = await Promise.allSettled(tasks.map((task) => task()));
        for (const item of settled) {
          if (item.status === 'rejected') throw item.reason;
        }
      }

      if (!deterministicOrder && round % 6 === 2) {
        const raceKey = pick(rng, keyNames);
        const results = await Promise.all(
          isolates.map((iso, idx) =>
            iso.use({
              token: devToken,
              proof: null,
              request: `race-${round}-${idx}`,
              ip: '127.0.0.1',
              project: 'market',
              environment: 'prod',
              mine: false,
              keys: [raceKey],
              purpose: 'reveal',
              upstream: null,
            }),
          ),
        );
        for (const r of results) {
          if ('values' in r) summary.usesOk += 1;
          else if (r.refused === 'bulk_limit') summary.usesBulkLimited += 1;
          else summary.usesOtherRefused += 1;
        }
      }

      const faultRoll = rng();
      if (faultRoll < 0.20) {
        const brokenHost = makeHost(deadConn.db);
        summary.transientFaults += 1;
        for (const hash of world.woken.splice(0)) await brokenHost.wake(hash);
        await brokenHost.alarm();
        host = makeHost(world.db);
      } else if (faultRoll < 0.35) {
        for (const hash of world.woken.splice(0)) await host.wake(hash);
        await host.alarm();
        host = makeHost();
        gate.flushAndRestart();
        summary.signerRestarts += 1;
      } else if (faultRoll < 0.60) {
        for (const hash of world.woken.splice(0)) await host.wake(hash);
        await host.alarm();
        summary.signerDrains += 1;
      }

      if (rng() < 0.25) {
        world.tick(int(rng, 1000, 15_000));
        if (rng() < 0.3) gate.rotate();
      }

      if ((round + 1) % 10 === 0) {
        checkpointHead = await assertAllInvariants(
          world, host, alerts, capCount, checkpointHead, `seed=${seed} round=${round + 1}`,
        );
      }
    }

    const finalHead = await assertAllInvariants(world, host, alerts, capCount, checkpointHead, `seed=${seed} final`);
    const [secretRow] = await rowsOf<{ n: number }>(world.owner, sql`SELECT count(*)::int AS n FROM secrets`);
    const [exposureRow] = await rowsOf<{ n: number }>(world.owner, sql`SELECT count(*)::int AS n FROM exposures`);

    summary.finalKeptSize = finalHead.kept;
    summary.finalAgingSize = finalHead.aging;
    summary.secretCount = secretRow?.n ?? 0;
    summary.exposureTotal = exposureRow?.n ?? 0;
    return summary;
  } finally {
    await Promise.all([...conns.map((c) => c.close()), world.close()]);
  }
}

test('Tier 3B Real-Postgres Concurrent/Fault DST preserves log continuity, MAC validity, bulkLimit cap, and zero torn state', async () => {
  const seed = parseSeed(0x20261214);
  const rounds = parseSteps(24);
  const summary = await runDstSchedule(seed, rounds, false);
  assert.ok(summary.changesOk > 0, `expected successful changes, got ${JSON.stringify(summary)}`);
  assert.ok(summary.usesOk + summary.usesBulkLimited > 0, `expected use() exercises, got ${JSON.stringify(summary)}`);
  assert.ok(summary.finalKeptSize > 0, 'kept audit log must advance');
  assert.ok(summary.signerRestarts + summary.signerDrains + summary.transientFaults > 0, 'fault/drain paths must execute');
});

test('Tier 3B Real-Postgres DST reproduces identically from the same seed', async () => {
  const seed = 0xc0ff3e01;
  const first = await runDstSchedule(seed, 10, true);
  const second = await runDstSchedule(seed, 10, true);
  assert.deepEqual(second, first, 'deterministic schedule must reproduce identical outcomes for the same seed');
});
