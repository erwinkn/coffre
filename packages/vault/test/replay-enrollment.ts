import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';

import { PERMISSIONS } from '@coffre/core/access';
import { asServicePrincipalId } from '@coffre/core/brands';
import { bindings, credentials } from '@coffre/db/schema';
import { sql } from 'drizzle-orm';

import { prepare, written, type Prepared } from '../src/change.ts';
import { virtualClockEnv } from '../src/env.ts';
import { OPERATIONS } from '../src/ops/index.ts';
import { openLocalVault } from '../src/local.ts';
import type { Wire } from '../src/rows.ts';
import { emptyDatabase, openTestVault } from './database.ts';
import { statesOf } from './itf.ts';
import { amend, binding, credential, environment, grant, instance, principal, project, role, rows, tokenOf, user, write } from './world.ts';

type CodeState = { minted: boolean; scope: string[]; expiresAt: number; superseded: boolean };
type RootState = { admitted: boolean; code: string; createdAt: number; expiresAt: number; revoked: boolean };
type State = {
  actionTaken: string;
  nondetPicks: { c?: string; r?: string; s?: string };
  clock: number;
  frozen: boolean;
  codes: Record<string, CodeState>;
  roots: Record<string, RootState>;
  trip: { active: boolean; code: string; contended: boolean };
};

const sha256 = (value: string) => createHash('sha256').update(value).digest('hex');
const owner = user('owner');
const app = asServicePrincipalId('token:app');
const key = 'enrollment-replay-jkt-000000000000000000000';
const shown = (label: string, proof: string | null = null) => ({ token: tokenOf(label).toString('hex'), proof, request: null, ip: null });

async function main(): Promise<void> {
  let now = Date.now() + 60_000;
  const clock = () => now;
  const env = virtualClockEnv(clock);
  const world = await openTestVault({ now: clock, env });
  const vault = openLocalVault(world.db, world, { wake: world.wake, now: clock, env });
  let [steps, mints, promotes, signins, freezes, unfreezes, trips] = [0, 0, 0, 0, 0, 0, 0];

  try {
    for (const file of process.argv.slice(2)) {
      const states = statesOf<State>(file);
      now = Date.now() + 60_000;
      await emptyDatabase(world.owner);
      const market = project('market');
      const prod = environment(market, 'prod');
      const scope = JSON.stringify([{ projectId: market.id, environmentId: prod.id, role: 'viewer' }]);
      const bindingRow = binding(app, { profile: 'enrollment', issuer: 'urn:coffre:enrollment', scope, policy: JSON.stringify({ replicas: 1, overlapMinutes: 1 }) });
      await write(
        world,
        ...rows('policy', instance()),
        ...rows('roles', role(true, 'owner', [...PERMISSIONS]), role(true, 'member', []), role(false, 'viewer', ['secret.read', 'secret.use'])),
        ...rows('projects', market),
        ...rows('environments', prod),
        ...rows('principals', principal(owner, { role: 'owner' }), principal(app)),
        ...rows('grants', grant(app, 'viewer', { environment: prod })),
        ...rows('bindings', bindingRow),
        ...rows('credentials', credential('owner', owner, { expiresAt: new Date(now + 24 * 3600_000) })),
      );

      const codeIds = new Map<string, string>();
      const codeSecrets = new Map<string, string>();
      const rootIds = new Map<string, string>();
      let lastLiftAt = -Infinity;
      let preparedTrip: {
        op: ReturnType<(typeof OPERATIONS)['enrollment.tripwire']>;
        prepared: Prepared<{ contended: boolean; frozen: boolean }> & { firstBeside?: Readonly<Record<string, readonly Wire[]>> };
      } | null = null;

      for (let i = 1; i < states.length; i += 1) {
        const curr = states[i]!;
        const { c, r } = curr.nondetPicks;
        const where = `${file} step ${i}: ${curr.actionTaken} c=${c ?? ''} r=${r ?? ''}`;

        if (curr.actionTaken === 'mint' && c !== undefined) {
          const secret = `code-${i}-${c}`;
          const res = await vault.change({
            ...shown('owner'),
            op: 'enrollment.mint',
            member: app,
            binding: bindingRow.id,
            codeHash: sha256(secret),
            codeHint: 'coffre_enr_…aaaa',
            expiresAt: new Date(world.now() + 5 * 60_000).toISOString(),
          });
          assert.ok('answer' in res, `${where}: ${JSON.stringify(res)}`);
          codeIds.set(c, res.answer.id);
          codeSecrets.set(c, secret);
          mints += 1;
        } else if (curr.actionTaken === 'promote' && c !== undefined) {
          const id = codeIds.get(c);
          assert.ok(id !== undefined, where);
          const res = await vault.change({ ...shown('owner'), op: 'enrollment.promote', member: app, binding: bindingRow.id, enrollment: id });
          assert.ok('answer' in res, `${where}: ${JSON.stringify(res)}`);
          promotes += 1;
        } else if (curr.actionTaken === 'signin' && r !== undefined && c !== undefined) {
          const secret = codeSecrets.get(c);
          assert.ok(secret !== undefined, where);
          const res = await vault.change({
            op: 'workload.signin',
            service: app,
            proof: { kind: 'enrollment', codeHash: sha256(secret) },
            key,
            publicUrl: 'https://coffre.example',
            credential: tokenOf(r).toString('hex'),
            request: null,
            ip: null,
          });
          assert.ok('answer' in res, `${where}: ${JSON.stringify(res)}`);
          rootIds.set(r, res.answer.credential);
          signins += 1;
        } else if (curr.actionTaken === 'revokeRoot' && r !== undefined) {
          const id = rootIds.get(r);
          assert.ok(id !== undefined, where);
          const res = await vault.change({ ...shown('owner'), op: 'credential.end', credential: id, of: null });
          assert.ok('answer' in res, `${where}: ${JSON.stringify(res)}`);
        } else if (curr.actionTaken === 'freezeBinding') {
          const res = await vault.change({ ...shown('owner'), op: 'workload.freeze', target: `binding:${bindingRow.id}`, reason: 'replay' });
          assert.ok('answer' in res, `${where}: ${JSON.stringify(res)}`);
          freezes += 1;
        } else if (curr.actionTaken === 'unfreezeBinding') {
          const res = await vault.change({ ...shown('owner'), op: 'workload.unfreeze', target: `binding:${bindingRow.id}` });
          assert.ok('answer' in res, `${where}: ${JSON.stringify(res)}`);
          lastLiftAt = now;
          unfreezes += 1;
        } else if (curr.actionTaken === 'tripRead' && c !== undefined) {
          const id = codeIds.get(c);
          assert.ok(id !== undefined, where);
          if (lastLiftAt > now - 61_000) now = lastLiftAt + 61_000;
          const createdAt = Math.max(lastLiftAt, now - 61_000);
          await amend(world, 'credentials', sql`enrollment_id = ${id}`, { createdAt: new Date(createdAt), expiresAt: new Date(now + 90_000), revokedAt: null });
          const op = OPERATIONS['enrollment.tripwire']({ op: 'enrollment.tripwire', enrollment: id, request: null, ip: null }, world);
          const prepared = await prepare(world, op);
          assert.ok(!('refused' in prepared), where);
          preparedTrip = { op, prepared };
          trips += 1;
        } else if (curr.actionTaken === 'tripCommit') {
          assert.ok(preparedTrip !== null, where);
          const outcome = await written(world, preparedTrip.prepared);
          if (outcome === 'moved') {
            const retried = await prepare(world, preparedTrip.op, preparedTrip.prepared.firstBeside);
            if (!('refused' in retried)) await written(world, retried);
          }
          preparedTrip = null;
        } else if (curr.actionTaken === 'tick') {
          now += 25_000;
          for (const [label, rootState] of Object.entries(curr.roots)) {
            if (rootState.admitted && !rootState.revoked && rootState.expiresAt <= curr.clock) {
              const id = rootIds.get(label);
              if (id !== undefined) await amend(world, 'credentials', sql`id = ${id}`, { expiresAt: new Date(Date.now() - 10_000) });
            }
          }
        }

        const [bindingNow] = await world.owner.select({ frozenAt: bindings.frozenAt }).from(bindings).where(sql`id = ${bindingRow.id}`);
        assert.equal(bindingNow?.frozenAt !== null, curr.frozen, `${where}: binding frozen state mismatch`);
        const liveRows = await world.owner
          .select({ id: credentials.id })
          .from(credentials)
          .where(sql`principal = ${app} AND kind = 'workload' AND ancestors IS NULL AND revoked_at IS NULL AND expires_at > ${new Date(world.now())}`);
        assert.ok(liveRows.length <= 2, `${where}: live roots exceeded 2 * replicas (${liveRows.length})`);
        steps += 1;
      }
    }
  } finally {
    await world.close();
  }

  console.log(`replayed ${process.argv.length - 2} enrollment runs, ${steps} steps, ${mints} mints, ${promotes} promotes, ${signins} signins, ${freezes} freezes, ${unfreezes} unfreezes, ${trips} trips: vault agrees with enrollment.qnt`);
}

await main();
