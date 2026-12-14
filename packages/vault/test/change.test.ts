import {
  asGrantId,
  asPrincipalId,
  asSecretId,
  asUserPrincipalId,
  newEnvironmentId,
  newGrantId,
  newIdentityId,
  newProjectId,
  newSecretId,
  newSecretVersionId,
  type PrincipalId,
} from '@coffre/core/brands';
import { parseJson, type JsonObject } from '@coffre/core/schemas';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { after, beforeEach, test } from 'node:test';
import { setTimeout as wait } from 'node:timers/promises';

import { leafHash } from '@coffre/core/log';
import { openDatabase } from '@coffre/db/connect';
import { rowsOf } from '@coffre/db/dialect';
import * as schema from '@coffre/db/schema';
import { and, eq, is, not, sql, type SQL } from 'drizzle-orm';
import { PgTable } from 'drizzle-orm/pg-core';

import { failureOf } from '../src/failure.ts';
import { Busy, CHANGE_LOCK, change, commit, drop, part, prepare, put, weigh, written, type Operation, type Parts, type Refusal, type Seen, type Write } from '../src/change.ts';
import { entryOf, type Said } from '../src/entry.ts';
import { keyOf, nameOf, shapeOf, type Fresh, type Row, type Sealed } from '../src/rows.ts';
import { postgresProxy } from '../../../scripts/postgres-proxy.ts';
import { emptyDatabase, openTestVault, VAULT_URL } from './database.ts';
import { binding, credential } from './world.ts';

const { bindings, credentials, deviceLogins, dismissedKeys, enrollmentCodes, environments, grants, identities, oauthClients, policy, principals, projects, proxyRoutes, roles, secrets } = schema;

const vault = await openTestVault();
after(() => vault.close());
beforeEach(async () => {
  await emptyDatabase(vault.owner);
  vault.woken.length = 0;
  vault.refused.clear();
});

const said = (action: string, actor: string | null = null): Said => ({ kept: true, action: action as Said['action'], actor, credential: null, request: null, ip: null, objects: [], detail: {} });
const nothing = { none: part(principals, sql`false`) };
const owning = and(eq(principals.role, 'owner'), eq(principals.status, 'active'));
const writing = (...writes: Write[]): Operation<typeof nothing, null> => ({ read: nothing, decide: () => ({ writes, entry: said('test.write'), answer: null }) });
const done = async <P extends Parts, A>(operation: Operation<P, A>): Promise<A> => {
  const result = await change(vault, operation);
  assert.ok('answer' in result, `refused: ${JSON.stringify(result)}`);
  return result.answer;
};
async function seenOf<T extends Sealed>(table: T, where: SQL = sql`true`): Promise<Row<T>[]> {
  let seen: Row<T>[] = [];
  await prepare(vault, { read: { found: part(table, where) }, decide: ({ found }) => ((seen = found as Row<T>[]), { refused: 'none' }) });
  return seen;
}

const at = new Date(Date.UTC(2026, 10, 13, 9, 30, 15, 123));
const member = (id: string, role = 'member'): Fresh<typeof principals> => ({
  id: asPrincipalId(id), passkeys: null, passkeysResetAt: null, status: 'active', role, scope: null, generation: 0, createdAt: at, createdBy: 'user:root@acme.example', statusChangedAt: at, statusChangedBy: 'user:root@acme.example', frozenAt: null,
});
const [ada, bo, cy] = [asUserPrincipalId('user:ada@acme.example'), asUserPrincipalId('user:bo@acme.example'), asUserPrincipalId('user:cy@acme.example')];

function setRole(caller: PrincipalId, target: PrincipalId, to: 'owner' | 'member' | 'removed') {
  const read = {
    caller: part(principals, eq(principals.id, caller)),
    target: part(principals, eq(principals.id, target)),
    owners: part(principals, owning),
  };
  return {
    read,
    decide({ caller: [by], target: [who], owners }: Seen<typeof read>, now: number): { writes: Write[]; entry: Said; answer: string } | Refusal {
      const owner = (row?: Row<typeof principals>) => row?.status === 'active' && row.role === 'owner';
      if (!owner(by)) return { refused: 'not_owner' };
      if (who === undefined || who.status === 'removed') return { refused: 'not_a_member' };
      if (owner(who) && to !== 'owner' && owners.length <= 1) return { refused: 'last_owner' };
      const { mac: _, ...kept } = who;
      const row: Fresh<typeof principals> = to === 'removed'
        ? { ...kept, status: 'removed', role: 'member', generation: who.generation + 1, statusChangedAt: new Date(now), statusChangedBy: caller }
        : { ...kept, role: to };
      return { writes: [put(principals, row, who)], entry: { ...said('member.role', caller), objects: [`principal:${target}`], detail: { to } }, answer: to };
    },
  };
}

test('every sealed table has a row that reads back as the vault sealed it', async () => {
  const [project, environment, parent, secret, source, identity, binding, code] = Array.from({ length: 8 }, () => randomUUID());
  const service = 'token:deploy';
  const written: [Sealed, object][] = [
    [schema.passkeys, { id: randomUUID(), credentialId: randomBytes(32), publicKey: randomBytes(44), algorithm: -8, principal: ada, generation: 0, name: 'Test key', createdAt: at, createdBy: ada, lastTouchedAt: at, removedAt: null, removedBy: null }],
    [proxyRoutes, { name: 'payments', definition: '{}', digest: 'a'.repeat(64), savedAt: at, savedBy: ada }],
    [projects, { id: project, slug: 'market', name: 'Market', createdAt: at, archivedAt: at, folder: 'Payments' }],
    [projects, { id: randomUUID(), slug: 'billing', name: 'Billing', createdAt: at, archivedAt: null, folder: null }],
    [dismissedKeys, { environmentId: parent, key: 'OLD_KEY', dismissedAt: at, dismissedBy: ada, restoredAt: at, restoredBy: ada }],
    [dismissedKeys, { environmentId: environment, key: 'OLD_KEY', dismissedAt: at, dismissedBy: ada, restoredAt: null, restoredBy: null }],
    [environments, { id: parent, projectId: project, slug: 'prod', name: 'Production', createdAt: at, archivedAt: at, parentId: null, owner: null, protected: true, frozenCredentials: ['stripe', 'aws'] }],
    [environments, { id: environment, projectId: project, slug: 'ada', name: 'Ada’s', createdAt: at, archivedAt: null, parentId: parent, owner: ada, protected: false, frozenCredentials: [] }],
    [secrets, { id: source, projectId: project, environmentId: parent, key: 'STRIPE_KEY', createdAt: at, updatedAt: at, versions: 3, currentVersion: 3, minVersion: null, archivedAt: at, folder: 'Payments', sourceId: null, sourceSetAt: null, sourceSetBy: null, nature: 'sensitive', recipe: 'ecdsa:p-256', pairId: randomUUID(), pairHalf: 'private' }],
    [secrets, { id: secret, projectId: project, environmentId: environment, key: 'STRIPE_KEY', createdAt: at, updatedAt: at, versions: 0, currentVersion: null, minVersion: null, archivedAt: null, folder: null, sourceId: source, sourceSetAt: at, sourceSetBy: ada, nature: null, recipe: null, pairId: null, pairHalf: null }],
    [principals, { ...member(ada, 'owner'), scope: '{"projects":"all","environments":{"only":["prod"]}}' }],
    [principals, { ...member(service), frozenAt: at }],
    [grants, { id: randomUUID(), principal: ada, generation: 0, projectId: project, environmentId: null, role: 'contributor', expiresAt: at, grantedAt: at, grantedBy: ada }],
    [grants, { id: randomUUID(), principal: service, generation: 0, projectId: null, environmentId: parent, role: 'viewer', expiresAt: null, grantedAt: at, grantedBy: ada }],
    [roles, { instance: true, id: 'owner', name: 'Owner', description: 'Everything.', permissions: ['secret.read', 'secret.write'], protected: ['secret.read'] }],
    [roles, { instance: false, id: 'owner', name: 'Owner', description: '', permissions: [], protected: [] }],
    [policy, { onlyRow: true, serviceAccounts: '{"projects":"all","environments":"all"}', workloadsFrozenAt: at, changedAt: at, changedBy: ada }],
    [identities, { id: identity, provider: 'github', subject: '583231', issuerHash: 'x', generation: 0, principal: ada, email: 'ada@acme.example', createdAt: at, createdBy: ada, lastSignInAt: at, revokedAt: null, revokedBy: null }],
    [identities, { id: randomUUID(), provider: 'oidc', subject: 'gone', issuerHash: 'y', generation: 0, principal: ada, email: null, createdAt: at, createdBy: ada, lastSignInAt: null, revokedAt: at, revokedBy: ada }],
    [bindings, {
      id: binding, principal: service, generation: 0, profile: 'kubernetes', issuer: 'https://k8s.example', jwksUri: 'sha256:00', jwks: '{"keys":[]}', claims: '{"sub":"system:serviceaccount:app:api"}',
      scope: '[]', policy: '{"enroll":"approve"}', label: 'API pods', createdAt: at, createdBy: ada, lastUsedAt: at, frozenAt: at, revokedAt: at, revokedBy: ada,
    }],
    [enrollmentCodes, { id: code, bindingId: binding, codeHash: randomBytes(32), codeHint: 'coffre_enr_ab', scope: '[]', createdAt: at, createdBy: service, createdWith: randomUUID(), expiresAt: at, supersededAt: at }],
    [credentials, {
      id: randomUUID(), kind: 'workload', confirmedAt: null, tokenHash: randomBytes(32), tokenHint: 'ab12', previousTokenHash: randomBytes(32), codeHash: null, generation: 0, principal: service, identityId: null, scope: '[]',
      places: null, label: 'pod', createdAt: at, createdBy: service, expiresAt: at, lastUsedAt: at, lastUsedIp: '2001:db8::1', frozenAt: at, revokedAt: at, revokedBy: ada, jkt: 'thumb', notAfter: at,
      ancestors: '[]', constraints: '{}', enrollmentId: code, approvedAt: at, approvedBy: ada, run: '{"run_id":"7"}', client: null, challenge: null,
    }],
    [credentials, {
      id: randomUUID(), kind: 'browser', tokenHash: randomBytes(32), tokenHint: null, confirmedAt: at, previousTokenHash: null, codeHash: null, generation: 0, principal: ada, identityId: identity, scope: null,
      places: null, label: null, createdAt: at, createdBy: ada, expiresAt: at, lastUsedAt: null, lastUsedIp: null, frozenAt: null, revokedAt: null, revokedBy: null, jkt: null, notAfter: null,
      ancestors: null, constraints: null, enrollmentId: null, approvedAt: null, approvedBy: null, run: null, client: null, challenge: null,
    }],
    [deviceLogins, { id: randomUUID(), deviceCodeHash: randomBytes(32), userCode: 'WDJB-MJHT', clientLabel: 'laptop', clientIp: '192.0.2.7', createdAt: at, expiresAt: at, decidedAt: at, decision: 'approved', generation: 2, principal: ada, consumedAt: at }],
    [deviceLogins, { id: randomUUID(), deviceCodeHash: randomBytes(32), userCode: 'AAAA-BBBB', clientLabel: null, clientIp: null, createdAt: at, expiresAt: at, decidedAt: null, decision: null, generation: 0, principal: null, consumedAt: null }],
    [oauthClients, { id: randomUUID(), name: 'An MCP client', redirectUris: '["https://client.example/cb"]', createdAt: at, createdIp: '192.0.2.7', revokedAt: at }],
  ];
  await done(writing(...written.map(([table, row]) => put(table, row as never))));

  const sealed = (Object.values(schema) as unknown[]).filter((table): table is Sealed => is(table, PgTable) && 'mac' in table && (table.mac as { hasDefault: boolean }).hasDefault);
  assert.deepEqual(sealed.map((table) => shapeOf(table).name).sort(), [...new Set(written.map(([table]) => shapeOf(table).name))].sort(), 'a sealed table this test writes no row of');
  for (const table of sealed) {
    const wrote = written.filter(([its]) => its === table);
    const found = await seenOf(table);
    assert.equal(found.length, wrote.length, `${shapeOf(table).name}: rows the vault wrote and does not take as its own`);
    for (const [, row] of wrote) {
      const { mac: _, ...read } = found.find((other) => nameOf(table, other) === nameOf(table, row))! as JsonObject;
      delete read.activeSubject;
      assert.deepEqual(read, row, `${shapeOf(table).name} reads back as written`);
    }
  }
});

test('a change is two round trips: its read, and its write, with the lock ahead of it and the commit behind', async () => {
  const sent: string[][] = [];
  const proxy = await postgresProxy(VAULT_URL, { onSync: (statements) => sent.push(statements.map((text) => text.trimStart().slice(0, 12))) });
  const through = await openDatabase(proxy.url);
  try {
    const counted = { ...vault, db: through.db };
    assert.ok('answer' in (await change(counted, writing(put(principals, member(ada, 'owner')), put(principals, member(bo, 'owner'))))));
    const before = { trips: proxy.trips, syncs: proxy.syncs };
    sent.length = 0;
    assert.deepEqual(await change(counted, setRole(ada, bo, 'member')), { answer: 'member' });
    assert.deepEqual({ trips: proxy.trips - before.trips, syncs: proxy.syncs - before.syncs }, { trips: 2, syncs: 2 });
    assert.deepEqual(sent, [['begin isolat', 'SELECT set_c', 'SELECT part,', 'commit'], ['begin isolat', 'SELECT set_c', 'WITH same AS', 'commit']]);
    const stale = await prepare(counted, setRole(ada, bo, 'owner'));
    assert.ok(!('refused' in stale));
    await done(setRole(ada, bo, 'removed'));
    const again = { trips: proxy.trips, syncs: proxy.syncs };
    assert.equal(await commit(counted, stale), false);
    assert.deepEqual({ trips: proxy.trips - again.trips, syncs: proxy.syncs - again.syncs }, { trips: 1, syncs: 1 });
  } finally {
    await through.close();
    await proxy.close();
  }
});

test('three Owners each demote themselves at once: one stays', async () => {
  await done(writing(put(principals, member(ada, 'owner')), put(principals, member(bo, 'owner')), put(principals, member(cy, 'owner'))));
  const results = await Promise.all([ada, bo, cy].map((who) => change(vault, setRole(who, who, 'member'))));
  assert.deepEqual(results.map((result) => ('refused' in result ? result.refused : 'done')).sort(), ['done', 'done', 'last_owner']);
  assert.equal((await seenOf(principals, owning)).length, 1);
});

test('a write compares against the rows as they are once it holds the lock, whatever the database defaults to', async () => {
  await done(writing(put(principals, member(ada, 'owner')), put(principals, member(bo, 'owner')), put(principals, member(cy, 'owner'))));
  const prepared = await Promise.all([ada, bo, cy].map((who) => prepare(vault, setRole(who, who, 'member'))));

  await vault.owner.execute(sql`ALTER DATABASE ${sql.identifier(process.env.COFFRE_TEST_DATABASE ?? 'coffre_test')} SET default_transaction_isolation = 'repeatable read'`);
  const fresh = await openTestVault();
  try {
    const landed = await vault.owner.transaction(async (holder) => {
      await holder.execute(sql`SELECT pg_advisory_xact_lock(${sql.raw(String(CHANGE_LOCK))})`);
      const writes = prepared.map((one) => commit({ ...vault, db: fresh.db }, one as never));
      for (;;) {
        const rows = await rowsOf<{ waiting: number }>(holder, sql`SELECT count(*)::int AS waiting FROM pg_locks WHERE locktype = 'advisory' AND NOT granted`);
        if (rows[0]?.waiting === 3) return writes;
      }
    });
    assert.deepEqual((await Promise.all(landed)).filter(Boolean).length, 1, 'the first write changes an Owner row the other two counted');
    assert.equal((await seenOf(principals, owning)).length, 2);
  } finally {
    await vault.owner.execute(sql`ALTER DATABASE ${sql.identifier(process.env.COFFRE_TEST_DATABASE ?? 'coffre_test')} RESET default_transaction_isolation`);
    await fresh.close();
  }
});

test('a row that came since the read stops the write', async () => {
  await done(writing(put(principals, member(ada, 'owner'))));
  const admit = (id: PrincipalId) => {
    const read = { caller: part(principals, eq(principals.id, ada)), named: part(principals, eq(principals.id, id)) };
    return { read, decide: ({ named }: Seen<typeof read>): { writes: Write[]; entry: Said; answer: null } | Refusal => (named.length > 0 ? { refused: 'taken' } : { writes: [put(principals, member(id))], entry: said('member.admit', ada), answer: null }) };
  };
  const [first, second] = [await prepare(vault, admit(bo)), await prepare(vault, admit(bo))];
  assert.equal(await commit(vault, first as never), true);
  assert.equal(await commit(vault, second as never), false);
  assert.deepEqual(await change(vault, admit(bo)), { refused: 'taken' });
});

test('a row written behind the vault is no row', async () => {
  await done(writing(put(principals, member(ada, 'owner')), put(principals, member(bo))));
  await vault.owner.update(principals).set({ role: 'owner' }).where(sql`id = ${bo}`);
  const forged = { ...member(cy, 'owner'), mac: Buffer.concat([keyOf(randomBytes(32)).id, randomBytes(32)]) };
  await vault.owner.insert(principals).values(forged);
  await vault.owner.insert(principals).values({ ...member('user:dee@acme.example', 'owner') });

  assert.deepEqual((await seenOf(principals)).map((row) => row.id), [ada]);
  assert.deepEqual(await change(vault, setRole(bo, ada, 'member')), { refused: 'not_owner' });
  assert.deepEqual(await change(vault, setRole(ada, ada, 'member')), { refused: 'last_owner' }, 'forged Owners do not count');

  await vault.owner.update(principals).set({ role: 'member' }).where(sql`id = ${bo}`);
  assert.deepEqual((await seenOf(principals)).map((row) => row.id).sort(), [ada, bo]);
});

test('a refusal writes nothing, and a change logs what it replaced', async () => {
  await done(writing(put(principals, member(ada, 'owner')), put(principals, member(bo))));
  const pendingRows = () => rowsOf<{ kept: boolean; body: string; mac: Buffer }>(vault.owner, sql`SELECT kept, body, mac FROM log_pending ORDER BY id`);
  const before = (await pendingRows()).length;
  vault.woken.length = 0;

  assert.deepEqual(await change(vault, setRole(bo, ada, 'removed')), { refused: 'not_owner' });
  assert.equal((await pendingRows()).length, before);
  assert.equal(vault.woken.length, 0);

  const [was] = await seenOf(principals, eq(principals.id, bo));
  const [by] = await seenOf(principals, eq(principals.id, ada));
  vault.tick(1500);
  const db = Object.create(vault.db) as typeof vault.db;
  db.execute = ((...args: Parameters<typeof vault.db.execute>) => (vault.tick(500), vault.db.execute(...args))) as typeof vault.db.execute;
  assert.deepEqual(await change({ ...vault, db }, setRole(ada, bo, 'removed')), { answer: 'removed' });
  const [now] = await seenOf(principals, eq(principals.id, bo));
  assert.equal(now!.generation, 1);
  assert.equal(now!.statusChangedAt.getTime(), vault.now());

  const logged = (await pendingRows()).at(before)!;
  const entry = entryOf(vault.keys, logged)!;
  assert.deepEqual(
    { ...entry, id: null },
    {
      id: null, at: vault.now(), action: 'member.role', actor: ada, credential: null, request: null, ip: null, objects: [`principal:${bo}`],
      rows: [
        { row: JSON.stringify(['principals', bo]), was: was!.mac.toString('hex'), now: now!.mac.toString('hex') },
        { row: JSON.stringify(['principals', ada]), was: by!.mac.toString('hex'), now: by!.mac.toString('hex') },
      ],
      detail: { to: 'removed' },
    },
  );
  assert.deepEqual(vault.woken, [leafHash(Buffer.from(logged.body))], 'the signer is told the hash of the entry committed');
  assert.equal(entryOf(vault.keys, { ...logged, kept: false }), undefined);
  assert.equal(entryOf(vault.keys, { ...logged, body: logged.body.replace('removed', 'member') }), undefined);
  assert.equal(entryOf([keyOf(randomBytes(32))], logged), undefined);
});

test('a change leaves what only says when a row was last used, and nothing else: an account\'s last sign-in is a change\'s to write', async () => {
  const id = newIdentityId();
  const session = credential('ada-web', ada);
  const account: Fresh<typeof identities> = { id, provider: 'github', subject: '1', issuerHash: 'x', generation: 0, principal: ada, email: null, createdAt: at, createdBy: ada, lastSignInAt: null, revokedAt: null, revokedBy: null };
  await done(writing(put(principals, member(ada, 'owner')), put(identities, account), put(credentials, session)));
  const read = { session: part(credentials, eq(credentials.id, session.id)), account: part(identities, eq(identities.id, id)) };
  const revoke = await prepare(vault, {
    read,
    decide: ({ session: [found] }: Seen<typeof read>) => ({ writes: [put(credentials, { ...session, revokedAt: at, revokedBy: ada }, found!)], entry: said('token.revoke', ada), answer: null }),
  });
  await vault.owner.update(credentials).set({ lastUsedAt: at, lastUsedIp: '192.0.2.7' }).where(sql`id = ${session.id}`);
  assert.equal(await commit(vault, revoke as never), true, 'the MAC does not cover it');
  const [found] = await seenOf(credentials);
  assert.deepEqual([found!.revokedBy, found!.lastUsedAt, found!.lastUsedIp], [ada, at, '192.0.2.7']);
  assert.equal((await seenOf(identities)).length, 1);
  await vault.owner.update(identities).set({ lastSignInAt: at }).where(sql`id = ${id}`);
  assert.deepEqual(await seenOf(identities), []);
});

test('a change that spends a proof is made once: a second is refused `replayed` and writes nothing, and one that starts over does not find its own', async () => {
  await done(writing(put(principals, member(ada, 'owner'))));
  const proof = randomBytes(32);
  const read = { who: part(principals, eq(principals.id, ada)) };
  const promote = (to: string, once: Buffer): Operation<typeof read, string> => ({
    read,
    decide: ({ who: [found] }) => ({ writes: [put(principals, member(ada, to), found!)], once, entry: said(`role.${to}`, ada), answer: to }),
  });
  const spent = async () => (await rowsOf<{ hash: Buffer }>(vault.owner, sql`SELECT hash FROM spent_id_tokens`)).map((row) => row.hash.toString('hex'));
  const entries = async () => (await rowsOf<{ n: number }>(vault.owner, sql`SELECT count(*)::int AS n FROM log_pending`))[0]!.n;

  const first = await prepare(vault, promote('admin', proof));
  await done({ read, decide: ({ who: [found] }) => ({ writes: [put(principals, member(ada, 'auditor'), found!)], entry: said('role.auditor', ada), answer: null }) });
  const before = await entries();
  vault.woken.length = 0;
  assert.equal(await commit(vault, first as never), false);
  assert.deepEqual([await spent(), await entries(), vault.woken.length], [[], before, 0]);
  assert.deepEqual(await change(vault, promote('admin', proof)), { answer: 'admin' });
  assert.deepEqual([await spent(), await entries(), vault.woken.length, (await seenOf(principals))[0]!.role], [[proof.toString('hex')], before + 1, 1, 'admin']);
  const [{ at: dated }] = await rowsOf<{ at: Date }>(vault.owner, sql`SELECT spent_at AS at FROM spent_id_tokens`) as [{ at: Date }];
  assert.equal(new Date(dated).getTime(), vault.now());
  assert.deepEqual(await change(vault, promote('member', proof)), { refused: 'replayed' });
  assert.deepEqual([await entries(), vault.woken.length, (await seenOf(principals))[0]!.role], [before + 1, 1, 'admin']);
  assert.deepEqual(await change(vault, promote('member', randomBytes(32))), { answer: 'member' });
  await done(writing(put(principals, member(bo))));
  const twin = randomBytes(32);
  const others = { who: part(principals, eq(principals.id, bo)) };
  const [left, right] = await Promise.all([
    prepare(vault, promote('admin', twin)),
    prepare(vault, { read: others, decide: ({ who: [found] }: Seen<typeof others>) => ({ writes: [put(principals, member(bo, 'admin'), found!)], once: twin, entry: said('role.admin', bo), answer: 'admin' }) }),
  ]);
  assert.deepEqual([await written(vault, left as never), await written(vault, right as never)], ['made', 'spent']);
  assert.equal((await seenOf(principals)).find((row) => row.id === bo)!.role, 'member');
  const later = randomBytes(32);
  let moved = false;
  const racing: Operation<typeof read, string> = {
    ...promote('auditor', later),
    async check() {
      if (!moved) {
        moved = true;
        await done({ read, decide: ({ who: [found] }) => ({ writes: [put(principals, member(ada, 'owner'), found!)], entry: said('role.owner', ada), answer: null }) });
      }
      return undefined;
    },
  };
  assert.deepEqual(await change(vault, racing), { answer: 'auditor' });
  assert.equal((await spent()).filter((hash) => hash === later.toString('hex')).length, 1);
  await assert.rejects(change(vault, promote('admin', randomBytes(16))), /32 bytes/);
  await assert.rejects(change(vault, promote('admin', new Uint8Array(32) as Buffer)), /32 bytes/);
});

test('a change whose decision holds until a time is written only if its write starts by then, on the database\'s clock', async () => {
  await done(writing(put(principals, member(ada))));
  const read = { who: part(principals, eq(principals.id, ada)) };
  let decisions = 0;
  const holding = (to: string, ms: number, first = ms): Operation<typeof read, string> => ({
    read,
    decide: ({ who: [found] }, at) => ({ writes: [put(principals, member(ada, to), found!)], until: at + ((decisions += 1) === 1 ? first : ms), entry: said(`role.${to}`, ada), answer: to }),
  });
  const role = async () => (await seenOf(principals, eq(principals.id, ada)))[0]!.role;
  const entries = async () => (await rowsOf<{ n: number }>(vault.owner, sql`SELECT count(*)::int AS n FROM log_pending`))[0]!.n;

  const early = await prepare(vault, holding('admin', 60_000));
  vault.tick(120_000);
  assert.deepEqual([await written(vault, early as never), await role()], ['made', 'admin']);
  const [before, late] = [await entries(), await prepare(vault, holding('auditor', 40))];
  vault.woken.length = 0;
  await wait(80);
  assert.deepEqual([await written(vault, late as never), await role(), await entries(), vault.woken.length], ['moved', 'admin', before, 0]);
  const queued = await prepare(vault, holding('auditor', 300));
  const { landing } = await vault.owner.transaction(async (holder) => {
    await holder.execute(sql`SELECT pg_advisory_xact_lock(${sql.raw(String(CHANGE_LOCK))})`);
    const landing = written(vault, queued as never);
    await wait(600);
    return { landing };
  });
  assert.deepEqual([await landing, await role(), await entries()], ['moved', 'admin', before]);
  decisions = 0;
  const slow: Operation<typeof read, string> = { ...holding('auditor', 60_000, 40), check: async () => void (decisions === 0 && (await wait(80))) };
  assert.deepEqual([await change(vault, slow), decisions, await role(), await entries()], [{ answer: 'auditor' }, 2, 'auditor', before + 1]);
  const until = (to: (at: number) => number, from: Parts = read): Operation<Parts, null> => ({ read: from, decide: (_, at) => ({ writes: [], until: to(at), entry: said('test'), answer: null }) });
  for (const bad of [until((at) => at), until((at) => at - 1), until(() => Number.NaN), until(() => Infinity), until((at) => at + 1000, nothing)]) await assert.rejects(change(vault, bad), /holds until a time after its decision, by a row it read/);
});

test('a change that is a use of a binding moves its last use on, to its entry\'s date, if and only if it is made', async () => {
  const api = 'token:api';
  const [bound, idle] = [binding(api), binding(api)];
  await done(writing(put(principals, member(api)), put(principals, member(ada)), put(bindings, bound), put(bindings, idle)));
  const read = { binding: part(bindings, eq(bindings.id, bound.id)), who: part(principals, eq(principals.id, ada)) };
  const exchange = (to: string, once?: Buffer): Operation<typeof read, string> => ({
    read,
    decide: ({ binding: [found], who: [was] }) => ({ writes: [put(principals, member(ada, to), was!)], ...(once === undefined ? {} : { once }), used: found!, entry: said('token.exchange', api), answer: to }),
  });
  const lastUse = async () => (await rowsOf<{ at: string | null }>(vault.owner, sql`SELECT last_used_at AS at FROM bindings WHERE id = ${bound.id}`)).map(({ at }) => (at === null ? null : new Date(at).getTime()))[0];
  const entryAt = async () => (parseJson((await rowsOf<{ body: string }>(vault.owner, sql`SELECT body FROM log_pending ORDER BY id DESC LIMIT 1`))[0]!.body) as { at: number }).at;

  const lost = await prepare(vault, exchange('admin'));
  await done({ read: { who: read.who }, decide: ({ who: [was] }) => ({ writes: [put(principals, member(ada, 'auditor'), was!)], entry: said('role.auditor', ada), answer: null }) });
  assert.deepEqual([await written(vault, lost as never), await lastUse()], ['moved', null]);
  const proof = randomBytes(32);
  const mine = await prepare(vault, exchange('admin', proof));
  vault.tick(1000);
  assert.equal(await written(vault, mine as never), 'made');
  assert.deepEqual([await lastUse(), (await seenOf(bindings)).length], [await entryAt(), 2]);
  assert.equal(await lastUse(), vault.now() - 1000, 'dated as its entry, not as it landed');
  const [overdue, usedAt] = [randomBytes(32), await lastUse()];
  const tardy = await prepare(vault, { read, decide: ({ binding: [found], who: [was] }: Seen<typeof read>, at: number) => ({ writes: [put(principals, member(ada, 'owner'), was!)], once: overdue, used: found!, until: at + 40, entry: said('token.exchange', api), answer: 'owner' }) });
  await wait(80);
  assert.deepEqual([await written(vault, tardy as never), await lastUse(), await rowsOf(vault.owner, sql`SELECT 1 FROM spent_id_tokens WHERE hash = decode(${overdue.toString('hex')}, 'hex')`)], ['moved', usedAt, []]);
  const beside = await prepare(vault, { read: { binding: read.binding }, decide: ({ binding: [found] }: Pick<Seen<typeof read>, 'binding'>) => ({ writes: [], used: found!, entry: said('token.renew', api), answer: null }) });
  vault.tick(1000);
  assert.deepEqual(await change(vault, { read: { binding: read.binding }, decide: ({ binding: [found] }) => ({ writes: [], used: found!, entry: said('token.renew', api), answer: null }) }), { answer: null });
  const moved = await lastUse();
  assert.equal(moved, vault.now());
  assert.deepEqual([await written(vault, beside as never), await lastUse()], ['made', moved]);
  vault.tick(1000);
  assert.deepEqual([await change(vault, exchange('member', proof)), await lastUse()], [{ refused: 'replayed' }, moved]);
  const [found] = await seenOf(bindings, eq(bindings.id, bound.id));
  await assert.rejects(change(vault, { read: nothing, decide: () => ({ writes: [], used: found!, entry: said('test'), answer: null }) }), /a binding its decision read/);
  await assert.rejects(change(vault, { read, decide: ({ who: [was] }: Seen<typeof read>) => ({ writes: [], used: was as never, entry: said('test'), answer: null }) }), /a binding its decision read/);
  await assert.rejects(change(vault, { read, decide: ({ binding: [it] }: Seen<typeof read>) => ({ writes: [drop(bindings, it!)], used: it!, entry: said('test'), answer: null }) }), /does not move its last use on too/);
  await assert.rejects(
    change(vault, { read, decide: ({ binding: [it] }: Seen<typeof read>) => ({ writes: [put(bindings, { ...bound, label: 'CI' }, it!)], used: it!, entry: said('test'), answer: null }) }),
    /does not move its last use on too/,
  );
  assert.deepEqual([await lastUse(), (await seenOf(bindings, eq(bindings.id, idle.id)))[0]!.lastUsedAt], [moved, null]);
});

test('a change weighed answers what it would, in one round trip, and writes nothing: no row, no entry, no proof spent, no binding used', async () => {
  const api = 'token:api';
  const bound = binding(api);
  await done(writing(put(principals, member(ada, 'owner')), put(principals, member(bo, 'owner')), put(principals, member(api)), put(bindings, bound)));
  const state = async () => ({
    rows: await rowsOf(vault.owner, sql`SELECT id, role, status, generation, encode(mac, 'hex') AS mac FROM principals ORDER BY id`),
    entries: (await rowsOf<{ n: number }>(vault.owner, sql`SELECT count(*)::int AS n FROM log_pending`))[0]!.n,
    spent: (await rowsOf<{ n: number }>(vault.owner, sql`SELECT count(*)::int AS n FROM spent_id_tokens`))[0]!.n,
    used: (await rowsOf<{ at: string | null }>(vault.owner, sql`SELECT last_used_at AS at FROM bindings`)).map(({ at }) => at),
    woken: vault.woken.length,
  });
  const before = await state();

  const sent: string[][] = [];
  const proxy = await postgresProxy(VAULT_URL, { onSync: (statements) => sent.push(statements.map((text) => text.trimStart().slice(0, 12))) });
  const through = await openDatabase(proxy.url);
  try {
    const counted = { ...vault, db: through.db };
    await weigh(counted, setRole(ada, bo, 'member'));
    const trips = proxy.trips;
    sent.length = 0;
    assert.deepEqual(await weigh(counted, setRole(ada, bo, 'member')), { answer: 'member' });
    assert.equal(proxy.trips - trips, 1);
    assert.deepEqual(sent, [['begin isolat', 'SELECT set_c', 'SELECT part,', 'commit']]);
  } finally {
    await through.close();
    await proxy.close();
  }
  assert.deepEqual(await state(), before);

  const proof = randomBytes(32);
  const read = { binding: part(bindings, eq(bindings.id, bound.id)), who: part(principals, eq(principals.id, bo)) };
  const exchange: Operation<typeof read, string> = {
    read,
    decide: ({ binding: [found], who: [was] }) => ({ writes: [put(principals, member(bo, 'admin'), was!)], once: proof, used: found!, entry: said('token.exchange', api), answer: 'admin' }),
  };
  assert.deepEqual([await weigh(vault, exchange), await weigh(vault, exchange)], [{ answer: 'admin' }, { answer: 'admin' }]);
  assert.deepEqual(await state(), before);
  assert.deepEqual(await change(vault, exchange), { answer: 'admin' });
  assert.deepEqual([await weigh(vault, exchange), await change(vault, exchange)], [{ answer: 'admin' }, { refused: 'replayed' }]);

  let checks = 0;
  assert.deepEqual(await weigh(vault, { read: nothing, check: async () => ((checks += 1), 'seen'), decide: (_seen, _at, _unsealed, checked) => ({ writes: [], entry: said('test'), answer: checked }) }), { answer: 'seen' });
  assert.equal(checks, 1);
  const [found] = await seenOf(bindings);
  await assert.rejects(weigh(vault, { read: nothing, decide: () => ({ writes: [], used: found!, entry: said('test'), answer: null }) }), /a binding its decision read/);
});

test('a change weighed and refused is refused as the change is, and logged as one: once a minute, with the change\'s own refusals', async () => {
  await done(writing(put(principals, member(ada, 'owner')), put(principals, member(bo))));
  const denied = (operation: ReturnType<typeof setRole>, actor: string) => ({
    ...operation,
    denied: (_seen: unknown, _at: number, refusal: Refusal) => ({ action: 'member.role' as const, actor, credential: null, request: null, ip: null, objects: [], detail: { refused: refusal.refused } }),
  });
  const logged = async () => (await rowsOf<{ kept: boolean; body: string; mac: Buffer }>(vault.owner, sql`SELECT kept, body, mac FROM log_pending ORDER BY id`)).map((row) => entryOf(vault.keys, row)!);
  const before = (await logged()).length;
  vault.woken.length = 0;

  assert.deepEqual(await weigh(vault, denied(setRole(bo, ada, 'removed'), bo)), { refused: 'not_owner' });
  assert.deepEqual((await logged()).slice(before).map((entry) => [entry.action, entry.actor, entry.detail]), [['member.role', bo, { refused: 'not_owner' }]]);
  assert.equal(vault.woken.length, 1);
  assert.deepEqual(await change(vault, denied(setRole(bo, ada, 'removed'), bo)), { refused: 'not_owner' });
  assert.deepEqual(await weigh(vault, denied(setRole(bo, ada, 'removed'), bo)), { refused: 'not_owner' });
  assert.equal((await logged()).length, before + 1);
  assert.deepEqual(await weigh(vault, setRole(ada, ada, 'member')), { refused: 'last_owner' });
  assert.deepEqual(await weigh(vault, setRole(ada, bo, 'owner')), { answer: 'owner' });
  assert.equal((await seenOf(principals, eq(principals.id, bo)))[0]!.role, 'member');
});

test('a check runs between a change\'s read and its decision, on the rows read, and again each time the change starts over', async () => {
  await done(writing(put(principals, member(ada, 'owner'))));
  const read = { who: part(principals, eq(principals.id, ada)) };
  const checks: string[] = [];
  let moved = false;
  const operation: Operation<typeof read, string, string> = {
    read,
    async check({ who: [found] }, unsealed) {
      checks.push(`${found!.role} ${unsealed.who}`);
      if (!moved) {
        moved = true;
        await done({ read, decide: ({ who: [row] }) => ({ writes: [put(principals, member(ada, 'admin'), row!)], entry: said('role.admin', ada), answer: null }) });
      }
      return `checked as ${found!.role}`;
    },
    decide: ({ who: [found] }, _at, _unsealed, checked) => ({ writes: [put(principals, member(ada, 'member'), found!)], entry: said('role.member', ada), answer: checked }),
  };
  assert.deepEqual(await change(vault, operation), { answer: 'checked as admin' });
  assert.deepEqual(checks, ['owner 0', 'admin 0']);
  const logged = async () => (await rowsOf<{ n: number }>(vault.owner, sql`SELECT count(*)::int AS n FROM log_pending`))[0]!.n;
  const before = await logged();
  const failing: Operation<typeof read, string, string> = { ...operation, check: () => Promise.reject(new Error('no such key')), decide: ({ who: [found] }) => ({ writes: [put(principals, member(ada, 'auditor'), found!)], entry: said('role.auditor', ada), answer: 'x' }) };
  await assert.rejects(change(vault, failing), /no such key/);
  assert.deepEqual([(await seenOf(principals))[0]!.role, await logged()], ['member', before]);
});

test('a row is dropped only as it was read', async () => {
  await done(writing(put(principals, member(ada, 'owner')), put(roles, { instance: false, id: 'deployer', name: 'Deployer', description: '', permissions: ['secret.use'], protected: [] })));
  const read = { role: part(roles, and(not(roles.instance), eq(roles.id, 'deployer'))) };
  const remove: Operation<typeof read, null> = { read, decide: ({ role: [found] }) => (found === undefined ? { refused: 'invalid' } : { writes: [drop(roles, found)], entry: said('role.delete', ada), answer: null }) };
  const [first, second] = [await prepare(vault, remove), await prepare(vault, remove)];
  assert.equal(await commit(vault, first as never), true);
  assert.equal(await commit(vault, second as never), false);
  assert.deepEqual(await seenOf(roles), []);
  assert.deepEqual(await change(vault, remove), { refused: 'invalid' });
});

test('a decision that writes around its read is a fault, not a change', async () => {
  await done(writing(put(principals, member(ada, 'owner'))));
  const [row] = await seenOf(principals);
  await assert.rejects(change(vault, writing(put(principals, member(ada), row!))), /did not read/);
  await assert.rejects(change(vault, writing(put(principals, member(bo)), put(principals, member(bo)))), /twice/);
  const read = { found: part(principals, sql`true`) };
  await assert.rejects(change(vault, { read, decide: ({ found: [it] }: Seen<typeof read>) => ({ writes: [put(principals, member(bo), it!)], entry: said('test'), answer: null }) }), /moves its key/);
  const elsewhere = { id: randomUUID(), slug: 'gone', name: 'Gone', createdAt: at, archivedAt: at, folder: null } as Row<typeof projects>;
  await assert.rejects(change(vault, { read: nothing, decide: () => ({ writes: [], erase: { projects: [elsewhere] }, entry: said('test'), answer: null }) }), /erases the values of a place its decision read/);
  const grant: Fresh<typeof grants> = { id: newGrantId(), principal: ada, generation: 0, projectId: newProjectId(), environmentId: null, role: 'viewer', expiresAt: null, grantedAt: at, grantedBy: ada };
  await assert.rejects(change(vault, writing(put(grants, { ...grant, id: asGrantId(grant.id.toUpperCase()) }))), /grants\.id: .* is not a uuid as Postgres stores one/);
  await assert.rejects(change(vault, writing(put(grants, { ...grant, role: 5 as never }))), /grants\.role: 5 is not a text as Postgres stores one/);
  await assert.rejects(change(vault, writing(put(grants, { ...grant, grantedAt: new Date(Number.NaN) }))), /grants\.granted_at: null is not a time as Postgres stores one/);
  const entries = (await rowsOf(vault.owner, sql`SELECT 1 FROM log_pending`)).length;
  await assert.rejects(change(vault, writing(put(principals, member(bo)), put(principals, member(ada)))));
  assert.deepEqual([(await seenOf(principals)).length, (await rowsOf(vault.owner, sql`SELECT 1 FROM log_pending`)).length], [1, entries]);
});

const busy = (code: string) => (error: unknown) => {
  assert.ok(error instanceof Busy);
  assert.equal(error.code, code);
  assert.deepEqual(failureOf(error), { status: 503, body: { error: error.message, code } });
  return true;
};

test('a change that cannot have the lock answers busy, and holds nothing', async () => {
  await done(writing(put(principals, member(ada, 'owner'))));
  const waited = await vault.owner.transaction(async (holder) => {
    await holder.execute(sql`SELECT pg_advisory_xact_lock(${sql.raw(String(CHANGE_LOCK))})`);
    const started = Date.now();
    await assert.rejects(change(vault, writing(put(principals, member(bo)))), busy('55P03'));
    return Date.now() - started;
  });
  assert.ok(waited >= 2000 && waited < 4000, `waited ${waited} ms`);
  await done(writing(put(principals, member(bo))));
  assert.equal((await seenOf(principals)).length, 2);
});

test('a write that runs past its bound answers busy, and writes nothing', async () => {
  await done(writing(put(principals, member(ada, 'owner'))));
  const entries = (await rowsOf(vault.owner, sql`SELECT 1 FROM log_pending`)).length;
  await vault.owner.execute(sql`CREATE FUNCTION slow_entry() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(10); RETURN NEW; END $$`);
  await vault.owner.execute(sql`CREATE TRIGGER slow_entry BEFORE INSERT ON log_pending FOR EACH ROW EXECUTE FUNCTION slow_entry()`);
  try {
    const started = Date.now();
    await assert.rejects(change(vault, writing(put(principals, member(bo)))), busy('57014'));
    const ran = Date.now() - started;
    assert.ok(ran >= 5000 && ran < 8000, `ran ${ran} ms`);
  } finally {
    await vault.owner.execute(sql`DROP TRIGGER slow_entry ON log_pending`);
    await vault.owner.execute(sql`DROP FUNCTION slow_entry()`);
  }
  assert.deepEqual([(await seenOf(principals)).length, (await rowsOf(vault.owner, sql`SELECT 1 FROM log_pending`)).length], [1, entries]);
  await done(writing(put(principals, member(bo))));
});

test('a change that keeps losing answers busy', async () => {
  await done(writing(put(principals, member(ada, 'owner')), put(principals, member(bo))));
  const read = { who: part(principals, eq(principals.id, bo)) };
  const bump = (by: number): Operation<typeof read, null> => ({
    read,
    decide: ({ who: [row] }) => {
      const { mac: _, ...kept } = row!;
      return { writes: [put(principals, { ...kept, generation: kept.generation + by }, row!)], entry: said('test.bump'), answer: null };
    },
  });
  let [calls, writes] = [0, 0];
  const db = Object.create(vault.db) as typeof vault.db;
  db.transaction = (async (...args: Parameters<typeof vault.db.transaction>) => {
    if ((calls += 1) % 2 === 0) {
      writes += 1;
      await done(bump(1));
    }
    return vault.db.transaction(...args);
  }) as typeof vault.db.transaction;
  await assert.rejects(change({ ...vault, db }, bump(100)), busy('55P03'));
  assert.equal(writes, 5);
  assert.equal((await seenOf(principals, eq(principals.id, bo)))[0]!.generation, 5, 'none of its own writes landed');
});

test('a value is the current version of a secret the same change writes, in an environment it read, or the change is a fault', async () => {
  const [place, id] = [newEnvironmentId(), newSecretId()];
  const environment: Fresh<typeof environments> = { id: place, projectId: newProjectId(), slug: 'prod', name: 'prod', createdAt: at, archivedAt: null, parentId: null, owner: null, protected: false, frozenCredentials: [] };
  const secret = (versions: number, currentVersion: number | null, nature: Fresh<typeof secrets>['nature'] = currentVersion === null ? null : 'secret'): Fresh<typeof secrets> => ({ id, projectId: environment.projectId, environmentId: place, key: 'A', createdAt: at, updatedAt: at, versions, currentVersion, minVersion: null, archivedAt: null, folder: null, sourceId: null, sourceSetAt: null, sourceSetBy: null, nature, recipe: null, pairId: null, pairHalf: null });
  const version = (of: string, number: number, plaintext: string | null = null, sensitive = false) => ({ version: { id: newSecretVersionId(), secretId: asSecretId(of), version: number, createdAt: at, firstWrittenAt: at, createdBy: ada, plaintext, sensitive }, text: Buffer.from('x') });
  const here = put(environments, environment);
  const tries: [string, Write[], ReturnType<typeof version>, RegExp][] = [
    ['no secret written', [here], version(id, 1), /current version of a secret it writes/],
    ['another secret written', [here, put(secrets, secret(1, 1))], version(newSecretId(), 1), /current version/],
    ['an older number than its secret is at', [here, put(secrets, secret(2, 2))], version(id, 1), /current version/],
    ['a number its secret counts past', [here, put(secrets, secret(2, 1))], version(id, 1), /current version/],
    ['a secret left with no value', [here, put(secrets, secret(1, null))], version(id, 1), /current version/],
    ['an environment neither read nor written', [put(secrets, secret(1, 1))], version(id, 1), /that it read/],
    ['an environment of another project', [put(environments, { ...environment, projectId: newProjectId() }), put(secrets, secret(1, 1))], version(id, 1), /of its project/],
    ['a plain copy that is not the value', [here, put(secrets, secret(1, 1, 'plain'))], version(id, 1, 'y'), /copy is the value/],
    ['a plain value of a secret its row says is a secret', [here, put(secrets, secret(1, 1))], version(id, 1, 'x'), /sealed as plain .* says secret/],
    ['a secret value of a secret its row says is sensitive', [here, put(secrets, secret(1, 1, 'sensitive'))], version(id, 1), /sealed as secret .* says sensitive/],
    ['a sensitive value of a secret its row says is plain', [here, put(secrets, secret(1, 1, 'plain'))], version(id, 1, null, true), /sealed as sensitive .* says plain/],
  ];
  for (const [what, writes, value, why] of tries) {
    await assert.rejects(change(vault, { read: nothing, decide: () => ({ writes, values: [value], entry: said('test.write'), answer: null }) }), why, what);
  }
  assert.equal(vault.woken.length, 0);
  assert.deepEqual(await rowsOf(vault.owner, sql`SELECT 1 FROM secrets UNION ALL SELECT 1 FROM secret_versions`), []);
  const project = put(projects, { id: environment.projectId, slug: 'market', name: 'Market', createdAt: at, archivedAt: null, folder: null });
  const done = await change(vault, { read: nothing, decide: () => ({ writes: [project, here, put(secrets, secret(1, 1, 'plain'))], values: [version(id, 1, 'x')], entry: said('test.write'), answer: null }) });
  assert.ok('answer' in done);
  const next = version(id, 2);
  const dropping = { place: part(environments, eq(environments.id, place)), held: part(secrets, eq(secrets.id, id)) };
  await assert.rejects(change(vault, { read: dropping, decide: ({ place: [was], held: [row] }) => ({ writes: [drop(environments, was!), put(secrets, secret(2, 2), row!)], values: [next], entry: said('test.write'), answer: null }) }), /that it read/);
});

test('a refused change is logged once a minute for who asked and what, and the log never costs its refusal', async (t) => {
  const refusing = (reason: Refusal['refused'], actor: string | null = ada, action = 'member.role'): Operation<typeof nothing, null> => ({
    read: nothing,
    decide: () => ({ refused: reason }),
    denied: (_seen, _at, refusal) => (actor === null ? null : { action: action as Said['action'], actor, credential: null, request: null, ip: null, objects: [], detail: { refused: refusal.refused } }),
  });
  const logged = async () => (await rowsOf<{ kept: boolean; body: string; mac: Buffer }>(vault.owner, sql`SELECT kept, body, mac FROM log_pending ORDER BY id`)).map((row) => ({ kept: row.kept, ...entryOf(vault.keys, row)! }));

  assert.deepEqual(await Promise.all(Array.from({ length: 20 }, () => change(vault, refusing('not_owner')))), Array.from({ length: 20 }, () => ({ refused: 'not_owner' })));
  assert.equal((await logged()).length, 1);
  const [first] = await logged();
  assert.deepEqual([first!.kept, first!.action, first!.actor, first!.detail, first!.rows], [false, 'member.role', ada, { refused: 'not_owner' }, []]);
  assert.equal(vault.woken.length, 1, 'the signer is told of it');
  assert.deepEqual(await change(vault, refusing('last_owner')), { refused: 'last_owner' });
  assert.equal((await logged()).length, 1);
  await change(vault, refusing('not_owner', bo));
  await change(vault, refusing('unauthenticated', null));
  assert.deepEqual((await logged()).map((entry) => entry.actor), [ada, bo]);
  await change(vault, refusing('no_access', bo, 'member.remove'));
  await change(vault, refusing('no_access', bo, 'member.remove'));
  assert.deepEqual((await logged()).map((entry) => `${entry.actor} ${entry.action}`), [`${ada} member.role`, `${bo} member.role`, `${bo} member.remove`]);
  vault.tick(59_999);
  await change(vault, refusing('not_owner'));
  assert.equal((await logged()).length, 3);
  vault.tick(1);
  await change(vault, refusing('not_owner'));
  assert.deepEqual((await logged()).map((entry) => entry.actor), [ada, bo, bo, ada]);
  await change(vault, { read: nothing, decide: () => ({ refused: 'not_allowed' }) });
  assert.equal((await logged()).length, 4);

  const errors = t.mock.method(console, 'error', () => {});
  vault.tick(60_000);
  let release!: () => void;
  const holding = vault.owner.transaction(async (tx) => {
    await tx.execute(sql`LOCK TABLE log_pending IN ACCESS EXCLUSIVE MODE`);
    await new Promise<void>((resolve) => (release = resolve));
  });
  await new Promise((resolve) => setTimeout(resolve, 100));
  try {
    assert.deepEqual(await change(vault, refusing('not_owner')), { refused: 'not_owner' });
    assert.equal(errors.mock.callCount(), 1);
  } finally {
    release();
    await holding;
  }
  await change(vault, refusing('not_owner'));
  assert.equal((await logged()).length, 5);
  assert.deepEqual(await change(vault, { read: nothing, decide: () => ({ refused: 'not_allowed' }), denied: () => { throw new Error('nothing to say'); } }), { refused: 'not_allowed' });
  assert.deepEqual([errors.mock.callCount(), (await logged()).length], [2, 5]);
});
