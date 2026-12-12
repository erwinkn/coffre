import type { JsonObject } from '@coffre/client';
import assert from 'node:assert/strict';
import { after, beforeEach, test } from 'node:test';

import { binding, credential, emptyDatabase, environment, grant, instance, principal, project, rows, session, user, write } from '@coffre/vault/testing';
import { rowsOf } from '@coffre/db/dialect';
import { sql } from 'drizzle-orm';

import { openApp } from './app-fixture.ts';

const app = await openApp();
const { world } = app;
after(() => app.close());

const [bo, cy, eve] = ['bo', 'cy', 'eve'].map(user) as [string, string, string];
const ci = 'token:ci';
let bound: ReturnType<typeof binding>;
let pod: ReturnType<typeof session>;

beforeEach(async () => {
  await emptyDatabase(world.owner);
  for (const kept of [world.memory.reads, world.memory.callers, world.memory.logged, world.memory.touched, world.refused]) kept.clear();
  const market = project('market');
  bound = binding(ci, { profile: 'kubernetes', policy: '{}' });
  pod = session('pod', bound);
  await write(
    world,
    ...rows('projects', market),
    ...rows('environments', environment(market, 'dev')),
    ...rows('roles', ...[['viewer', ['secret.read']], ['maintainer', ['secret.read', 'secret.write', 'environment.manage']], ['manager', ['secret.read', 'grant.manage']]].map(([id, permissions]) => ({ instance: false, id: id as string, name: id as string, description: '', permissions: permissions as string[], protected: [] })),
      ...[['owner', ['secret.read', 'secret.write', 'grant.manage', 'project.manage', 'environment.manage', 'audit.read']], ['member', []]].map(([id, permissions]) => ({ instance: true, id: id as string, name: id as string, description: '', permissions: permissions as string[], protected: [] }))),
    ...rows('principals', principal(cy, { role: 'owner' }), principal(bo), principal(eve), principal(ci)),
    ...rows('policy', instance()),
    ...rows('grants', grant(bo, 'manager', { project: market }), grant(eve, 'viewer', { project: market }), grant(ci, 'maintainer', { project: market })),
    ...rows('bindings', bound),
    ...rows('credentials', ...[cy, bo, eve].map((who) => credential(`${who.slice(5, who.indexOf('@'))}-cli`, who)), pod,
      credential('bo-market', bo, { kind: 'personal', scope: JSON.stringify([{ projectId: market.id, environmentId: null, role: 'manager' }]) })),
  );
  await app.request('/livez');
  await app.request('/api/me', { headers: { authorization: 'Bearer nobody' } });
  app.calls.length = 0;
});

type Body = { error?: string; reason?: string; message?: string } & JsonObject;
const call = async (label: string, method: string, path: string, body?: unknown): Promise<[number, Body]> => {
  const got = await app.request(`/api${path}`, { method, headers: { authorization: `Bearer ${label}` }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
  return [got.status, (await got.json()) as Body];
};
async function cost<T>(run: () => Promise<T>): Promise<[T, string[], number]> {
  const [calls, statements] = [app.calls.length, app.statements];
  const result = await run();
  return [result, app.calls.slice(calls), app.statements - statements];
}
const refused = (answer: [number, Body]) => [answer[0], answer[1].error, answer[1].reason];
const NO_ACCESS = [403, 'vault_refused', 'no_access'];
const freeze = (label: string, target: string, reason = 'the key leaked in a build log') => cost(() => call(label, 'POST', '/freezes', { target, reason }));
const lift = (label: string, target: string) => cost(() => call(label, 'DELETE', `/freezes/${encodeURIComponent(target)}`));
const frozenAt = async (table: 'principals' | 'bindings' | 'credentials', id: string) =>
  (await rowsOf<{ frozen_at: Date | null }>(world.owner, sql`SELECT frozen_at FROM ${sql.identifier(table)} WHERE id::text = ${id}`))[0]?.frozen_at ?? null;

test("a service account's manager freezes it, and lifts the freeze, the target in its one spelling", async () => {
  const [[status, body]] = await freeze('bo-cli', 'service:ci');
  assert.deepEqual([status, body.target], [200, ci]);
  assert.equal(typeof body.frozenAt, 'string');
  assert.ok((await frozenAt('principals', ci)) !== null);
  assert.deepEqual((await freeze('bo-cli', ci, 'again'))[0], [200, body]);
  assert.deepEqual(await lift('bo-cli', 'token:ci'), [[200, { target: ci, frozenAt: null }], ['change'], 0]);
  assert.equal(await frozenAt('principals', ci), null);
  assert.deepEqual((await lift('bo-cli', 'token:ci'))[0], [200, { target: ci, frozenAt: null }]);

  const [[, onBinding]] = await freeze('bo-cli', `binding:${bound.id.toUpperCase()}`);
  assert.equal(onBinding.target, `binding:${bound.id}`);
  assert.ok((await frozenAt('bindings', bound.id)) !== null);
  assert.deepEqual((await lift('bo-cli', `binding:${bound.id}`))[0], [200, { target: `binding:${bound.id}`, frozenAt: null }]);
  const [[, onSession]] = await freeze('bo-cli', `session:${pod.id}`);
  assert.deepEqual([onSession.target, (await frozenAt('credentials', pod.id!)) !== null], [`session:${pod.id}`, true]);
});

test('every workload frozen by an Owner of the whole instance alone; anyone else, or a target not there, is refused and nothing moves', async () => {
  assert.deepEqual(refused((await freeze('bo-cli', 'instance'))[0]), NO_ACCESS);
  const [[status, body]] = await freeze('cy-cli', 'instance');
  assert.deepEqual([status, body.target, typeof body.frozenAt], [200, 'instance', 'string']);
  assert.deepEqual((await lift('cy-cli', 'instance'))[0], [200, { target: 'instance', frozenAt: null }]);

  for (const target of [ci, `binding:${bound.id}`, `session:${pod.id}`]) assert.deepEqual(refused((await freeze('eve-cli', target))[0]), NO_ACCESS, target);
  for (const target of ['token:gone', 'binding:00000000-0000-4000-8000-000000000000', 'session:00000000-0000-4000-8000-000000000000']) {
    assert.deepEqual(refused((await freeze('cy-cli', target))[0]), NO_ACCESS, target);
  }
  assert.deepEqual(refused((await lift('eve-cli', ci))[0]), NO_ACCESS);
  assert.equal(await frozenAt('principals', ci), null);
  assert.deepEqual(refused(await call('nobody', 'POST', '/freezes', { target: ci, reason: 'x' })), [401, 'unauthenticated', 'unauthenticated']);
});

test('what the vault would take as a fault is told before any call; an upstream credential is not frozen here', async () => {
  const before = app.calls.length;
  for (const bad of [
    { target: 'Token:ci', reason: 'x' }, { target: 'binding:not-a-uuid', reason: 'x' }, { target: 'everything', reason: 'x' }, { target: ci, reason: '  ' }, { target: ci },
    { target: ci, reason: 'x'.repeat(401) }, { target: ci, reason: 'x', extra: 1 },
    { target: ci, reason: 'leaked\u0000' }, { target: ci, reason: 'leaked \ud800' }, { target: 'instance', reason: '\udc00' },
  ]) assert.deepEqual(refused(await call('cy-cli', 'POST', '/freezes', bad)), [400, 'bad_request', undefined], JSON.stringify(bad));
  assert.deepEqual(refused(await call('cy-cli', 'DELETE', '/freezes/nothing')), [400, 'bad_request', undefined]);
  assert.deepEqual(refused(await call('cy-cli', 'POST', '/freezes', { target: 'credential:00000000-0000-4000-8000-000000000000/stripe', reason: 'x' })), [501, 'not_implemented', undefined]);
  assert.equal(app.calls.length, before);
});

const listed = async (label: string) => {
  const [status, body] = await call(label, 'GET', '/freezes');
  assert.equal(status, 200, JSON.stringify(body));
  return (body.freezes as { target: string; service: string | null; frozenAt: string }[]).map((freeze) => [freeze.target, freeze.service, typeof freeze.frozenAt]);
};

test("the freezes standing: every workload's for anyone, a service account's for whoever manages it, and only of what is still there", async () => {
  assert.deepEqual(await listed('cy-cli'), []);
  await freeze('cy-cli', 'instance');
  for (const target of [ci, `binding:${bound.id}`, `session:${pod.id}`]) assert.equal((await freeze('bo-cli', target))[0][0], 200, target);
  const all = [['instance', null, 'string'], [`binding:${bound.id}`, ci, 'string'], [`session:${pod.id}`, ci, 'string'], [ci, ci, 'string']];
  assert.deepEqual(await listed('cy-cli'), all);
  assert.deepEqual(await listed('bo-cli'), all);
  assert.deepEqual(await listed('eve-cli'), [all[0]]);
  assert.deepEqual(await listed('bo-market'), [all[0]]);
  const [, body] = await call('bo-cli', 'GET', '/freezes');
  assert.deepEqual((body.freezes as { frozenAt: string }[])[3]!.frozenAt, new Date((await frozenAt('principals', ci))!).toISOString());

  await write(world, ...rows('credentials', credential('ci-token', ci, { kind: 'service', frozenAt: new Date(), notAfter: new Date(Date.UTC(2027, 0, 1)) })));
  assert.deepEqual(await listed('cy-cli'), all);
  await world.owner.execute(sql`UPDATE principals SET generation = 1 WHERE id = ${ci}`);
  assert.deepEqual(await listed('cy-cli'), [all[0], all[3]]);
  await world.owner.execute(sql`UPDATE principals SET generation = 0 WHERE id = ${ci}`);
  await world.owner.execute(sql`UPDATE bindings SET revoked_at = now() WHERE id = ${bound.id}`);
  await world.owner.execute(sql`UPDATE credentials SET not_after = now() - interval '1 second' WHERE id = ${pod.id}`);
  assert.deepEqual(await listed('cy-cli'), [all[0], all[3]]);
  await world.owner.execute(sql`UPDATE principals SET status = 'removed' WHERE id = ${ci}`);
  assert.deepEqual(await listed('cy-cli'), [all[0]]);
  assert.deepEqual(refused(await call('nobody', 'GET', '/freezes')), [401, 'unauthenticated', 'unauthenticated']);
});

test('past 1,000 freezes standing, the listing is refused, never cut short', async () => {
  const frozen = new Date();
  await write(world, ...rows('principals', ...Array.from({ length: 1000 }, (_, i) => principal(`token:s${i}`, { frozenAt: frozen }))));
  assert.equal((await listed('cy-cli')).length, 1000);
  await freeze('cy-cli', 'instance');
  assert.deepEqual(refused(await call('cy-cli', 'GET', '/freezes')), [409, 'conflict', 'too_many_to_list']);
});

test("past 1,000 grants of the service accounts frozen to weigh, a manager's listing is refused; whoever runs the instance weighs none", async () => {
  const market = (await rowsOf<{ id: string }>(world.owner, sql`SELECT id FROM projects WHERE slug = 'market'`))[0]!;
  const places = Array.from({ length: 1000 }, (_, i) => environment(market, `e${i}`));
  await write(world, ...rows('environments', ...places), ...rows('grants', ...places.map((place) => grant(ci, 'viewer', { environment: place }))));
  await freeze('bo-cli', ci);
  assert.deepEqual(refused(await call('bo-cli', 'GET', '/freezes')), [409, 'conflict', 'too_many_to_list']);
  assert.deepEqual(await listed('cy-cli'), [[ci, ci, 'string']]);
  assert.deepEqual(refused(await call('eve-cli', 'GET', '/freezes')), [409, 'conflict', 'too_many_to_list']);
  assert.deepEqual(await listed('bo-market'), []);
});
