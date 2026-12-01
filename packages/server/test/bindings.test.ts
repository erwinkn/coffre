// A service account's trust bindings over HTTP on the 0.16 contract: the list, and making,
// re-keying and removing one, each one `change`, a making weighed first. The
// app asks an issuer where its keys are, and words a binding's mistakes,
// before the vault is asked to change anything. What each costs,
// request-cost.test.ts holds.
// Who may bind, and what a binding reaches, is the vault's
// (packages/vault/test/bindings.test.ts); here, what the app does around it.
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { after, beforeEach, test } from 'node:test';

import { PERMISSIONS } from '@coffre/core/access';
import { github, signin } from '@coffre/core/identity';
import { rowsOf } from '@coffre/db/dialect';
import { binding, credential, emptyDatabase, environment, grant, instance, principal, project, role, rows, secret, user, value, write } from '@coffre/vault/testing';
import { sql } from 'drizzle-orm';

import { processLimits } from '../src/workloads/limits.ts';
import { FetchRefused, type WorkloadTransport } from '../src/workloads/transport.ts';
import type { BindingPlan } from '../src/api/routes/bindings.ts';
import { openApp } from './app-fixture.ts';

const KUBE = 'https://kubernetes.acme.example';
const KEYS = `${KUBE}/openid/v1/jwks`;
const POD = { sub: 'system:serviceaccount:ci:runner' };
/** A key set a binding carries, uploaded with it. */
const CARRIED_KEYS = { keys: [{ ...generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ format: 'jwk' }), kid: 'k1', alg: 'ES256', use: 'sig' }] };

/** What the issuers publish, by URL; every URL the app fetched, in order. */
const published = new Map<string, unknown>();
const fetched: string[] = [];
const transport: WorkloadTransport = {
  async json(url) {
    fetched.push(url.href);
    if (!published.has(url.href)) throw FetchRefused.answered(url, 404);
    return published.get(url.href);
  },
};

const workloads = signin({ providers: [github({ clientId: 'gh-id', clientSecret: 'gh-secret' })], workloads: { limits: processLimits() } });
const app = await openApp({ auth: workloads, transport, workloads: {} });
const { world } = app;
after(() => app.close());

const [root, ada, bo] = [user('root'), user('ada'), user('bo')];
const ci = 'token:ci';
const ids: Record<string, string> = {};

/**
 * Root owns the instance. market has dev and a protected prod. Ada owns
 * market by a grant; Bo is a Developer of market/dev. The service `ci`
 * holds Developer on market/dev and Viewer on market/prod; dev holds
 * DATABASE_URL. `ci-cli` is the service's own token; `root-token` Root's
 * personal token, scoped to market.
 */
beforeEach(async () => {
  await emptyDatabase(world.owner);
  for (const kept of [world.memory.reads, world.memory.callers, world.memory.logged, world.memory.touched, world.refused]) kept.clear();
  published.clear();
  published.set(`${KUBE}/.well-known/openid-configuration`, { issuer: KUBE, jwks_uri: KEYS });
  fetched.length = 0;
  const market = project('market');
  const dev = environment(market, 'dev');
  const prod = environment(market, 'prod', { protected: true });
  const url = value(world, secret(dev, 'DATABASE_URL'), 'postgres://dev');
  Object.assign(ids, { market: market.id, dev: dev.id, prod: prod.id, url: url.id });
  await write(
    world,
    ...rows('roles', role(true, 'owner', [...PERMISSIONS]), role(true, 'member', []), role(false, 'owner', [...PERMISSIONS]),
      role(false, 'developer', ['secret.read', 'secret.use', 'secret.write'], ['secret.use', 'secret.write']), role(false, 'viewer', ['secret.read', 'secret.use'], ['secret.use'])),
    ...rows('principals', principal(root, { role: 'owner' }), principal(ada), principal(bo), principal(ci)),
    ...rows('projects', market),
    ...rows('environments', dev, prod),
    ...rows('grants', grant(ada, 'owner', { project: market }), grant(bo, 'developer', { environment: dev }), grant(ci, 'developer', { environment: dev }), grant(ci, 'viewer', { environment: prod })),
    ...rows('secrets', url),
    ...rows('policy', instance()),
    ...rows('credentials', credential('root-cli', root), credential('ada-cli', ada), credential('bo-cli', bo), credential('ci-cli', ci),
      credential('root-token', root, { kind: 'personal', scope: JSON.stringify([{ projectId: market.id, environmentId: null, role: 'owner' }]) })),
  );
  // The schema's check, made once: no request below pays it.
  await app.request('/livez');
  await app.request('/api/me', { headers: { authorization: 'Bearer nobody' } });
  app.calls.length = 0;
});

type Body = { error?: string; reason?: string; message?: string } & Record<string, unknown>;
const call = async (label: string, method: string, path: string, body?: unknown): Promise<[number, Body]> => {
  const got = await app.request(`/api${path}`, { method, headers: { authorization: `Bearer ${label}` }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
  return [got.status, (await got.json()) as Body];
};
/** What a request cost: the vault's calls and the app's statements. */
async function cost<T>(run: () => Promise<T>): Promise<[T, string[], number]> {
  const [calls, statements] = [app.calls.length, app.statements];
  const result = await run();
  return [result, app.calls.slice(calls), app.statements - statements];
}
const refused = ([status, body]: [number, Body]) => [status, body.error, body.reason];
const bind = (label: string, body: Record<string, unknown>, query = '') => cost(() => call(label, 'POST', `/members/${ci}/bindings${query}`, { profile: 'custom', issuer: KUBE, claims: POD, ...body }));
const list = (label: string, member = ci) => cost(() => call(label, 'GET', `/members/${member}/bindings`));
/** The vault's entries not yet signed into the log, past the seed's own. */
const pending = async () => (await rowsOf<{ body: string }>(world.owner, sql`SELECT body FROM log_pending ORDER BY id`)).map((row) => JSON.parse(row.body) as { action: string; detail: Record<string, unknown> }).filter((entry) => entry.action !== 'test.write');

type View = { id: string; profile: string; issuer: string; jwksUri: string; keys: unknown; claims: unknown; scope: unknown; policy: unknown; label: string | null; createdAt: string; createdBy: string; lastUsedAt: string | null };

test('a manager makes a binding: weighed as one, its issuer asked where its keys are, then one change; its service\'s list shows it', async () => {
  const [[status, body], calls] = await bind('ada-cli', { label: 'pods', scope: { 'market/dev': 'developer' } });
  assert.equal(status, 200, JSON.stringify(body));
  const { binding: made, replaced } = body as { binding: { id: string; scope: unknown }; replaced: string[] };
  assert.deepEqual({ scope: made.scope, replaced }, { scope: { 'market/dev': 'developer' }, replaced: [] });
  assert.deepEqual(calls, ['caller', 'change']);
  // The discovery document, once, and never the keys: those are fetched by an exchange.
  assert.deepEqual(fetched, [`${KUBE}/.well-known/openid-configuration`]);

  const [[listed, shown]] = await list('ada-cli');
  assert.equal(listed, 200);
  const [only] = (shown as { bindings: View[] }).bindings;
  assert.deepEqual({ ...only!, createdAt: undefined }, {
    id: made.id, profile: 'custom', issuer: KUBE, jwksUri: KEYS, keys: null, claims: POD, scope: { 'market/dev': 'developer' }, policy: null,
    label: 'pods', createdAt: undefined, createdBy: ada, lastUsedAt: null,
  });
  assert.ok(!Number.isNaN(Date.parse(only!.createdAt)));
});

test('the list is the service\'s own, and its managers\': anyone else is told no more than of a service that is not there', async () => {
  await write(world, ...rows('bindings', binding(ci, { profile: 'custom', issuer: KUBE, jwksUri: KEYS, claims: JSON.stringify(POD), scope: JSON.stringify([{ projectId: ids.market, environmentId: ids.dev, role: 'developer' }]) })));
  for (const label of ['root-cli', 'ada-cli', 'ci-cli']) {
    const [[status, body]] = await list(label);
    assert.deepEqual([status, (body as { bindings: View[] }).bindings.length], [200, 1], label);
  }
  // Bo holds less than the service, and a scoped token of whoever runs the instance manages nothing.
  for (const label of ['bo-cli', 'root-token']) {
    const [answer, calls, statements] = await list(label);
    assert.deepEqual([refused(answer), calls, statements], [[403, 'vault_refused', 'no_access'], ['caller'], 1], label);
  }
  assert.deepEqual(refused((await list('ada-cli', 'token:nobody'))[0]), [403, 'vault_refused', 'no_access']);
  assert.deepEqual(refused((await list('root-cli', 'token:nobody'))[0]), [404, 'not_found', 'unknown_principal']);
  assert.deepEqual(refused((await list('root-cli', 'user:ada@acme.example'))[0]), [400, 'bad_request', undefined]);
});

test("a service removed and let back in lists its bindings of now: those of before stay its history", async () => {
  const back = 'token:back';
  const old = binding(back, { profile: 'custom', issuer: KUBE, jwksUri: KEYS, claims: JSON.stringify(POD), scope: '[]', generation: 0 });
  const now = binding(back, { profile: 'custom', issuer: KUBE, jwksUri: KEYS, claims: JSON.stringify({ sub: 'system:serviceaccount:ci:next' }), scope: '[]', generation: 1 });
  await write(world, ...rows('principals', principal(back, { generation: 1 })), ...rows('bindings', old, now));
  const [[status, body]] = await list('root-cli', back);
  assert.deepEqual([status, (body as { bindings: View[] }).bindings.map((row) => row.id)], [200, [now.id]]);
});

test('the list names places and keys as they are named now, a key\'s reads by name, and an uploaded set by its keys', async () => {
  const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwks = JSON.stringify({ keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'k1', alg: 'ES256', use: 'sig' }] });
  const scope = JSON.stringify([{ projectId: ids.market, environmentId: ids.dev, role: 'developer' }, { projectId: ids.market, environmentId: ids.prod, role: 'viewer' }]);
  const policy = JSON.stringify({ reads: { [ids.dev!]: { keys: [ids.url] } } });
  await write(world, ...rows('bindings', binding(ci, { profile: 'kubernetes', issuer: KUBE, jwksUri: 'sha256:00', jwks, claims: JSON.stringify(POD), scope, policy })));
  const [[, body]] = await list('ada-cli');
  const [only] = (body as { bindings: View[] }).bindings;
  assert.deepEqual({ scope: only!.scope, policy: only!.policy, keys: (only!.keys as { kid: string }[]).map((key) => key.kid) }, {
    scope: { 'market/dev': 'developer', 'market/prod': 'viewer' },
    policy: { reads: { 'market/dev': ['DATABASE_URL'] } },
    keys: ['k1'],
  });
});

test('a binding is checked before anything is asked: its profile\'s rules, its keys, its issuer\'s discovery; each a 400 that says why', async () => {
  const cases: [string, Record<string, unknown>][] = [
    ['a claim its profile does not take', { profile: 'github', issuer: null, claims: { nope: 'x' } }],
    ['keys that are no JWKS', { jwks: { keys: [{ kty: 'oct', k: 'c2VjcmV0' }] } }],
    ['a policy its profile refuses', { policy: { sessionHours: 1_000 } }],
    // The contract's shape, which the vault takes as a fault, never a refusal: told here first.
    ['a label with a control character', { label: 'pods\nci' }],
    ['a scope that names no place', { scope: { Market: 'viewer' } }],
    ['an empty scope', { scope: {} }],
    ['a read of a project, not an environment', { policy: { reads: { market: '*' } } }],
    ['a binding replaced twice', { replaces: [ids.dev, ids.dev] }],
    ['an issuer with a NUL', { issuer: 'https://kube\u0000.acme.example' }],
  ];
  for (const [what, body] of cases) {
    const [[status, answer], calls, statements] = await bind('ada-cli', body);
    assert.deepEqual([status, answer.error, calls, statements], [400, 'bad_request', [], 0], what);
    assert.ok(typeof answer.message === 'string' && answer.message.length > 0, what);
  }
  // An issuer's discovery, asked once the caller is weighed: a document there is none of, and one whose keys' address is longer than a binding keeps.
  const [[status, answer], calls, statements] = await bind('ada-cli', { issuer: 'https://elsewhere.acme.example' });
  assert.deepEqual([status, calls, statements], [400, ['caller'], 1]);
  assert.match(String(answer.message), /coffre could not use https:\/\/elsewhere\.acme\.example/);
  const LONG = 'https://long.acme.example';
  published.set(`${LONG}/.well-known/openid-configuration`, { issuer: LONG, jwks_uri: `${LONG}/${'k'.repeat(2_100)}` });
  const [long] = await bind('ada-cli', { issuer: LONG });
  assert.deepEqual(refused(long), [400, 'bad_request', undefined]);
  assert.match(String(long[1].message), /longer than the 2,048 characters a binding keeps/);
  // The input's own shape, and a member that is no service.
  assert.equal((await bind('ada-cli', { claims: 'x' }))[0][0], 400);
  assert.deepEqual(refused(await call('ada-cli', 'POST', `/members/${ada}/bindings`, { profile: 'custom', issuer: KUBE, claims: POD })), [400, 'bad_request', undefined]);
});

test('a binding matches a sub by its prefix only at a segment\'s end, said before anything is asked; one that does is kept and listed as made, its tokens repeating where its policy says', async () => {
  const loose = [
    ['a prefix that stops mid-segment', { claims: { sub: { prefix: 'org/acme/project/ci' } } }, /delimiter its issuer uses/],
    ['a control in a prefix', { claims: { sub: { prefix: 'org/\nproject/' } } }, /no control characters/],
    ['a prefix and something else', { claims: { sub: { prefix: 'org/', exact: 'x' } } }, /a string, or a prefix/],
    ['a prefix on a platform\'s profile', { profile: 'gcp', issuer: null, claims: { sub: { prefix: 'org/' } } }, /only a custom binding/],
    ['repeats beside a key-naming audience', { claims: POD, policy: { repeats: true, keyAudience: true } }, /never spent already/],
    ['a token lifetime on tokens that are spent', { claims: POD, policy: { tokenMinutes: 120 } }, /tokenMinutes is for a binding whose tokens repeat/],
    ['a token lifetime past a day', { claims: POD, policy: { repeats: true, tokenMinutes: 1441 } }, /tokenMinutes is a whole number from 1 to 1440/],
    ['a token lifetime of none', { claims: POD, policy: { repeats: true, tokenMinutes: 0 } }, /tokenMinutes is a whole number from 1 to 1440/],
    ['a token lifetime past a day under keys the binding carries', { claims: POD, jwks: CARRIED_KEYS, policy: { repeats: true, tokenMinutes: 1441 } }, /from 1 to 1440/],
  ] as const;
  for (const [what, body, said] of loose) {
    const [[status, answer], calls, statements] = await bind('ada-cli', body);
    assert.deepEqual([status, answer.error, calls, statements], [400, 'bad_request', [], 0], what);
    assert.match(String(answer.message), said, what);
  }
  const claims = { sub: { prefix: 'org/acme/project/ci/' }, project: 'prj_42' };
  const [[status, body]] = await bind('ada-cli', { claims, policy: { repeats: true, tokenMinutes: 120 }, scope: { 'market/dev': 'developer' } });
  assert.equal(status, 200, JSON.stringify(body));
  const [[, shown]] = await list('ada-cli');
  const [only] = (shown as { bindings: View[] }).bindings;
  assert.deepEqual([only!.claims, only!.policy], [claims, { repeats: true, tokenMinutes: 120 }]);
});

test("a preview (`?dryRun=1`) is the binding weighed and not made, as it would be made: whoever may bind, then its issuer asked, then one weigh; nothing written", async () => {
  const [[status, body], calls, statements] = await bind('ada-cli', { label: 'pods', scope: { 'market/dev': 'developer' } }, '?dryRun=1');
  assert.equal(status, 200, JSON.stringify(body));
  assert.deepEqual(body, { profile: 'custom', issuer: KUBE, jwksUri: KEYS, keys: null, claims: POD, scope: { 'market/dev': 'developer' }, policy: null, withheld: [], replaces: [] });
  assert.deepEqual([calls, statements, fetched], [['caller', 'weigh'], 1, [`${KUBE}/.well-known/openid-configuration`]]);
  assert.deepEqual(((await list('ada-cli'))[0][1] as { bindings: unknown[] }).bindings, [], 'nothing made');
  assert.deepEqual(await pending(), [], 'nothing logged');

  // Whoever does not manage the service makes coffre ask no issuer anything, as a binding made does.
  fetched.length = 0;
  const [answer, refusedCalls, refusedStatements] = await bind('bo-cli', {}, '?dryRun=1');
  assert.deepEqual([refused(answer), refusedCalls, refusedStatements, fetched], [[403, 'vault_refused', 'no_access'], ['caller'], 1, []]);
});

test("a preview says what the binding replaces: those asked, and those on its issuer under keys other than discovery found, not those under the same", async () => {
  const scope = JSON.stringify([{ projectId: ids.market, environmentId: ids.dev, role: 'developer' }]);
  const [same, moved, named] = [
    binding(ci, { profile: 'custom', issuer: KUBE, jwksUri: KEYS, claims: JSON.stringify({ sub: 'system:serviceaccount:ci:same' }), scope }),
    binding(ci, { profile: 'custom', issuer: KUBE, jwksUri: `${KUBE}/old/jwks`, claims: JSON.stringify({ sub: 'system:serviceaccount:ci:moved' }), scope }),
    binding(ci, { profile: 'custom', issuer: KUBE, jwksUri: KEYS, claims: JSON.stringify({ sub: 'system:serviceaccount:ci:named' }), scope }),
  ];
  await write(world, ...rows('bindings', same, moved, named));
  const [[status, body]] = await bind('ada-cli', { scope: { 'market/dev': 'developer' }, replaces: [named.id] }, '?dryRun=1');
  assert.equal(status, 200, JSON.stringify(body));
  const sorted = (list: { id: string; why: string }[]) => [...list].sort((a, b) => a.id.localeCompare(b.id));
  assert.deepEqual(sorted((body as { replaces: { id: string; why: string }[] }).replaces), sorted([{ id: moved.id, why: 'keys_moved' }, { id: named.id, why: 'asked' }]));
  // And the binding made replaces just those.
  const [[made, answer]] = await bind('ada-cli', { scope: { 'market/dev': 'developer' }, replaces: [named.id] });
  assert.equal(made, 200, JSON.stringify(answer));
  assert.deepEqual([...(answer as { replaced: string[] }).replaced].sort(), [moved.id, named.id].sort());
});

test("a preview is the binding's own answer: the scope it inherits from what it replaces, as the binding made reaches", async () => {
  // ci holds Developer on market/dev and Viewer on market/prod. A binding of its under the keys discovery finds reaches market/prod alone.
  const prodOnly = JSON.stringify([{ projectId: ids.market, environmentId: ids.prod, role: 'viewer' }]);
  const kept = binding(ci, { profile: 'custom', issuer: KUBE, jwksUri: KEYS, claims: JSON.stringify({ sub: 'system:serviceaccount:ci:kept' }), scope: prodOnly });
  await write(world, ...rows('bindings', kept));
  // With no scope said, the preview reaches what the binding made reaches, and replaces what it replaces: nothing.
  const [[status, plan]] = await bind('ada-cli', {}, '?dryRun=1');
  assert.equal(status, 200, JSON.stringify(plan));
  const [[made, answer]] = await bind('ada-cli', {});
  assert.equal(made, 200, JSON.stringify(answer));
  const { binding: { scope }, replaced } = answer as { binding: { scope: Record<string, string> }; replaced: string[] };
  assert.deepEqual([(plan as BindingPlan).scope, (plan as BindingPlan).replaces], [scope, replaced]);
  assert.deepEqual(scope, { 'market/dev': 'developer', 'market/prod': 'viewer' });
});

test("a preview refuses no binding for those only a stand-in for its keys would replace", async () => {
  // Two bindings under the keys discovery finds at one environment, in roles no binding could inherit both of: a stand-in
  // for the keys would replace both and be refused; the binding replaces neither, and its preview says so.
  const dev = (role: string) => JSON.stringify([{ projectId: ids.market, environmentId: ids.dev, role }]);
  await write(world, ...rows('bindings',
    binding(ci, { profile: 'custom', issuer: KUBE, jwksUri: KEYS, claims: JSON.stringify({ sub: 'system:serviceaccount:ci:a' }), scope: dev('viewer') }),
    binding(ci, { profile: 'custom', issuer: KUBE, jwksUri: KEYS, claims: JSON.stringify({ sub: 'system:serviceaccount:ci:b' }), scope: dev('developer') })));
  const [[again, second]] = await bind('ada-cli', { claims: { sub: 'system:serviceaccount:ci:c' } }, '?dryRun=1');
  assert.equal(again, 200, JSON.stringify(second));
  assert.deepEqual((second as BindingPlan).replaces, []);
});

test("the vault's refusals, in words: who does not manage the service, a role the instance lacks, a service that is not there", async () => {
  // Whoever does not manage the service makes coffre ask no issuer anything: a member with no grant on it, a scoped token, the service itself.
  for (const label of ['bo-cli', 'root-token', 'ci-cli']) {
    const [answer, calls, statements] = await bind(label, {});
    assert.deepEqual([refused(answer), calls, statements, fetched], [[403, 'vault_refused', 'no_access'], ['caller'], 1, []], label);
  }
  // Keys it carries are asked of no one: the vault alone weighs who binds.
  const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const [carried, carriedCalls] = await bind('bo-cli', { jwks: { keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'k1', alg: 'ES256', use: 'sig' }] } });
  assert.deepEqual([refused(carried), carriedCalls], [[403, 'vault_refused', 'no_access'], ['change']]);
  const [invalid] = await bind('ada-cli', { scope: { 'market/dev': 'nope' } });
  assert.deepEqual(refused(invalid), [409, 'conflict', 'invalid']);
  assert.match(String(invalid[1].message), /^service:ci: a role the instance does not have, a read outside its scope/);
  const [[status, body]] = await cost(() => call('root-cli', 'POST', '/members/token:nobody/bindings', { profile: 'custom', issuer: KUBE, claims: POD }));
  assert.deepEqual([status, body.reason], [404, 'unknown_principal']);
});

test("an issuer's bindings re-keyed: each replaced by one the same but for its keys, in one change", async () => {
  const [[, first]] = await bind('ada-cli', { scope: { 'market/dev': 'developer' } });
  const was = (first as { binding: { id: string } }).binding.id;
  const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwks = { keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'k2', alg: 'ES256', use: 'sig' }] };
  const [status, body] = await call('ada-cli', 'POST', `/members/${ci}/bindings/keys`, { issuer: KUBE, jwks });
  assert.equal(status, 200, JSON.stringify(body));
  const { bindings, replaced } = body as { bindings: { id: string; scope: unknown }[]; replaced: string[] };
  assert.deepEqual([bindings.map((made) => made.scope), replaced], [[{ 'market/dev': 'developer' }], [was]]);
  const [[, listed]] = await list('ada-cli');
  const [only] = (listed as { bindings: View[] }).bindings;
  assert.deepEqual([only!.id, only!.jwksUri.startsWith('sha256:'), (only!.keys as { kid: string }[]).map((key) => key.kid)], [bindings[0]!.id, true, ['k2']]);
  // The same keys again, and an issuer with no binding.
  assert.deepEqual(refused((await cost(() => call('ada-cli', 'POST', `/members/${ci}/bindings/keys`, { issuer: KUBE, jwks })))[0]), [409, 'conflict', 'same_keys']);
  assert.deepEqual(refused((await cost(() => call('ada-cli', 'POST', `/members/${ci}/bindings/keys`, { issuer: 'https://other.acme.example', jwks })))[0]), [404, 'not_found', 'unknown_binding']);
});

test("re-keying's preview (`?dryRun=1`) is the same change weighed, one call: the keys as checked, the bindings it replaces, and what it withholds; nothing made", async () => {
  // Three bindings on the issuer: two made at once, the lower id first, then one a second later. Both environments hold a sensitive value.
  const scope = (...grants: [string, string][]) => JSON.stringify(grants.map(([environment, role]) => ({ projectId: ids.market, environmentId: ids[environment], role })));
  const later = new Date(Date.now() - 60_000);
  const of = (id: string, more: Parameters<typeof binding>[1]) => binding(ci, { id, profile: 'custom', issuer: KUBE, jwksUri: KEYS, claims: JSON.stringify(POD), createdAt: new Date(later.getTime() - 1_000), ...more });
  const [prodOnly, devOnly, both] = [
    of('00000000-0000-4000-8000-000000000001', { scope: scope(['prod', 'viewer']) }),
    of('ffffffff-ffff-4fff-bfff-ffffffffffff', { scope: scope(['dev', 'developer']) }),
    of('00000000-0000-4000-8000-000000000000', { scope: scope(['dev', 'developer'], ['prod', 'viewer']), createdAt: later }),
  ];
  const at = (environment: string) => ({ id: ids[environment]!, projectId: ids.market! });
  await write(world, ...rows('bindings', prodOnly, devOnly, both), ...rows('secrets', value(world, secret(at('dev'), 'STRIPE'), 'sk_dev', { sensitive: true }), value(world, secret(at('prod'), 'STRIPE'), 'sk_prod', { sensitive: true })));
  const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const jwks = { keys: [{ ...jwk, kid: 'k2', alg: 'ES256', use: 'sig' }] };
  // RFC 7638: the SHA-256 of the required members, in lexicographic order, in base64url.
  const thumbprint = createHash('sha256').update(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })).digest('base64url');
  const logged = (await pending()).length;
  const [[status, body], calls, statements] = await cost(() => call('ada-cli', 'POST', `/members/${ci}/bindings/keys?dryRun=1`, { issuer: KUBE, jwks }));
  assert.equal(status, 200, JSON.stringify(body));
  // Where the keys it carries are: their digest, as the bindings made would name them.
  const { jwksUri, ...rest } = body as { jwksUri: string };
  assert.match(jwksUri, /^sha256:[0-9a-f]{64}$/);
  // Those it replaces oldest first, then by id; what each new binding withholds, once each, sorted.
  assert.deepEqual(rest, { issuer: KUBE, keys: [{ kid: 'k2', alg: 'ES256', thumbprint }], replaces: [prodOnly.id, devOnly.id, both.id], withheld: ['market/dev', 'market/prod'] });
  assert.deepEqual([calls, statements], [['weigh'], 0]);
  const live = async () => ((await list('ada-cli'))[0][1] as { bindings: { id: string; jwksUri: string }[] }).bindings;
  assert.deepEqual([(await pending()).length, (await live()).map((row) => row.id).sort()], [logged, [prodOnly.id, devOnly.id, both.id].sort()], 'nothing made, nothing logged');
  // Refused as re-keying is: by whoever does not manage the service, on an issuer with no binding, with keys they carry already.
  assert.deepEqual(refused((await cost(() => call('bo-cli', 'POST', `/members/${ci}/bindings/keys?dryRun=1`, { issuer: KUBE, jwks })))[0]), [403, 'vault_refused', 'no_access']);
  assert.deepEqual(refused((await cost(() => call('ada-cli', 'POST', `/members/${ci}/bindings/keys?dryRun=1`, { issuer: 'https://other.acme.example', jwks })))[0]), [404, 'not_found', 'unknown_binding']);
  // Made, the bindings replace those the preview said, and name the keys where it said.
  const [made, answer] = await call('ada-cli', 'POST', `/members/${ci}/bindings/keys`, { issuer: KUBE, jwks });
  assert.deepEqual([made, (answer as { replaced: string[] }).replaced], [200, rest.replaces]);
  assert.deepEqual((await live()).map((row) => row.jwksUri), [jwksUri, jwksUri, jwksUri]);
  assert.deepEqual(refused((await cost(() => call('ada-cli', 'POST', `/members/${ci}/bindings/keys?dryRun=1`, { issuer: KUBE, jwks })))[0]), [409, 'conflict', 'same_keys']);
});

test('removing a binding is one change; one not live is not found, and whoever does not manage the service is refused', async () => {
  const [[, first]] = await bind('ada-cli', {});
  const id = (first as { binding: { id: string } }).binding.id;
  const remove = (label: string) => cost(() => call(label, 'DELETE', `/members/${ci}/bindings/${id}`));
  assert.deepEqual(refused((await remove('bo-cli'))[0]), [403, 'vault_refused', 'no_access']);
  assert.deepEqual((await remove('ada-cli'))[0], [200, { unbound: true }]);
  assert.deepEqual(refused((await remove('ada-cli'))[0]), [404, 'not_found', 'unknown_binding']);
  assert.deepEqual((await list('ada-cli'))[0][1], { bindings: [], useOnly: false });
});

test('a service named as the vault takes none, or a binding by an id in capitals: the first a 400 with nothing asked, the second the same binding', async () => {
  const jwks = { keys: [] };
  for (const member of ['token:a b', 'token::x', 'token:', 'token:ci\0', `token:${'c'.repeat(251)}`]) {
    const named = encodeURIComponent(member);
    for (const [method, path, body] of [['GET', `/members/${named}/bindings`], ['POST', `/members/${named}/bindings`, { profile: 'custom', issuer: KUBE, claims: POD }], ['POST', `/members/${named}/bindings/keys`, { issuer: KUBE, jwks }], ['DELETE', `/members/${named}/bindings/${crypto.randomUUID()}`]] as const) {
      const [answer, calls, statements] = await cost(() => call('root-cli', method, path, body));
      assert.deepEqual([refused(answer), calls, statements], [[400, 'bad_request', undefined], [], 0], `${method} ${path}`);
    }
  }
  const [[, first]] = await bind('ada-cli', {});
  const id = (first as { binding: { id: string } }).binding.id;
  const [[status, again]] = await bind('ada-cli', { replaces: [id.toUpperCase()] });
  assert.deepEqual([status, (again as { replaced: string[] }).replaced], [200, [id]]);
  const next = (again as { binding: { id: string } }).binding.id;
  assert.deepEqual((await cost(() => call('ada-cli', 'DELETE', `/members/${ci}/bindings/${next.toUpperCase()}`)))[0], [200, { unbound: true }]);
});

test('a row kept in a shape the vault would not write is listed as best it reads, never as a binding a CI run takes; a place deleted, by its id', async () => {
  const old = environment({ id: ids.market! }, 'old~deleted-2026-10-05');
  await write(world, ...rows('environments', old));
  const scope = JSON.stringify([{ projectId: ids.market, environmentId: old.id, role: 'viewer' }]);
  const policies = ['{"reads":null}', `{"reads":{"${ids.dev}":null}}`, '{"reads":{"x":{"keys":5}}}', 'not json', '[1]', 'null', '"text"'];
  await write(world, ...rows('bindings', ...policies.map((policy) => binding(ci, { profile: 'kubernetes', issuer: KUBE, jwksUri: KEYS, claims: JSON.stringify(POD), scope, policy }))));
  const [[status, body]] = await list('ada-cli');
  assert.equal(status, 200, JSON.stringify(body));
  const shown = (body as { bindings: View[] }).bindings;
  assert.deepEqual(new Set(shown.map((row) => JSON.stringify(row.policy))), new Set(['{"reads":{}}', '{}']));
  assert.equal(shown.length, policies.length);
  assert.deepEqual(shown[0]!.scope, { [old.id]: 'viewer' });
});

test('an instance that lets no binding list reads refuses one that does: 400, its own words, not the words a workload stopped by it is told', async () => {
  const strict = await openApp({ auth: workloads, transport, workloads: { noReads: true } });
  try {
    const got = await strict.request(`/api/members/${ci}/bindings`, { method: 'POST', headers: { authorization: 'Bearer ada-cli' }, body: JSON.stringify({ profile: 'custom', issuer: KUBE, claims: POD, policy: { reads: { 'market/dev': ['DATABASE_URL'] } } }) });
    const answer = (await got.json()) as Body;
    assert.deepEqual([got.status, answer.error, answer.reason], [400, 'bad_request', 'no_reads']);
    assert.match(String(answer.message), /its services read plain values only/);
  } finally {
    await strict.close();
  }
});

test('a use-only deployment identifies its implicit workload policies on the binding list', async () => {
  const auth = signin({ providers: [github({ clientId: 'gh-id', clientSecret: 'gh-secret' })], workloads: { limits: processLimits(), useOnly: true } });
  const strict = await openApp({ auth, transport, workloads: { useOnly: true } });
  try {
    const response = await strict.request(`/api/members/${ci}/bindings`, { headers: { authorization: 'Bearer ada-cli' } });
    assert.equal(response.status, 200);
    assert.equal((await response.json() as Body).useOnly, true);
  } finally {
    await strict.close();
  }
});

test('with workloads off, each route says how to turn them on, and asks nothing', async () => {
  const off = await openApp();
  try {
    for (const [method, path, body] of [['GET', `/members/${ci}/bindings`], ['POST', `/members/${ci}/bindings`, { profile: 'custom', issuer: KUBE, claims: POD }], ['DELETE', `/members/${ci}/bindings/${crypto.randomUUID()}`]] as const) {
      const got = await off.request(`/api${path}`, { method, headers: { authorization: 'Bearer ada-cli' }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
      const answer = (await got.json()) as Body;
      assert.deepEqual([got.status, answer.error, off.calls], [404, 'not_found', []], `${method} ${path}`);
      assert.match(String(answer.message), /signin\(\{ workloads/);
    }
  } finally {
    await off.close();
  }
});
