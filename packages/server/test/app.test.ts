import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { after, beforeEach, test } from 'node:test';

import { CoffreError, createClient, planImport, type JsonObject } from '@coffre/client';
import { DEFAULT_POLICY } from '@coffre/core/access';
import { cloudflareAccess } from '@coffre/core/identity';
import { generateWrite, parseRecipe, regenerateWrite, type Generation } from '@coffre/core/recipe';
import type { Called } from '@coffre/core/vault';
import { rowsOf } from '@coffre/db/dialect';
import { credential, emptyDatabase, environment, grant, identity, principal, project, role, rows, secret, user, value, write } from '@coffre/vault/testing';
import { sql, type SQL } from 'drizzle-orm';
import { PgDialect } from 'drizzle-orm/pg-core';

import { can, placeOf, projectsReached } from '../src/api/caller.ts';
import { unservedRoutes } from '../src/api/routes/unserved.ts';
import { openApp, PUBLIC_URL, SESSION } from './app-fixture.ts';

const app = await openApp();
const { world } = app;
after(() => app.close());

const [ada, bo, cy] = [user('ada'), user('bo'), user('cy')];
const HANDLE = `coffre_use_${'a'.repeat(43)}`;
const BROWSER = `coffre_web_${'b'.repeat(43)}`;
const PERSONAL = `coffre_pat_${'c'.repeat(43)}`;

let market: ReturnType<typeof project>;
beforeEach(async () => {
  await emptyDatabase(world.owner);
  for (const kept of [world.memory.reads, world.memory.callers, world.memory.logged, world.memory.touched, world.refused]) kept.clear();
  market = project('market');
  const billing = project('billing');
  const prod = environment(market, 'prod');
  const adas = environment(market, 'prod-ada', { parentId: prod.id, owner: ada });
  const staging = environment(market, 'staging', { protected: true });
  const stagings = environment(market, 'staging-ada', { parentId: staging.id, owner: ada });
  const fork = environment(market, 'fork', { parentId: staging.id });
  const old = value(world, secret(prod, 'OLD', { archivedAt: new Date(0) }), 'gone');
  const inherited = value(world, secret(staging, 'S_KEY'), 'staging only');
  const fine = value(world, secret(fork, 'FINE'), 'fine');
  const [billed, deleted] = [environment(billing, 'prod'), environment(billing, 'old~deleted-2026-11-01')];
  const own = value(world, secret(adas, 'OWN'), 'hers alone');
  const url = value(world, secret(prod, 'DATABASE_URL'), 'postgres://märkt');
  const stripe = value(world, secret(prod, 'STRIPE_KEY'), 'sk_live', { sensitive: true });
  const flag = value(world, secret(prod, 'FLAG'), 'on', { plain: true });
  const used = { lastUsedAt: new Date() };
  const github = identity(bo);
  await write(
    world,
    ...rows('projects', market, billing),
    ...rows('environments', prod, adas, staging, stagings, fork, billed, deleted),
    ...rows('secrets', url, stripe, flag, own, old, inherited, fine, secret(fork, 'A_LINK', { sourceId: old.id }), secret(prod, 'EMPTY')),
    ...rows('roles', role(false, 'viewer', ['secret.read'], []), role(false, 'developer', ['secret.read', 'secret.write']), role(true, 'owner', ['secret.read', 'secret.write', 'audit.read']), role(true, 'member', [])),
    ...rows('principals', principal(ada), principal(bo, { scope: JSON.stringify({ projects: { except: [billing.id] }, environments: 'all' }) }), principal(cy, { role: 'owner' })),
    ...rows('grants', grant(ada, 'viewer', { project: market }), grant(bo, 'developer', { project: market })),
    ...rows('identities', github),
    ...rows('credentials', credential('ada-cli', ada, used), credential('bo-cli', bo, used), credential('cy-cli', cy, used), credential(HANDLE, ada, { ...used, kind: 'handle' }), credential(BROWSER, bo, { ...used, kind: 'browser', identityId: github.id }), credential(PERSONAL, bo, { ...used, kind: 'personal', scope: JSON.stringify([{ projectId: market.id, environmentId: null, role: 'viewer' }]) })),
  );
  await app.request('/livez');
  await app.request('/api/me', { headers: { authorization: 'Bearer nobody' } });
  app.calls.length = 0;
});

type Body = { error?: string; reason?: string; message?: string } & JsonObject;
const json = (body: unknown) => ({ method: 'POST', body: JSON.stringify(body) });
const as = (label: string, init: RequestInit = {}) => ({ ...init, headers: { authorization: `Bearer ${label}`, ...(init.headers as Record<string, string> | undefined) } });
const answered = async (response: Promise<Response>): Promise<[number, Body]> => {
  const got = await response;
  return [got.status, (await got.json()) as Body];
};
const reveal = (label: string, path: string, keys?: string[]) => answered(app.request('/api/reveals', as(label, json(keys === undefined ? { path } : { path, keys }))));
const pending = async () => (await rowsOf<{ n: number }>(world.owner, sql`SELECT count(*)::int AS n FROM log_pending`))[0]!.n;
async function cost<T>(run: () => Promise<T>): Promise<[T, string[], number]> {
  const [calls, statements] = [app.calls.length, app.statements];
  const result = await run();
  return [result, app.calls.slice(calls), app.statements - statements];
}

test("a reveal answers the values the vault opened, and the vault's entry names the request", async () => {
  const [status, body] = await reveal('ada-cli', 'market/prod/DATABASE_URL');
  assert.equal(status, 200, JSON.stringify(body));
  assert.deepEqual({ ...body, operationId: 'x' }, { operationId: 'x', values: { DATABASE_URL: 'postgres://märkt' }, versions: { DATABASE_URL: 1 }, secrets: body.secrets, sensitive: [], useOnly: [], version: null });
  const dbSecret = (body.secrets as JsonObject).DATABASE_URL;
  assert.ok(typeof dbSecret === 'string');
  assert.match(dbSecret, /^[0-9a-f-]{36}$/);
  const operationId = body.operationId;
  assert.ok(typeof operationId === 'string');
  assert.match(operationId, /^[0-9a-f-]{36}$/);
  const [entry] = await rowsOf<{ body: string }>(world.owner, sql`SELECT body FROM log_pending ORDER BY id DESC LIMIT 1`);
  assert.ok(entry!.body.includes(operationId) && entry!.body.includes('192.0.2.7') && entry!.body.includes('"purpose":"reveal"'), entry!.body);
  await reveal('ada-cli', 'market/prod', ['FLAG']);
  const [ran] = await rowsOf<{ body: string }>(world.owner, sql`SELECT body FROM log_pending ORDER BY id DESC LIMIT 1`);
  assert.ok(ran!.body.includes('"purpose":"run"'), ran!.body);
});

test("a reveal says the version each value opened, as the listing numbers and names its row: a reference's is its source's", async () => {
  const write = async (patch: JsonObject) => (await answered(app.request('/api/secrets/market/prod', as('bo-cli', { method: 'PATCH', body: JSON.stringify(patch) }))))[0];
  assert.equal(await write({ LINK: { ref: 'market/prod/DATABASE_URL' } }), 200);
  assert.equal(await write({ DATABASE_URL: 'postgres://v2' }), 200);
  world.memory.reads.clear();
  const [, listed] = await answered(app.request('/api/secrets/market/prod', as('ada-cli')));
  const rows = listed.keys as { key: string; version: number | null; secret: string | null; reference: { version: number | null; sourceId: string } | null }[];
  const numbered = Object.fromEntries(rows.map((row) => [row.key, row.reference === null ? row.version : row.reference.version]));
  assert.deepEqual([numbered.DATABASE_URL, numbered.LINK], [2, 2]);
  const named = Object.fromEntries(rows.map((row) => [row.key, row.secret]));
  assert.equal(named.LINK, named.DATABASE_URL);
  assert.equal(named.LINK, rows.find((row) => row.key === 'LINK')!.reference!.sourceId);
  const [[status, one], calls, statements] = await cost(() => reveal('ada-cli', 'market/prod/LINK'));
  assert.equal(status, 200, JSON.stringify(one));
  assert.deepEqual([one.values, one.versions, one.secrets], [{ LINK: 'postgres://v2' }, { LINK: 2 }, { LINK: named.DATABASE_URL }]);
  assert.deepEqual([calls, statements], [['use'], 0]);
  const [, whole] = await reveal('ada-cli', 'market/prod');
  assert.deepEqual(whole.versions, { DATABASE_URL: 2, FLAG: numbered.FLAG, LINK: 2 });
  assert.deepEqual(whole.secrets, { DATABASE_URL: named.DATABASE_URL, FLAG: named.FLAG, LINK: named.DATABASE_URL });
  assert.deepEqual(Object.keys(whole.versions as object).sort(), Object.keys(whole.values as object).sort());
  const secretOf = async (path: string, key: string) => ((await answered(app.request(`/api/secrets/${path}`, as('cy-cli'))))[1].keys as { key: string; secret: string | null }[]).find((row) => row.key === key)!.secret;
  const held = await secretOf('market/staging', 'S_KEY');
  assert.equal(await secretOf('market/fork', 'S_KEY'), held);
  assert.deepEqual((await reveal('cy-cli', 'market/fork/S_KEY'))[1].secrets, { S_KEY: held });
});

test('every answer carries coffre\'s security headers, a refusal\'s too', async () => {
  for (const response of [await app.request('/api/reveals', as('ada-cli', json({ path: 'market/prod/FLAG' }))), await app.request('/api/reveals', json({ path: 'market/prod/FLAG' }))]) {
    assert.ok(response.headers.has('content-security-policy'), 'a policy');
    assert.deepEqual(['cache-control', 'x-content-type-options', 'x-frame-options', 'strict-transport-security'].map((name) => response.headers.get(name)), ['no-store', 'nosniff', 'DENY', 'max-age=31536000; includeSubDomains']);
  }
});

test('an environment read answers what its caller is given and names what it left out; its version moves with what a read opens', async () => {
  const [status, whole] = await reveal('ada-cli', 'market/prod');
  assert.equal(status, 200, JSON.stringify(whole));
  assert.deepEqual([whole.values, whole.sensitive, whole.useOnly], [{ DATABASE_URL: 'postgres://märkt', FLAG: 'on' }, ['STRIPE_KEY'], []]);
  const wholeVersion = whole.version;
  assert.ok(typeof wholeVersion === 'string');
  assert.match(wholeVersion, /^[A-Za-z0-9_-]{43}$/);
  const [, some] = await reveal('ada-cli', 'market/prod', ['FLAG', 'NOPE', 'STRIPE_KEY']);
  assert.deepEqual([some.values, some.sensitive], [{ FLAG: 'on' }, ['STRIPE_KEY']]);
  assert.notEqual(some.version, whole.version);
  assert.equal((await reveal('ada-cli', 'market/prod'))[1].version, whole.version, 'the same read, the same version');
  await app.request('/api/secrets/market/prod', as('bo-cli', { method: 'PATCH', body: JSON.stringify({ FLAG: { value: 'off', sensitivity: 'plain' } }) }));
  world.memory.reads.clear();
  assert.notEqual((await reveal('ada-cli', 'market/prod'))[1].version, whole.version);
  assert.deepEqual((await reveal('ada-cli', 'market/prod@me'))[1].values, { DATABASE_URL: 'postgres://märkt', FLAG: 'off', OWN: 'hers alone' });
  assert.deepEqual((await reveal('bo-cli', 'market/prod@me'))[1].values, { DATABASE_URL: 'postgres://märkt', FLAG: 'off' }, 'who has none reads the environment itself');
});

test('a refusal is the vault\'s word with a status: nothing says whether a place exists, and nothing was written', async () => {
  const before = await pending();
  const refused = async (label: string, path: string) => {
    const [status, body] = await reveal(label, path);
    return [status, body.error, body.reason];
  };
  assert.deepEqual(await refused('ada-cli', 'market/prod/STRIPE_KEY'), [403, 'forbidden', 'sensitive']);
  assert.deepEqual(await refused('ada-cli', 'market/prod/NOPE'), [404, 'not_found', 'unknown_key']);
  assert.deepEqual(await refused('ada-cli', 'market/prod/EMPTY'), [404, 'not_found', 'no_value']);
  assert.deepEqual(await refused('nobody', 'market/prod/FLAG'), [401, 'unauthenticated', 'unauthenticated']);
  const [held, ...others] = await Promise.all(['billing/prod', 'market/nope', 'nope/prod'].map((path) => reveal('ada-cli', path)));
  assert.deepEqual([held![0], held![1].error, held![1].reason], [403, 'vault_refused', 'no_access']);
  for (const [status, body] of others) assert.deepEqual([status, body.error, body.reason, String(body.message).split(': ')[1]], [403, 'vault_refused', 'no_access', String(held![1].message).split(': ')[1]]);
  assert.equal(await pending(), before);

  assert.deepEqual(await refused('ada-cli', 'market/fork'), [403, 'forbidden', 'parent_unreadable']);
  assert.deepEqual(await refused('bo-cli', 'market/fork'), [409, 'conflict', 'unreadable']);
  assert.deepEqual((await reveal('bo-cli', 'market/fork', ['FINE', 'S_KEY']))[1].values, { FINE: 'fine', S_KEY: 'staging only' });
  assert.equal(await pending(), before + 2, "Ada's read and Bo's, each once");

  app.calls.length = 0;
  for (const path of [`market/prod/${'A'.repeat(300)}`, `${'m'.repeat(300)}/prod`, 'market\u0000/prod', 'Market/prod', 'market/prod@you', 'market/prod/not a key', 'market']) {
    assert.deepEqual((await refused('ada-cli', path)).slice(0, 2), [400, 'bad_request'], path.slice(0, 30));
  }
  assert.deepEqual(app.calls, []);
});

test('what only the app sees of a request, it holds before the vault is asked: no credential, a handle, a change from another site', async () => {
  const body = json({ path: 'market/prod/FLAG' });
  const cookie = (token: string, more: Record<string, string> = {}) => ({ ...body, headers: { cookie: `${SESSION}=${token}`, ...more } });
  const tried = async (init: RequestInit) => {
    const [[status, answer], calls] = await cost(() => answered(app.request('/api/reveals', init)));
    return [status, answer.error, answer.reason, calls];
  };
  assert.deepEqual(await tried(body), [401, 'unauthenticated', undefined, []]);
  assert.deepEqual(await tried(as(HANDLE, body)), [403, 'forbidden', 'handle', []]);
  assert.deepEqual(await tried(cookie(BROWSER)), [403, 'cross_origin', undefined, []]);
  assert.deepEqual(await tried(cookie(BROWSER, { 'sec-fetch-site': 'cross-site' })), [403, 'cross_origin', undefined, []]);
  assert.deepEqual(await tried(cookie(BROWSER, { 'sec-fetch-site': 'same-origin' })), [200, undefined, undefined, ['use']]);
  assert.deepEqual(await tried(cookie(BROWSER, { origin: 'https://secrets.acme.example' })), [200, undefined, undefined, ['use']]);
  assert.deepEqual(await tried(as('bo-cli', body)), [200, undefined, undefined, ['use']]);
  assert.deepEqual(await tried(cookie(PERSONAL, { 'sec-fetch-site': 'same-origin' })), [401, 'unauthenticated', undefined, []]);
  assert.deepEqual(await tried(as(PERSONAL, body)), [200, undefined, undefined, ['use']]);
});

test("a write answers each key's version, and what it refuses", async () => {
  const patch = (label: string, path: string, values: unknown) => answered(app.request(`/api/secrets/${path}`, as(label, { method: 'PATCH', body: JSON.stringify(values) })));
  const [status, body] = await patch('bo-cli', 'market/prod', { API_KEY: 'k1', FLAG: { value: 'off', sensitivity: 'plain' }, STRIPE_KEY: { value: 'sk_2', sensitivity: 'sensitive' } });
  assert.equal(status, 200, JSON.stringify(body));
  assert.deepEqual(body.keys, { API_KEY: { version: 1, sensitivity: 'secret' }, FLAG: { version: 2, sensitivity: 'plain' }, STRIPE_KEY: { version: 2, sensitivity: 'sensitive' } });
  world.memory.reads.clear();
  assert.deepEqual((await reveal('bo-cli', 'market/prod'))[1].values, { API_KEY: 'k1', DATABASE_URL: 'postgres://märkt', FLAG: 'off' });
  const [, bare] = await patch('bo-cli', 'market/prod', { STRIPE_KEY: 'sk_3', FLAG: 'on' });
  assert.deepEqual(bare.keys, { STRIPE_KEY: { version: 3, sensitivity: 'sensitive' }, FLAG: { version: 3, sensitivity: 'secret' } });
  assert.equal((await patch('cy-cli', 'market/staging', { SIGNING: { value: 'sig', sensitivity: 'sensitive' } }))[0], 200);
  const [, forked] = await patch('cy-cli', 'market/fork', { SIGNING: 'sig 2' });
  assert.deepEqual(forked.keys, { SIGNING: { version: 1, sensitivity: 'sensitive' } });

  for (const path of ['market/prod', 'nope/prod']) {
    const [refused, said] = await patch('ada-cli', path, { API_KEY: 'k2' });
    assert.deepEqual([refused, said.error, said.reason], [403, 'vault_refused', 'no_access']);
  }
  const [archived, why] = await patch('bo-cli', 'market/prod', { OLD: 'x' });
  assert.deepEqual([archived, why.error, why.reason], [409, 'conflict', 'archived']);
  app.calls.length = 0;
  const shapes: [string, unknown, number][] = [
    ['market/prod', { API_KEY: 'a\0b' }, 400], ['market/prod', { API_KEY: '\ud800' }, 400], ['market/prod', { API_KEY: 'x'.repeat(64 * 1024 + 1) }, 400], ['market/prod', { 'not a key': 'x' }, 400], ['market/prod', {}, 400],
    ['market/prod', { API_KEY: { ref: 'market/prod' } }, 400],
    ['market/prod', { API_KEY: { ref: 'market/prod@me/FLAG' } }, 400], ['market/prod', { API_KEY: { ref: 'market/prod/FLAG', value: 'x' } }, 400], ['market/prod', { API_KEY: { sensitivity: 'loud' } }, 400], ['market/prod', { API_KEY: { sensitivity: 'secret', replaces: '00000000-0000-4000-8000-000000000000' } }, 400],
    ['market/prod?dryRun=yes', { API_KEY: 'x' }, 400], ['market/prod?dry=1', { API_KEY: 'x' }, 400], ['market/prod@me', { API_KEY: { ref: 'market/prod/FLAG' } }, 400], ['Market/prod', { API_KEY: 'x' }, 400],
  ];
  for (const [path, values, expected] of shapes) assert.equal((await patch('bo-cli', path, values))[0], expected, `${path} ${JSON.stringify(values).slice(0, 40)}`);
  const [oldStatus, oldSaid] = await patch('bo-cli', 'market/prod', { A_OK: 'x', API_KEY: { value: 'x', plain: true } });
  assert.deepEqual([oldStatus, oldSaid], [400, { error: 'bad_request', message: 'API_KEY: this CLI is older than coffre 0.16, which says "sensitivity": "plain" instead of "plain": true; update it (coffre update, or npm install -g @coffre/cli)' }]);
  const [badKeyStatus, badKeySaid] = await patch('bo-cli', 'market/prod', { 'not a key': { value: 'x', plain: true } });
  assert.deepEqual([badKeyStatus, badKeySaid.message?.includes('older than coffre')], [400, false]);
  const [noneStatus, noneSaid] = await patch('bo-cli', 'market/prod', { API_KEY: { value: 'x', plane: true } });
  assert.deepEqual([noneStatus, noneSaid.error, noneSaid.message], [400, 'bad_request', 'API_KEY: Invalid input']);
  const [emptyStatus, emptySaid] = await patch('bo-cli', 'market/prod', { '': 'x' });
  assert.deepEqual([emptyStatus, emptySaid.message], [400, '"": Invalid key in record']);
  assert.equal((await app.request('/api/secrets/market/prod', as('bo-cli', { method: 'PATCH', body: '{"__proto__":"v","A":"1"}' }))).status, 400);
  assert.deepEqual(app.calls, []);
});

test('a value a client generated, and its regenerate, is one change each: Regenerate reads its recipe and pair from the listing, and a version written since is stale', async () => {
  const patch = (values: unknown) => cost(() => answered(app.request('/api/secrets/market/prod', as('bo-cli', { method: 'PATCH', body: JSON.stringify(values) }))));
  const listed = async () => {
    const [status, body] = await answered(app.request('/api/secrets/market/prod', as('bo-cli')));
    assert.equal(status, 200, JSON.stringify(body));
    return body.keys as { key: string; archived: boolean; versionId: string | null; generated: Generation | null }[];
  };
  const pair = await generateWrite('JWT_PRIVATE_KEY', parseRecipe('ecdsa:p-256'));
  const [[status, body], calls, statements] = await patch({ ...pair, TOKEN: { value: 'abc', generated: { recipe: 'BYTES:32' } } });
  assert.deepEqual([status, calls, statements], [200, ['change'], 0], JSON.stringify(body));
  assert.deepEqual(body.keys, { JWT_PRIVATE_KEY: { version: 1, sensitivity: 'secret' }, JWT_PUBLIC_KEY: { version: 1, sensitivity: 'secret' }, TOKEN: { version: 1, sensitivity: 'secret' } });
  const generated = Object.fromEntries((await listed()).map((item) => [item.key, item.generated]));
  const names = { private: 'JWT_PRIVATE_KEY', public: 'JWT_PUBLIC_KEY' };
  assert.deepEqual([generated.JWT_PRIVATE_KEY, generated.JWT_PUBLIC_KEY, generated.TOKEN, generated.DATABASE_URL], [{ recipe: 'ecdsa:p-256', pair: names }, { recipe: 'ecdsa:p-256', pair: names }, { recipe: 'bytes:32:base62' }, null]);
  const keys = await listed();
  const again = await regenerateWrite('JWT_PUBLIC_KEY', generated.JWT_PUBLIC_KEY!, (name) => keys.find((item) => item.key === name && !item.archived)?.versionId ?? null);
  const [[regenerated, made]] = await patch(again);
  assert.deepEqual([regenerated, made.keys], [200, { JWT_PRIVATE_KEY: { version: 2, sensitivity: 'secret' }, JWT_PUBLIC_KEY: { version: 2, sensitivity: 'secret' } }]);
  const [[stale, why], staleCalls] = await patch(again);
  assert.deepEqual([stale, why.error, why.reason, staleCalls], [409, 'conflict', 'stale', ['change']]);
  await patch({ JWT_PUBLIC_KEY: 'typed' });
  const after = Object.fromEntries((await listed()).map((item) => [item.key, item.generated]));
  assert.deepEqual([after.JWT_PRIVATE_KEY, after.JWT_PUBLIC_KEY, after.TOKEN], [null, null, { recipe: 'bytes:32:base62' }]);
  app.calls.length = 0;
  const one = (generated: unknown, more: JsonObject = {}) => ({ TOKEN: { value: 'x', generated, ...more } });
  const shapes: unknown[] = [
    one({ recipe: 'nope' }), one({ recipe: 'bytes:32:hex', pair: names }), one({ recipe: 'ecdsa:p-256' }), one({ recipe: 'ecdsa:p-256', pair: names }),
    { JWT_PRIVATE_KEY: { value: 'x', generated: { recipe: 'ecdsa:p-256', pair: names } } }, { ...pair, JWT_PUBLIC_KEY: { value: 'y', generated: { recipe: 'ecdsa:p-384', pair: names } } },
    one({ recipe: 'bytes:32:hex' }, { sensitivity: 'plain' }), one({ recipe: 'bytes:32:hex' }, { replaces: 'v1' }), one({ recipe: 'bytes:32:hex' }, { ref: 'market/prod/FLAG' }), one({ recipe: 'bytes:32:hex', extra: 1 }),
    { TOKEN: { value: 'x', replaces: randomUUID() } },
  ];
  for (const values of shapes) assert.equal((await patch(values))[0][0], 400, JSON.stringify(values).slice(0, 80));
  assert.deepEqual(app.calls, []);
});

test('a value that replaces nothing (`null`) is written only while the key holds nothing, here or passed down: anything else is stale, and nothing is written', async () => {
  const patch = (path: string, values: unknown, query = '') => answered(app.request(`/api/secrets/${path}${query}`, as('bo-cli', { method: 'PATCH', body: JSON.stringify(values) })));
  const nothing = (value: string) => ({ value, sensitivity: 'secret', replaces: null });
  const [made, written] = await patch('market/prod', { NEW_KEY: nothing('first'), EMPTY: nothing('filled') });
  assert.deepEqual([made, written.keys], [200, { NEW_KEY: { version: 1, sensitivity: 'secret' }, EMPTY: { version: 1, sensitivity: 'secret' } }], JSON.stringify(written));
  const before = await app.request('/api/secrets/market/prod', as('bo-cli')).then((response) => response.json() as Promise<{ keys: { key: string; version: number | null }[] }>);
  for (const query of ['', '?dryRun=1']) {
    const [stale, why] = await patch('market/prod', { NEW_KEY: nothing('second'), OTHER_KEY: nothing('other') }, query);
    assert.deepEqual([stale, why.error, why.reason], [409, 'conflict', 'stale'], query);
  }
  const after = await app.request('/api/secrets/market/prod', as('bo-cli')).then((response) => response.json() as Promise<{ keys: { key: string; version: number | null }[] }>);
  assert.deepEqual(after.keys.map(({ key, version }) => [key, version]), before.keys.map(({ key, version }) => [key, version]));
  assert.ok(!after.keys.some((item) => item.key === 'OTHER_KEY'));
  const [weighed, would] = await patch('market/prod', { FRESH_KEY: nothing('fresh') }, '?dryRun=1');
  assert.deepEqual([weighed, would], [200, { dryRun: true, keys: { FRESH_KEY: 'added' } }]);
  const listing = await app.request('/api/secrets/market/prod', as('bo-cli')).then((response) => response.json() as Promise<{ keys: { key: string }[] }>);
  assert.ok(!listing.keys.some((item) => item.key === 'FRESH_KEY'));
  for (const [key, why] of [['S_KEY', 'a value passed down'], ['A_LINK', 'a reference']] as const) {
    const [status, said] = await patch('market/fork', { [key]: nothing('own') });
    assert.deepEqual([status, said.reason], [409, 'stale'], why);
  }
  const [dismissed] = await answered(app.request('/api/projects/market/fork/dismissals', as('bo-cli', { method: 'PATCH', body: JSON.stringify({ S_KEY: true }) })));
  assert.equal(dismissed, 200);
  const [own, owned] = await patch('market/fork', { S_KEY: nothing('own') });
  assert.deepEqual([own, owned.keys], [200, { S_KEY: { version: 1, sensitivity: 'secret' } }], JSON.stringify(owned));
  const [personal, mine] = await patch('market/prod@me', { DATABASE_URL: nothing('mine') });
  assert.deepEqual([personal, mine.reason], [409, 'stale']);
  const [config, configured] = await patch('market/prod@me', { BO_ONLY: nothing('mine') });
  assert.deepEqual([config, configured.keys], [200, { BO_ONLY: { version: 1, sensitivity: 'secret' } }]);
  const pair = await generateWrite('JWT_PRIVATE_KEY', parseRecipe('ecdsa:p-256'));
  const unmade = Object.fromEntries(Object.entries(pair).map(([key, entry]) => [key, { ...entry, replaces: null }]));
  assert.equal((await patch('market/prod', unmade))[0], 200);
  const [again, twice] = await patch('market/prod', unmade);
  assert.deepEqual([again, twice.reason], [409, 'stale']);
  const [generated, how] = await patch('market/prod', { NEW_KEY: { value: 'x', generated: { recipe: 'bytes:32:hex' }, replaces: null } });
  assert.deepEqual([generated, how.reason], [409, 'stale']);
  const [archived, why] = await patch('market/prod', { OLD: nothing('back') });
  assert.deepEqual([archived, why.reason], [409, 'archived']);
});

test('a dry run is one weigh, and one use only to compare a value typed over the key\'s own: unchanged only if the caller reads it, and it is that version', async () => {
  const dry = (label: string, path: string, values: unknown) => cost(() => answered(app.request(`/api/secrets/${path}?dryRun=1`, as(label, { method: 'PATCH', body: JSON.stringify(values) }))));
  const compared = async () => (await rowsOf<{ body: string }>(world.owner, sql`SELECT body FROM log_pending WHERE body LIKE '%"purpose":"compare"%' ORDER BY id`)).map((row) => row.body);
  const versions = async () => (await rowsOf<{ n: number }>(world.owner, sql`SELECT count(*)::int AS n FROM secret_versions`))[0]!.n;
  const before = [await pending(), await versions()];
  const [[status, body], calls, statements] = await dry('bo-cli', 'market/prod', { DATABASE_URL: 'postgres://märkt', FLAG: { value: 'on', sensitivity: 'plain' }, STRIPE_KEY: 'sk_live', API_KEY: 'k1' });
  assert.deepEqual([status, calls, statements], [200, ['weigh', 'use'], 0], JSON.stringify(body));
  assert.deepEqual(body, { dryRun: true, keys: { DATABASE_URL: 'unchanged', FLAG: 'unchanged', STRIPE_KEY: 'changed', API_KEY: 'added' } });
  const [read, ...more] = await compared();
  assert.equal(more.length, 0);
  assert.ok(read!.includes('"key":"DATABASE_URL"') && read!.includes('"key":"FLAG"') && !read!.includes('STRIPE_KEY'), read!);
  assert.deepEqual([await pending(), await versions()], [before[0]! + 1, before[1]], 'nothing written but the read');
  assert.deepEqual((await dry('bo-cli', 'market/prod', { DATABASE_URL: 'postgres://other' })).slice(0, 2), [[200, { dryRun: true, keys: { DATABASE_URL: 'changed' } }], ['weigh', 'use']]);
  assert.deepEqual((await dry('bo-cli', 'market/prod', { FLAG: 'on', DATABASE_URL: { value: 'postgres://märkt', sensitivity: 'plain' }, EMPTY: 'x', NEW: 'x' })).slice(0, 2),
    [[200, { dryRun: true, keys: { FLAG: 'changed', DATABASE_URL: 'changed', EMPTY: 'changed', NEW: 'added' } }], ['weigh']]);
  const [[refused, why], asked] = await dry('ada-cli', 'market/prod', { DATABASE_URL: 'postgres://märkt' });
  assert.deepEqual([refused, why.reason, asked], [403, 'no_access', ['weigh']]);
  assert.equal(await versions(), before[1]);
});

test('a dry run tells nobody their guess is right unless they read the value, as weighed: a writer who does not read, a version written since, a value read through a reference or a parent', async () => {
  const dry = (label: string, path: string, values: unknown) => cost(() => answered(app.request(`/api/secrets/${path}?dryRun=1`, as(label, { method: 'PATCH', body: JSON.stringify(values) }))));
  const wes = user('wes');
  await write(world, ...rows('roles', role(false, 'writer', ['secret.write'])), ...rows('principals', principal(wes)), ...rows('grants', grant(wes, 'writer', { project: market })),
    ...rows('credentials', credential('wes-cli', wes, { lastUsedAt: new Date() })));
  const logged = await pending();
  const [[status, body], calls] = await dry('wes-cli', 'market/prod', { DATABASE_URL: 'postgres://märkt', FLAG: { value: 'on', sensitivity: 'plain' }, NEW: 'x' });
  assert.deepEqual([status, body, calls], [200, { dryRun: true, keys: { DATABASE_URL: 'changed', FLAG: 'changed', NEW: 'added' } }, ['weigh', 'use']]);
  assert.equal(await pending(), logged, 'nothing opened, nothing logged');

  const use = app.vault.use;
  app.vault.use = async (input) => {
    assert.equal((await answered(app.request('/api/secrets/market/prod', as('bo-cli', { method: 'PATCH', body: JSON.stringify({ DATABASE_URL: 'postgres://märkt' }) }))))[0], 200);
    return use.call(app.vault, input);
  };
  try {
    assert.deepEqual((await dry('bo-cli', 'market/prod', { DATABASE_URL: 'postgres://märkt' }))[0], [200, { dryRun: true, keys: { DATABASE_URL: 'changed' } }]);
  } finally {
    app.vault.use = use;
  }
  world.memory.reads.clear();
  assert.deepEqual((await dry('bo-cli', 'market/prod', { DATABASE_URL: 'postgres://märkt' }))[0], [200, { dryRun: true, keys: { DATABASE_URL: 'unchanged' } }], 'asked again');

  assert.equal((await answered(app.request('/api/secrets/market/prod', as('bo-cli', { method: 'PATCH', body: JSON.stringify({ SOURCE: 'same', HOLDER: 'same' }) }))))[0], 200);
  app.vault.use = async (input) => {
    assert.equal((await answered(app.request('/api/secrets/market/prod', as('bo-cli', { method: 'PATCH', body: JSON.stringify({ HOLDER: { ref: 'market/prod/SOURCE' } }) }))))[0], 200);
    return use.call(app.vault, input);
  };
  try {
    assert.deepEqual((await dry('bo-cli', 'market/prod', { HOLDER: 'same' }))[0], [200, { dryRun: true, keys: { HOLDER: 'changed' } }]);
  } finally {
    app.vault.use = use;
  }

  assert.equal((await answered(app.request('/api/secrets/market/prod', as('bo-cli', { method: 'PATCH', body: JSON.stringify({ LINK: { ref: 'market/prod/DATABASE_URL' } }) }))))[0], 200);
  const used: (string[] | null)[] = [];
  app.vault.use = async (input) => {
    used.push(input.keys);
    return use.call(app.vault, input);
  };
  try {
    assert.deepEqual((await dry('bo-cli', 'market/prod', { LINK: 'postgres://märkt', FLAG: { value: 'on', sensitivity: 'plain' } }))[0], [200, { dryRun: true, keys: { LINK: 'changed', FLAG: 'unchanged' } }]);
    const [[forked, outcomes], asked] = await dry('cy-cli', 'market/fork', { S_KEY: 'staging only', A_LINK: 'gone', FINE: 'fine' });
    assert.deepEqual([forked, outcomes, asked], [200, { dryRun: true, keys: { S_KEY: 'added', A_LINK: 'changed', FINE: 'unchanged' } }, ['weigh', 'use']]);
    assert.deepEqual(used, [['FLAG'], ['FINE']]);
  } finally {
    app.vault.use = use;
  }
});

test("`coffre import` plans from a dry run: what is unchanged is not written again", async () => {
  const coffre = createClient({
    url: PUBLIC_URL,
    headers: () => ({ authorization: 'Bearer bo-cli' }),
    transport: async (request) => {
      const url = new URL(request.url);
      return app.request(`${url.pathname}${url.search}`, { method: request.method, headers: request.headers, ...(request.method === 'GET' ? {} : { body: await request.text() }) });
    },
  });
  const { plan, changes } = await planImport(coffre, 'market/prod', [{ key: 'DATABASE_URL', value: 'postgres://märkt' }, { key: 'API_KEY', value: 'k1' }, { key: 'FLAG', value: 'on' }]);
  assert.deepEqual(plan, [{ key: 'DATABASE_URL', action: 'unchanged', version: 1 }, { key: 'API_KEY', action: 'added', version: null }, { key: 'FLAG', action: 'changed', version: 1 }]);
  assert.deepEqual({ ...changes }, { API_KEY: 'k1', FLAG: 'on' });
});

test('a key made a reference, and a reference broken, is one change each: it reads its source, until broken', async () => {
  const patch = (label: string, path: string, values: unknown) => answered(app.request(`/api/secrets/${path}`, as(label, { method: 'PATCH', body: JSON.stringify(values) })));
  const unlink = (label: string, path: string) => cost(() => answered(app.request(`/api/secrets/${path}/reference`, as(label, { method: 'DELETE' }))));
  const [status, body] = await patch('bo-cli', 'market/prod', { LINK: { ref: 'market/prod/DATABASE_URL' }, API_KEY: 'k1' });
  assert.equal(status, 200, JSON.stringify(body));
  assert.deepEqual(body.keys, { API_KEY: { version: 1, sensitivity: 'secret' }, LINK: { reference: 'market/prod/DATABASE_URL' } });
  world.memory.reads.clear();
  assert.deepEqual((await reveal('ada-cli', 'market/prod/LINK'))[1].values, { LINK: 'postgres://märkt' }, 'whoever reads here reads it');
  const refused: [unknown, number, string][] = [
    [{ LINK2: { ref: 'market/prod/LINK' } }, 409, 'reference_to_reference'], [{ DATABASE_URL: { ref: 'market/prod/DATABASE_URL' } }, 409, 'reference_to_itself'],
    [{ DATABASE_URL: { ref: 'market/prod/FLAG' } }, 409, 'referenced'], [{ LINK2: { ref: 'market/prod/NOPE' } }, 404, 'unknown_key'],
    [{ LINK2: { ref: 'market/prod/STRIPE_KEY' } }, 403, 'no_access'], [{ LINK2: { ref: 'billing/prod/X' } }, 403, 'no_access'],
  ];
  for (const [values, code, reason] of refused) {
    const [got, said] = await patch('bo-cli', 'market/prod', values);
    assert.deepEqual([got, said.reason], [code, reason], JSON.stringify(values));
  }

  assert.deepEqual((await unlink('ada-cli', 'market/prod/LINK'))[0].slice(0, 1), [403], 'a viewer breaks nothing');
  const [[broke, broken]] = await unlink('bo-cli', 'market/prod/LINK');
  assert.equal(broke, 200, JSON.stringify(broken));
  assert.deepEqual({ ...broken, operationId: 'x' }, { operationId: 'x', reference: { holder: 'market/prod/LINK', source: 'market/prod/DATABASE_URL', state: 'broken' } });
  for (const path of ['market/prod/LINK', 'market/prod/DATABASE_URL', 'market/prod@me/LINK']) {
    const [[got, said]] = await unlink('bo-cli', path);
    assert.deepEqual([got, said.error, said.reason], [404, 'not_found', 'no_reference'], path);
  }
  world.memory.reads.clear();
  assert.deepEqual((await reveal('ada-cli', 'market/prod/LINK')).map((part, i) => (i === 0 ? part : (part as Body).reason)), [404, 'no_value']);
});

test('a key archived, brought back or filed, and a folder of keys renamed or emptied, is one change each', async () => {
  const dee = user('dee');
  await write(world, ...rows('roles', role(false, 'maintainer', ['secret.read', 'secret.write', 'secret.archive'])), ...rows('principals', principal(dee)),
    ...rows('grants', grant(dee, 'maintainer', { project: market })), ...rows('credentials', credential('dee-cli', dee, { lastUsedAt: new Date() })));
  const call = (label: string, method: string, path: string, body?: unknown) =>
    cost(() => answered(app.request(`/api/${path}`, as(label, { method, ...(body === undefined ? {} : { body: JSON.stringify(body) }) }))));
  const filed = async () => Object.fromEntries((await rowsOf<{ key: string; folder: string | null; archived: boolean }>(world.owner,
    sql`SELECT s.key, s.folder, s.archived_at IS NOT NULL AS archived FROM secrets s JOIN environments e ON e.id = s.environment_id WHERE e.slug = 'prod' AND s.key IN ('DATABASE_URL', 'FLAG', 'OLD') ORDER BY s.key`)).map((row) => [row.key, [row.folder, row.archived]]));

  const [[status, body]] = await call('dee-cli', 'PATCH', 'secrets/market/prod', { DATABASE_URL: null, API_KEY: 'k1' });
  assert.equal(status, 200, JSON.stringify(body));
  assert.deepEqual(body.keys, { API_KEY: { version: 1, sensitivity: 'secret' }, DATABASE_URL: { archived: true } });
  world.memory.reads.clear();
  assert.deepEqual((await reveal('dee-cli', 'market/prod/DATABASE_URL')).map((part, i) => (i === 0 ? part : (part as Body).reason)), [404, 'unknown_key']);
  assert.deepEqual((await call('bo-cli', 'PATCH', 'secrets/market/prod', { FLAG: null }))[0].map((part, i) => (i === 0 ? part : (part as Body).reason)), [403, 'no_access']);

  const [[back, brought]] = await call('dee-cli', 'PATCH', 'secrets/market/prod/DATABASE_URL', { archived: false, folder: 'db' });
  assert.equal(back, 200, JSON.stringify(brought));
  assert.deepEqual({ ...brought, operationId: 'x' }, { operationId: 'x', key: 'DATABASE_URL', archived: false, folder: 'db' });
  for (const key of ['FLAG', 'OLD']) assert.equal((await call('bo-cli', 'PATCH', `secrets/market/prod/${key}`, { folder: 'db' }))[0][0], 200, key);
  assert.deepEqual((await call('bo-cli', 'PATCH', 'secrets/market/prod/FLAG', { key: 'FLAG', folder: 'db' }))[0][1].folder, 'db');
  assert.deepEqual(await filed(), { DATABASE_URL: ['db', false], FLAG: ['db', false], OLD: ['db', true] });
  const refused: [string, string, unknown, number, string][] = [
    ['bo-cli', 'OLD', { archived: false }, 403, 'no_access'], ['ada-cli', 'FLAG', { folder: 'x' }, 403, 'no_access'], ['bo-cli', 'NOPE', { folder: 'x' }, 404, 'unknown_key'],
  ];
  for (const [label, key, patch, code, reason] of refused) {
    const [[got, said]] = await call(label, 'PATCH', `secrets/market/prod/${key}`, patch);
    assert.deepEqual([got, said.reason], [code, reason], `${label} ${key}`);
  }
  app.calls.length = 0;
  const unserved: [string, unknown, number][] = [
    ['market/prod/FLAG', { key: 'NEW_FLAG', folder: 'x' }, 400], ['market/prod/FLAG', { key: 'NEW_FLAG', archived: true }, 400], ['market/prod/FLAG', { key: 'not a key' }, 400], ['market/prod/FLAG', { inherit: 'yes' }, 400],
    ['market/prod/FLAG', {}, 400], ['market/prod/FLAG', { inherit: true, folder: 'x' }, 400], ['market/prod/FLAG', { folder: ' x' }, 400], ['market/prod/FLAG', { folder: '\ud800' }, 400], ['market/prod/FLAG', { archived: 'yes' }, 400], ['market/prod/FLAG', { sensitivity: 'plain' }, 400],
  ];
  for (const [path, patch, code] of unserved) assert.equal((await call('bo-cli', 'PATCH', `secrets/${path}`, patch))[0][0], code, `${path} ${JSON.stringify(patch)}`);
  assert.deepEqual(app.calls, []);

  assert.equal((await call('ada-cli', 'PATCH', 'folders/market/prod/db', { name: 'data' }))[0][0], 403);
  const behind = (folder: string) => world.owner.execute(sql`UPDATE secrets SET folder = ${folder} WHERE key = 'FLAG' AND environment_id = (SELECT e.id FROM environments e JOIN projects p ON p.id = e.project_id WHERE p.slug = 'market' AND e.slug = 'prod')`);
  await behind('hidden');
  const [[tampered, said]] = await call('bo-cli', 'PATCH', 'folders/market/prod/db', { name: 'data' });
  assert.deepEqual([tampered, said.error, said.reason], [409, 'conflict', 'unreadable']);
  await behind('db');
  assert.deepEqual(await filed(), { DATABASE_URL: ['db', false], FLAG: ['db', false], OLD: ['db', true] });
  const [[renamed, moved]] = await call('bo-cli', 'PATCH', 'folders/market/prod/db', { name: 'data' });
  assert.equal(renamed, 200, JSON.stringify(moved));
  assert.deepEqual({ ...moved, operationId: 'x' }, { operationId: 'x', folder: 'data', moved: ['DATABASE_URL', 'FLAG', 'OLD'] });
  assert.deepEqual(await filed(), { DATABASE_URL: ['data', false], FLAG: ['data', false], OLD: ['data', true] });
  const [[emptied, out]] = await call('bo-cli', 'DELETE', 'folders/market/prod/data');
  assert.deepEqual([emptied, out.folder, out.moved], [200, null, ['DATABASE_URL', 'FLAG', 'OLD']]);
  assert.deepEqual(await filed(), { DATABASE_URL: [null, false], FLAG: [null, false], OLD: [null, true] });
  const [[gone, why]] = await call('bo-cli', 'DELETE', 'folders/market/prod/data');
  assert.deepEqual([gone, why.error, why.reason], [404, 'not_found', 'no_folder']);
  app.calls.length = 0;
  const shapes: [string, string, unknown, number][] = [['PATCH', 'folders/market/prod/%20data', { name: 'x' }, 400], ['PATCH', 'folders/market/prod/data', { name: 'a/b' }, 400], ['PATCH', 'folders/market/prod/data', { name: '\ud800' }, 400]];
  for (const [method, path, input, code] of shapes) assert.equal((await call('bo-cli', method, path, input))[0][0], code, path);
  assert.deepEqual(app.calls, []);
});

test('a key renamed is one change, alone: the vault carries the name down', async () => {
  const call = (label: string, path: string, body: unknown) => cost(() => answered(app.request(`/api/secrets/${path}`, as(label, { method: 'PATCH', body: JSON.stringify(body) }))));
  const keys = async () => (await rowsOf<{ key: string }>(world.owner, sql`SELECT s.key FROM secrets s JOIN environments e ON e.id = s.environment_id WHERE e.slug = 'prod' AND s.key IN ('FLAG', 'NEW_FLAG') ORDER BY s.key`)).map((row) => row.key);
  const [[status, body]] = await call('bo-cli', 'market/prod/FLAG', { key: 'NEW_FLAG' });
  assert.equal(status, 200, JSON.stringify(body));
  assert.deepEqual({ ...body, operationId: 'x' }, { operationId: 'x', key: 'NEW_FLAG' });
  assert.deepEqual(await keys(), ['NEW_FLAG']);
  assert.deepEqual((await call('bo-cli', 'market/prod/NEW_FLAG', { key: 'NEW_FLAG' }))[0].slice(0, 1), [200]);
  const refused: [string, string, unknown, number, string][] = [
    ['ada-cli', 'market/prod/NEW_FLAG', { key: 'FLAG' }, 403, 'no_access'], ['bo-cli', 'market/prod/NEW_FLAG', { key: 'DATABASE_URL' }, 409, 'duplicate_key'],
    ['bo-cli', 'market/prod/NOPE', { key: 'X' }, 404, 'unknown_key'], ['bo-cli', 'market/prod/OLD', { key: 'X' }, 409, 'archived'],
    ['bo-cli', 'market/prod@me/NEW_FLAG', { key: 'X' }, 404, 'unknown_key'],
  ];
  for (const [label, path, patch, code, reason] of refused) {
    const [[got, said]] = await call(label, path, patch);
    assert.deepEqual([got, said.reason], [code, reason], `${label} ${path}`);
  }
  assert.deepEqual(await keys(), ['NEW_FLAG']);
});

test('a version restored is one change: the key\'s next version is the old value, as it was kept', async () => {
  const call = (label: string, path: string, body: unknown) => cost(() => answered(app.request(`/api/secrets/${path}/restore`, as(label, json(body)))));
  assert.equal((await answered(app.request('/api/secrets/market/prod', as('bo-cli', { method: 'PATCH', body: JSON.stringify({ DATABASE_URL: 'postgres://new' }) }))))[0], 200);
  const [[status, body]] = await call('bo-cli', 'market/prod/DATABASE_URL', { version: 1 });
  assert.equal(status, 200, JSON.stringify(body));
  assert.deepEqual({ ...body, operationId: 'x' }, { operationId: 'x', key: 'DATABASE_URL', version: 3, sensitivity: 'secret' });
  world.memory.reads.clear();
  assert.deepEqual((await reveal('ada-cli', 'market/prod/DATABASE_URL'))[1].values, { DATABASE_URL: 'postgres://märkt' });
  assert.deepEqual((await call('bo-cli', 'market/prod/STRIPE_KEY', { version: 1 }))[0][1].sensitivity, 'sensitive');
  const refused: [string, string, number, number, string][] = [
    ['ada-cli', 'DATABASE_URL', 1, 403, 'no_access'], ['bo-cli', 'DATABASE_URL', 9, 404, 'unknown_version'], ['bo-cli', 'NOPE', 1, 404, 'unknown_key'], ['bo-cli', 'OLD', 1, 409, 'archived'],
  ];
  for (const [label, key, version, code, reason] of refused) {
    const [[got, said]] = await call(label, `market/prod/${key}`, { version });
    assert.deepEqual([got, said.reason], [code, reason], `${label} ${key} ${version}`);
  }
  app.calls.length = 0;
  const shapes: [string, unknown, number][] = [
    ['market/prod/DATABASE_URL', {}, 400], ['market/prod/DATABASE_URL', { version: 0 }, 400], ['market/prod/DATABASE_URL', { version: 1.5 }, 400],
    ['market/prod/DATABASE_URL', { version: '1' }, 400], ['market/prod/DATABASE_URL', { version: 2 ** 31 }, 400], ['market/prod/DATABASE_URL', { version: 1, sensitivity: 'plain' }, 400],
  ];
  for (const [path, input, code] of shapes) assert.equal((await call('bo-cli', path, input))[0][0], code, `${path} ${JSON.stringify(input)}`);
  assert.deepEqual(app.calls, []);
});

test('a key pruned advances its minimum active version monotonically in one change', async () => {
  const call = (label: string, path: string, body: unknown) => cost(() => answered(app.request(`/api/secrets/${path}/prune`, as(label, json(body)))));
  assert.equal((await answered(app.request('/api/secrets/market/prod', as('bo-cli', { method: 'PATCH', body: JSON.stringify({ DATABASE_URL: 'postgres://v2' }) }))))[0], 200);
  const [[status, body], calls, statements] = await call('bo-cli', 'market/prod/DATABASE_URL', { minVersion: 2 });
  assert.equal(status, 200, JSON.stringify(body));
  assert.deepEqual([calls, statements], [['change'], 0]);
  assert.deepEqual({ ...body, operationId: 'x' }, { operationId: 'x', key: 'DATABASE_URL', minVersion: 2, currentVersion: 2 });
  assert.equal((await answered(app.request('/api/secrets/market/prod/DATABASE_URL/restore', as('bo-cli', json({ version: 1 })))))[0], 404);
  assert.equal((await answered(app.request('/api/secrets/market/prod', as('bo-cli', { method: 'PATCH', body: JSON.stringify({ DB_REF: { ref: 'market/prod/DATABASE_URL' } }) }))))[0], 200);
  const refused: [string, string, number, number, string, RegExp?][] = [
    ['ada-cli', 'DATABASE_URL', 2, 403, 'no_access'],
    ['bo-cli', 'DATABASE_URL', 1, 409, 'looser', /minVersion cannot move below its current floor/],
    ['bo-cli', 'DB_REF', 1, 409, 'is_reference', /prune its source/],
    ['bo-cli', 'DATABASE_URL', 9, 404, 'unknown_version'],
    ['bo-cli', 'NOPE', 1, 404, 'unknown_key'],
    ['bo-cli', 'OLD', 1, 409, 'archived'],
  ];
  for (const [label, key, minVersion, code, reason, pattern] of refused) {
    const [[got, said]] = await call(label, `market/prod/${key}`, { minVersion });
    assert.deepEqual([got, said.reason], [code, reason], `${label} ${key} ${minVersion}`);
    if (pattern !== undefined) assert.match(said.message as string, pattern, `${label} ${key} ${minVersion}`);
  }
  assert.equal((await answered(app.request('/api/secrets/market/prod@me', as('ada-cli', { method: 'PATCH', body: JSON.stringify({ OWN: 'v2' }) }))))[0], 200);
  const [[mineStatus, mineBody]] = await call('ada-cli', 'market/prod@me/OWN', { minVersion: 2 });
  assert.equal(mineStatus, 200, JSON.stringify(mineBody));
  assert.equal(mineBody.minVersion, 2);
  app.calls.length = 0;
  for (const bad of [{}, { minVersion: 0 }, { minVersion: -1 }, { minVersion: 1.5 }, { minVersion: '1' }, { minVersion: 2 ** 31 }, { minVersion: 1, extra: true }]) {
    assert.equal((await call('bo-cli', 'market/prod/DATABASE_URL', bad))[0][0], 400, JSON.stringify(bad));
  }
  assert.deepEqual(app.calls, []);
});

test("a write in `dev@me` is one change, in the caller's personal config of dev, made by its first value; and so is each thing asked of its keys", async () => {
  const call = (label: string, method: string, path: string, body?: unknown) =>
    cost(() => answered(app.request(`/api/${path}`, as(label, { method, ...(body === undefined ? {} : { body: JSON.stringify(body) }) }))));
  const values = async (label: string, path: string) => {
    world.memory.reads.clear();
    return (await reveal(label, path))[1].values;
  };
  const [[status, body]] = await call('bo-cli', 'PATCH', 'secrets/market/prod@me', { LOCAL: 'his', FLAG: 'off locally' });
  assert.equal(status, 200, JSON.stringify(body));
  assert.deepEqual(body.keys, { LOCAL: { version: 1, sensitivity: 'secret' }, FLAG: { version: 1, sensitivity: 'plain' } });
  assert.deepEqual(await values('bo-cli', 'market/prod@me'), { DATABASE_URL: 'postgres://märkt', FLAG: 'off locally', LOCAL: 'his' });
  assert.deepEqual(await values('bo-cli', 'market/prod'), { DATABASE_URL: 'postgres://märkt', FLAG: 'on' }, 'prod itself is as it was');
  assert.deepEqual(await values('ada-cli', 'market/prod@me'), { DATABASE_URL: 'postgres://märkt', FLAG: 'on', OWN: 'hers alone' }, "Ada's is hers");
  assert.deepEqual((await call('ada-cli', 'PATCH', 'secrets/market/prod@me', { OWN: 'hers again' }))[0][1].keys, { OWN: { version: 2, sensitivity: 'secret' } });
  assert.deepEqual((await call('ada-cli', 'PATCH', 'secrets/market/prod@me/OWN', { folder: 'mine' }))[0][1].folder, 'mine');
  assert.deepEqual((await call('ada-cli', 'POST', 'secrets/market/prod@me/OWN/restore', { version: 1 }))[0][1].version, 3);
  assert.deepEqual((await call('ada-cli', 'PATCH', 'folders/market/prod@me/mine', { name: 'local' }))[0][1].moved, ['OWN']);
  assert.deepEqual(await values('ada-cli', 'market/prod@me/OWN'), { OWN: 'hers alone' });
  const refused: [string, string, string, unknown, number, string][] = [
    [PERSONAL, 'PATCH', 'secrets/market/prod@me', { LOCAL: 'x' }, 403, 'no_access'], ['cy-cli', 'PATCH', 'secrets/market/prod@me/OWN', { folder: 'x' }, 404, 'unknown_key'],
    ['cy-cli', 'DELETE', 'folders/market/prod@me/local', undefined, 404, 'no_folder'], ['cy-cli', 'POST', 'secrets/market/prod@me/OWN/restore', { version: 1 }, 404, 'unknown_key'],
  ];
  for (const [label, method, path, input, code, reason] of refused) {
    const [[got, said]] = await call(label, method, path, input);
    assert.deepEqual([got, said.reason], [code, reason], `${label} ${method} ${path}`);
  }
});

test("a fork's key reset to what it inherits, and that undone, is one change each", async () => {
  const call = (label: string, path: string, body: unknown) => cost(() => answered(app.request(`/api/secrets/${path}`, as(label, { method: 'PATCH', body: JSON.stringify(body) }))));
  const values = async (path: string) => {
    world.memory.reads.clear();
    return (await reveal('bo-cli', path))[1].values;
  };
  assert.equal((await call('bo-cli', 'market/fork', { S_KEY: 'overridden' }))[0][0], 200);
  const [[status, body]] = await call('bo-cli', 'market/fork/S_KEY', { inherit: true });
  assert.equal(status, 200, JSON.stringify(body));
  assert.deepEqual({ ...body, operationId: 'x' }, { operationId: 'x', key: 'S_KEY', inherit: true });
  assert.deepEqual(await values('market/fork/S_KEY'), { S_KEY: 'staging only' });
  assert.equal((await call('bo-cli', 'market/fork/S_KEY', { inherit: false }))[0][0], 200);
  assert.deepEqual(await values('market/fork/S_KEY'), { S_KEY: 'overridden' });
  assert.equal((await call('ada-cli', 'market/prod@me', { DATABASE_URL: 'postgres://local' }))[0][0], 200);
  assert.equal((await call('ada-cli', 'market/prod@me/DATABASE_URL', { inherit: true }))[0][0], 200);
  world.memory.reads.clear();
  assert.deepEqual((await reveal('ada-cli', 'market/prod@me/DATABASE_URL'))[1].values, { DATABASE_URL: 'postgres://märkt' });
  const refused: [string, string, boolean, number, string][] = [
    ['bo-cli', 'market/fork/FINE', true, 409, 'not_inherited'], ['bo-cli', 'market/prod/FLAG', true, 409, 'not_inherited'], ['ada-cli', 'market/prod@me/OWN', true, 409, 'not_inherited'],
    ['ada-cli', 'market/fork/S_KEY', true, 403, 'no_access'],
  ];
  for (const [label, path, inherit, code, reason] of refused) {
    const [[got, said]] = await call(label, path, { inherit });
    assert.deepEqual([got, said.reason], [code, reason], `${label} ${path}`);
  }
});

test('a path is a route or it is not: its method, its segments and its body are held before any handler runs', async () => {
  const tried = async (path: string, init: RequestInit = {}) => {
    const response = await app.request(path, as('ada-cli', init));
    return [response.status, ((await response.json()) as Body).error, response.headers.get('allow')];
  };
  assert.deepEqual(await tried('/api/nope'), [404, 'not_found', null]);
  assert.deepEqual(await tried('/api/reveals'), [405, 'method_not_allowed', 'POST']);
  assert.deepEqual(await tried('/api/me', { method: 'POST' }), [405, 'method_not_allowed', 'GET']);
  assert.deepEqual(await tried('/api/%E0%A4%A'), [400, 'bad_request', null]);
  assert.deepEqual(await tried('/api/reveals', { method: 'POST', body: '{' }), [400, 'bad_request', null]);
  assert.deepEqual(await tried('/api/reveals', json({ path: 'market/prod', keys: [], extra: 1 })), [400, 'bad_request', null]);
  assert.deepEqual(await tried('/api/reveals', json({ path: 'market' })), [400, 'bad_request', null]);
  assert.deepEqual(await tried('/api/reveals', json({ path: 'market/prod', keys: Array.from({ length: 1001 }, (_, i) => `K${i}`) })), [400, 'bad_request', null]);
  assert.deepEqual(await tried('/api/secrets/market/prod', { method: 'PATCH', body: JSON.stringify(Object.fromEntries(Array.from({ length: 2001 }, (_, i) => [`K${i}`, 'x']))) }), [400, 'bad_request', null]);
  assert.deepEqual(await tried('/api/secrets/market/prod', { method: 'PATCH', body: JSON.stringify({ A: 'x'.repeat(1024 * 1024) }) }), [400, 'bad_request', null]);
  assert.deepEqual(app.calls, []);
  assert.deepEqual(await tried('/livez'), [200, undefined, null]);
  assert.deepEqual(await answered(app.request('/readyz')), [200, { ok: true }]);
  assert.equal((await app.request('/livez', { method: 'HEAD' })).status, 200);
  assert.deepEqual(await tried('/livez', { method: 'POST' }), [405, 'method_not_allowed', 'GET']);
  assert.deepEqual(await tried('/mcp', { method: 'POST' }), [404, 'not_found', null]);
});

test("who is asking, and where they hold something, scoped by the vault's answer", async () => {
  const me = (label: string) => answered(app.request('/api/me', as(label)));
  const [status, mine] = await me('ada-cli');
  assert.equal(status, 200, JSON.stringify(mine));
  assert.deepEqual(
    { principal: mine.principal, registered: mine.registered, instanceRole: mine.instanceRole, runsInstance: mine.runsInstance, canReadAudit: mine.canReadAudit, scope: mine.scope, credentialExpiresAt: mine.credentialExpiresAt },
    { principal: { type: 'user', id: 'ada@acme.example' }, registered: true, instanceRole: 'member', runsInstance: false, canReadAudit: false, scope: { projects: 'all', environments: 'all' }, credentialExpiresAt: '2027-01-01T00:00:00.000Z' },
  );
  assert.deepEqual(mine.environments, [
    { project: 'market', environment: 'fork', permissions: ['secret.read'] },
    { project: 'market', environment: 'prod', permissions: ['secret.read'] },
    { project: 'market', environment: 'prod@me', permissions: ['secret.read', 'secret.use', 'secret.write', 'secret.archive'] },
  ]);
  assert.deepEqual([mine.setsUpServices, mine.serviceSetup, mine.features, mine.personalToken], [false, null, { mcp: null, workloads: false }, null]);

  const [, bos] = await me('bo-cli');
  assert.deepEqual((bos.environments as { environment: string }[]).map((at) => at.environment), ['fork', 'prod', 'staging']);
  const params = (query: unknown) => new PgDialect().sqlToQuery(query as SQL).params;
  const [market] = await rowsOf<{ id: string }>(world.owner, sql`SELECT id FROM projects WHERE slug = 'market'`);
  app.executed.length = 0;
  await me('ada-cli');
  assert.deepEqual(params(app.executed.at(-1)), [[market!.id]]);
  const [, owner] = await me('cy-cli');
  assert.deepEqual(params(app.executed.at(-1)), []);
  assert.deepEqual([owner.runsInstance, owner.canReadAudit, owner.setsUpServices], [true, true, true]);
  assert.deepEqual((owner.environments as { project: string; environment: string }[]).map((at) => `${at.project}/${at.environment}`), ['billing/prod', 'market/fork', 'market/prod', 'market/staging']);
  const [, scoped] = await me(PERSONAL);
  assert.deepEqual([(scoped.environments as { environment: string; permissions: string[] }[]).find((at) => at.environment === 'prod')?.permissions, scoped.runsInstance], [['secret.read'], false]);
  assert.deepEqual([scoped.scope, bos.scope], [{ projects: { except: ['billing'] }, environments: 'all' }, { projects: { except: ['billing'] }, environments: 'all' }]);
  assert.deepEqual(await me('nobody'), [401, { error: 'unauthenticated', message: 'that credential is unknown, expired or revoked', reason: 'unauthenticated' }]);
});

test('an archived place is not listed, and a protected environment the vault\'s answer lacks is protected still, by its row', async () => {
  const listed = async () => ((await answered(app.request('/api/me', as('ada-cli'))))[1].environments as { environment: string }[]).map((at) => at.environment);
  await world.owner.execute(sql`UPDATE environments SET mac = decode(repeat('00', 36), 'hex') WHERE slug = 'staging'`);
  world.memory.callers.clear();
  assert.deepEqual(await listed(), ['fork', 'prod', 'prod@me']);
  await world.owner.execute(sql`UPDATE environments SET archived_at = now() WHERE slug = 'prod' AND project_id = (SELECT id FROM projects WHERE slug = 'market')`);
  assert.deepEqual(await listed(), ['fork']);
  const owners = async () => ((await answered(app.request('/api/me', as('cy-cli'))))[1].environments as { project: string; environment: string }[]).map((at) => `${at.project}/${at.environment}`);
  assert.deepEqual(await owners(), ['billing/prod', 'market/fork', 'market/staging']);
  await world.owner.execute(sql`UPDATE projects SET archived_at = now() WHERE slug = 'billing'`);
  assert.deepEqual(await owners(), ['market/fork', 'market/staging']);
});

test("a personal config's values are its owner's alone, whatever anyone else holds; what else is asked of it is asked of its parent", async () => {
  const called = async (label: string) => {
    const who = await app.vault.caller({ token: createHash('sha256').update(label).digest('hex'), proof: null, request: null, ip: null });
    assert.ok(!('refused' in who));
    return who;
  };
  const [project] = await rowsOf<{ id: string }>(world.owner, sql`SELECT id FROM projects WHERE slug = 'market'`);
  const [prod] = await rowsOf<{ id: string }>(world.owner, sql`SELECT id FROM environments WHERE slug = 'prod' AND project_id = ${project!.id}`);
  const config = (owner: string) => placeOf({ id: project!.id }, { id: randomUUID(), slug: 'prod-x', protected: false, owner, parent: { id: prod!.id, slug: 'prod', protected: false } });
  const [hers, owners] = [await called('ada-cli'), await called('cy-cli')];
  assert.deepEqual([can(hers, 'secret.read', config(ada)), can(hers, 'secret.write', config(ada)), can(hers, 'audit.read', config(ada))], [true, true, false]);
  assert.deepEqual([can(owners, 'secret.read', config(ada)), can(owners, 'secret.write', config(ada)), can(owners, 'audit.read', config(ada))], [false, false, true]);
  const [staging] = await rowsOf<{ id: string }>(world.owner, sql`SELECT id FROM environments WHERE slug = 'staging'`);
  const of = (parent: { id: string; slug: string; protected: boolean }) => placeOf({ id: project!.id }, { id: randomUUID(), slug: `${parent.slug}-x`, protected: false, owner: ada, parent });
  assert.equal(can(hers, 'secret.read', of({ id: staging!.id, slug: 'staging', protected: true })), false);
  assert.deepEqual([can(hers, 'secret.read', of({ id: prod!.id, slug: 'prod', protected: false })), can(hers, 'secret.read', of({ id: prod!.id, slug: 'prod', protected: true }))], [true, false]);
});

test("a page's render asks the vault who its visitor is once, for all its calls, and changes nothing", async () => {
  const session = { headers: { cookie: `${SESSION}=${BROWSER}; theme=dark` } };
  const [response, calls, statements] = await cost(() => app.render(session, async ({ client, cspNonce }) => {
    const [first, second] = await Promise.all([client.me(), client.me()]);
    const change = await client.secrets.set('market/prod', { API_KEY: 'x' }).then(() => 'written', (error: unknown) => (error instanceof CoffreError ? error.code : String(error)));
    return { same: JSON.stringify(first) === JSON.stringify(second), who: first.principal.id, change, nonce: cspNonce.length > 0 };
  }));
  assert.deepEqual(await response.json(), { same: true, who: 'bo@acme.example', change: 'cross_origin', nonce: true });
  assert.deepEqual([calls, statements], [['caller'], 2]);
  const anonymous = await cost(() => app.render({}, ({ client }) => client.me().then(() => 'answered', (error: unknown) => (error instanceof CoffreError ? error.code : String(error)))));
  assert.deepEqual([await anonymous[0].json(), anonymous[1]], ['unauthenticated', []]);
});

test("a page's render reads how the instance signs in, as every page's shell does, with no session and nothing asked of the vault", async () => {
  const [out, outCalls, outStatements] = await cost(() => app.render({}, async ({ client }) => client.auth()));
  assert.deepEqual([out.status, ((await out.json()) as { access: unknown }).access, outCalls, outStatements], [200, null, [], 0]);
  const session = { headers: { cookie: `${SESSION}=${BROWSER}` } };
  const [shell, calls] = await cost(() => app.render(session, async ({ client }) => Promise.all([client.auth(), client.me()]).then(([auth, me]) => [auth.signin?.providers.map((provider) => provider.id), me.principal.id])));
  assert.deepEqual([await shell.json(), calls], [[['github'], 'bo@acme.example'], ['caller']]);
});

test('below its migrations the app serves nothing but its health, and asks the vault nothing', async () => {
  const below = await openApp({ database: 'postgres' });
  try {
    const api = await below.request('/api/me', as('ada-cli'));
    assert.deepEqual([api.status, ((await api.json()) as Body).error, api.headers.get('retry-after'), api.headers.has('content-security-policy')], [503, 'migrating', '30', true]);
    const page = await below.request('/projects', { headers: { accept: 'text/html' } });
    assert.deepEqual([page.status, page.headers.get('content-type')], [503, 'text/html; charset=utf-8']);
    assert.match(await page.text(), /coffre migrate/);
    assert.equal((await below.request('/livez')).status, 200);
    assert.deepEqual(await answered(below.request('/readyz')), [503, { ok: false }]);
    assert.deepEqual(below.calls, []);
  } finally {
    await below.close();
  }
});

test('behind Cloudflare Access the API takes no bearer token, nor an assertion that does not verify: 401, and the vault is asked nothing', async () => {
  const behind = await openApp({ auth: cloudflareAccess({ teamDomain: 'acme.cloudflareaccess.com', audience: 'a'.repeat(64) }) });
  try {
    const answers = await Promise.all([
      behind.request('/api/me', { headers: { 'cf-access-jwt-assertion': 'ada-cli' } }),
      behind.request('/api/me', as('ada-cli')),
    ]);
    for (const response of answers) assert.deepEqual([response.status, ((await response.json()) as Body).error], [401, 'unauthenticated']);
    assert.deepEqual(behind.calls, []);
  } finally {
    await behind.close();
  }
});

test("each of 0.14.7's routes not served yet answers 501, not 404, and asks the vault nothing", async () => {
  const sample: Record<string, string> = { project: 'market', environment: 'prod', member: 'ada@acme.example', target: 'market' };
  for (const key of Object.keys(unservedRoutes)) {
    const [method, pattern] = key.split(' ') as [string, string];
    const path = pattern.replace(/:(\w+)/g, (_, name: string) => sample[name] ?? randomUUID());
    const [[status, body], calls, statements] = await cost(() => answered(app.request(`/api${path}`, as('ada-cli', method === 'GET' ? {} : { method, body: '{}' }))));
    assert.deepEqual([status, body.error, calls, statements], [501, 'not_implemented', [], 0], key);
    assert.match(String(body.message), /is not served yet$/, key);
  }
});

test('the projects a page reads are those its caller reaches: every one for whoever runs the instance or holds a role across it', () => {
  const holds = (more: Partial<Called['holds']>): Called => ({
    passkeys: { policy: 'off', enrolled: false, confirmedAt: null },
    principal: ada,
    credential: { id: 'c', kind: 'cli', expiresAt: '', label: null },
    holds: { role: 'member', scope: { projects: 'all', environments: 'all' }, grants: [], credentialScope: null, service: false, kind: 'person', policy: DEFAULT_POLICY, ...more },
  });
  assert.deepEqual(projectsReached(holds({})), []);
  assert.deepEqual(projectsReached(holds({ grants: [{ projectId: 'p1', environmentId: null, role: 'viewer' }, { projectId: 'p2', environmentId: 'e1', role: 'viewer' }, { projectId: 'p1', environmentId: 'e2', role: 'viewer' }] })), ['p1', 'p2']);
  assert.equal(projectsReached(holds({ role: 'owner' })), null);
  assert.deepEqual(projectsReached(holds({ role: 'owner', credentialScope: [{ projectId: 'p3', environmentId: null, role: 'viewer' }] })), ['p3']);
  assert.deepEqual(projectsReached(holds({ role: 'auditor', scope: { projects: { except: ['p4'] }, environments: 'all' }, credentialScope: [{ projectId: 'p3', environmentId: null, role: 'viewer' }] })), ['p3', 'p4']);
  assert.deepEqual(projectsReached(holds({ role: 'auditor', scope: { projects: { only: ['p4'] }, environments: 'all' } })), ['p4']);
  assert.equal(projectsReached(holds({ role: 'auditor', scope: { projects: { except: ['p4'] }, environments: 'all' } })), null);
  assert.equal(projectsReached(holds({ role: 'auditor' })), null);
});
