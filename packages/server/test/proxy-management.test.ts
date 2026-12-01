import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { after, before, test } from 'node:test';
import { CoffreError, createClient } from '@coffre/client';
import { generateToken } from '@coffre/core/identity';
import { proxyRoutesDigest } from '@coffre/core/vault';
import { credential, emptyDatabase, environment, grant, identity, instance, principal, project, role, rows, secret, value, write } from '@coffre/vault/testing';
import { basic, credentialProxy } from '../src/proxy.ts';
import { type Definition } from '../src/plugins/definition.ts';
import { openApp, PUBLIC_URL, SESSION } from './app-fixture.ts';

const app = await openApp({ plugins: [credentialProxy({ credentials: {
  fixed: { upstream: 'https://code.example', inject: basic('{USER}', 'deployment-password') },
} })] });
const owner = 'user:owner';
const projectRow = project('market');
const dev = environment(projectRow, 'dev');
const handle = generateToken('handle');
const empty = proxyRoutesDigest([]);
const hash = (text: string) => createHash('sha256').update(text).digest('hex');
const hmac = { kind: 'hmac', key: 'TOKEN', encoding: 'hex' } as const;
const forwarded = { kind: 'credential', name: 'forward', upstream: 'https://one.example', inject: { kind: 'header', name: 'x-key', template: '{TOKEN}' } } as const;

before(async () => {
  await emptyDatabase(app.world.owner);
  const login = identity(owner);
  await write(app.world, ...rows('policy', instance()), ...rows('roles', role(true, 'owner', ['secret.read', 'secret.use']), role(true, 'member', []), role(true, 'admin', []), role(false, 'developer', ['secret.read', 'secret.use'])),
    ...rows('principals', principal(owner, { role: 'owner' }), principal('user:scoped', { role: 'owner', scope: JSON.stringify({ projects: { only: [projectRow.id] }, environments: 'all' }) }), principal('user:dev'), principal('user:admin', { role: 'admin' }), principal('token:ci')),
    ...rows('projects', projectRow), ...rows('environments', dev), ...rows('identities', login),
    ...rows('secrets', value(app.world, secret(dev, 'TOKEN'), 'vault-value')),
    ...rows('grants', grant(owner, 'developer', { project: projectRow }), grant('user:dev', 'developer', { project: projectRow })),
    ...rows('credentials', credential('owner', owner), credential('web', owner, { kind: 'browser', identityId: login.id }),
      credential('scoped', 'user:scoped'), credential('pat', owner, { kind: 'personal' }), credential('admin', 'user:admin'), credential('dev', 'user:dev'), credential('ci', 'token:ci'),
      credential(handle, owner, { kind: 'handle', scope: JSON.stringify([{ projectId: projectRow.id, environmentId: dev.id, role: 'developer' }]), places: JSON.stringify([{ environmentId: dev.id, personal: false }]) })));
});
after(() => app.close());

function client(label: string) {
  const headers: HeadersInit = label === 'web' ? { cookie: `${SESSION}=web`, 'sec-fetch-site': 'same-origin' } : { authorization: `Bearer ${label}` };
  return createClient({ url: PUBLIC_URL, headers: () => headers, transport: async (req) => app.request(req.url, {
    method: req.method, headers: req.headers, body: req.body ? await req.text() : undefined,
  }) }).proxy;
}
const cli = client('owner');
const refused = (status: number, reason?: string) => (error: unknown) =>
  error instanceof CoffreError && error.status === status && (reason === undefined || error.reason === reason);

test('only Owner sessions list and edit proxy routes', async () => {
  for (const label of ['dev', 'admin', 'ci', 'pat', 'scoped']) {
    const proxy = client(label);
    await assert.rejects(proxy.list(), refused(403));
    await assert.rejects(proxy.save('forward', { definition: forwarded, digest: empty }), refused(403));
    await assert.rejects(proxy.remove('forward', { digest: empty }), refused(403));
  }
  const listed = await cli.list();
  assert.equal(listed.digest, empty);
  assert.deepEqual(listed.routes.map(({ name, source, digest, savedBy, savedAt }) => ({ name, source, digest, savedBy, savedAt })), [{ name: 'fixed', source: 'code', digest: null, savedBy: null, savedAt: null }]);
  assert.ok(!JSON.stringify(listed).includes('deployment-password'));
  const browser = client('web');
  const saved = await browser.save('forward', { definition: forwarded, digest: empty });
  assert.equal((await browser.remove('forward', { digest: saved.digest })).digest, empty);
});

test('each kind can be created, updated and removed with the digest of the listed table', async () => {
  const all: Definition[] = [forwarded, { kind: 'tunnel', name: 'db', key: 'DB' }, { kind: 'signer', name: 'sign', signer: hmac },
    { kind: 'verifier', name: 'verify', verifier: hmac }, { kind: 'cipher', name: 'aes', cipher: { kind: 'aes-gcm', key: 'KEY', keyEncoding: 'hex' } }];
  for (const definition of all) {
    const name = definition.name;
    const saved = await cli.save(name, { definition, digest: empty });
    const listing = await cli.list();
    assert.equal(listing.digest, saved.digest);
    const row = listing.routes.find((route) => route.name === name)!;
    assert.deepEqual(row, { definition, name, kind: definition.kind, source: 'database', digest: saved.routeDigest, savedAt: saved.savedAt, savedBy: owner });
    assert.equal(hash(JSON.stringify(row.definition)), saved.routeDigest);
    const edited = JSON.parse(JSON.stringify(definition).replace('one.example', 'two.example').replace('"DB"', '"OTHER_DB"').replace('"TOKEN"', '"OTHER_TOKEN"').replace('"KEY"', '"OTHER_KEY"')) as Definition;
    const updated = await cli.save(name, { definition: edited, digest: saved.digest });
    assert.notEqual(updated.digest, saved.digest);
    await assert.rejects(cli.save(name, { definition, digest: saved.digest }), refused(409, 'stale'));
    await assert.rejects(cli.remove(name, { digest: saved.digest }), refused(409, 'stale'));
    assert.equal((await cli.remove(name, { digest: updated.digest })).digest, empty);
  }
});

test('invalid definitions and route conflicts leave the table intact', async () => {
  const aws = { kind: 'sigv4', accessKeyId: '{ACCESS_ID}', secretAccessKey: '{SECRET}', region: 'us-east-1', service: 's3' } as const;
  const cases: [string, Definition, number][] = [
    ['BAD', { ...forwarded, name: 'BAD' }, 400], ['other', forwarded, 400],
    ['forward', { ...forwarded, upstream: 'http://example.org' }, 400],
    ['forward', { ...forwarded, inject: basic('{USER}', 'literal') }, 400],
    ['forward', { ...forwarded, inject: { kind: 'header', name: 'authorization', template: 'no-key' } }, 400],
    ['forward', { ...forwarded, inject: { ...aws, secretAccessKey: 'literal' } }, 400],
    ['forward', { ...forwarded, inject: { ...aws, sessionToken: 'literal' } }, 400],
    ['forward', { ...forwarded, paths: ['/' + 'é'.repeat(4100)] }, 400],
    ['forward', { ...forwarded, rules: [{ verdict: 'allow', methods: '*', path: 'relative' }] }, 400],
    ['forward', { ...forwarded, inject: { kind: 'header', name: 'x-user', template: '{USER}' }, placeholder: { kind: 'prefix', prefix: 'sk_' } }, 409],
    ['fixed', { ...forwarded, name: 'fixed' }, 409], ['market', { ...forwarded, name: 'market' }, 409],
  ];
  for (const [name, definition, status] of cases) await assert.rejects(cli.save(name, { definition, digest: empty }), refused(status), name);
  await assert.rejects(cli.remove('absent', { digest: empty }), refused(404, 'unknown_route'));
  await assert.rejects(cli.remove('fixed', { digest: empty }), refused(409));
  assert.equal((await cli.list()).digest, empty);
});

test('stored routes confirm their revision on forward and compute, and the table on a plan', async (t) => {
  const upstreams: string[] = [];
  t.mock.method(globalThis, 'fetch', async (url: URL, init: RequestInit) => {
    upstreams.push(url.hostname);
    assert.equal(new Headers(init.headers).get('x-key'), 'vault-value');
    return Response.json({ ok: true });
  });
  const forward = () => app.request('/use/market/dev/forward/path', { headers: { 'x-key': handle } });
  const compute = () => app.request('/compute/market/dev', { method: 'POST', headers: { authorization: `Bearer ${handle}`, 'content-type': 'application/json' }, body: JSON.stringify({ sign: { credential: 'mac', message: 'eA' } }) });
  const plan = () => app.request('/use/market/dev', { headers: { authorization: `Bearer ${handle}` } });
  async function mismatch(request: () => Promise<Response>) {
    const response = await request();
    assert.equal(response.status, 503);
    assert.equal((await response.json()).reason, 'route_changed');
    assert.ok(response.headers.has('retry-after'));
  }
  const outOfBand = async (name: string, definition: string | null, routes: string) => {
    const saved = await app.vault.change({ token: hash('owner'), proof: null, ip: null, request: crypto.randomUUID(), op: 'proxy.save', name, definition, routes });
    assert.ok(!('refused' in saved));
    // Expire the vault's remembered use while the app still has its settled snapshot.
    app.world.memory.reads.clear();
  };
  const saved = await cli.save('forward', { definition: forwarded, digest: empty });
  assert.equal((await forward()).status, 200);
  const vaultReads = t.mock.method(app.world.db, 'execute');
  const vaultTransactions = t.mock.method(app.world.db, 'transaction');
  const appStatements = app.statements;
  assert.equal((await forward()).status, 200);
  assert.deepEqual([app.statements - appStatements, vaultReads.mock.callCount(), vaultTransactions.mock.callCount()], [0, 0, 0], 'no app or vault SQL on a warm stored forward');
  assert.equal((app.inputs.at(-1) as { route: string }).route, saved.routeDigest);
  const updated = await cli.save('forward', { definition: { ...forwarded, upstream: 'https://two.example' }, digest: saved.digest });
  assert.equal((await forward()).status, 200);
  assert.deepEqual(upstreams, ['one.example', 'one.example', 'two.example']);
  await outOfBand('forward', null, updated.digest);
  await mismatch(forward);
  assert.equal((await forward()).status, 404);
  const signer = { name: 'mac', kind: 'signer', signer: hmac } as const;
  await outOfBand('mac', JSON.stringify(signer), empty);
  await mismatch(plan);
  assert.equal((await plan()).status, 200);
  const signed = await compute();
  assert.equal(signed.status, 200, await signed.clone().text());
  assert.equal((await signed.json()).signature, createHmac('sha256', 'vault-value').update('x').digest('hex'));
  const before = [app.statements, vaultReads.mock.callCount(), vaultTransactions.mock.callCount()];
  assert.equal((await compute()).status, 200);
  assert.deepEqual([app.statements, vaultReads.mock.callCount(), vaultTransactions.mock.callCount()], before, 'no app or vault SQL on a warm stored compute');
  await outOfBand('mac', null, (await cli.list()).digest);
  await mismatch(compute);
  assert.notEqual((await compute()).status, 200);
});
