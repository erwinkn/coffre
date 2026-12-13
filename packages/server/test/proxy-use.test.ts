import assert from 'node:assert/strict';
import { createHash, Hash } from 'node:crypto';
import { after, mock, beforeEach, test } from 'node:test';

import { bodyDigest, contentDigest, createProof, generateProofKey, thumbprint, UNSIGNED_BODY, type ProofKey } from '@coffre/client/dpop';
import { proxyRoutesDigest } from '@coffre/core/vault';
import { generateToken, github, hashToken, signin, type WorkloadAlert } from '@coffre/core/identity';
import { amend, binding, credential, emptyDatabase, environment, grant, instance, principal, project, role, rows, secret, session, value, write } from '@coffre/vault/testing';
import { sql } from 'drizzle-orm';

import { processGates, type Gates } from '../src/gate.ts';
import { basic, header, sigv4, type Egress } from '../src/plugins/credential-proxy.ts';
import { routedCredential } from '../src/db/queries/sessions.ts';
import { bindingCompute, bindingRoute, pluginRoute, routed, WorkloadRefused, type CoffrePlugin } from '../src/plugins.ts';
import { createRuntime, type CoffreRuntime } from '../src/runtime.ts';
import { resolveConfig } from '../src/config.ts';
import { processLimits } from '../src/workloads/limits.ts';
import { testProxy } from './proxy-source.ts';
import { openApp, PUBLIC_URL } from './app-fixture.ts';

const ADA = 'user:ada';
const DEPLOY = 'token:deploy';
const SID = 'AC0123456789abcdef';
const TOKEN = 'twilio-auth-token-0123';
const STRIPE = 'sk_live_0123456789';

const sent: { url: URL; headers: Headers }[] = [];
let answer: (url: URL, headers: Headers) => Response = () => Response.json({ ok: true });
const egress: Egress = {
  async fetch(input, init) {
    const headers = new Headers(init.headers);
    sent.push({ url: input, headers });
    return answer(input, headers);
  },
};
const upstreamFetch = mock.method(globalThis, 'fetch', egress.fetch);
after(() => upstreamFetch.mock.restore());

const proxy = testProxy({
  credentials: {
    twilio: { upstream: 'https://api.twilio.example/2010-04-01', inject: basic('{TWILIO_SID}', '{TWILIO_TOKEN}') },
    stripe: { upstream: 'https://api.stripe.example/v1', inject: header('authorization', 'Bearer {STRIPE_KEY}'), limit: { perMinute: 3 } },
    s3: { upstream: 'https://s3.eu-west-3.example', inject: sigv4({ accessKeyId: '{TWILIO_SID}', secretAccessKey: '{TWILIO_TOKEN}', region: 'eu-west-3', service: 's3' }) },
  },
});

let held = processGates();
const asked: string[] = [];
const gates: Gates = (service) => {
  asked.push(service);
  return held(service);
};

const alerts: WorkloadAlert[] = [];
const auth = signin({ providers: [github({ clientId: 'gh-id', clientSecret: 'gh-secret' })], workloads: { limits: processLimits(), alert: (alert) => alerts.push(alert) } });
const counted: CoffrePlugin = {
  name: 'counted',
  routes: {
    prefix: '/counted',
    fetch: async () => new Response(null, { status: 404 }),
    socket: async (request, context) => {
      try {
        await context.workload(request, { place: null, counts: [{ key: 'counted per minute', windowMs: 60_000, most: 1 }] });
        return new Response('admitted');
      } catch (error) {
        if (error instanceof WorkloadRefused) return error.response;
        throw error;
      }
    },
  },
};
const app = await openApp({ auth, workloads: {}, gates, plugins: [proxy, counted] });
const { world } = app;
after(() => app.close());

const market = project('market');
const prod = environment(market, 'prod');
const staging = environment(market, 'staging');
const ON_PROD = JSON.stringify([{ projectId: market.id, environmentId: prod.id, role: 'viewer' }]);

let handle: string;
let handleId: string;
let deploy: { token: string; key: ProofKey; id: string };

beforeEach(async () => {
  await emptyDatabase(world.owner);
  for (const kept of [world.memory.reads, world.memory.callers, world.memory.logged, world.memory.touched, world.refused]) kept.clear();
  held = processGates();
  sent.length = 0;
  answer = () => Response.json({ ok: true });
  handle = generateToken('handle');
  const handleRow = credential(handle, ADA, { kind: 'handle', scope: ON_PROD, places: JSON.stringify([{ environmentId: prod.id, personal: false }]), expiresAt: new Date(Date.now() + 3_600_000) });
  handleId = handleRow.id;
  const key = await generateProofKey();
  const token = generateToken('workload');
  const deployBinding = binding(DEPLOY, { policy: '{}', scope: ON_PROD });
  const sessionRow = session(token, deployBinding, { jkt: await thumbprint(key.jwk), scope: ON_PROD, places: JSON.stringify([{ environmentId: prod.id }]), expiresAt: new Date(Date.now() + 3_600_000) });
  deploy = { token, key, id: sessionRow.id };
  await write(
    world,
    ...rows('policy', instance()),
    ...rows('roles', role(true, 'owner', ['secret.read']), role(true, 'member', []), role(false, 'developer', ['secret.read', 'secret.use', 'secret.write']), role(false, 'viewer', ['secret.read', 'secret.use'])),
    ...rows('projects', market),
    ...rows('environments', prod, staging),
    ...rows('principals', principal(ADA), principal(DEPLOY), principal('token:other')),
    ...rows('grants', grant(ADA, 'developer', { project: market }), grant(DEPLOY, 'developer', { project: market })),
    ...rows('secrets', value(world, secret(prod, 'TWILIO_SID'), SID, { plain: true }), value(world, secret(prod, 'TWILIO_TOKEN'), TOKEN), value(world, secret(prod, 'STRIPE_KEY'), STRIPE, { sensitive: true })),
    ...rows('bindings', deployBinding),
    ...rows('credentials', handleRow, sessionRow),
  );
  await app.request('/livez');
  await app.request('/api/me', { headers: { authorization: 'Bearer nobody' } });
  app.calls.length = 0;
  asked.length = 0;
  await app.request('/use');
});

async function cost<T>(run: () => Promise<T>): Promise<[T, string[], number, string[]]> {
  const [calls, statements, gated] = [app.calls.length, app.statements, asked.length];
  const result = await run();
  return [result, app.calls.slice(calls), app.statements - statements, asked.slice(gated)];
}

const basicOf = (user: string, password: string) => `Basic ${Buffer.from(`${user}:${password}`).toString('base64')}`;

const throughTwilio = (path: string) => app.request(path, { headers: { authorization: basicOf(handle, handle) } });

async function asDeploy(path: string, options: { nonce?: string | null; jti?: string } = {}): Promise<Response> {
  const url = `${PUBLIC_URL}${path}`;
  const nonce = options.nonce === null ? undefined : (options.nonce ?? (await held(DEPLOY).nonce()));
  const signed = { 'x-request': 'one' };
  const proof = await createProof(deploy.key, { method: 'GET', url, token: deploy.token, ...(nonce === undefined ? {} : { nonce }), content: { headers: signed, body: await bodyDigest(new Uint8Array()) }, ...(options.jti === undefined ? {} : { jti: options.jti }) });
  return app.request(path, { headers: { authorization: `DPoP ${deploy.token}`, dpop: proof, ...signed } });
}

async function deploySocket(path: string): Promise<Response> {
  const url = `${PUBLIC_URL}${path}`;
  const proof = await createProof(deploy.key, { method: 'GET', url, token: deploy.token, nonce: await held(DEPLOY).nonce() });
  const answer = await app.socket(path, { headers: { authorization: `DPoP ${deploy.token}`, dpop: proof, upgrade: 'websocket' } });
  assert.ok(answer instanceof Response);
  return answer;
}

const failed = async (response: Response) => [response.status, ((await response.json()) as { reason?: string }).reason];

test("a handle's request: the stable URL reads its row for the place, then one use; naming the place, the use alone; nothing is kept", async () => {
  const [stable, calls, statements] = await cost(() => throughTwilio('/use/twilio/Accounts.json'));
  assert.equal(stable.status, 200, await stable.clone().text());
  assert.deepEqual([calls, statements], [['use'], 1]);
  assert.equal(sent.at(-1)!.url.href, 'https://api.twilio.example/2010-04-01/Accounts.json');
  assert.equal(sent.at(-1)!.headers.get('authorization'), basicOf(SID, TOKEN), 'the real values in, the handle gone');

  const [named, namedCalls, namedStatements] = await cost(() => throughTwilio('/use/market/prod/twilio/Accounts.json'));
  assert.equal(named.status, 200);
  assert.deepEqual([namedCalls, namedStatements], [['use'], 0]);

  const [, againCalls] = await cost(() => throughTwilio('/use/market/prod/twilio/Accounts.json'));
  assert.deepEqual(againCalls, ['use']);
});

test('a handle revoked stops its next request, with no value kept to serve it', async () => {
  assert.equal((await throughTwilio('/use/twilio/Accounts.json')).status, 200);
  await amend(world, 'credentials', sql`id = ${handleId}`, { revokedAt: new Date(), revokedBy: ADA });
  world.memory.reads.clear();
  world.memory.callers.clear();
  const before = sent.length;
  const [status] = await failed(await throughTwilio('/use/market/prod/twilio/Accounts.json'));
  assert.equal(status, 401);
  assert.equal(sent.length, before, 'nothing went upstream');
});

test("an upstream's answer comes back with the values it echoes redacted, but a plain one, which is no secret", async () => {
  answer = (_url, headers) => Response.json({ sid: SID, token: TOKEN, auth: headers.get('authorization') });
  const echoed = (await (await throughTwilio('/use/twilio/Accounts.json')).json()) as { sid: string; token: string };
  assert.equal(echoed.sid, SID, 'the plain value, intact');
  assert.equal(echoed.token, '[redacted by coffre]');

  answer = () => Response.json({ key: STRIPE });
  const stripe = await app.request('/use/stripe/charges', { headers: { authorization: `Bearer ${handle}` } });
  assert.equal(stripe.status, 200, await stripe.clone().text());
  assert.equal(sent.at(-1)!.headers.get('authorization'), `Bearer ${STRIPE}`);
  assert.deepEqual(await stripe.json(), { key: '[redacted by coffre]' });
});

test("a handle's row edited to name another place routes there, and the vault, which sealed its places, opens nothing", async () => {
  await world.owner.execute(sql`UPDATE credentials SET places = ${JSON.stringify([{ environmentId: staging.id, personal: false }])} WHERE id = ${handleId}`);
  await write(world, ...rows('secrets', value(world, secret(staging, 'TWILIO_SID'), 'ACstaging', { plain: true }), value(world, secret(staging, 'TWILIO_TOKEN'), 'staging-token')));
  const [status] = await failed(await throughTwilio('/use/twilio/Accounts.json'));
  assert.equal(status, 401);
  assert.equal(sent.length, 0);
  await world.owner.execute(sql`UPDATE credentials SET places = 'not json' WHERE id = ${handleId}`);
  assert.equal((await throughTwilio('/use/twilio/Accounts.json')).status, 409);
});

test("a session's request: one statement finds its gate, key and place; the gate takes the proof once and counts the credential; then one use; the answer carries the nonce", async () => {
  const [first, firstCalls, firstStatements, firstGates] = await cost(() => asDeploy('/use/stripe/charges', { nonce: null }));
  assert.deepEqual(await failed(first.clone()), [401, 'use_dpop_nonce']);
  assert.deepEqual([firstCalls, firstStatements, firstGates], [[], 1, [DEPLOY]]);

  const [ok, calls, statements, gated] = await cost(() => asDeploy('/use/stripe/charges'));
  assert.equal(ok.status, 200, `${await ok.clone().text()} ${JSON.stringify([calls, statements, gated])}`);
  assert.deepEqual([calls, statements, gated], [['use'], 0, [DEPLOY]]);
  assert.equal(ok.headers.get('dpop-nonce'), await held(DEPLOY).nonce());
  const out = sent.at(-1)!;
  assert.equal(out.headers.get('authorization'), `Bearer ${STRIPE}`);
  assert.equal(out.headers.get('x-request'), 'one', 'a header the proof signs goes on');
  assert.equal(out.headers.get('dpop'), null);

  const jti = Buffer.alloc(16, 7).toString('base64url');
  const named = await asDeploy('/use/market/prod/stripe/charges', { jti });
  assert.equal(named.status, 200, await named.clone().text());
  const [again, againCalls] = await cost(() => asDeploy('/use/market/prod/stripe/charges', { jti }));
  assert.deepEqual([...(await failed(again)), againCalls], [401, 'replayed', []]);

  assert.equal((await asDeploy('/use/stripe/charges')).status, 200);
  const [limited, limitedCalls] = await cost(() => asDeploy('/use/stripe/charges'));
  assert.deepEqual([...(await failed(limited)), limitedCalls], [429, 'limit', []]);
  assert.deepEqual(alerts.map(({ kind, service, binding, session, ip }) => ({ kind, service, binding, session, ip })), [{ kind: 'limit', service: DEPLOY, binding: null, session: deploy.id, ip: '192.0.2.7' }]);
  assert.match(alerts[0]!.text, /^deploy is past its limit for stripe per minute, from 192\.0\.2\.7: refused for \d+ s$/);
  assert.deepEqual(await failed(await asDeploy('/use/stripe/charges')), [429, 'limit']);
  assert.equal(alerts.length, 1);
});

test("a plugin's WebSocket past its count: the first refusal alerts, and the platform keeps the alert alive past the answer", async () => {
  assert.equal(await (await deploySocket('/counted/x')).text(), 'admitted');
  alerts.length = 0;
  const tracked = app.tracked.length;
  assert.deepEqual(await failed(await deploySocket('/counted/x')), [429, 'limit']);
  assert.deepEqual(alerts.map(({ kind, session }) => ({ kind, session })), [{ kind: 'limit', session: deploy.id }]);
  assert.equal(app.tracked.length, tracked + 1, "the alert's delivery, told to the socket's Durable Object");
  assert.deepEqual(await failed(await deploySocket('/counted/x')), [429, 'limit']);
  assert.equal(alerts.length, 1);
});

test("a row that is not what its token's shape says routes nothing: a handle-shaped token on a session's row, a session's token on a handle's; neither asks the vault", async () => {
  const shaped = generateToken('handle');
  await world.owner.execute(sql`UPDATE credentials SET token_hash = ${hashToken(shaped)} WHERE id = ${deploy.id}`);
  const [asHandle, handleCalls] = await cost(() => app.request('/use/stripe/charges', { headers: { authorization: `Bearer ${shaped}` } }));
  assert.deepEqual([...(await failed(asHandle)), handleCalls], [401, 'unauthenticated', []]);
  await world.owner.execute(sql`UPDATE credentials SET token_hash = ${hashToken(deploy.token)}, kind = 'handle', principal = ${ADA} WHERE id = ${deploy.id}`);
  const proof = await createProof(deploy.key, { method: 'GET', url: `${PUBLIC_URL}/use/stripe/charges`, token: deploy.token, nonce: await held(ADA).nonce(), content: { headers: {}, body: await bodyDigest(new Uint8Array()) } });
  const [asSession, sessionCalls] = await cost(() => app.request('/use/stripe/charges', { headers: { authorization: `DPoP ${deploy.token}`, dpop: proof } }));
  assert.deepEqual([...(await failed(asSession)), sessionCalls], [401, undefined, []]);
});

test('implicit routes follow renames and never pick a surviving place out of several', async () => {
  const path = '/use/twilio/Accounts.json';
  await amend(world, 'environments', sql`id = ${prod.id}`, { slug: 'renamed' });
  assert.equal((await throughTwilio(path)).status, 200);
  assert.equal((app.inputs.at(-1) as { environment: string }).environment, 'renamed');
  await amend(world, 'environments', sql`id = ${staging.id}`, { slug: 'staging~deleted' });
  const live = { environmentId: prod.id };
  const removed = { environmentId: staging.id };
  for (const places of [[], [removed], [live, removed]]) {
    await world.owner.execute(sql`UPDATE credentials SET places = ${JSON.stringify(places)} WHERE id IN (${handleId}, ${deploy.id})`);
    app.routes.rows.clear();
    for (const run of [() => throughTwilio(path), () => asDeploy(path)]) {
      const [response, calls, statements] = await cost(run);
      assert.deepEqual([response.status, calls, statements], [409, [], 1]);
    }
  }
});

test('one token hash per request binds the lookup, ath and the vault input for the original IP', async t => {
  const path = '/use/market/prod/stripe/charges';
  const nonce = await held(DEPLOY).nonce();
  const proof = async (token: string) => createProof(deploy.key, {
    method: 'GET', url: PUBLIC_URL + path, token, nonce, content: { headers: {}, body: await bodyDigest('') },
  });
  const send = (dpop: string) => app.request(path, { headers: { authorization: `DPoP ${deploy.token}`, dpop } });
  const right = await proof(deploy.token);
  const wrong = await proof(generateToken('workload'));
  const expected = hashToken(deploy.token).toString('hex');
  const update = t.mock.method(Hash.prototype, 'update');
  const digest = t.mock.method(crypto.subtle, 'digest');
  const hashes = (token: string) => update.mock.calls.filter(call => call.arguments[0] === token).length
    + digest.mock.calls.filter(call => new TextDecoder().decode(call.arguments[1]) === token).length;

  const [mismatch, noUse, lookup, noGate] = await cost(() => send(wrong));
  assert.deepEqual([await failed(mismatch), noUse, lookup, noGate], [[401, 'ath'], [], 1, []]);
  assert.equal(hashes(deploy.token), 1);
  const [ok, calls, statements, gates] = await cost(() => send(right));
  assert.deepEqual([ok.status, calls, statements, gates], [200, ['use'], 0, [DEPLOY]]);
  assert.equal(hashes(deploy.token), 2);
  const input = app.inputs.at(-1) as { ip: string; token: string; proof: string };
  assert.deepEqual([input.ip, input.token, input.proof], ['192.0.2.7', expected, await thumbprint(deploy.key.jwk)]);
  const [again, replayCalls] = await cost(() => send(right));
  assert.deepEqual([await failed(again), replayCalls], [[401, 'replayed'], []]);
  assert.equal(hashes(deploy.token), 3);
  assert.equal((await throughTwilio('/use/twilio/Accounts.json')).status, 200);
  assert.equal(hashes(handle), 1);
});

test("a session made for several places names one: the stable URL does not choose", async () => {
  await world.owner.execute(sql`UPDATE credentials SET places = ${JSON.stringify([{ environmentId: prod.id }, { environmentId: staging.id }])} WHERE id = ${deploy.id}`);
  const [several, calls] = await cost(() => asDeploy('/use/stripe/charges'));
  assert.deepEqual([several.status, calls], [409, []]);
});

test("an unsigned upload binds no body to its session's proof: the vault's answer says the binding does not allow one, and nothing goes upstream", async () => {
  const path = '/use/s3/bucket/key';
  const signed = { 'x-amz-content-sha256': 'UNSIGNED-PAYLOAD', 'content-length': '5' };
  const proof = await createProof(deploy.key, { method: 'PUT', url: `${PUBLIC_URL}${path}`, token: deploy.token, nonce: await held(DEPLOY).nonce(), content: { headers: signed, body: UNSIGNED_BODY } });
  const [refusal, calls] = await cost(() => app.request(path, { method: 'PUT', body: 'hello', headers: { authorization: `DPoP ${deploy.token}`, dpop: proof, ...signed } }));
  assert.deepEqual([...(await failed(refusal)), calls], [403, 'unsigned_upload', ['use']]);
  assert.equal(sent.length, 0);
});

test("a session's row edited to name another service sends its proof to a gate that never issued its nonce; one edited to another key refuses its proof; neither asks the vault", async () => {
  const nonce = await held(DEPLOY).nonce();
  await world.owner.execute(sql`UPDATE credentials SET principal = 'token:other' WHERE id = ${deploy.id}`);
  const [moved, movedCalls] = await cost(() => asDeploy('/use/stripe/charges', { nonce }));
  assert.deepEqual([...(await failed(moved)), movedCalls], [401, 'use_dpop_nonce', []]);
  await world.owner.execute(sql`UPDATE credentials SET principal = ${DEPLOY}, jkt = 'another-key' WHERE id = ${deploy.id}`);
  app.routes.rows.clear();
  const [rekeyed, rekeyedCalls] = await cost(() => asDeploy('/use/stripe/charges'));
  assert.deepEqual([...(await failed(rekeyed)), rekeyedCalls], [401, 'jkt', []]);
  assert.equal(sent.length, 0);
});

test('a handle on a session route, or a session token as a bearer, is no session: the handle path reads it and the vault refuses', async () => {
  const [asBearer, calls] = await cost(() => app.request('/use/market/prod/stripe/charges', { headers: { authorization: `Bearer ${deploy.token}` } }));
  assert.equal(asBearer.status, 401);
  assert.deepEqual(calls, []);
  const [stable, stableCalls] = await cost(() => app.request('/use/stripe/charges', { headers: { authorization: `Bearer coffre_use_${'x'.repeat(43)}` } }));
  assert.deepEqual([...(await failed(stable)), stableCalls], [401, 'unauthenticated', []]);
  await world.owner.execute(sql`UPDATE credentials SET kind = 'cli' WHERE id = ${handleId}`);
  assert.equal(await routedCredential(world.owner, hashToken(handle)), null, 'the routing read finds handles and sessions alone');
  const [notHandle, notHandleCalls] = await cost(() => app.request('/use/stripe/charges', { headers: { authorization: `Bearer ${handle}` } }));
  assert.deepEqual([...(await failed(notHandle)), notHandleCalls], [401, 'unauthenticated', []]);
  assert.equal(sent.length, 0);
});

test("the root says the credentials; a POST that asks for nothing to be made is a 400, and asks the vault nothing", async () => {
  const root = await app.request('/use');
  assert.deepEqual(await root.json(), { proxy: 'coffre', credentials: ['twilio', 'stripe', 's3'] });
  const [refused, calls] = await cost(() => app.request('/use/market/prod', { method: 'POST', headers: { authorization: `Bearer ${handle}` } }));
  assert.deepEqual([(await failed(refused))[0], calls], [400, []]);
});

function routingConfig(plugins: readonly CoffrePlugin[] = []) {
  return resolveConfig({ publicUrl: PUBLIC_URL, vault: app.vault, auth, auditChainKey: Buffer.alloc(32, 3).toString('base64'), plugins });
}

function routingRuntime(db: { execute(): Promise<unknown[]> } | CoffreRuntime['db'], config = routingConfig()) {
  // Safety: These request paths only execute the fixture’s routing query.
  return createRuntime(config, db as CoffreRuntime['db'], app.vault, {
    transport: { json: async () => { throw new Error('unexpected fetch'); } }, gates: null,
  });
}

test('bound bytes and HTTP use the same stored route, wire limit and revision check', async t => {
  const trust = binding(DEPLOY, { profile: 'cloudflare', issuer: 'urn:coffre:cloudflare', jwksUri: 'urn:coffre:cloudflare', policy: '{}', scope: ON_PROD });
  const owner = 'user:proxy-owner';
  await write(world, ...rows('bindings', trust), ...rows('principals', principal(owner, { role: 'owner' })), ...rows('credentials', credential('editor', owner)));
  const runtime = routingRuntime(world.owner, routingConfig([testProxy({ credentials: {} })]));
  const name = 'stored-mac';
  const hash = (value: string) => createHash('sha256').update(value).digest('hex');
  const ask = { op: 'proxy.save', token: hash('editor'), name, proof: null, ip: null } as const;
  const definition = JSON.stringify({ kind: 'signer', name, signer: { kind: 'hmac', key: 'TWILIO_TOKEN', encoding: 'hex' } });
  assert.ok('answer' in await app.vault.change({ ...ask, request: crypto.randomUUID(), definition, routes: proxyRoutesDigest([]) }));
  const use = t.mock.method(runtime.vault, 'use');
  const message = new Uint8Array([0, 0x80, 0xff, 42]);
  const compute = (signature: string) => bindingCompute({
    path: 'market/prod', operation: 'verify', given: { credential: name, message, signature },
  }, runtime, DEPLOY, () => {})!;
  const wire = (signature: string) => JSON.stringify({ verify: { credential: name, message: Buffer.from(message).toString('base64url'), signature } });
  const limit = Math.ceil(65536 / 3) * 4 + 256 * 576;
  const prefix = 'é"';
  const full = prefix + 'x'.repeat(limit - Buffer.byteLength(wire(prefix)));
  for (const signature of [full, full + 'x']) {
    const direct = await compute(signature);
    const http = await bindingRoute(new Request(`${PUBLIC_URL}/compute/market/prod`, { method: 'POST', body: wire(signature) }), runtime, DEPLOY)!;
    assert.equal(http.status, signature === full ? 200 : 413);
    assert.deepEqual(direct instanceof Response ? await direct.json() : direct, await http.json());
  }
  assert.equal(use.mock.callCount(), 2);
  for (const { arguments: [input] } of use.mock.calls) {
    assert.ok('bound' in input && input.bound === DEPLOY && !('proof' in input));
    assert.equal(input.route, hash(definition));
  }
  assert.ok('answer' in await app.vault.change({ ...ask, request: crypto.randomUUID(), definition: null, routes: proxyRoutesDigest([{ name, digest: hash(definition) }]) }));
  world.memory.reads.clear();
  const changed = await compute('x');
  assert.ok(changed instanceof Response);
  assert.deepEqual(await failed(changed), [503, 'route_changed']);
  const gone = await compute('x');
  assert.ok(gone instanceof Response && gone.status === 404);
});

test('bound forwarding skips only the proof digest and still checks declared payloads', async t => {
  const trust = binding(DEPLOY, { profile: 'cloudflare', issuer: 'urn:coffre:cloudflare', jwksUri: 'urn:coffre:cloudflare', policy: '{}', scope: ON_PROD });
  await write(world, ...rows('bindings', trust));
  const runtime = routingRuntime(world.owner, routingConfig([proxy]));
  const body = 'a bound request';
  const wrong = await bodyDigest('another request');
  const post = (name: string, headers = {}) => bindingRoute(new Request(`${PUBLIC_URL}/use/market/prod/${name}/pay`, { method: 'POST', headers, body }), runtime, DEPLOY)!;
  const digest = t.mock.method(crypto.subtle, 'digest');
  const hashes = () => digest.mock.calls.filter(call => new TextDecoder().decode(call.arguments[1]) === body).length;
  assert.equal((await post('twilio')).status, 200);
  assert.equal(hashes(), 0);
  assert.equal((await post('twilio', { 'content-digest': contentDigest(wrong) })).status, 400);
  assert.equal(hashes(), 1);
  assert.equal((await post('s3', { 'x-amz-content-sha256': wrong })).status, 400);
  assert.equal(hashes(), 2);
  assert.equal(sent.length, 1);
});

test('through an outage of the database, a credential is routed by the row read last for it, and only then; a failure is remembered two seconds', async () => {
  let now = Date.now();
  const row = { id: 'c1', kind: 'handle', principal: ADA, jkt: null, expires_at: new Date(now + 60_000).toISOString(), places: [{ path: 'market/prod', personal: false }] };
  let down = false;
  let asks = 0;
  const unreachable = Object.assign(new Error('connect ECONNREFUSED'), { code: '08006' });
  const db = {
    execute: async (): Promise<unknown[]> => {
      asks += 1;
      if (down) throw unreachable;
      return [{ ...row, expiresAt: row.expires_at }];
    },
  };
  const runtime = routingRuntime(db);
  runtime.routes.now = () => now;
  const hash = Buffer.alloc(32, 1);
  assert.deepEqual((await routed(runtime, hash))?.places, row.places);
  assert.equal(asks, 1);
  assert.deepEqual((await routed(runtime, hash))?.places, row.places, 'warm hit uses 0 SQL queries');
  assert.equal(asks, 1);
  now += 2001;
  down = true;
  assert.deepEqual((await routed(runtime, hash))?.places, row.places, 'the row read last');
  assert.equal(asks, 2);
  await routed(runtime, hash);
  assert.equal(asks, 2);
  await assert.rejects(routed(runtime, Buffer.alloc(32, 2)), (error) => error === unreachable);
  now += 2100;
  down = false;
  await routed(runtime, hash);
  assert.equal(asks, 4);
  now += 2001;
  db.execute = async () => {
    throw new Error('syntax error');
  };
  await assert.rejects(routed(runtime, hash), /syntax error/);
  const full = new Error('Failed query: select 1', { cause: Object.assign(new Error('Timed out while waiting for an open slot in the pool.'), { code: '58000' }) });
  db.execute = async () => {
    throw full;
  };
  await assert.rejects(routed(runtime, hash), (error) => error === full);
  await assert.rejects(routed(runtime, hash), (error) => error === full);
});

test("a bound Worker's cached place belongs to its deployment; conflicting reads leave no fallback", async () => {
  const unreachable = Object.assign(new Error('connect ECONNREFUSED'), { code: '08006' });
  const outage = async (): Promise<{ path: string }[]> => { throw unreachable; };
  const db = { execute: async (): Promise<{ path: string }[]> => [{ path: 'market/prod' }] };
  const plugins: CoffrePlugin[] = [{ name: 'routing', routes: { prefix: '/routing', fetch: async (request, coffre) =>
    Response.json((await coffre.workload(request, { place: null }))?.path) } }];
  const config = routingConfig(plugins);
  const ask = (service: string, runtime = routingRuntime(db, config)) =>
    bindingRoute(new Request('https://coffre.example/routing/test'), runtime, service)!;

  assert.equal(await (await ask(DEPLOY)).json(), 'market/prod');
  db.execute = outage;
  assert.equal(await (await ask(DEPLOY)).json(), 'market/prod');
  const other = routingRuntime({ execute: async () => [{ path: 'other/dev' }] }, routingConfig(plugins));
  assert.equal(await (await ask(DEPLOY, other)).json(), 'other/dev');

  for (const [service, early, late] of [
    ['token:changed', 'market/dev', 'market/prod'],
    ['token:recreated', 'market/prod', 'market/dev'],
    ['token:removed', null, 'market/prod'],
    ['token:created', 'market/dev', null],
  ] as const) {
    let now = Date.now();
    const runtime = routingRuntime(db, routingConfig(plugins));
    runtime.routes.now = () => now;
    const request = () => ask(service, runtime);
    db.execute = async () => [{ path: 'market/old' }];
    await request();
    now += 2001;

    let finish!: (rows: { path: string }[]) => void;
    let reading!: () => void;
    const started = new Promise<void>((resolve) => { reading = resolve; });
    db.execute = () => new Promise((resolve) => { finish = resolve; reading(); });
    const slow = request();
    await started;
    db.execute = async () => early === null ? [] : [{ path: early }];
    if (early === null) await assert.rejects(request(), WorkloadRefused);
    else assert.equal(await (await request()).json(), early);
    finish(late === null ? [] : [{ path: late }]);
    if (late === null) await assert.rejects(slow, WorkloadRefused);
    else assert.equal(await (await slow).json(), late);
    now += 2001;
    db.execute = outage;
    await assert.rejects(request(), (error) => error === unreachable);
    db.execute = async () => [{ path: 'market/current' }];
    await request();
    now += 2001;
    db.execute = outage;
    assert.equal(await (await request()).json(), 'market/current');
  }
  await assert.rejects(ask('token:other'), (error) => error === unreachable);
});

test('explicit-place DPoP calls use flat routedSession with an outage cache isolated from implicit-place routes.rows', async () => {
  const key = await generateProofKey();
  const jkt = await thumbprint(key.jwk);
  const token = generateToken('workload');
  let now = Date.now();
  const expiresAt = new Date(now + 60_000);
  const unreachable = Object.assign(new Error('connect ECONNREFUSED'), { code: '08006' });
  const seenSql: string[] = [];
  let down = false;
  const db = {
    execute: async (query?: { queryChunks?: unknown[] }): Promise<unknown[]> => {
      const text = JSON.stringify(query);
      seenSql.push(text);
      if (down) throw unreachable;
      if (text.includes('jsonb_array_elements')) {
        return [{ id: 's1', kind: 'workload', principal: DEPLOY, jkt, expiresAt, places: [{ path: 'market/prod', personal: false }] }];
      }
      return [{ id: 's1', principal: DEPLOY, jkt, expiresAt }];
    },
  };
  const plugins: CoffrePlugin[] = [{
    name: 'routing',
    routes: {
      prefix: '/routing',
      fetch: async (request, coffre) => {
        const place = new URL(request.url).searchParams.get('place');
        return Response.json((await coffre.workload(request, { place }))?.path);
      },
    },
  }];
  const runtime = routingRuntime(db, routingConfig(plugins));
  runtime.routes.now = () => now;
  const gates = processGates();
  const signedRuntime: CoffreRuntime = { ...runtime, gates };
  const nonce = await gates(DEPLOY).nonce();
  const call = async (place: string | null) => {
    const url = place === null ? `${PUBLIC_URL}/routing/implicit` : `${PUBLIC_URL}/routing/explicit?place=${encodeURIComponent(place)}`;
    const dpop = await createProof(key, { method: 'GET', url, token, nonce });
    return pluginRoute(new Request(url, { headers: { authorization: `DPoP ${token}`, dpop } }), signedRuntime, null)!;
  };

  const explicit = await call('market/prod');
  assert.equal(explicit.status, 200);
  assert.equal(await explicit.json(), 'market/prod');
  assert.equal(seenSql.length, 1);
  assert.equal(seenSql[0]!.includes('jsonb_array_elements'), false, 'explicit-place DPoP uses flat routedSession');
  assert.equal(signedRuntime.routes.rows.size, 0, 'explicit-place read never pollutes implicit-place routes.rows');
  assert.equal(signedRuntime.routes.sessions?.size, 1);

  const warm = await call('market/prod');
  assert.equal(warm.status, 200);
  assert.equal(seenSql.length, 1, 'warm explicit-place DPoP uses 0 SQL queries');

  now += 2001;
  down = true;
  const duringOutage = await call('market/prod');
  assert.equal(duringOutage.status, 200);
  assert.equal(await duringOutage.json(), 'market/prod');
  await assert.rejects(call(null), (error) => error === unreachable, 'implicit-place outage must not reuse partial explicit-place session row');
});

test('warm route cache reuses settled routes with 0 SQL queries, honors TTL and expiresAt, and evicts on revocation', async () => {
  const key = await generateProofKey();
  const jkt = await thumbprint(key.jwk);
  const token = generateToken('workload');
  let now = Date.now();
  let row: { id: string; principal: string; jkt: string; expiresAt: Date } | null = {
    id: 's-warm',
    principal: DEPLOY,
    jkt,
    expiresAt: new Date(now + 1500),
  };
  let queries = 0;
  let vaultRefuse = false;
  const db = {
    execute: async (): Promise<unknown[]> => {
      queries += 1;
      return row === null ? [] : [row];
    },
  };
  const plugins: CoffrePlugin[] = [{
    name: 'routing',
    routes: {
      prefix: '/routing',
      fetch: async (request, coffre) => {
        const who = await coffre.workload(request, { place: 'market/prod' });
        if (who === null) return new Response('no', { status: 401 });
        await coffre.use(who, { path: 'market/prod', keys: ['STRIPE_KEY'], purpose: 'use', upstream: { credential: 'stripe' } });
        return Response.json({ ok: true });
      },
    },
  }];
  const baseRuntime = routingRuntime(db, routingConfig(plugins));
  baseRuntime.routes.now = () => now;
  const gates = processGates();
  const vault = {
    ...baseRuntime.vault,
    use: async () => vaultRefuse
      ? { refused: 'unauthenticated' as const }
      : { principal: DEPLOY, credential: 's-warm', expiresAt: new Date(now + 60_000).toISOString(), values: [{ key: 'STRIPE_KEY', secret: 'sec-1', version: 1, nature: 'secret' as const, value: 'val' }], workload: null },
  };
  const signedRuntime: CoffreRuntime = { ...baseRuntime, gates, vault };
  const nonce = await gates(DEPLOY).nonce();
  const call = async () => {
    const url = `${PUBLIC_URL}/routing/check`;
    const dpop = await createProof(key, { method: 'GET', url, token, nonce });
    return pluginRoute(new Request(url, { headers: { authorization: `DPoP ${token}`, dpop } }), signedRuntime, null)!;
  };

  assert.equal((await call()).status, 200);
  assert.equal(queries, 1);
  assert.equal((await call()).status, 200);
  assert.equal(queries, 1, 'warm hit uses 0 SQL queries');

  now += 1500;
  row = { id: 's-warm', principal: DEPLOY, jkt, expiresAt: new Date(now + 60_000) };
  assert.equal((await call()).status, 200);
  assert.equal(queries, 2, 'expiresAt caps warm TTL');

  vaultRefuse = true;
  await assert.rejects(call(), (error: unknown) => error instanceof Error && 'status' in error && error.status === 401);
  assert.equal(signedRuntime.routes.sessions?.size, 0, 'vault unauthenticated refusal immediately evicts cached route');

  vaultRefuse = false;
  row = null;
  await assert.rejects(call(), WorkloadRefused);
  assert.equal(queries, 3, 'evicted revoked session re-reads DB and is refused');
});
