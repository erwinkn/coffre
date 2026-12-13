import { parseJson } from '@coffre/client';
import { defineEnv, EnvError } from '@coffre/client/env';
import assert from 'node:assert/strict';
import { createHmac, generateKeyPairSync, sign } from 'node:crypto';
import { after, beforeEach, test } from 'node:test';

import { CoffreError, keyAudience, workload, type Proof, type Workload } from '@coffre/client/workload';
import { canonicalClaims, github, signin } from '@coffre/core/identity';
import { binding, emptyDatabase, environment, grant, instance, principal, project, role, rows, secret, value, write } from '@coffre/vault/testing';

import { processGates } from '../src/gate.ts';
import { credentialProxy, header, hmac } from '../src/plugins/credential-proxy.ts';
import { forgetKeys } from '../src/workloads/keys.ts';
import { processLimits } from '../src/workloads/limits.ts';
import { FetchRefused, type WorkloadTransport } from '../src/workloads/transport.ts';
import { openApp, PUBLIC_URL } from './app-fixture.ts';

const DEPLOY = 'token:deploy';
const GITHUB = 'https://token.actions.githubusercontent.com';
const KEYS = `${GITHUB}/.well-known/jwks`;
const MAIN = { repository_owner_id: '9919', repository_id: '41532', ref: 'refs/heads/main', event_name: 'push' };
const [SID, WEBHOOK, STRIPE, ROOT, APP, HMAC] = ['AC_canary_0193', 'whsec_canary_7d2e', 'sk_live_canary_41f0', 'root-key-canary-9b3a', 'market-staging', 'hmac-canary-5c0d'];

const signer = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const transport: WorkloadTransport = {
  async json(url) {
    if (url.href !== KEYS) throw FetchRefused.answered(url, 503);
    return { keys: [{ ...signer.publicKey.export({ format: 'jwk' }), kid: 'gh-1', alg: 'ES256', use: 'sig' }] };
  },
};
let gates = processGates();
const app = await openApp({
  auth: signin({ providers: [github({ clientId: 'gh-id', clientSecret: 'gh-secret' })], workloads: { limits: processLimits() } }),
  transport,
  workloads: {},
  gates: (service) => gates(service),
  plugins: [
    credentialProxy({
      credentials: { stripe: { upstream: 'https://api.stripe.example/v1', inject: header('authorization', 'Bearer {STRIPE_KEY}') } },
      signers: { hooks: hmac('HOOKS_KEY', { encoding: 'hex', maxBytes: 2 * 1024 * 1024 }) },
    }),
  ],
});
const { world } = app;
after(() => app.close());

const b64 = (claims: unknown) => Buffer.from(JSON.stringify(claims)).toString('base64url');
let drawn = 0;
const proof: Proof = {
  name: 'github',
  kind: 'oidc',
  async prove(context) {
    const now = Math.floor(Date.now() / 1000);
    const input = `${b64({ alg: 'ES256', kid: 'gh-1', typ: 'JWT' })}.${b64({ iss: GITHUB, sub: 'repo:acme/api:ref:refs/heads/main', aud: keyAudience(context), iat: now - 10, exp: now + 290, jti: `run-${++drawn}`, ...MAIN })}`;
    return { oidc: `${input}.${sign('sha256', Buffer.from(input), { key: signer.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url')}` };
  },
};
const through = ((input: RequestInfo | URL, init?: RequestInit) => app.request(input instanceof Request ? input.url : String(input), init)) as typeof fetch;

const market = project('market');
const prod = environment(market, 'prod');
const staging = environment(market, 'staging');

beforeEach(async () => {
  await emptyDatabase(world.owner);
  for (const kept of [world.memory.reads, world.memory.callers, world.memory.logged, world.memory.touched, world.refused]) kept.clear();
  forgetKeys();
  gates = processGates();
  const held = {
    sid: value(world, secret(prod, 'TWILIO_SID'), SID, { plain: true }),
    webhook: value(world, secret(prod, 'STRIPE_WEBHOOK_SECRET'), WEBHOOK),
    stripe: value(world, secret(prod, 'STRIPE_KEY'), STRIPE),
    root: value(world, secret(prod, 'ROOT_ENCRYPTION_KEY'), ROOT, { sensitive: true }),
    hooks: value(world, secret(prod, 'HOOKS_KEY'), HMAC),
    app: value(world, secret(staging, 'APP_NAME'), APP, { plain: true }),
  };
  const reads = { [prod.id]: { keys: [held.webhook.id] } };
  const scope = [{ projectId: market.id, environmentId: null, role: 'viewer' }, { projectId: market.id, environmentId: prod.id, role: 'viewer' }];
  await write(
    world,
    ...rows('policy', instance()),
    ...rows('roles', role(true, 'owner', ['secret.read']), role(true, 'member', []), role(false, 'viewer', ['secret.read', 'secret.use'], [])),
    ...rows('projects', market),
    ...rows('environments', prod, staging),
    ...rows('secrets', ...Object.values(held)),
    ...rows('principals', principal(DEPLOY)),
    ...rows('grants', grant(DEPLOY, 'viewer', { project: market })),
    ...rows('bindings', binding(DEPLOY, { claims: canonicalClaims(MAIN), scope: JSON.stringify(scope), policy: JSON.stringify({ keyAudience: true, reads }), label: 'main' })),
  );
});

async function signedIn(t: test.TestContext, place?: string): Promise<Workload> {
  const session = await workload({ url: PUBLIC_URL, service: 'deploy', proof, place, fetch: through, log: () => undefined, sigterm: false });
  t.after(() => session.close());
  return session;
}

async function cost<T>(run: () => Promise<T>): Promise<[T | CoffreError, string[]]> {
  const calls = app.calls.length;
  const result = await run().catch((error: unknown) => {
    if (error instanceof CoffreError) return error;
    throw error;
  });
  return [result, app.calls.slice(calls)];
}

test("a session reads its plain values and those its binding lists in reads, by path, each one use; a key it only uses, a sensitive one included, rejects use_only with no value", async (t) => {
  const session = await signedIn(t);
  assert.deepEqual([...session.places].sort(), ['market/prod', 'market/staging']);
  assert.deepEqual(await cost(() => session.read('market/prod/TWILIO_SID')), [SID, ['use']]);
  assert.deepEqual(await cost(() => session.read('market/prod/STRIPE_WEBHOOK_SECRET')), [WEBHOOK, ['use']]);
  assert.deepEqual(await cost(() => session.read('market/staging/APP_NAME')), [APP, ['use']]);
  for (const key of ['STRIPE_KEY', 'ROOT_ENCRYPTION_KEY', 'NOT_HELD']) {
    const [refused, calls] = await cost(() => session.read(`market/prod/${key}`));
    assert.ok(refused instanceof CoffreError, `${key} was read`);
    assert.deepEqual([refused.status, refused.reason, calls], [403, 'use_only', ['use']], key);
    for (const held of [STRIPE, ROOT]) assert.ok(!refused.message.includes(held), refused.message);
  }
  const planned = await session.fetch(`${PUBLIC_URL}/use/market/prod`, { headers: { accept: 'application/json' } });
  const body = await planned.text();
  assert.deepEqual([planned.status, (parseJson(body) as { values: unknown }).values], [200, { TWILIO_SID: SID, STRIPE_WEBHOOK_SECRET: WEBHOOK }]);
  for (const held of [STRIPE, ROOT, HMAC]) assert.ok(!body.includes(held), body);
});

test("a session started in a place reads a bare key there; a place it does not reach is refused before coffre is asked", async (t) => {
  const session = await signedIn(t, 'market/prod');
  assert.equal(session.places.length, 2);
  assert.deepEqual(await cost(() => session.read('TWILIO_SID')), [SID, ['use']]);
  const [outside, calls] = await cost(() => session.read('market/dev/TWILIO_SID'));
  assert.ok(outside instanceof CoffreError);
  assert.deepEqual([outside.status, calls], [404, []]);
});

test("a session's computations reach its place by its explicit URL: a signature as JSON, and one sent raw", async (t) => {
  const session = await signedIn(t, 'market/prod');
  const hooks = session.credential('hooks');
  const mac = (message: string | Uint8Array) => createHmac('sha256', HMAC).update(message).digest('hex');
  assert.deepEqual(await cost(() => hooks.sign('payload')), [mac('payload'), ['use']]);
  const long = new Uint8Array(1024 * 1024 + 1).fill(7);
  assert.deepEqual(await cost(() => hooks.sign(long)), [mac(long), ['use']]);
});

test('the app loads only the named values and uses a proxy credential without reading its key', async t => {
  const session = await signedIn(t, 'market/prod');
  const schema = defineEnv({
    STRIPE_WEBHOOK_SECRET: { type: 'string', secret: true },
    TWILIO_SID: { type: 'string', secret: true },
    HOOKS: { type: 'credential', name: 'hooks' },
    PORT: { type: 'integer', default: 3000 },
  });
  const start = app.calls.length;
  const env = await schema.load(session, { PORT: '8080', HOOKS_KEY: 'ignored' });
  assert.equal(env.STRIPE_WEBHOOK_SECRET, WEBHOOK);
  assert.equal(env.TWILIO_SID, SID);
  assert.equal(env.PORT, 8080);
  assert.equal(env.HOOKS.url, PUBLIC_URL + '/use/market/prod/hooks');
  assert.deepEqual(app.calls.slice(start), ['use']);
  assert.deepEqual((app.inputs.at(-1) as { keys: string[] }).keys, ['STRIPE_WEBHOOK_SECRET', 'TWILIO_SID']);
  assert.ok(!JSON.stringify(env).includes(HMAC));
  assert.deepEqual(await cost(() => env.HOOKS.sign('payload')), [createHmac('sha256', HMAC).update('payload').digest('hex'), ['use']]);
  const raw = defineEnv({ HOOKS_KEY: { type: 'string', secret: true } });
  await assert.rejects(raw.load(session, { HOOKS_KEY: 'ignored' }), error => error instanceof EnvError && /HOOKS_KEY.*use-only/.test(error.message));
  const ambiguous = await signedIn(t);
  await assert.rejects(schema.load(ambiguous), /name the one to use/);
});
