// The SDK's `read`, which `coffre serve` answers `GET /read/…` with
// (docs/workloads.md, "Values in memory"), against the app on its database:
// a session signed in with an ID token naming its key reads the plain values
// and those its binding lists in `reads`, in its place or another it reaches
// by path, each read one use of the vault, though a credential shares the
// project's name; any other key rejects `use_only`, with no value, and a
// place it does not reach is never asked about.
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
  // `market` shares the project's name: `/use/market/prod` is its upstream's `/prod`, and the place is `/use/_place/market/prod`.
  plugins: [
    credentialProxy({
      credentials: { stripe: { upstream: 'https://api.stripe.example/v1', inject: header('authorization', 'Bearer {STRIPE_KEY}') }, market: { upstream: 'https://market.example/v1', inject: header('authorization', 'Bearer {STRIPE_KEY}') } },
      signers: { hooks: hmac('HOOKS_KEY', { encoding: 'hex', maxBytes: 2 * 1024 * 1024 }) },
    }),
  ],
});
const { world } = app;
after(() => app.close());

const b64 = (claims: unknown) => Buffer.from(JSON.stringify(claims)).toString('base64url');
let drawn = 0;
/** A GitHub run's ID token for main, whose audience names the session's key, as a binding with `keyAudience` takes it. */
const proof: Proof = {
  name: 'github',
  kind: 'oidc',
  async prove(context) {
    const now = Math.floor(Date.now() / 1000);
    const input = `${b64({ alg: 'ES256', kid: 'gh-1', typ: 'JWT' })}.${b64({ iss: GITHUB, sub: 'repo:acme/api:ref:refs/heads/main', aud: keyAudience(context), iat: now - 10, exp: now + 290, jti: `run-${++drawn}`, ...MAIN })}`;
    return { oidc: `${input}.${sign('sha256', Buffer.from(input), { key: signer.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url')}` };
  },
};
/** The app as the SDK reaches it: every request on its public URL. */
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
  // `deploy` views market, and its binding reads STRIPE_WEBHOOK_SECRET where it is held: the rest it only uses. A binding
  // has a grant of its own at each environment its reads list, which says its project.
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

/** What the read gave, and the vault's calls it made. */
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
  // The plan, as `coffre serve` forwards it, at the place's own path: the values read gives, and no more. A path of
  // another shape there names no place.
  const planned = await session.fetch(`${PUBLIC_URL}/use/_place/market/prod`, { headers: { accept: 'application/json' } });
  const body = await planned.text();
  assert.deepEqual([planned.status, (JSON.parse(body) as { values: unknown }).values], [200, { TWILIO_SID: SID, STRIPE_WEBHOOK_SECRET: WEBHOOK }]);
  for (const held of [STRIPE, ROOT, HMAC]) assert.ok(!body.includes(held), body);
  for (const path of ['/use/_place/market', '/use/_place/market/prod/stripe']) assert.equal((await session.fetch(`${PUBLIC_URL}${path}`)).status, 404, path);
});

test("a session started in a place reads a bare key there; a place it does not reach is refused before coffre is asked", async (t) => {
  const session = await signedIn(t, 'market/prod');
  assert.equal(session.places.length, 2);
  assert.deepEqual(await cost(() => session.read('TWILIO_SID')), [SID, ['use']]);
  const [outside, calls] = await cost(() => session.read('market/dev/TWILIO_SID'));
  assert.ok(outside instanceof CoffreError);
  assert.deepEqual([outside.status, calls], [404, []]);
});

test("a session's computations reach its place, though a credential shares the project's name: a signature as JSON, and one sent raw", async (t) => {
  const session = await signedIn(t, 'market/prod');
  const hooks = session.credential('hooks');
  const mac = (message: string | Uint8Array) => createHmac('sha256', HMAC).update(message).digest('hex');
  assert.deepEqual(await cost(() => hooks.sign('payload')), [mac('payload'), ['use']]);
  // Past what JSON takes, the bytes as the body, `?sign=hooks`.
  const long = new Uint8Array(1024 * 1024 + 1).fill(7);
  assert.deepEqual(await cost(() => hooks.sign(long)), [mac(long), ['use']]);
});
