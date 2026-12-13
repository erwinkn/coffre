import { parseJson, type JsonObject } from '@coffre/client';
import { defineEnv } from '@coffre/client/env';
import assert from 'node:assert/strict';
import { after, beforeEach, test } from 'node:test';

import { bodyDigest, createProof, generateProofKey, thumbprint, type ProofKey } from '@coffre/client/dpop';
import { generateToken, github, signin } from '@coffre/core/identity';
import type { UseInput } from '@coffre/core/vault';
import { rowsOf } from '@coffre/db/dialect';
import { binding, credential, emptyDatabase, environment, grant, instance, principal, project, rewrite, role, rows, secret, session, value, write, type TestVault } from '@coffre/vault/testing';
import { sql } from 'drizzle-orm';

import { processGates, type Gates } from '../src/gate.ts';
import { basic, header, hmac, jwt, postgres, prefix, privateKey, sigv4 } from '../src/plugins/credential-proxy.ts';
import { processLimits } from '../src/workloads/limits.ts';
import { testProxy } from './proxy-source.ts';
import { openApp, PUBLIC_URL } from './app-fixture.ts';

const ADA = 'user:ada';
const FORKER = 'user:fred';
const OLGA = 'user:olga';
const DEPLOY = 'token:deploy';

const SID = 'AC0123456789';
const KEY_ID = 'AKIAEXAMPLE0123';
const WEBHOOK = 'whsec_0123456789';
const APP_NAME = 'market-dev';
const b64 = (claims: object) => Buffer.from(JSON.stringify(claims)).toString('base64url');
const SUPA = `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ role: 'anon', ref: 'abcdef', iss: 'supabase' })}.c2lnbmF0dXJl`;
const COVERED = { TWILIO_TOKEN: 'twilio-auth-token-0123', AWS_SECRET: 'aws-secret-0123456789', STRIPE_KEY: 'sk_live_0123456789', SIGNING_KEY: 'signing-key-0123456789', DATABASE_URL: 'postgres://db.internal/market', HOOK_SECRET: 'hook-secret-plain', CACHE_URL: 'redis://cache.internal' };

const proxy = testProxy({
  credentials: {
    twilio: { upstream: 'https://api.twilio.example/2010-04-01', inject: basic('{TWILIO_SID}', '{TWILIO_TOKEN}') },
    s3: { upstream: 'https://s3.eu-west-3.example', inject: sigv4({ accessKeyId: '{AWS_KEY_ID}', secretAccessKey: '{AWS_SECRET}', region: 'eu-west-3', service: 's3' }) },
    stripe: { upstream: 'https://api.stripe.example/v1', inject: header('authorization', 'Bearer {STRIPE_KEY}'), placeholder: prefix('sk_test_') },
    supa: { upstream: 'https://abcdef.supabase.example', inject: header('apikey', '{SUPA_KEY}'), placeholder: jwt({ claims: ['role'] }) },
    maps: { upstream: 'https://maps.example/v1', inject: header('x-maps-key', '{MAPS_KEY}') },
  },
  signers: { signer: privateKey('SIGNING_KEY') },
  verifiers: { hook: hmac('HOOK_SECRET', { encoding: 'hex' }) },
  tunnels: { db: postgres('DATABASE_URL'), cache: postgres('CACHE_URL') },
  generate: { 'market/generated': 'all' },
});

let held = processGates();
const gates: Gates = (service) => held(service);
const auth = signin({ providers: [github({ clientId: 'gh-id', clientSecret: 'gh-secret' })], workloads: { limits: processLimits() } });
const app = await openApp({ auth, workloads: {}, gates, plugins: [proxy] });
const { world } = app;
after(() => app.close());

const market = project('market');
const dev = environment(market, 'dev');
const fork = environment(market, 'dev-eu', { parentId: dev.id });
const mine = environment(market, 'dev-ada', { parentId: dev.id, owner: ADA });
const prod = environment(market, 'prod', { protected: true });
const staging = environment(market, 'staging');
const generated = environment(market, 'generated');
const PLACES = [dev, fork, prod, staging, generated];

const SCOPE = JSON.stringify(PLACES.map((each) => ({ projectId: market.id, environmentId: each.id, role: 'viewer', permissions: { normal: ['secret.read', 'secret.use'], protected: ['secret.read', 'secret.use'] } })));

const handles = new Map<string, string>();
const handleOf = (who: string, place: { id: string }, personal = false) => handles.get(`${who} ${place.id} ${personal}`)!;

let ids: Record<string, string>;
let deploy: { token: string; key: ProofKey };

beforeEach(async () => {
  await emptyDatabase(world.owner);
  for (const kept of [world.memory.reads, world.memory.callers, world.memory.logged, world.memory.touched, world.refused]) kept.clear();
  world.memory.seconds = 2;
  held = processGates();
  handles.clear();
  const made = [];
  for (const [who, place, personal] of [[ADA, dev, false], [ADA, fork, false], [ADA, dev, true], [FORKER, fork, false], [ADA, prod, false], [OLGA, prod, false], [ADA, staging, false], [OLGA, staging, false], [ADA, generated, false]] as const) {
    const token = generateToken('handle');
    handles.set(`${who} ${place.id} ${personal}`, token);
    made.push(credential(token, who, { kind: 'handle', scope: SCOPE, places: JSON.stringify([{ environmentId: place.id, personal }]), expiresAt: new Date(Date.now() + 3_600_000) }));
  }
  const s = {
    TWILIO_SID: value(world, secret(dev, 'TWILIO_SID'), SID, { plain: true }),
    TWILIO_TOKEN: value(world, secret(dev, 'TWILIO_TOKEN'), COVERED.TWILIO_TOKEN),
    AWS_KEY_ID: value(world, secret(dev, 'AWS_KEY_ID'), KEY_ID, { plain: true }),
    AWS_SECRET: value(world, secret(dev, 'AWS_SECRET'), COVERED.AWS_SECRET),
    STRIPE_KEY: value(world, secret(dev, 'STRIPE_KEY'), COVERED.STRIPE_KEY, { sensitive: true }),
    SUPA_KEY: value(world, secret(dev, 'SUPA_KEY'), SUPA),
    SIGNING_KEY: value(world, secret(dev, 'SIGNING_KEY'), COVERED.SIGNING_KEY),
    DATABASE_URL: value(world, secret(dev, 'DATABASE_URL'), COVERED.DATABASE_URL),
    WEBHOOK_SECRET: value(world, secret(dev, 'WEBHOOK_SECRET'), WEBHOOK),
    APP_NAME: value(world, secret(dev, 'APP_NAME'), APP_NAME, { plain: true }),
    U_PASS: value(world, secret(dev, 'U_PASS'), 'u-pass-0123456789', { sensitive: true }),
    HOOK_SECRET: value(world, secret(dev, 'HOOK_SECRET'), COVERED.HOOK_SECRET, { plain: true }),
    CACHE_URL: value(world, secret(dev, 'CACHE_URL'), COVERED.CACHE_URL, { plain: true }),
    EMPTY: secret(dev, 'EMPTY'),
  };
  ids = Object.fromEntries(Object.entries(s).map(([key, row]) => [key, row.id]));
  const key = await generateProofKey();
  const token = generateToken('workload');
  const onDev = JSON.stringify([{ projectId: market.id, environmentId: dev.id, role: 'viewer' }]);
  const deployBinding = binding(DEPLOY, { policy: JSON.stringify({ reads: { [dev.id]: { keys: [s.WEBHOOK_SECRET.id] } } }), scope: onDev });
  made.push(session(token, deployBinding, { jkt: await thumbprint(key.jwk), scope: onDev, places: JSON.stringify([{ environmentId: dev.id }]), expiresAt: new Date(Date.now() + 3_600_000) }));
  deploy = { token, key };
  await write(
    world,
    ...rows('policy', instance()),
    ...rows('roles', role(true, 'owner', ['secret.read']), role(true, 'member', []), role(false, 'developer', ['secret.read', 'secret.use', 'secret.write'], ['secret.use']), role(false, 'maintainer', ['secret.read', 'secret.use', 'secret.write']), role(false, 'viewer', ['secret.read', 'secret.use'])),
    ...rows('projects', market),
    ...rows('environments', dev, fork, mine, prod, staging, generated),
    ...rows('principals', principal(ADA), principal(FORKER), principal(OLGA), principal(DEPLOY)),
    ...rows('grants', grant(ADA, 'developer', { project: market }), grant(OLGA, 'maintainer', { project: market }), grant(FORKER, 'viewer', { environment: fork }), grant(DEPLOY, 'developer', { project: market })),
    ...rows(
      'secrets',
      ...Object.values(s),
      value(world, secret(fork, 'APP_NAME'), 'market-dev-eu', { plain: true }),
      value(world, secret(mine, 'WEBHOOK_SECRET'), 'whsec_ada_own', {}),
      value(world, secret(mine, 'LOCAL_ONLY'), 'x', {}),
      value(world, secret(prod, 'WEBHOOK_SECRET'), 'whsec_prod_0123456789'),
      value(world, secret(prod, 'TWILIO_SID'), SID, { plain: true }),
      value(world, secret(prod, 'TWILIO_TOKEN'), 'twilio-prod-token'),
      value(world, secret(staging, 'TWILIO_SID'), SID, { plain: true }),
      value(world, secret(staging, 'TWILIO_TOKEN'), 'twilio-staging-token'),
      value(world, secret(staging, 'WEBHOOK_SECRET'), 'whsec_staging'),
      value(world, secret(generated, 'WEBHOOK_SECRET'), 'whsec_generated'),
    ),
    ...rows('bindings', deployBinding),
    ...rows('credentials', ...made),
  );
  await world.owner.execute(sql`DELETE FROM log_pending`);
  await app.request('/livez');
  await app.request('/api/me', { headers: { authorization: 'Bearer nobody' } });
  app.calls.length = 0;
  app.inputs.length = 0;
  await app.request('/use');
});

type Plan = { environment: string; env: Record<string, string>; credentials: Record<string, string>; tunnels: Record<string, { key: string; url: string }>; left: string[] };

async function planOf(path: string, handle: string): Promise<{ plan: Plan; calls: string[]; statements: number; vault: string[]; response: Response }> {
  const [calls, statements] = [app.calls.length, app.statements];
  const vault: string[] = [];
  const restore = counting(world, (what) => vault.push(what));
  try {
    const response = await app.request(`/use/${path}`, { headers: { authorization: `Bearer ${handle}` } });
    const plan = (response.status === 200 ? await response.clone().json() : null) as Plan;
    return { plan, calls: app.calls.slice(calls), statements: app.statements - statements, vault, response };
  } finally {
    restore();
  }
}

function counting(vault: TestVault, count: (what: string) => void): () => void {
  const db = vault.db as Record<'execute' | 'transaction', (...args: unknown[]) => PromiseLike<object>>;
  const was = { execute: db.execute, transaction: db.transaction };
  for (const name of ['execute', 'transaction'] as const) {
    db[name] = (...args: unknown[]) => {
      const text = String(JSON.stringify(args[0]));
      count(name === 'transaction' ? 'write' : text.includes('WITH RECURSIVE') ? 'read' : text.includes('last_used_at') ? 'last use' : text.slice(0, 160));
      return was[name].apply(vault.db, args);
    };
  }
  return () => Object.assign(db, was);
}

async function logged(): Promise<{ purpose: string; credential?: string; keys: string[] }[]> {
  const bodies = await rowsOf<{ body: string }>(world.owner, sql`SELECT body FROM log_pending ORDER BY id`);
  return bodies.map(({ body }) => {
    const { detail } = parseJson(body) as { detail: { purpose?: string; credential?: string; keys?: { key: string }[] } };
    if (detail.purpose === undefined) return [];
    return [{ purpose: detail.purpose, ...(detail.credential === undefined ? {} : { credential: detail.credential }), keys: detail.keys!.map((key) => key.key) }];
  }).flat();
}

const exposedKeys = async () => (await rowsOf<{ secret_id: string }>(world.owner, sql`SELECT secret_id FROM exposures`)).map((row) => Object.keys(ids).find((key) => ids[key] === row.secret_id) ?? row.secret_id).sort();

test('the plan: placeholders for what the proxy covers, and as they are the values its person reads where they are held, never a sensitive one', async () => {
  const handle = handleOf(ADA, dev);
  const { plan, calls, statements } = await planOf('market/dev', handle);
  assert.equal(plan.environment, 'market/dev');
  assert.equal(plan.env.WEBHOOK_SECRET, WEBHOOK, 'a secret its person reads, and no credential');
  assert.equal(plan.env.APP_NAME, APP_NAME, 'a plain value, and no credential');
  assert.equal(plan.env.TWILIO_SID, SID, 'a plain value its credential names, beside the key that carries the handle');
  assert.equal(plan.env.TWILIO_TOKEN, handle, "a credential's secret is the handle");
  assert.equal(plan.env.STRIPE_KEY, `sk_test_${handle}`, "and a credential's sensitive one, in the shape its client checks");
  assert.equal(plan.env.AWS_KEY_ID, handle, "a plain key where giving it would leave the handle nowhere: S3's access key id, which the SDK signs with");
  assert.equal(plan.env.AWS_SECRET, handle);
  assert.equal(plan.env.SIGNING_KEY, handle, "a signer's key, which never leaves coffre");
  assert.equal(plan.env.HOOK_SECRET, handle, "a verifier's, plain or not");
  const [head, claims, tail] = plan.env.SUPA_KEY!.split('.');
  assert.deepEqual([parseJson(Buffer.from(head!, 'base64url').toString()), tail], [{ alg: 'none', typ: 'JWT' }, handle]);
  const { role: claimed, exp, ...rest } = parseJson(Buffer.from(claims!, 'base64url').toString()) as { role: string; exp: number };
  assert.deepEqual([claimed, rest], ['anon', {}], 'the named claims of the real token, and no other');
  assert.ok(Math.abs(exp * 1000 - (Date.now() + 3_600_000)) < 60_000, 'it ends with the handle');
  assert.equal(Object.hasOwn(plan.env, 'DATABASE_URL') || Object.hasOwn(plan.env, 'CACHE_URL'), false, "a tunnel's URL is coffre run's listener's to make, a plain one's too");
  const ws = PUBLIC_URL.replace(/^http/, 'ws');
  assert.deepEqual(plan.tunnels, { db: { key: 'DATABASE_URL', url: `${ws}/use/market/dev/db` }, cache: { key: 'CACHE_URL', url: `${ws}/use/market/dev/cache` } });
  assert.deepEqual(plan.credentials, Object.fromEntries(['twilio', 's3', 'stripe', 'supa', 'signer', 'hook'].map((name) => [name, `${PUBLIC_URL}/use/market/dev/${name}`])), 'never maps, whose key dev lacks');
  assert.deepEqual(plan.left, ['EMPTY', 'U_PASS'], 'sensitive, or no value yet, and no credential: the app does without');
  for (const real of Object.values(COVERED)) assert.equal(JSON.stringify(plan).includes(real), false);

  assert.deepEqual([calls, statements], [['peek', 'use', 'use'], 1]);
  const [peeked, exposed, claimed2] = app.inputs.slice(-3) as { keys: string[] | null; purpose: string; upstream: UseInput['upstream'] }[];
  assert.deepEqual([peeked!.keys, peeked!.purpose, peeked!.upstream], [null, 'use', null]);
  assert.deepEqual([exposed!.keys, exposed!.purpose, exposed!.upstream], [['APP_NAME', 'TWILIO_SID', 'WEBHOOK_SECRET'], 'expose', null]);
  assert.deepEqual([claimed2!.keys, claimed2!.purpose, claimed2!.upstream], [['SUPA_KEY'], 'use', { credential: 'supa' }]);
});

test('a covered secret is never opened: no log entry and no exposure names it, and the values handed back are logged as exposed, as 0.14.7 logged them', async () => {
  await planOf('market/dev', handleOf(ADA, dev));
  assert.deepEqual(await logged(), [{ purpose: 'expose', keys: ['APP_NAME', 'TWILIO_SID', 'WEBHOOK_SECRET'] }, { purpose: 'use', credential: 'supa', keys: ['SUPA_KEY'] }]);
  const exposed = await exposedKeys();
  for (const key of [...Object.keys(COVERED), 'U_PASS', 'AWS_KEY_ID', 'EMPTY']) assert.equal(exposed.includes(key), false, `${key} is no exposure`);
  assert.deepEqual(exposed, ['APP_NAME', 'SUPA_KEY', 'TWILIO_SID', 'WEBHOOK_SECRET']);
});

test("a key is placed by the nature its use opened it under, not the peek's: one turned secret between the two stays its credential's placeholder, its value dropped", async () => {
  const handle = handleOf(ADA, dev);
  const peek = app.vault.peek.bind(app.vault);
  app.vault.peek = async (input) => {
    const answer = await peek(input);
    await rewrite(world, { id: ids.TWILIO_SID! }, 'AC-now-a-secret');
    return answer;
  };
  try {
    const { plan } = await planOf('market/dev', handle);
    assert.equal(plan.env.TWILIO_SID, handle);
    assert.equal(JSON.stringify(plan).includes('AC-now-a-secret'), false);
    assert.deepEqual((await logged())[0], { purpose: 'expose', keys: ['APP_NAME', 'TWILIO_SID', 'WEBHOOK_SECRET'] });
  } finally {
    app.vault.peek = peek;
  }
});

test('a plan with no JWT placeholder is two calls to the vault and no statement; the vault reads twice, never from its memory, and writes once, and logs it once a minute', async () => {
  for (const [seconds, who] of [[2, ADA], [0, OLGA]] as const) {
    world.memory.seconds = seconds;
    const { plan, calls, statements, vault } = await planOf('market/staging', handleOf(who, staging));
    assert.deepEqual(plan, { environment: 'market/staging', env: { TWILIO_SID: SID, TWILIO_TOKEN: handleOf(who, staging), WEBHOOK_SECRET: 'whsec_staging' }, credentials: { twilio: `${PUBLIC_URL}/use/market/staging/twilio` }, tunnels: {}, left: [] });
    assert.deepEqual([calls, statements, vault], [['peek', 'use'], 0, ['read', 'read', 'write']], `memory ${seconds}s`);
  }
  assert.deepEqual((await planOf('market/staging', handleOf(OLGA, staging))).vault, ['read', 'read']);
  world.memory.seconds = 2;
  await planOf('market/staging', handleOf(ADA, staging));
  assert.deepEqual((await planOf('market/staging', handleOf(ADA, staging))).vault, ['read', 'read']);
});

test("a fork's inherited values reach the app of whoever reads them where they are held; a reader of the fork alone does without them", async () => {
  const { plan } = await planOf('market/dev-eu', handleOf(ADA, fork));
  assert.equal(plan.env.WEBHOOK_SECRET, WEBHOOK);
  assert.equal(plan.env.APP_NAME, 'market-dev-eu', "the fork's own");
  assert.equal(plan.env.STRIPE_KEY, `sk_test_${handleOf(ADA, fork)}`, 'its inherited keys are still placeholders');
  assert.deepEqual(plan.left, ['EMPTY', 'U_PASS']);
  const forker = await planOf('market/dev-eu', handleOf(FORKER, fork));
  assert.equal(forker.response.status, 200, await forker.response.clone().text());
  assert.deepEqual(forker.plan.env, { APP_NAME: 'market-dev-eu' }, 'a reader of the fork alone, never of dev');
  assert.deepEqual(forker.plan.credentials, {});
  assert.ok(forker.plan.left.includes('WEBHOOK_SECRET') && forker.plan.left.includes('TWILIO_TOKEN'));
});

test("a handle for dev@me stands in for the personal config: its own values, and dev's, which its owner reads through dev", async () => {
  const { plan } = await planOf('market/dev@me', handleOf(ADA, dev, true));
  assert.equal(plan.environment, 'market/dev@me');
  assert.equal(plan.env.WEBHOOK_SECRET, 'whsec_ada_own', "the personal config's own value, not dev's");
  assert.equal(plan.env.LOCAL_ONLY, 'x');
  assert.equal(plan.env.TWILIO_SID, SID, "dev's plain value");
  assert.equal(plan.credentials.twilio, `${PUBLIC_URL}/use/market/dev@me/twilio`);
  assert.deepEqual(plan.left, ['EMPTY', 'U_PASS']);
});

async function contributor(): Promise<{ mine: string; onDev: string }> {
  const CORA = 'user:cora';
  const coras = environment(market, 'dev-cora', { parentId: dev.id, owner: CORA });
  const scope = JSON.stringify([{ projectId: market.id, environmentId: dev.id, role: 'contributor', permissions: { normal: ['secret.use'], protected: ['secret.use'] } }]);
  const [mine, onDev] = [generateToken('handle'), generateToken('handle')];
  const handled = (token: string, personal: boolean) => credential(token, CORA, { kind: 'handle', scope, places: JSON.stringify([{ environmentId: dev.id, personal }]), expiresAt: new Date(Date.now() + 3_600_000) });
  await write(
    world,
    ...rows('roles', role(false, 'contributor', ['secret.use', 'secret.write'])),
    ...rows('environments', coras),
    ...rows('principals', principal(CORA)),
    ...rows('grants', grant(CORA, 'contributor', { environment: dev })),
    ...rows('secrets', value(world, secret(coras, 'WEBHOOK_SECRET'), 'whsec_cora_own')),
    ...rows('credentials', handled(mine, true), handled(onDev, false)),
  );
  return { mine, onDev };
}

test("a Contributor's dev@me plan: their own values, and placeholders for every key a credential, signer or tunnel covers, never a secret of dev's", async () => {
  const { mine, onDev } = await contributor();
  const { plan, response } = await planOf('market/dev@me', mine);
  assert.equal(response.status, 200, await response.clone().text());
  assert.equal(plan.env.WEBHOOK_SECRET, 'whsec_cora_own');
  for (const key of ['TWILIO_TOKEN', 'AWS_SECRET', 'SIGNING_KEY', 'HOOK_SECRET']) assert.equal(plan.env[key], mine, key);
  assert.equal(plan.env.STRIPE_KEY, `sk_test_${mine}`);
  assert.deepEqual(plan.tunnels.db, { key: 'DATABASE_URL', url: `${PUBLIC_URL.replace(/^http/, 'ws')}/use/market/dev@me/db` });
  for (const secretValue of [...Object.values(COVERED), WEBHOOK]) assert.ok(!JSON.stringify(plan).includes(secretValue), secretValue);
  const dev = await planOf('market/dev', onDev);
  assert.equal(dev.plan.env.WEBHOOK_SECRET, undefined);
  assert.ok(dev.plan.left.includes('WEBHOOK_SECRET'));
});

test("a Contributor's plan carries dev's plain values, as 0.14.7's did, with nothing left but what a reader also goes without; the use opens and logs those alone, as a reader's plan does", async () => {
  const { mine, onDev } = await contributor();
  const { plan, calls } = await planOf('market/dev@me', mine);
  assert.deepEqual([plan.env.APP_NAME, plan.env.TWILIO_SID], [APP_NAME, SID]);
  assert.deepEqual(plan.left, ['EMPTY', 'U_PASS']);
  assert.deepEqual(calls, ['peek', 'use', 'use']);
  const exposes = async () => (await logged()).filter((entry) => entry.purpose === 'expose');
  assert.deepEqual(await exposes(), [{ purpose: 'expose', keys: ['APP_NAME', 'TWILIO_SID', 'WEBHOOK_SECRET'] }], 'her own WEBHOOK_SECRET, and the plain values');
  const onTheEnvironment = await planOf('market/dev', onDev);
  assert.deepEqual([onTheEnvironment.plan.env.APP_NAME, onTheEnvironment.plan.env.TWILIO_SID, onTheEnvironment.plan.env.WEBHOOK_SECRET], [APP_NAME, SID, undefined]);
  assert.deepEqual(onTheEnvironment.plan.left, ['EMPTY', 'U_PASS', 'WEBHOOK_SECRET']);
  assert.deepEqual((await exposes()).at(-1), { purpose: 'expose', keys: ['APP_NAME', 'TWILIO_SID'] });
  assert.equal((await exposedKeys()).includes('WEBHOOK_SECRET'), false);
});

test("a handle reads a protected prod as its person does: a Maintainer's is handed its secrets, a Developer's only uses them, and its plan says so", async () => {
  const olga = await planOf('market/prod', handleOf(OLGA, prod));
  assert.equal(olga.plan.env.WEBHOOK_SECRET, 'whsec_prod_0123456789');
  const ada = await planOf('market/prod', handleOf(ADA, prod));
  assert.equal(ada.response.status, 200, await ada.response.clone().text());
  assert.deepEqual(ada.plan.env, { TWILIO_SID: SID, TWILIO_TOKEN: handleOf(ADA, prod) }, 'the placeholders of what she uses, and its plain value, as 0.14.7 gave it');
  assert.deepEqual(ada.plan.left, ['WEBHOOK_SECRET']);
  assert.deepEqual([ada.calls, ada.statements, ada.vault], [['peek', 'use'], 0, ['read', 'read', 'write']]);
  assert.deepEqual((await logged()).at(-1), { purpose: 'expose', keys: ['TWILIO_SID'] }, 'the secret she only uses was never opened');
  const cli = generateToken('cli');
  await write(world, ...rows('credentials', credential(cli, ADA)));
  for (const path of ['market/prod/TWILIO_SID', 'market/prod']) {
    const reveal = await app.request('/api/reveals', { method: 'POST', headers: { authorization: `Bearer ${cli}`, 'content-type': 'application/json' }, body: JSON.stringify({ path }) });
    assert.deepEqual([reveal.status, ((await reveal.json()) as { reason?: string }).reason], [403, 'no_access'], path);
  }
});

test("a Developer's plan of protected prod: a key the peek saw plain that is a secret by the use is not handed, nor opened, and stays its placeholder", async () => {
  const handle = handleOf(ADA, prod);
  const [sid] = await rowsOf<{ id: string }>(world.owner, sql`SELECT id FROM secrets WHERE environment_id = ${prod.id} AND key = 'TWILIO_SID'`);
  const peek = app.vault.peek.bind(app.vault);
  app.vault.peek = async (input) => {
    const answer = await peek(input);
    await rewrite(world, { id: sid!.id }, 'AC-now-a-secret');
    return answer;
  };
  try {
    const { plan } = await planOf('market/prod', handle);
    assert.equal(plan.env.TWILIO_SID, handle);
    assert.equal(JSON.stringify(plan).includes('AC-now-a-secret'), false);
    assert.deepEqual(await logged(), [], 'nothing opened, so nothing logged');
  } finally {
    app.vault.peek = peek;
  }
});

test('a plan is a handle\'s alone, and refused as the vault refuses the handle', async () => {
  const status = async (path: string, authorization?: string) => {
    const before = app.calls.length;
    const response = await app.request(`/use/${path}`, authorization === undefined ? {} : { headers: { authorization } });
    return [response.status, ((await response.json()) as { reason?: string }).reason, app.calls.slice(before)];
  };
  assert.deepEqual(await status('market/dev'), [401, undefined, []]);
  const cli = generateToken('cli');
  await write(world, ...rows('credentials', credential(cli, ADA)));
  assert.deepEqual(await status('market/dev', `Bearer ${cli}`), [401, undefined, []]);
  assert.deepEqual(await status('market/dev', `Bearer ${generateToken('handle')}`), [401, 'unauthenticated', ['peek']]);
  assert.deepEqual(await status('market/nowhere', `Bearer ${handleOf(ADA, dev)}`), [403, 'no_access', ['peek']]);
  assert.deepEqual(await status('market/generated', `Bearer ${handleOf(ADA, generated)}`), [200, undefined, ['peek', 'use']]);
  assert.deepEqual((await status('market/dev', `Bearer ${handleOf(ADA, dev)}`))[0], 200);
});

test("a workload's plan: after its gate, one use of every key, handing back the plain values and those its binding reads, naming what it only uses", async () => {
  const url = `${PUBLIC_URL}/use/market/dev`;
  const proof = await createProof(deploy.key, { method: 'GET', url, token: deploy.token, nonce: await held(DEPLOY).nonce(), content: { headers: {}, body: await bodyDigest(new Uint8Array()) } });
  const [calls, statements] = [app.calls.length, app.statements];
  const response = await app.request('/use/market/dev', { headers: { authorization: `DPoP ${deploy.token}`, dpop: proof } });
  assert.equal(response.status, 200, await response.clone().text());
  assert.ok(response.headers.get('dpop-nonce'));
  const plan = (await response.json()) as { environment: string; values: Record<string, string>; credentials: string[]; tunnels: JsonObject; useOnly: string[] };
  assert.deepEqual(plan.values, { APP_NAME, AWS_KEY_ID: KEY_ID, CACHE_URL: COVERED.CACHE_URL, HOOK_SECRET: COVERED.HOOK_SECRET, TWILIO_SID: SID, WEBHOOK_SECRET: WEBHOOK });
  assert.deepEqual(plan.credentials, ['twilio', 's3', 'stripe', 'supa', 'signer', 'hook']);
  const ws = PUBLIC_URL.replace(/^http/, 'ws');
  assert.deepEqual(plan.tunnels, { db: { key: 'DATABASE_URL', url: `${ws}/use/market/dev/db` }, cache: { key: 'CACHE_URL', url: `${ws}/use/market/dev/cache` } });
  assert.deepEqual(plan.useOnly, ['AWS_SECRET', 'DATABASE_URL', 'EMPTY', 'SIGNING_KEY', 'STRIPE_KEY', 'SUPA_KEY', 'TWILIO_TOKEN', 'U_PASS']);
  assert.equal(plan.environment, 'market/dev');
  assert.deepEqual([app.calls.slice(calls), app.statements - statements], [['use'], 1]);
});

test('a run supplies a shaped placeholder and the matching proxy URL alongside a readable secret', async () => {
  const handle = handleOf(ADA, dev);
  const { plan } = await planOf('market/dev', handle);
  const env = defineEnv({
    STRIPE_KEY: { type: 'string', secret: true },
    STRIPE: { type: 'credential', name: 'stripe' },
    WEBHOOK_SECRET: { type: 'string', secret: true },
  }).parse({ ...plan.env, COFFRE_HANDLE: handle, COFFRE_CREDENTIALS: JSON.stringify(plan.credentials) });
  assert.equal(env.STRIPE_KEY, `sk_test_${handle}`);
  assert.equal(env.STRIPE.url, PUBLIC_URL + '/use/market/dev/stripe');
  assert.equal(env.WEBHOOK_SECRET, WEBHOOK);
  assert.ok(!JSON.stringify(env).includes(COVERED.STRIPE_KEY));
});
