// HMAC through the handle: an
// inbound webhook's secret stays in coffre, and the app asks whether a
// signature is the secret's, `credential(name).verify(body, signature)`;
// a key of the app's own signs too. Here Yousign's, DFNS's and Lemonway's
// schemes, each signed as the provider signs it with `node:crypto`, the
// app's own HS256 token, the log, and no byte of a secret in anything
// coffre answers, logs or says on the console. And SumSub's document
// upload, a message of 12 MiB signed raw, as its bytes come.
//
// 0.14.7's assertions, on 0.16: each
// sign or verify is one `use` of the vault, which logs it (`secret.read`,
// purpose `use`, naming the signer or verifier) once a minute, and the
// proxy keeps no value; a raw message that comes late is bounded at 60 s
// from that use, whatever `cacheSeconds` says.
import assert from 'node:assert/strict';
import { createHash, createHmac, generateKeyPairSync, hkdfSync } from 'node:crypto';
import { after, beforeEach, test } from 'node:test';

import * as hegel from '@hegeldev/hegel';
import * as gs from '@hegeldev/hegel/generators';
import { credential } from '@coffre/client/credential';
import { generateToken } from '@coffre/core/identity';
import { rowsOf } from '@coffre/db/dialect';
import { credential as credentialRow, emptyDatabase, environment, grant, instance, principal, project, role, rows, secret, value, write } from '@coffre/vault/testing';
import { sql } from 'drizzle-orm';

import { propertySettings } from '../../../scripts/property-settings.ts';
import type { PluginContext, UseAsked } from '../src/plugins.ts';
import { credentialProxy, form, hmac, privateKey, type CredentialProxyOptions, type Encoding } from '../src/plugins/credential-proxy.ts';
import { keyBytes } from '../src/plugins/hmac.ts';
import { deriveHkdfKey } from '../src/plugins/hkdf.ts';
import { testProxy } from './proxy-source.ts';
import { openApp, PUBLIC_URL } from './app-fixture.ts';
const SECRETS = {
  YOUSIGN_WEBHOOK_SECRET: 'ys_whsec_0123456789abcdefABCDEF',
  DFNS_WEBHOOK_SECRET: 'dfns_whsec_9876543210zyxwvu',
  LEMONWAY_WEBHOOK_SECRET: 'lw_whsec_ab12cd34ef56gh78',
  IFRAME_TOKEN_SECRET: 'iframe_secret_5f4dcc3b5aa765d61d8327deb882cf99',
  SUMSUB_SECRET_KEY: 'sumsub_sk_0f1e2d3c4b5a69788796a5b4c3d2e1f0',
  // Keys written as text, each read as its own code reads it: Equisafe's policy seal key, 64 hex digits; Monerium's
  // Standard Webhooks secret, the base64 after `whsec_`; Brale's sharedSecret, base64url.
  POLICY_SEAL_KEY: '3f9a0c2e7b14d85a6c0e9f3b2a71d4c8e5f60a1b9c2d3e4f5a6b7c8d9e0f1a2b',
  MONERIUM_WEBHOOK_SECRET: 'MfKQ9r7ZaGw3xYtB2nC5dE8hJk1LmN4p',
  BRALE_WEBHOOK_SECRET: 'q_-Zx81Lw0Rt5yUi9oPa3sDf7gHj2kL4',
};
/** sumsub-key's maxBytes: the ceiling, `MAX_RAW_MESSAGE_BYTES`. */
const SUMSUB_BYTES = 12 * 1024 * 1024;
const options: CredentialProxyOptions = {
  credentials: {},
  verifiers: {
    yousign: hmac('YOUSIGN_WEBHOOK_SECRET', { encoding: 'hex', prefix: 'sha256=' }),
    'yousign-multi': hmac('YOUSIGN_WEBHOOK_SECRET', { encoding: 'hex', prefix: 'sha256=', multiVersion: true }),
    // A deployment's own bound, for a provider whose bodies run long.
    dfns: hmac('DFNS_WEBHOOK_SECRET', { encoding: 'hex', prefix: 'sha256=', maxBytes: 512 * 1024 }),
    lemonway: hmac('LEMONWAY_WEBHOOK_SECRET', { encoding: 'hex' }),
    absent: hmac('NOT_HELD', { encoding: 'hex' }),
    monerium: hmac('MONERIUM_WEBHOOK_SECRET', { encoding: 'base64', prefix: 'v1,', keyEncoding: 'base64' }),
    'monerium-multi': hmac('MONERIUM_WEBHOOK_SECRET', { encoding: 'base64', prefix: 'v1,', keyEncoding: 'base64', multiVersion: true }),
    brale: hmac('BRALE_WEBHOOK_SECRET', { encoding: 'hex', keyEncoding: 'base64url' }),
  },
  signers: {
    'iframe-token': hmac('IFRAME_TOKEN_SECRET', { encoding: 'base64url' }),
    'iframe-token-multi': hmac('IFRAME_TOKEN_SECRET', { encoding: 'base64url', multiVersion: true }),
    'dfns-key': privateKey('DFNS_PRIVATE_KEY'),
    'sumsub-key': hmac('SUMSUB_SECRET_KEY', { encoding: 'hex', maxBytes: SUMSUB_BYTES }),
    'policy-seal': hmac('POLICY_SEAL_KEY', { encoding: 'hex', prefix: 'v1:', keyEncoding: 'hex', maxBytes: SUMSUB_BYTES }),
    'derived-mac-a': hmac('POLICY_SEAL_KEY', { encoding: 'hex', keyEncoding: 'hex', hkdf: true, maxBytes: SUMSUB_BYTES }),
    'derived-mac-b': hmac('POLICY_SEAL_KEY', { encoding: 'hex', keyEncoding: 'hex', hkdf: true }),
    'sha512-mac': hmac('POLICY_SEAL_KEY', { encoding: 'hex', hash: 'sha512', prefix: 'sha512=', keyEncoding: 'hex', maxBytes: SUMSUB_BYTES }),
  },
};

const ADA = 'user:ada';

const app = await openApp({ plugins: [testProxy(options)] });
const { world } = app;
after(() => app.close());

const market = project('market');
const PLACES = { dev: environment(market, 'dev'), staging: environment(market, 'staging'), bare: environment(market, 'bare'), empty: environment(market, 'empty'), garbled: environment(market, 'garbled') };

/** Ada's handle for each environment, as `POST /handles` makes one: a viewer where she is a Developer. */
const handles: Record<string, string> = {};

/** What the console says while a test runs, every line of it. */
const said: string[] = [];

beforeEach(async () => {
  await emptyDatabase(world.owner);
  for (const kept of [world.memory.reads, world.memory.callers, world.memory.logged, world.memory.touched, world.refused]) kept.clear();
  said.length = 0;
  const made = Object.entries(PLACES).map(([name, place]) => {
    handles[name] = generateToken('handle');
    return credentialRow(handles[name], ADA, { kind: 'handle', scope: JSON.stringify([{ projectId: market.id, environmentId: place.id, role: 'viewer' }]), places: JSON.stringify([{ environmentId: place.id, personal: false }]), expiresAt: new Date(Date.now() + 3_600_000) });
  });
  const held = (place: { id: string; projectId: string }, values: Record<string, string>, sensitive: string[] = []) => Object.entries(values).map(([key, text]) => value(world, secret(place, key), text, { sensitive: sensitive.includes(key) }));
  await write(
    world,
    ...rows('policy', instance()),
    ...rows('roles', role(true, 'owner', ['secret.read']), role(true, 'member', []), role(false, 'developer', ['secret.read', 'secret.use', 'secret.write']), role(false, 'viewer', ['secret.read', 'secret.use'])),
    ...rows('projects', market),
    ...rows('environments', ...Object.values(PLACES)),
    ...rows('principals', principal(ADA)),
    ...rows('grants', grant(ADA, 'developer', { project: market })),
    ...rows(
      'secrets',
      ...held(PLACES.dev, { ...SECRETS, DFNS_PRIVATE_KEY: generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString() }, ['YOUSIGN_WEBHOOK_SECRET']),
      ...held(PLACES.staging, { POLICY_SEAL_KEY: SECRETS.POLICY_SEAL_KEY }),
      ...held(PLACES.bare, { OTHER: 'x' }),
      ...held(PLACES.empty, { YOUSIGN_WEBHOOK_SECRET: '', IFRAME_TOKEN_SECRET: '' }),
      // Values outside their keyEncoding's alphabet or padding, which a lenient decoder still makes a key of.
      ...held(PLACES.garbled, { POLICY_SEAL_KEY: `${SECRETS.POLICY_SEAL_KEY}0`, MONERIUM_WEBHOOK_SECRET: `whsec_${SECRETS.MONERIUM_WEBHOOK_SECRET}`, BRALE_WEBHOOK_SECRET: '====' }),
    ),
    ...rows('credentials', ...made),
  );
  await world.owner.execute(sql`DELETE FROM log_pending`);
  await app.request('/livez');
  app.calls.length = 0;
});

/** What `coffre run market/<place>` gives the app: its environment, and `credential(name)` over coffre's own route. */
async function run(place: keyof typeof PLACES = 'dev'): Promise<{ env: Record<string, string>; plan: { env: Record<string, string>; credentials: Record<string, string> } }> {
  const handle = handles[place]!;
  const answer = await app.request(`/use/market/${place}`, { headers: { authorization: `Bearer ${handle}` } });
  assert.equal(answer.status, 200, await answer.clone().text());
  const plan = (await answer.json()) as { env: Record<string, string>; credentials: Record<string, string> };
  return { env: { ...plan.env, COFFRE_CREDENTIALS: JSON.stringify(plan.credentials), COFFRE_HANDLE: handle }, plan };
}

const route = (path: string, init?: RequestInit) => app.request(path, init);

/** Every answer coffre gave the app, as text, headers and body. */
const answered: string[] = [];

/** `credential(name)` as the app holds it, each answer kept for the leak check. */
function used(env: Record<string, string>, name: string) {
  return credential(name, env, async (input, init) => {
    const answer = await route(input.replace(PUBLIC_URL, ''), init);
    const text = await answer.text();
    answered.push(`${answer.status} ${JSON.stringify([...answer.headers])} ${text}`);
    return new Response(text, { status: answer.status, headers: answer.headers });
  });
}

/** The vault's log entries not yet signed in: each one's action, purpose, the name it was used for, and the keys it logs. */
async function logged(): Promise<{ action: string; purpose?: string; credential?: string; keys: string[] }[]> {
  const bodies = await rowsOf<{ body: string }>(world.owner, sql`SELECT body FROM log_pending ORDER BY id`);
  return bodies.map(({ body }) => {
    const { action, detail } = JSON.parse(body) as { action: string; detail: { purpose?: string; credential?: string; keys?: { key: string }[] } };
    return { action, ...(detail.purpose === undefined ? {} : { purpose: detail.purpose }), ...(detail.credential === undefined ? {} : { credential: detail.credential }), keys: (detail.keys ?? []).map((key) => key.key) };
  });
}

/** The vault's calls `run` made. */
async function callsOf(run: () => Promise<unknown>): Promise<string[]> {
  const before = app.calls.length;
  await run();
  return app.calls.slice(before);
}

const hmacOf = (secret: string, body: string | Buffer, encoding: 'hex' | 'base64url' = 'hex') => createHmac('sha256', secret).update(body).digest(encoding);

/** A Yousign event as Yousign sends it, its body raw: what its `x-yousign-signature-256` signs. */
const YOUSIGN_BODY = '{"event_id":"ev-1","event_name":"signature_request.done","event_time":"1761480000","data":{"signature_request":{"id":"sr-1","status":"done","signers":[{"id":"s-1","status":"signed"}]}}}';
/** A DFNS event, its `timestampSent` the app's to check: coffre checks the bytes alone. */
const DFNS_BODY = '{"id":"wh-1","kind":"wallet.transfer.confirmed","timestampSent":1761480000,"data":{"transferRequest":{"id":"xfr-1","status":"Confirmed"}}}';
const LEMONWAY_BODY = '{"NotifCategory":10,"IntId":"101","ExtId":"jkdc","Status":0,"Amount":"10.00"}';

test("each provider's signature verifies as the provider made it, over the raw body, and nothing else does", async () => {
  const { env, plan } = await run();
  // The app holds the handle where each secret was, never a value; each verifier and HMAC signer is named for credential(name).
  for (const key of Object.keys(SECRETS)) assert.equal(plan.env[key], env.COFFRE_HANDLE, key);
  assert.deepEqual(Object.keys(plan.credentials).sort(), ['brale', 'derived-mac-a', 'derived-mac-b', 'dfns', 'dfns-key', 'iframe-token', 'iframe-token-multi', 'lemonway', 'monerium', 'monerium-multi', 'policy-seal', 'sha512-mac', 'sumsub-key', 'yousign', 'yousign-multi']);
  const yousign = used(env, 'yousign');
  const header = `sha256=${hmacOf(SECRETS.YOUSIGN_WEBHOOK_SECRET, YOUSIGN_BODY)}`;
  assert.equal(await yousign.verify(YOUSIGN_BODY, header), true);
  assert.equal(await yousign.verify(new TextEncoder().encode(YOUSIGN_BODY), header), true, 'the same bytes, given as bytes');
  assert.equal(await yousign.verify(YOUSIGN_BODY, header.toUpperCase().replace('SHA256=', 'sha256=')), true, 'hex read in either case');
  // The body parsed and written again, as Equisafe's DFNS and Lemonway guards hash it today, is other bytes.
  assert.equal(await yousign.verify(JSON.stringify(JSON.parse(YOUSIGN_BODY), null, 1), header), false);
  for (const wrong of [
    hmacOf(SECRETS.YOUSIGN_WEBHOOK_SECRET, YOUSIGN_BODY),
    `sha256=${hmacOf(SECRETS.DFNS_WEBHOOK_SECRET, YOUSIGN_BODY)}`,
    `sha256=${hmacOf(SECRETS.YOUSIGN_WEBHOOK_SECRET, `${YOUSIGN_BODY} `)}`,
    `sha256=${hmacOf(SECRETS.YOUSIGN_WEBHOOK_SECRET, YOUSIGN_BODY).slice(0, 62)}`,
    `sha256=${hmacOf(SECRETS.YOUSIGN_WEBHOOK_SECRET, YOUSIGN_BODY)}00`,
    `sha256=${createHmac('sha256', SECRETS.YOUSIGN_WEBHOOK_SECRET).update(YOUSIGN_BODY).digest('base64')}`,
    'sha256=', '', 'sha256=zz', `sha256=${'0'.repeat(64)}`, `sha256=${'0'.repeat(100_000)}`,
  ]) {
    assert.equal(await yousign.verify(YOUSIGN_BODY, wrong), false, wrong.slice(0, 80));
  }
  assert.equal(await used(env, 'dfns').verify(DFNS_BODY, `sha256=${hmacOf(SECRETS.DFNS_WEBHOOK_SECRET, DFNS_BODY)}`), true);
  assert.equal(await used(env, 'dfns').verify(DFNS_BODY, `sha256=${hmacOf(SECRETS.YOUSIGN_WEBHOOK_SECRET, DFNS_BODY)}`), false);
  // Lemonway's, as Equisafe's guard checks it: the hex alone, no prefix.
  assert.equal(await used(env, 'lemonway').verify(LEMONWAY_BODY, hmacOf(SECRETS.LEMONWAY_WEBHOOK_SECRET, LEMONWAY_BODY)), true);
  assert.equal(await used(env, 'lemonway').verify(LEMONWAY_BODY, `sha256=${hmacOf(SECRETS.LEMONWAY_WEBHOOK_SECRET, LEMONWAY_BODY)}`), false);
  // A body of any bytes, not only text.
  const binary = Buffer.from(Array.from({ length: 300 }, (_, at) => (at * 37) % 256));
  assert.equal(await used(env, 'lemonway').verify(binary, hmacOf(SECRETS.LEMONWAY_WEBHOOK_SECRET, binary)), true);
});

test('an HMAC signer signs as Node does and checks its own signatures; a verifier makes none, a private key checks none', async () => {
  const { env } = await run();
  const iframe = used(env, 'iframe-token');
  // Equisafe's iframe token: the payload base64url, then its HMAC-SHA256, base64url.
  const payload = Buffer.from(JSON.stringify({ vrId: 'vr-1', personId: 'p-1', type: 'iframe', exp: 1761480600 })).toString('base64url');
  const signature = await iframe.sign(payload);
  assert.equal(signature, hmacOf(SECRETS.IFRAME_TOKEN_SECRET, payload, 'base64url'));
  assert.equal(await iframe.verify(payload, signature), true);
  assert.equal(await iframe.verify(`${payload}x`, signature), false);
  await assert.rejects(used(env, 'yousign').sign(YOUSIGN_BODY), /yousign is a verifier, which checks signatures and makes none/);
  await assert.rejects(used(env, 'dfns-key').verify('m', 'sig'), /verify names a verifier/);
  // An environment that holds no secret for it says so, and names no value.
  const bare = await run('bare');
  const absent = (await route('/use/market/bare', { method: 'POST', headers: { authorization: `Bearer ${bare.env.COFFRE_HANDLE}`, 'content-type': 'application/json' }, body: JSON.stringify({ verify: { credential: 'yousign', message: 'aGk', signature: 'sha256=00' } }) }));
  assert.equal(absent.status, 409);
  assert.match(((await absent.json()) as { message: string }).message, /market\/bare holds no YOUSIGN_WEBHOOK_SECRET, which yousign needs/);
  // An empty secret, which WebCrypto takes for no key: said, never a 500.
  const empty = await run('empty');
  for (const asked of [{ verify: { credential: 'yousign', message: 'aGk', signature: 'sha256=00' } }, { sign: { credential: 'iframe-token', message: 'aGk' } }]) {
    const refused = await route('/use/market/empty', { method: 'POST', headers: { authorization: `Bearer ${empty.env.COFFRE_HANDLE}`, 'content-type': 'application/json' }, body: JSON.stringify(asked) });
    assert.equal(refused.status, 409, JSON.stringify(asked));
    assert.match(((await refused.json()) as { message: string }).message, /market\/empty's (YOUSIGN_WEBHOOK_SECRET|IFRAME_TOKEN_SECRET) is empty/);
  }
  // Malformed asks: a message not base64url, a signature not a string.
  for (const verify of [{ credential: 'yousign', message: 'not base64!', signature: 'x' }, { credential: 'yousign', message: 'aGk', signature: 1 }, { credential: 'yousign', message: 'a', signature: 'x' }]) {
    const refused = await route('/use/market/dev', { method: 'POST', headers: { authorization: `Bearer ${env.COFFRE_HANDLE}`, 'content-type': 'application/json' }, body: JSON.stringify({ verify }) });
    assert.equal(refused.status, 400, JSON.stringify(verify));
  }
  // The URL of a verifier, as a credential's would be, reaches nothing.
  const path = await route('/use/market/dev/yousign/v3/x', { headers: { 'x-coffre-handle': env.COFFRE_HANDLE! } });
  assert.equal(path.status, 404);
});

test("a key written as text signs and checks as its own code reads it: the policy seal's hex, Standard Webhooks' base64, Brale's base64url", async () => {
  const { env } = await run();
  // Equisafe's policy seal: `v1:` and the hex HMAC under Buffer.from(POLICY_SEAL_KEY, 'hex'), JSON and raw alike.
  const sealed = 'billing_beneficiary:{"id":"b-1","share_bps":2500}';
  const seal = `v1:${createHmac('sha256', Buffer.from(SECRETS.POLICY_SEAL_KEY, 'hex')).update(sealed).digest('hex')}`;
  const policy = used(env, 'policy-seal');
  assert.equal(await policy.sign(sealed), seal);
  assert.equal(await policy.verify(sealed, seal), true);
  const raw = await route('/use/market/dev?sign=policy-seal', { method: 'POST', headers: { authorization: `Bearer ${env.COFFRE_HANDLE}`, 'content-type': 'application/octet-stream', 'content-length': String(sealed.length) }, body: sealed });
  assert.deepEqual(await raw.json(), { signature: seal, version: 1, alg: 'hs256' });
  // Monerium's Standard Webhooks: `<webhook-id>.<webhook-timestamp>.<body>`, and `webhook-signature` a list the app
  // splits on spaces, each `v1,<base64>` checked on its own, as Monerium's verifyWebhook does.
  const body = '{"id":"ev-1","type":"profile.updated","data":{"id":"p-1","state":"approved"}}';
  const message = `msg_2b1.1761480000.${body}`;
  const mac = createHmac('sha256', Buffer.from(SECRETS.MONERIUM_WEBHOOK_SECRET, 'base64')).update(message).digest('base64');
  const header = `v1,${Buffer.alloc(32, 7).toString('base64')} v1,${mac}`;
  const monerium = used(env, 'monerium');
  assert.deepEqual(await Promise.all(header.split(' ').map((entry) => monerium.verify(message, entry))), [false, true]);
  assert.equal(await monerium.verify(`msg_2b1.1761480001.${body}`, `v1,${mac}`), false);
  // Brale: the hex HMAC of the body, keyed with the base64url-decoded sharedSecret.
  const brale = createHmac('sha256', Buffer.from(SECRETS.BRALE_WEBHOOK_SECRET, 'base64url')).update(body).digest('hex');
  assert.equal(await used(env, 'brale').verify(body, brale), true);
  // The same value as its UTF-8 bytes is another key: no match.
  assert.equal(await used(env, 'brale').verify(body, hmacOf(SECRETS.BRALE_WEBHOOK_SECRET, body)), false);
  // A value outside its keyEncoding's alphabet or padding is a 409 naming the key, never a signature, JSON or raw.
  const garbled = await run('garbled');
  const asks: [string, RequestInit][] = [
    ['/use/market/garbled', { method: 'POST', body: JSON.stringify({ sign: { credential: 'policy-seal', message: 'aGk' } }), headers: { 'content-type': 'application/json' } }],
    ['/use/market/garbled?sign=policy-seal', { method: 'POST', body: 'hi', headers: { 'content-type': 'application/octet-stream', 'content-length': '2' } }],
    ['/use/market/garbled', { method: 'POST', body: JSON.stringify({ verify: { credential: 'monerium', message: 'aGk', signature: `v1,${mac}` } }), headers: { 'content-type': 'application/json' } }],
    ['/use/market/garbled', { method: 'POST', body: JSON.stringify({ verify: { credential: 'brale', message: 'aGk', signature: brale } }), headers: { 'content-type': 'application/json' } }],
  ];
  const named = ['POLICY_SEAL_KEY is no hex key', 'POLICY_SEAL_KEY is no hex key', 'MONERIUM_WEBHOOK_SECRET is no base64 key', 'BRALE_WEBHOOK_SECRET is no base64url key'];
  for (const [i, [path, init]] of asks.entries()) {
    const refused = await route(path, { ...init, headers: { ...init.headers as Record<string, string>, authorization: `Bearer ${garbled.env.COFFRE_HANDLE}` } });
    const text = await refused.text();
    assert.equal(refused.status, 409, text);
    assert.ok(text.includes(`market/garbled's ${named[i]}`), text);
    assert.ok(!text.includes(SECRETS.MONERIUM_WEBHOOK_SECRET) && !text.includes(SECRETS.POLICY_SEAL_KEY), text);
  }
});

test("a webhook body is 64 KiB at most, or its hmac()'s maxBytes; one past it is refused before anything is opened", async () => {
  const { env } = await run();
  const sized = (bytes: number) => Buffer.alloc(bytes, 'a');
  const check = (name: string, secret: string, body: Buffer) => used(env, name).verify(body, `sha256=${hmacOf(secret, body)}`);
  const refusals = await callsOf(async () => {
    await assert.rejects(check('yousign', SECRETS.YOUSIGN_WEBHOOK_SECRET, sized(64 * 1024 + 1)), /yousign checks a message of 64 KiB at most: its hmac\(\)'s maxBytes takes a longer one/);
    await assert.rejects(check('dfns', SECRETS.DFNS_WEBHOOK_SECRET, sized(512 * 1024 + 1)), /dfns checks a message of 512 KiB at most/);
    // Past what the longest takes as JSON, 1 MiB (sumsub-key signs a longer one raw), the request is not read whole.
    await assert.rejects(check('dfns', SECRETS.DFNS_WEBHOOK_SECRET, sized(2 * 1024 * 1024)), /a message to sign or verify is at most 1 MiB here as JSON/);
  });
  assert.deepEqual(refusals, [], 'nothing opened for a message past its bound: the vault is not asked');
  assert.equal(await check('yousign', SECRETS.YOUSIGN_WEBHOOK_SECRET, sized(64 * 1024)), true);
  assert.equal(await check('dfns', SECRETS.DFNS_WEBHOOK_SECRET, sized(512 * 1024)), true);
  // A private key signs up to the same 64 KiB, and past it is 413 too.
  await assert.rejects(used(env, 'dfns-key').sign(sized(64 * 1024 + 1)), /dfns-key signs a message of 64 KiB at most/);
  assert.equal(typeof (await used(env, 'dfns-key').sign(sized(64 * 1024))), 'string');
});

/**
 * A body that sends `first` bytes, then waits, never ending: what coffre must refuse without reading on. How much a
 * reader asked of it: nothing is pulled ahead (no queue, `highWaterMark` 0), so 0 is a body nobody read.
 */
function stalled(first: number): { body: ReadableStream<Uint8Array>; pulled: () => number } {
  let pulled = 0;
  return {
    body: new ReadableStream<Uint8Array>({
      pull: (out) => {
        if (pulled > 0) return new Promise(() => undefined);
        pulled += first;
        out.enqueue(new Uint8Array(first).fill(1));
      },
    }, { highWaterMark: 0 }),
    pulled: () => pulled,
  };
}

/** A raw sign at `place`, the body as given, its headers coffre's client sends but those `headers` changes. */
function signRaw(handle: string, name: string, body: BodyInit, headers: Record<string, string | null> = {}, place = 'market/dev'): Promise<Response> {
  const sent = new Headers({ authorization: `Bearer ${handle}`, 'content-type': 'application/octet-stream' });
  for (const [header, value] of Object.entries(headers)) value === null ? sent.delete(header) : sent.set(header, value);
  return route(`/use/${place}?sign=${encodeURIComponent(name)}`, { method: 'POST', headers: sent, body, duplex: 'half' } as RequestInit);
}

const digestOf = (bytes: Uint8Array | string) => `sha-256=:${createHash('sha256').update(bytes).digest('base64')}:`;

test("SumSub's document upload, 12 MiB (the ceiling), signs raw as Node's createHmac signs it, never read whole; past 1 MiB as JSON is a 413 that names the raw shape", async () => {
  const { env } = await run();
  // ts + method + path, then the file: one message, as SumSub signs it, of exactly the ceiling.
  const head = Buffer.from('1761480000POST/resources/applicants/abc/info/idDoc');
  const file = Buffer.alloc(SUMSUB_BYTES - head.length);
  for (let i = 0; i + 4 <= file.length; i += 4) file.writeUInt32LE((i * 2654435761) >>> 0, i);
  const message = Buffer.concat([head, file]);
  assert.equal(message.length, SUMSUB_BYTES);
  assert.equal(await used(env, 'sumsub-key').sign(message), hmacOf(SECRETS.SUMSUB_SECRET_KEY, message));
  // The same through the route, with no digest: a handle's raw message need not declare one.
  const plain = await signRaw(env.COFFRE_HANDLE!, 'sumsub-key', message, { 'content-length': String(message.length) });
  assert.deepEqual(await plain.json(), { signature: hmacOf(SECRETS.SUMSUB_SECRET_KEY, message), version: 1, alg: 'hs256' });
  // As JSON, past 1 MiB: refused, naming the raw shape, for a signer whose maxBytes takes it or not.
  const json = await route('/use/market/dev', { method: 'POST', headers: { authorization: `Bearer ${env.COFFRE_HANDLE}`, 'content-type': 'application/json' }, body: JSON.stringify({ sign: { credential: 'sumsub-key', message: message.subarray(0, 1024 * 1024 + 1).toString('base64url') } }) });
  assert.equal(json.status, 413);
  assert.match(((await json.json()) as { message: string }).message, /goes raw, its bytes as the body: POST \?sign=sumsub-key, Content-Type: application\/octet-stream/);
  // A message to verify is JSON's, 1 MiB at most, whatever the signer's maxBytes takes.
  const long = message.subarray(0, 1024 * 1024 + 2000);
  const verify = await route('/use/market/dev', { method: 'POST', headers: { authorization: `Bearer ${env.COFFRE_HANDLE}`, 'content-type': 'application/json' }, body: JSON.stringify({ verify: { credential: 'sumsub-key', message: long.toString('base64url'), signature: hmacOf(SECRETS.SUMSUB_SECRET_KEY, long) } }) });
  assert.deepEqual([verify.status, ((await verify.json()) as { message: string }).message], [413, 'sumsub-key checks a message of 1 MiB at most']);
  // A signer whose maxBytes is the default signs 64 KiB raw, as it does as JSON.
  assert.equal(await used(env, 'iframe-token').sign(message.subarray(0, 1024 * 1024 + 1)).catch((error: Error) => error.message), 'coffre signed nothing: iframe-token signs a message of 64 KiB at most: its hmac()\'s maxBytes takes a longer one, up to 12 MiB');
});

test('a raw sign is refused before its body is read: the handle, the signer, its kind, the length, the digest, the secret', async () => {
  const { env } = await run();
  const handle = env.COFFRE_HANDLE!;
  const asked = async (name: string, headers: Record<string, string | null>, place = 'market/dev', who = handle) => {
    const body = stalled(64 * 1024);
    const answer = await signRaw(who, name, body.body, { 'content-length': String(SUMSUB_BYTES), ...headers }, place);
    const text = await answer.text();
    assert.equal(body.pulled(), 0, `${name}: its body read`);
    return [answer.status, (JSON.parse(text) as { message?: string }).message ?? text] as const;
  };
  // A handle the vault knows nothing of: its one use refuses, before the body.
  assert.deepEqual(await callsOf(async () => assert.deepEqual(await asked('sumsub-key', {}, 'market/dev', `coffre_use_${'x'.repeat(43)}`).then(([status]) => status), 401)), ['use']);
  const before = app.calls.length;
  assert.deepEqual(await asked('sumsub-key', { authorization: null }).then(([status]) => status), 401);
  assert.match((await asked('nope', {}))[1], /\?sign= names the hmac\(\) signer of a raw message/);
  assert.deepEqual(await asked('yousign', {}), [404, "?sign= names the hmac() signer of a raw message: its deployment's credentialProxy names them, signers: { … }; yousign is a verifier, which checks signatures and makes none"]);
  assert.deepEqual((await asked('dfns-key', {}))[0], 415);
  assert.deepEqual((await asked('sumsub-key', { 'content-length': String(SUMSUB_BYTES + 1) }))[0], 413);
  assert.deepEqual((await asked('iframe-token', { 'content-length': String(64 * 1024 + 1) }))[0], 413);
  assert.deepEqual((await asked('sumsub-key', { 'content-length': null }))[0], 411);
  assert.deepEqual((await asked('sumsub-key', { 'content-digest': 'sha-256=:bm90IGEgZGlnZXN0:' }))[0], 400);
  assert.deepEqual(app.calls.slice(before), [], 'nothing opened for a raw sign refused by its shape: the vault is not asked');
  assert.deepEqual(await logged(), [], 'and nothing logged');
  // An environment that holds no secret for it, and one whose secret is empty: answered as JSON's, with the body unread.
  const bare = await run('bare');
  const json = await route('/use/market/bare', { method: 'POST', headers: { authorization: `Bearer ${bare.env.COFFRE_HANDLE}`, 'content-type': 'application/json' }, body: JSON.stringify({ sign: { credential: 'sumsub-key', message: 'aGk' } }) });
  const asJson = [json.status, ((await json.json()) as { message: string }).message] as const;
  assert.deepEqual(asJson, [409, 'market/bare holds no SUMSUB_SECRET_KEY, which sumsub-key needs']);
  assert.deepEqual(await asked('sumsub-key', {}, 'market/bare', bare.env.COFFRE_HANDLE!), asJson);
  const empty = await run('empty');
  const [status, message] = await asked('iframe-token', { 'content-length': '10' }, 'market/empty', empty.env.COFFRE_HANDLE!);
  assert.equal(status, 409);
  assert.match(message, /market\/empty's IFRAME_TOKEN_SECRET is empty/);
});

test("a project named as a form rule's credential: a raw sign at /use/<project>/<env> is refused before its body is read, and signs", async () => {
  // `/use/market/dev` is also the stable URL of a credential `market`, whose form rule would read a body for the handle.
  const proxy = testProxy({
    credentials: { market: { upstream: 'https://forms.example/v1', inject: form('secret', '{SUMSUB_SECRET_KEY}') } },
    signers: { 'sumsub-key': hmac('SUMSUB_SECRET_KEY', { encoding: 'hex', maxBytes: SUMSUB_BYTES }) },
  });
  const ask = (name: string, body: BodyInit, length: number) => proxy.routes!.fetch(new Request(`https://coffre.example/use/market/dev?sign=${name}`, {
    method: 'POST', headers: { authorization: `Bearer coffre_use_${'h'.repeat(43)}`, 'content-type': 'application/octet-stream', 'content-length': String(length) }, body, duplex: 'half',
  } as RequestInit), fake('SUMSUB_SECRET_KEY', SECRETS.SUMSUB_SECRET_KEY));
  const body = stalled(64 * 1024);
  const refused = await ask('nope', body.body, SUMSUB_BYTES);
  assert.equal(refused.status, 404, await refused.text());
  assert.equal(body.pulled(), 0, 'its body read');
  const message = Buffer.alloc(100 * 1024, 'p');
  assert.deepEqual(await (await ask('sumsub-key', message, message.length)).json(), { signature: hmacOf(SECRETS.SUMSUB_SECRET_KEY, message), version: 1, alg: 'hs256' });
});

test('a raw message whose body comes 60 s after its use is signed by nothing: 503 late, sent again it signs; cacheSeconds bounds nothing', async () => {
  // cacheSeconds is read and ignored on 0.16: the bound is the use's, 60 s (`RAW_LATE_MS`).
  const proxy = testProxy({ credentials: {}, cacheSeconds: 1, signers: { 'sumsub-key': hmac('SUMSUB_SECRET_KEY', { encoding: 'hex', maxBytes: SUMSUB_BYTES }) } });
  const context = fake('SUMSUB_SECRET_KEY', SECRETS.SUMSUB_SECRET_KEY);
  const message = Buffer.alloc(128 * 1024, 's');
  const ask = (body: BodyInit) => proxy.routes!.fetch(new Request('https://coffre.example/use/market/dev?sign=sumsub-key', {
    method: 'POST', headers: { authorization: `Bearer coffre_use_${'h'.repeat(43)}`, 'content-type': 'application/octet-stream', 'content-length': String(message.length) }, body, duplex: 'half',
  } as RequestInit), context);
  // Half, then the rest after `pause`, as the clock tells it: past 60 s, a handle revoked meanwhile would still be signing.
  const slow = (pause: () => Promise<void>) => {
    let sent = 0;
    return new ReadableStream<Uint8Array>({
      pull: async (out) => {
        if (sent === message.length) return out.close();
        if (sent > 0) await pause();
        out.enqueue(message.subarray(sent, sent + message.length / 2));
        sent += message.length / 2;
      },
    }, { highWaterMark: 0 });
  };
  // Past cacheSeconds, well within the minute: signed.
  const within = await ask(slow(() => new Promise((resolve) => setTimeout(resolve, 1_200))));
  assert.deepEqual(await within.json(), { signature: hmacOf(SECRETS.SUMSUB_SECRET_KEY, message), version: 1, alg: 'hs256' });
  // A minute and a second later, the clock moved on rather than waited for.
  const now = Date.now;
  let ahead = 0;
  Date.now = () => now() + ahead;
  try {
    const late = await ask(slow(async () => void (ahead = 61_000)));
    const text = await late.text();
    assert.deepEqual([late.status, (JSON.parse(text) as { reason: string }).reason], [503, 'late'], text);
    assert.ok(!text.includes('signature'), text);
  } finally {
    Date.now = now;
  }
  assert.deepEqual(await (await ask(message)).json(), { signature: hmacOf(SECRETS.SUMSUB_SECRET_KEY, message), version: 1, alg: 'hs256' });
});

test('a raw message longer or shorter than it declares, or other than its Content-Digest, is signed by nothing', async () => {
  const { env } = await run();
  const handle = env.COFFRE_HANDLE!;
  const message = Buffer.alloc(200 * 1024, 'm');
  const refused = async (body: BodyInit, headers: Record<string, string>) => {
    const answer = await signRaw(handle, 'sumsub-key', body, headers);
    const text = await answer.text();
    assert.equal(answer.status, 400, text);
    assert.ok(!text.includes('signature'), text);
    return (JSON.parse(text) as { message: string }).message;
  };
  assert.equal(await refused(message, { 'content-length': String(message.length - 1) }), 'the body ran past the length it declared');
  assert.equal(await refused(new Blob([message]).stream(), { 'content-length': String(message.length + 1) }), 'the body ended short of the length it declared');
  assert.equal(await refused(message, { 'content-length': String(message.length), 'content-digest': digestOf(message.subarray(1)) }), "the body is not what its Content-Digest says");
  const signed = await signRaw(handle, 'sumsub-key', message, { 'content-length': String(message.length), 'content-digest': digestOf(message) });
  assert.deepEqual(await signed.json(), { signature: hmacOf(SECRETS.SUMSUB_SECRET_KEY, message), version: 1, alg: 'hs256' });
  // The empty message, raw: its HMAC, as Node's.
  const none = await signRaw(handle, 'sumsub-key', '', { 'content-length': '0' });
  assert.deepEqual(await none.json(), { signature: hmacOf(SECRETS.SUMSUB_SECRET_KEY, ''), version: 1, alg: 'hs256' });
});

test("each verify and HMAC signature is one use of the vault, which logs it once a minute per handle and key, naming the verifier or signer", async () => {
  const { env } = await run();
  const header = `sha256=${hmacOf(SECRETS.YOUSIGN_WEBHOOK_SECRET, YOUSIGN_BODY)}`;
  for (let i = 0; i < 5; i++) assert.deepEqual(await callsOf(async () => assert.equal(await used(env, 'yousign').verify(YOUSIGN_BODY, header), true)), ['use']);
  for (let i = 0; i < 3; i++) assert.deepEqual(await callsOf(() => used(env, 'iframe-token').sign(`m${i}`)), ['use'], 'no value kept: the vault asked again');
  const uses = (await logged()).filter((entry) => entry.purpose === 'use');
  assert.deepEqual(uses, [
    { action: 'secret.read', purpose: 'use', credential: 'yousign', keys: ['YOUSIGN_WEBHOOK_SECRET'] },
    { action: 'secret.read', purpose: 'use', credential: 'iframe-token', keys: ['IFRAME_TOKEN_SECRET'] },
  ]);
});

test('no byte of a secret leaves coffre: not in an answer, an entry of the log, or the console, whatever is asked', async () => {
  const lines = ['log', 'info', 'warn', 'error', 'debug'] as const;
  const original = Object.fromEntries(lines.map((line) => [line, console[line]]));
  for (const line of lines) console[line] = (...args: unknown[]) => void said.push(args.map((arg) => (arg instanceof Error ? `${arg.message} ${arg.stack}` : typeof arg === 'string' ? arg : JSON.stringify(arg))).join(' '));
  answered.length = 0;
  try {
    const { env } = await run();
    const bare = await run('bare');
    // As the app asks, or anyone holding the handle: every name, held or not, every kind of signature, and a wrong one.
    const ask = async (handle: string, path: string, body: unknown) => {
      const answer = await route(path, { method: 'POST', headers: { authorization: `Bearer ${handle}`, 'content-type': 'application/json' }, body: JSON.stringify(body) });
      answered.push(`${answer.status} ${JSON.stringify([...answer.headers])} ${await answer.text()}`);
    };
    const message = Buffer.from(YOUSIGN_BODY).toString('base64url');
    for (const name of ['yousign', 'dfns', 'lemonway', 'absent', 'monerium', 'brale', 'iframe-token', 'dfns-key', 'sumsub-key', 'policy-seal', 'nope']) {
      for (const [handle, path] of [[env.COFFRE_HANDLE!, '/use/market/dev'], [bare.env.COFFRE_HANDLE!, '/use/market/bare']] as const) {
        for (const signature of ['', 'sha256=', `sha256=${'f'.repeat(64)}`, '%%%', `sha256=${hmacOf(SECRETS.YOUSIGN_WEBHOOK_SECRET, YOUSIGN_BODY)}`]) {
          await ask(handle, path, { verify: { credential: name, message, signature } });
        }
        await ask(handle, path, { sign: { credential: name, message } });
        await ask(handle, path, { verify: { credential: name, message: '!!', signature: 'x' } });
      }
    }
  } finally {
    for (const line of lines) console[line] = original[line]!;
  }
  const log = [...(await rowsOf<{ body: string }>(world.owner, sql`SELECT body FROM log_pending`)), ...(await rowsOf<{ body: string }>(world.owner, sql`SELECT body FROM log`))].map((row) => row.body);
  const everything = [...answered, ...log, ...said].join('\n');
  assert.ok(answered.length > 60, `${answered.length} answers`);
  for (const [key, secret] of Object.entries(SECRETS)) {
    if (key === 'IFRAME_TOKEN_SECRET') continue; // A signer's signatures are its answers; its secret is not.
    const bytes = key === 'POLICY_SEAL_KEY' ? Buffer.from(secret, 'hex') : key === 'MONERIUM_WEBHOOK_SECRET' ? Buffer.from(secret, 'base64') : key === 'BRALE_WEBHOOK_SECRET' ? Buffer.from(secret, 'base64url') : null;
    for (const form of [secret, ...(bytes === null ? [] : [bytes.toString('hex'), bytes.toString('base64')]), Buffer.from(secret).toString('hex'), Buffer.from(secret).toString('base64'), Buffer.from(secret).toString('base64url'), secret.slice(4, 20)]) {
      assert.ok(!everything.includes(form), `${key} leaked as ${form}`);
    }
  }
  for (const form of [SECRETS.IFRAME_TOKEN_SECRET, Buffer.from(SECRETS.IFRAME_TOKEN_SECRET).toString('base64url'), SECRETS.IFRAME_TOKEN_SECRET.slice(4, 20)]) assert.ok(!everything.includes(form), 'the HMAC signer leaked its secret');
  // Nor is the signature a verify was asked about logged: the log names the use, never what was checked.
  assert.ok(!log.join('\n').includes('f'.repeat(64)));
});

test('the configuration refuses what is no HMAC-SHA256 of these schemes', () => {
  const refused = (more: Partial<CredentialProxyOptions>, pattern: RegExp) => assert.throws(() => credentialProxy({ credentials: {}, ...more }), pattern);
  refused({ verifiers: { x: privateKey('KEY') as never } }, /verifier\.kind.*hmac/);
  refused({ verifiers: { x: hmac('KEY', { encoding: 'hex32' as Encoding }) } }, /verifier\.encoding.*hex.*base64url/);
  refused({ verifiers: { x: { ...hmac('KEY', { encoding: 'hex' }), hash: 'SHA-512' } as never } }, /verifier\.hash/);
  refused({ verifiers: { x: { ...hmac('KEY', { encoding: 'hex' }), hash: 'sha1' } as never } }, /verifier\.hash/);
  refused({ verifiers: { x: { ...hmac('KEY', { encoding: 'hex' }), unknownOpt: true } as never } }, /verifier: .*Unrecognized key.*unknownOpt/);
  refused({ verifiers: { x: { ...hmac('KEY', { encoding: 'hex' }), multiVersion: 'yes' } as never } }, /verifier\.multiVersion/);
  assert.doesNotThrow(() => credentialProxy({ credentials: {}, verifiers: { a: hmac('KEY', { encoding: 'hex', hash: 'sha256' }), b: hmac('KEY', { encoding: 'hex', hash: 'sha512', multiVersion: true }), c: hmac('KEY', { encoding: 'hex', multiVersion: false }) } }));
  refused({ verifiers: { x: hmac('KEY', { encoding: 'hex', keyEncoding: 'utf8' as Encoding }) } }, /verifier\.keyEncoding.*hex.*base64url/);
  refused({ verifiers: { x: hmac('KEY', { encoding: 'hex', prefix: 'sha 256=' }) } }, /prefix is up to 32 printable characters/);
  refused({ verifiers: { x: hmac('not a key', { encoding: 'hex' }) } }, /names the key that holds its secret/);
  refused({ verifiers: { X: hmac('KEY', { encoding: 'hex' }) } }, /a verifier's name is lowercase/);
  refused({ signers: { x: hmac('KEY', { encoding: 'hex' }) }, verifiers: { x: hmac('KEY', { encoding: 'hex' }) } }, /x names a signer and a verifier/);
  refused({ credentials: { x: { upstream: 'https://api.example', inject: { kind: 'header', name: 'x-key', template: '{KEY}' } } }, verifiers: { x: hmac('KEY', { encoding: 'hex' }) } }, /x names a credential and a verifier/);
  refused({ verifiers: { x: hmac('KEY', { encoding: 'hex', limit: { perMinute: 0 } }) } }, /limit is \{ perMinute\?, perDay\? \}/);
  for (const maxBytes of [0, 1.5, 1024 * 1024 + 1]) refused({ verifiers: { x: hmac('KEY', { encoding: 'hex', maxBytes }) } }, /maxBytes is a whole number of bytes, 1 MiB at most/);
  // A signer's message past 1 MiB goes raw, up to 12 MiB: what 20 ms of CPU holds of two SHA-256 passes over it.
  for (const maxBytes of [0, 12 * 1024 * 1024 + 1]) refused({ signers: { x: hmac('KEY', { encoding: 'hex', maxBytes }) } }, /maxBytes is a whole number of bytes, 12 MiB at most/);
  assert.doesNotThrow(() => credentialProxy({ credentials: {}, signers: { x: hmac('KEY', { encoding: 'hex', maxBytes: 12 * 1024 * 1024 }) } }));
});

/** coffre, as a plugin sees it: the handle stands for `market/dev`, whose one value is `secret`. */
function fake(key: string, secret: string): PluginContext {
  const unused = () => {
    throw new Error('the proxy does not call this here');
  };
  const later = new Date(Date.now() + 3_600_000).toISOString();
  return {
    publicUrl: 'https://coffre.example', api: unused, exchange: unused, signOut: unused, recheck: unused,
    workload: async () => null,
    handle: async () => ({ expiresAt: later, paths: ['market/dev'] }),
    use: async (_handle: unknown, _asked: UseAsked) => ({ values: { [key]: secret }, plain: [], environment: { path: 'market/dev', personal: false }, expiresAt: later, workload: null }),
  } as unknown as PluginContext;
}

const settings = propertySettings(100);

test('a key is read as Buffer.from reads it, and text outside the alphabet or padding, of which Buffer.from still makes a key, is refused', () => {
  const read: [string, Encoding][] = [
    ['00ff', 'hex'], ['00FF', 'hex'], ['0aBc', 'hex'],
    ['QUJD', 'base64'], ['QUI=', 'base64'], ['QUI', 'base64'], ['QQ==', 'base64'], ['QQ', 'base64'], ['+/+/', 'base64'],
    ['-_-_', 'base64url'], ['QUI', 'base64url'], ['QUI=', 'base64url'], ['QQ==', 'base64url'],
  ];
  for (const [value, encoding] of read) assert.deepEqual(keyBytes(value, encoding), new Uint8Array(Buffer.from(value, encoding)), `${encoding} ${value}`);
  const refused: [string, Encoding][] = [
    ['0a1', 'hex'], ['0a0g', 'hex'], ['00 ff', 'hex'], ['00ff\n', 'hex'],
    ['QUJD ', 'base64'], ['QUJD\n', 'base64'], ['QUJDR', 'base64'], ['QQ=', 'base64'], ['QUJD==', 'base64'], ['QR-_', 'base64'], ['whsec_QUJD', 'base64'],
    ['QR+/', 'base64url'], ['QUJDR', 'base64url'], ['QQ=', 'base64url'],
  ];
  for (const [value, encoding] of refused) {
    assert.ok(Buffer.from(value, encoding).length > 0, `Buffer makes a key of ${encoding} ${JSON.stringify(value)}`);
    assert.equal(keyBytes(value, encoding), null, `${encoding} ${JSON.stringify(value)}`);
  }
  // A stored value is up to 64 KiB: a run of padding before another character is refused in linear time.
  const started = performance.now();
  for (const encoding of ['hex', 'base64', 'base64url'] as const) assert.equal(keyBytes(`${'='.repeat(64 * 1024)}x`, encoding), null);
  assert.ok(performance.now() - started < 250, `${performance.now() - started} ms`);
});

test(`whatever the secret, message and scheme, coffre signs as Node's createHmac does, verifies its own, and no other signature, seed ${settings.seed}`, () => hegel.testAsync(async (tc) => {
  // The key as its UTF-8 bytes, or bytes written as text, which Node reads as Buffer.from(value, keyEncoding) does.
  const keyEncoding = tc.draw(gs.sampledFrom([undefined, 'hex', 'base64', 'base64url'] as const));
  const value = keyEncoding === undefined ? tc.draw(gs.text({ minSize: 1, maxSize: 64, excludeCategories: ['Cs'] })) : Buffer.from(tc.draw(gs.binary({ minSize: 1, maxSize: 64 }))).toString(keyEncoding);
  const secret = keyEncoding === undefined ? value : Buffer.from(value, keyEncoding);
  const message = Buffer.from(tc.draw(gs.binary({ maxSize: 300 })));
  const encoding = tc.draw(gs.sampledFrom(['hex', 'base64', 'base64url'] as const));
  const prefix = tc.draw(gs.sampledFrom(['', 'sha256=', 'v1:', 'v1=']));
  const proxy = testProxy({ credentials: {}, signers: { mac: hmac('SECRET', { encoding, ...(prefix === '' ? {} : { prefix }), ...(keyEncoding === undefined ? {} : { keyEncoding }) }) } });
  const ask = async (body: unknown) => (await (await proxy.routes!.fetch(new Request('https://coffre.example/use/market/dev', { method: 'POST', headers: { authorization: `Bearer coffre_use_${'h'.repeat(43)}`, 'content-type': 'application/json' }, body: JSON.stringify(body) }), fake('SECRET', value))).json()) as Record<string, unknown>;
  const signed = await ask({ sign: { credential: 'mac', message: message.toString('base64url') } });
  assert.equal(signed.signature, `${prefix}${createHmac('sha256', secret).update(message).digest(encoding)}`);
  const verified = await ask({ verify: { credential: 'mac', message: message.toString('base64url'), signature: signed.signature } });
  assert.deepEqual(verified, { valid: true, version: 1, stale: false });
  // One character of the signature changed, past its prefix and before its padding: a match only if it names the same
  // bytes, as hex in the other case does, or base64's last character in bits no byte reads.
  const text = signed.signature as string;
  const written = text.slice(prefix.length).replace(/=+$/, '');
  const at = tc.draw(gs.integers({ minValue: 0, maxValue: written.length - 1 }));
  const replaced = tc.draw(gs.sampledFrom(['A', 'B', 'a', '0', '9']));
  const other = `${written.slice(0, at)}${replaced}${written.slice(at + 1)}`;
  const same = Buffer.from(other, encoding).equals(Buffer.from(written, encoding));
  const changed = await ask({ verify: { credential: 'mac', message: message.toString('base64url'), signature: `${prefix}${other}${text.slice(prefix.length + written.length)}` } });
  assert.deepEqual(changed, same ? { valid: true, version: 1, stale: false } : { valid: false });
  // Another message: no match.
  const longer = Buffer.concat([message, Buffer.from([tc.draw(gs.integers({ minValue: 0, maxValue: 255 }))])]);
  assert.deepEqual(await ask({ verify: { credential: 'mac', message: longer.toString('base64url'), signature: text } }), { valid: false });
}, settings));

test(`a raw message signs the same however its bytes are split as they come, its digest declared or not, seed ${settings.seed}`, () => hegel.testAsync(async (tc) => {
  const secret = tc.draw(gs.text({ minSize: 1, maxSize: 64, excludeCategories: ['Cs'] }));
  const message = Buffer.from(tc.draw(gs.binary({ maxSize: 3000 })));
  const cuts = [...new Set(tc.draw(gs.arrays(gs.integers({ minValue: 0, maxValue: message.length }), { maxSize: 12 })))].sort((a, b) => a - b);
  const declare = tc.draw(gs.booleans());
  const proxy = testProxy({ credentials: {}, signers: { mac: hmac('SECRET', { encoding: 'hex', maxBytes: SUMSUB_BYTES }) } });
  const parts = [0, ...cuts, message.length].slice(1).map((end, i, ends) => message.subarray(i === 0 ? 0 : ends[i - 1], end));
  const body = new ReadableStream<Uint8Array>({ pull: (out) => (parts.length > 0 ? out.enqueue(parts.shift()!) : out.close()) });
  const headers: Record<string, string> = { authorization: `Bearer coffre_use_${'h'.repeat(43)}`, 'content-type': 'application/octet-stream', 'content-length': String(message.length) };
  if (declare) headers['content-digest'] = digestOf(message);
  const answer = await proxy.routes!.fetch(new Request('https://coffre.example/use/market/dev?sign=mac', { method: 'POST', headers, body, duplex: 'half' } as RequestInit), fake('SECRET', secret));
  assert.deepEqual(await answer.json(), { signature: createHmac('sha256', secret).update(message).digest('hex'), version: 1, alg: 'hs256' });
}, settings));

test('hmac with hkdf: true derives domain-separated subkeys (JSON & raw) and rejects invalid/unexpected purpose', async () => {
  const { env: devEnv } = await run('dev');
  const { env: stagingEnv } = await run('staging');
  const macA = used(devEnv, 'derived-mac-a');
  const macB = used(devEnv, 'derived-mac-b');
  const macStaging = used(stagingEnv, 'derived-mac-a');

  const signed = await macA.sign('session-payload', { purpose: 'session-cookie', details: true });
  assert.equal(signed.version, 1);
  assert.equal(signed.alg, 'hs256');

  const expectedSalt = createHash('sha256').update('coffre:hkdf:v1\0market\0dev\0derived-mac-a').digest();
  const expectedKey = Buffer.from(hkdfSync('sha256', Buffer.from(SECRETS.POLICY_SEAL_KEY, 'hex'), expectedSalt, 'session-cookie', 32));
  assert.equal(signed.signature, createHmac('sha256', expectedKey).update('session-payload').digest('hex'));

  // Raw sign with ?purpose= derives the exact same subkey.
  const rawResp = await route('/use/market/dev?sign=derived-mac-a&purpose=session-cookie', {
    method: 'POST',
    headers: { authorization: `Bearer ${devEnv.COFFRE_HANDLE}`, 'content-type': 'application/octet-stream', 'content-length': String('session-payload'.length) },
    body: 'session-payload',
  });
  assert.equal(rawResp.status, 200);
  assert.deepEqual(await rawResp.json(), { signature: signed.signature, version: 1, alg: 'hs256' });

  // Verify matches for same purpose/env/credential, fails for different purpose, credential name, or environment.
  assert.deepEqual(await macA.verify('session-payload', signed.signature, { purpose: 'session-cookie', details: true }), { valid: true, version: 1, stale: false });
  assert.equal(await macA.verify('session-payload', signed.signature, { purpose: 'other-purpose' }), false);
  assert.equal(await macB.verify('session-payload', signed.signature, { purpose: 'session-cookie' }), false);
  assert.equal(await macStaging.verify('session-payload', signed.signature, { purpose: 'session-cookie' }), false);

  // Refusals before asking the vault.
  const before = app.calls.length;
  const post = (body: unknown) => route('/use/market/dev', { method: 'POST', headers: { authorization: `Bearer ${devEnv.COFFRE_HANDLE}`, 'content-type': 'application/json' }, body: JSON.stringify(body) });
  for (const badPurpose of [undefined, '', 'a'.repeat(129), 'bad\0nul', 'bad\nline', 'é']) {
    const s = await post({ sign: { credential: 'derived-mac-a', message: 'aGk', ...(badPurpose === undefined ? {} : { purpose: badPurpose }) } });
    assert.equal(s.status, 400, `sign bad purpose ${JSON.stringify(badPurpose)}`);
    const v = await post({ verify: { credential: 'derived-mac-a', message: 'aGk', signature: '00', ...(badPurpose === undefined ? {} : { purpose: badPurpose }) } });
    assert.equal(v.status, 400, `verify bad purpose ${JSON.stringify(badPurpose)}`);
  }
  // Purpose on non-hkdf hmac (JSON and raw) and missing/duplicate purpose on raw hkdf -> 400.
  assert.equal((await post({ sign: { credential: 'iframe-token', message: 'aGk', purpose: 'p' } })).status, 400);
  assert.equal((await post({ verify: { credential: 'yousign', message: 'aGk', signature: 'sha256=00', purpose: 'p' } })).status, 400);
  assert.equal((await route('/use/market/dev?sign=derived-mac-a', { method: 'POST', headers: { authorization: `Bearer ${devEnv.COFFRE_HANDLE}`, 'content-type': 'application/octet-stream', 'content-length': '2' }, body: 'hi' })).status, 400);
  assert.equal((await route('/use/market/dev?sign=derived-mac-a&purpose=a&purpose=b', { method: 'POST', headers: { authorization: `Bearer ${devEnv.COFFRE_HANDLE}`, 'content-type': 'application/octet-stream', 'content-length': '2' }, body: 'hi' })).status, 400);
  assert.equal((await route('/use/market/dev?sign=policy-seal&purpose=a', { method: 'POST', headers: { authorization: `Bearer ${devEnv.COFFRE_HANDLE}`, 'content-type': 'application/octet-stream', 'content-length': '2' }, body: 'hi' })).status, 400);
  assert.deepEqual(app.calls.slice(before), []);
});

test('versioned hmac sign, rotate, verify (default currentVersion-only vs opt-in multiVersion), and prune lifecycle', async () => {
  const token = generateToken('personal');
  await write(world, ...rows('credentials', credentialRow(token, ADA, { kind: 'personal', scope: JSON.stringify([{ projectId: market.id, environmentId: null, role: 'developer' }]) })));
  const api = (method: string, path: string, body: unknown) =>
    app.request(`/api${path}`, { method, headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: JSON.stringify(body) });

  const { env } = await run('dev');
  const signer = used(env, 'iframe-token');
  const multi = used(env, 'iframe-token-multi');
  const sig1 = await signer.sign('token-payload', { details: true });
  assert.equal(sig1.version, 1);
  assert.equal(sig1.alg, 'hs256');

  // Rotate to version 2.
  assert.equal((await api('PATCH', '/secrets/market/dev', { IFRAME_TOKEN_SECRET: 'iframe_secret_v2_9876543210' })).status, 200);
  world.memory.reads.clear();

  // Default hmac() (without multiVersion) checks currentVersion ONLY and immediately rejects v1 on unversioned verify, opening only currentVersion (no version: 'live').
  const inputsBeforeDefault = app.inputs.length;
  assert.deepEqual(await signer.verify('token-payload', sig1.signature, { details: true }), { valid: false });
  assert.equal((app.inputs[inputsBeforeDefault] as { version?: unknown }).version, undefined);
  // Explicit version: 1 still verifies v1 with stale: true on default hmac().
  assert.deepEqual(await signer.verify('token-payload', sig1.signature, { version: 1, details: true }), { valid: true, version: 1, stale: true });
  // Explicit version: 2 rejects sig1 (strictly scoped to version 2).
  assert.deepEqual(await signer.verify('token-payload', sig1.signature, { version: 2, details: true }), { valid: false });

  // Opt-in multiVersion: true checks all live versions in ONE vault use call -> matches v1 with stale: true.
  const callsBeforeMulti = app.calls.length;
  const inputsBeforeMulti = app.inputs.length;
  assert.deepEqual(await multi.verify('token-payload', sig1.signature, { details: true }), { valid: true, version: 1, stale: true });
  assert.deepEqual(app.calls.slice(callsBeforeMulti), ['use']);
  assert.equal((app.inputs[inputsBeforeMulti] as { version?: unknown }).version, 'live');

  // New signatures use v2 -> stale: false on default, explicit, and multiVersion.
  const sig2 = await signer.sign('token-payload', { details: true });
  assert.equal(sig2.version, 2);
  assert.deepEqual(await signer.verify('token-payload', sig2.signature, { details: true }), { valid: true, version: 2, stale: false });
  assert.deepEqual(await signer.verify('token-payload', sig2.signature, { version: 2, details: true }), { valid: true, version: 2, stale: false });
  assert.deepEqual(await multi.verify('token-payload', sig2.signature, { details: true }), { valid: true, version: 2, stale: false });

  // Duplicate key material rotated to v3: multiVersion unversioned verify prefers the newest matching version (v3, stale: false) and still matches v1 (stale: true).
  assert.equal((await api('PATCH', '/secrets/market/dev', { IFRAME_TOKEN_SECRET: 'iframe_secret_v2_9876543210' })).status, 200);
  world.memory.reads.clear();
  assert.deepEqual(await multi.verify('token-payload', sig2.signature, { details: true }), { valid: true, version: 3, stale: false });
  assert.deepEqual(await multi.verify('token-payload', sig1.signature, { details: true }), { valid: true, version: 1, stale: true });
  // Default hmac() still rejects v1 after rotating to v3.
  assert.deepEqual(await signer.verify('token-payload', sig1.signature, { details: true }), { valid: false });

  const old = { message: 'token-payload', signature: sig1.signature };
  const recent = { message: old.message, signature: sig2.signature };
  const invalid = { valid: false };
  const current = { valid: true, version: 3, stale: false };
  const v1 = { valid: true, version: 1, stale: true };
  const v2 = { valid: true, version: 2, stale: true };
  const mixed = [old, recent, { ...old, version: 1 }, { ...recent, version: 2 }, { ...recent, version: 99 }, { ...old, signature: '?' }];
  for (const [credential, items, expected, versions] of [
    [signer, [old, recent], [invalid, current], undefined],
    [signer, mixed, [invalid, current, v1, v2, invalid, invalid], 'live'],
    [multi, [old, recent], [v1, current], 'live'],
    [multi, mixed, [v1, current, v1, v2, invalid, invalid], 'live'],
  ] as const) {
    const before = app.inputs.length;
    assert.deepEqual(await callsOf(async () => {
      assert.deepEqual(await credential.verifyBatch([...items, ...items]), [...expected, ...expected]);
    }), ['use']);
    assert.equal((app.inputs[before] as UseAsked).version, versions);
  }

  // Prune versions below 2 -> verifying v1 (both explicit and multiVersion unversioned) returns oracle-free { valid: false }.
  assert.equal((await api('POST', '/secrets/market/dev/IFRAME_TOKEN_SECRET/prune', { minVersion: 2 })).status, 200);
  world.memory.reads.clear();
  for (const verifyBody of [
    { credential: 'iframe-token', message: Buffer.from('token-payload').toString('base64url'), signature: sig1.signature, version: 1 },
    { credential: 'iframe-token-multi', message: Buffer.from('token-payload').toString('base64url'), signature: sig1.signature },
  ]) {
    const prunedResp = await route('/use/market/dev', {
      method: 'POST',
      headers: { authorization: `Bearer ${env.COFFRE_HANDLE}`, 'content-type': 'application/json' },
      body: JSON.stringify({ verify: verifyBody }),
    });
    assert.equal(prunedResp.status, 200);
    assert.deepEqual(await prunedResp.json(), { valid: false });
  }
  assert.deepEqual(await multi.verifyBatch(mixed), [invalid, current, invalid, v2, invalid, invalid]);
  // v2/v3 still verifies unversioned after pruning v1.
  assert.deepEqual(await multi.verify('token-payload', sig2.signature, { details: true }), { valid: true, version: 3, stale: false });
  assert.deepEqual(await signer.verify('token-payload', sig2.signature, { details: true }), { valid: true, version: 3, stale: false });

  // Out-of-range version -> { valid: false }; invalid version / version on sign -> 400.
  const futureResp = await route('/use/market/dev', {
    method: 'POST',
    headers: { authorization: `Bearer ${env.COFFRE_HANDLE}`, 'content-type': 'application/json' },
    body: JSON.stringify({ verify: { credential: 'iframe-token', message: Buffer.from('token-payload').toString('base64url'), signature: sig2.signature, version: 99 } }),
  });
  assert.deepEqual([futureResp.status, await futureResp.json()], [200, { valid: false }]);

  const before = app.calls.length;
  const badSign = await route('/use/market/dev', {
    method: 'POST',
    headers: { authorization: `Bearer ${env.COFFRE_HANDLE}`, 'content-type': 'application/json' },
    body: JSON.stringify({ sign: { credential: 'iframe-token', message: 'aGk', version: 1 } }),
  });
  assert.equal(badSign.status, 400);
  const badRawVersion = await route('/use/market/dev?sign=iframe-token&version=1', {
    method: 'POST',
    headers: { authorization: `Bearer ${env.COFFRE_HANDLE}`, 'content-type': 'application/octet-stream', 'content-length': '2' },
    body: 'hi',
  });
  assert.equal(badRawVersion.status, 400);
  for (const badVersion of [0, -1, 1.5, '1', 2 ** 31]) {
    const badVerify = await route('/use/market/dev', {
      method: 'POST',
      headers: { authorization: `Bearer ${env.COFFRE_HANDLE}`, 'content-type': 'application/json' },
      body: JSON.stringify({ verify: { credential: 'iframe-token', message: 'aGk', signature: '00', version: badVersion } }),
    });
    assert.equal(badVerify.status, 400, String(badVersion));
  }
  assert.deepEqual(app.calls.slice(before), []);
});

test("hmac with hash: 'sha512' returns alg: 'hs512' on JSON and raw sign, verifies against Node createHmac('sha512'), and rejects format on HMAC sign", async () => {
  const { env } = await run('dev');
  const mac512 = used(env, 'sha512-mac');
  const payload = 'sha512-webhook-body';
  const expected = `sha512=${createHmac('sha512', Buffer.from(SECRETS.POLICY_SEAL_KEY, 'hex')).update(payload).digest('hex')}`;

  const signed = await mac512.sign(payload, { details: true });
  assert.deepEqual(signed, { signature: expected, version: 1, alg: 'hs512' });
  assert.equal(signed.signature.slice('sha512='.length).length, 128);
  assert.equal(await mac512.verify(payload, expected), true);
  assert.equal(await mac512.verify(`${payload}x`, expected), false);
  // SHA-256 signature does not verify against SHA-512 verifier.
  const sha256Sig = `sha512=${createHmac('sha256', Buffer.from(SECRETS.POLICY_SEAL_KEY, 'hex')).update(payload).digest('hex')}`;
  assert.equal(await mac512.verify(payload, sha256Sig), false);

  // Raw sign with SHA-512 matches Node createHmac('sha512') and returns alg: 'hs512'.
  const rawBody = Buffer.alloc(1024 * 1024 + 17, 0x5c);
  const expectedRaw = `sha512=${createHmac('sha512', Buffer.from(SECRETS.POLICY_SEAL_KEY, 'hex')).update(rawBody).digest('hex')}`;
  const rawSigned = await mac512.sign(rawBody, { details: true });
  assert.deepEqual(rawSigned, { signature: expectedRaw, version: 1, alg: 'hs512' });

  // Format option on HMAC sign (JSON and raw) is rejected with 400 before asking the vault.
  const before = app.calls.length;
  for (const format of ['der', 'p1363', 'invalid']) {
    const jsonResp = await route('/compute/market/dev', {
      method: 'POST',
      headers: { authorization: `Bearer ${env.COFFRE_HANDLE}`, 'content-type': 'application/json' },
      body: JSON.stringify({ sign: { credential: 'sha512-mac', message: 'aGk', format } }),
    });
    assert.equal(jsonResp.status, 400, `JSON format=${format}`);
    const rawResp = await route(`/compute/market/dev?sign=sha512-mac&format=${format}`, {
      method: 'POST',
      headers: { authorization: `Bearer ${env.COFFRE_HANDLE}`, 'content-type': 'application/octet-stream', 'content-length': '2' },
      body: 'hi',
    });
    assert.equal(rawResp.status, 400, `raw format=${format}`);
  }
  assert.deepEqual(app.calls.slice(before), []);
});

test('default and multiVersion unversioned verify tolerate malformed historical versions (bad keyEncoding or empty) while failing 409 if currentVersion or explicit version is malformed', async () => {
  const token = generateToken('personal');
  await write(world, ...rows('credentials', credentialRow(token, ADA, { kind: 'personal', scope: JSON.stringify([{ projectId: market.id, environmentId: null, role: 'developer' }]) })));
  const api = (method: string, path: string, body: unknown) =>
    app.request(`/api${path}`, { method, headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const postVerify = (place: keyof typeof PLACES, handle: string, verify: Record<string, unknown>) =>
    route(`/use/market/${place}`, { method: 'POST', headers: { authorization: `Bearer ${handle}`, 'content-type': 'application/json' }, body: JSON.stringify({ verify }) });

  // 1. Historical v1 with `whsec_...` under keyEncoding: 'base64' (market/garbled).
  const garbled = await run('garbled');
  const moneriumDefault = used(garbled.env, 'monerium');
  const moneriumMulti = used(garbled.env, 'monerium-multi');
  const msg = 'msg_1.1761480000.{"event":"paid"}';
  const msgB64 = Buffer.from(msg).toString('base64url');
  const sigV2 = `v1,${createHmac('sha256', Buffer.from(SECRETS.MONERIUM_WEBHOOK_SECRET, 'base64')).update(msg).digest('base64')}`;

  // v1 (current) is malformed -> 409 on both default and multiVersion.
  assert.equal((await postVerify('garbled', garbled.env.COFFRE_HANDLE!, { credential: 'monerium', message: msgB64, signature: sigV2 })).status, 409);
  assert.equal((await postVerify('garbled', garbled.env.COFFRE_HANDLE!, { credential: 'monerium-multi', message: msgB64, signature: sigV2 })).status, 409);

  // Rotate to valid base64 v2: default opens currentVersion only and succeeds; multiVersion skips malformed v1 and matches v2; explicit version: 1 still returns 409.
  assert.equal((await api('PATCH', '/secrets/market/garbled', { MONERIUM_WEBHOOK_SECRET: SECRETS.MONERIUM_WEBHOOK_SECRET })).status, 200);
  world.memory.reads.clear();
  const inputBeforeDefault = app.inputs.length;
  assert.deepEqual(await moneriumDefault.verify(msg, sigV2, { details: true }), { valid: true, version: 2, stale: false });
  assert.equal((app.inputs[inputBeforeDefault] as { version?: unknown }).version, undefined);
  assert.deepEqual(await moneriumMulti.verify(msg, sigV2, { details: true }), { valid: true, version: 2, stale: false });
  assert.deepEqual(await moneriumMulti.verify(msg, 'v1,AAAA', { details: true }), { valid: false });
  assert.equal((await postVerify('garbled', garbled.env.COFFRE_HANDLE!, { credential: 'monerium', message: msgB64, signature: sigV2, version: 1 })).status, 409);
  assert.equal((await postVerify('garbled', garbled.env.COFFRE_HANDLE!, { credential: 'monerium-multi', message: msgB64, signature: sigV2, version: 1 })).status, 409);

  const checkV2 = { message: msgB64, signature: sigV2 };
  assert.deepEqual(await moneriumMulti.verifyBatch([{ message: msg, signature: sigV2 }]), [{ valid: true, version: 2, stale: false }]);
  assert.equal((await postVerify('garbled', garbled.env.COFFRE_HANDLE!, { credential: 'monerium-multi', items: [checkV2, { ...checkV2, version: 1 }] })).status, 409);

  // Rotate to valid base64 v3: default rejects v2 and accepts v3; multiVersion matches both current v3 and historical valid v2 while skipping malformed v1.
  const v3Secret = Buffer.alloc(24, 0x42).toString('base64');
  const sigV3 = `v1,${createHmac('sha256', Buffer.from(v3Secret, 'base64')).update(msg).digest('base64')}`;
  assert.equal((await api('PATCH', '/secrets/market/garbled', { MONERIUM_WEBHOOK_SECRET: v3Secret })).status, 200);
  world.memory.reads.clear();
  assert.deepEqual(await moneriumDefault.verify(msg, sigV3, { details: true }), { valid: true, version: 3, stale: false });
  assert.deepEqual(await moneriumDefault.verify(msg, sigV2, { details: true }), { valid: false });
  assert.deepEqual(await moneriumMulti.verify(msg, sigV3, { details: true }), { valid: true, version: 3, stale: false });
  assert.deepEqual(await moneriumMulti.verify(msg, sigV2, { details: true }), { valid: true, version: 2, stale: true });

  // Rotate currentVersion (v4) to a malformed value: both default and multiVersion fail with 409 even though v2 and v3 are valid.
  assert.equal((await api('PATCH', '/secrets/market/garbled', { MONERIUM_WEBHOOK_SECRET: `whsec_${v3Secret}` })).status, 200);
  world.memory.reads.clear();
  assert.equal((await postVerify('garbled', garbled.env.COFFRE_HANDLE!, { credential: 'monerium', message: msgB64, signature: sigV3 })).status, 409);
  assert.equal((await postVerify('garbled', garbled.env.COFFRE_HANDLE!, { credential: 'monerium-multi', message: msgB64, signature: sigV3 })).status, 409);

  for (const credential of ['monerium', 'monerium-multi']) {
    assert.equal((await postVerify('garbled', garbled.env.COFFRE_HANDLE!, { credential, items: [{ ...checkV2, version: 2 }, checkV2] })).status, 409);
    assert.deepEqual(await used(garbled.env, credential).verifyBatch([{ message: msg, signature: sigV2, version: 2 }]), [{ valid: true, version: 2, stale: true }]);
  }

  // 2. Historical v1 with empty string '' (market/empty).
  const empty = await run('empty');
  const yousignDefault = used(empty.env, 'yousign');
  const yousignMulti = used(empty.env, 'yousign-multi');
  const ysSigV2 = `sha256=${hmacOf(SECRETS.YOUSIGN_WEBHOOK_SECRET, YOUSIGN_BODY)}`;
  const ysMsgB64 = Buffer.from(YOUSIGN_BODY).toString('base64url');

  // v1 (current) is empty -> 409 on both default and multiVersion.
  assert.equal((await postVerify('empty', empty.env.COFFRE_HANDLE!, { credential: 'yousign', message: ysMsgB64, signature: ysSigV2 })).status, 409);
  assert.equal((await postVerify('empty', empty.env.COFFRE_HANDLE!, { credential: 'yousign-multi', message: ysMsgB64, signature: ysSigV2 })).status, 409);

  // Rotate to valid v2: default and multiVersion both succeed on v2; explicit version: 1 still returns 409.
  assert.equal((await api('PATCH', '/secrets/market/empty', { YOUSIGN_WEBHOOK_SECRET: SECRETS.YOUSIGN_WEBHOOK_SECRET })).status, 200);
  world.memory.reads.clear();
  assert.deepEqual(await yousignDefault.verify(YOUSIGN_BODY, ysSigV2, { details: true }), { valid: true, version: 2, stale: false });
  assert.deepEqual(await yousignMulti.verify(YOUSIGN_BODY, ysSigV2, { details: true }), { valid: true, version: 2, stale: false });
  assert.equal((await postVerify('empty', empty.env.COFFRE_HANDLE!, { credential: 'yousign', message: ysMsgB64, signature: ysSigV2, version: 1 })).status, 409);
  assert.equal((await postVerify('empty', empty.env.COFFRE_HANDLE!, { credential: 'yousign-multi', message: ysMsgB64, signature: ysSigV2, version: 1 })).status, 409);

  // Rotate to valid v3: default rejects v2 and accepts v3; multiVersion matches valid historical v2 (stale: true) and current v3 (stale: false).
  const ysV3Secret = 'ys_whsec_v3_rotated_secret';
  const ysSigV3 = `sha256=${hmacOf(ysV3Secret, YOUSIGN_BODY)}`;
  assert.equal((await api('PATCH', '/secrets/market/empty', { YOUSIGN_WEBHOOK_SECRET: ysV3Secret })).status, 200);
  world.memory.reads.clear();
  assert.deepEqual(await yousignDefault.verify(YOUSIGN_BODY, ysSigV3, { details: true }), { valid: true, version: 3, stale: false });
  assert.deepEqual(await yousignDefault.verify(YOUSIGN_BODY, ysSigV2, { details: true }), { valid: false });
  assert.deepEqual(await yousignMulti.verify(YOUSIGN_BODY, ysSigV3, { details: true }), { valid: true, version: 3, stale: false });
  assert.deepEqual(await yousignMulti.verify(YOUSIGN_BODY, ysSigV2, { details: true }), { valid: true, version: 2, stale: true });

  // Rotate currentVersion (v4) back to empty string '': both default and multiVersion fail with 409.
  assert.equal((await api('PATCH', '/secrets/market/empty', { YOUSIGN_WEBHOOK_SECRET: '' })).status, 200);
  world.memory.reads.clear();
  assert.equal((await postVerify('empty', empty.env.COFFRE_HANDLE!, { credential: 'yousign', message: ysMsgB64, signature: ysSigV3 })).status, 409);
  assert.equal((await postVerify('empty', empty.env.COFFRE_HANDLE!, { credential: 'yousign-multi', message: ysMsgB64, signature: ysSigV3 })).status, 409);
});

test('bound and handle JSON compute skip the proof digest, keeping the same gate and counts', async t => {
  const proxy = testProxy({ credentials: {}, signers: { mac: hmac('SECRET', { encoding: 'hex', limit: { perMinute: 4 } }) } });
  const body = ' { "sign": { "credential": "mac", "message": "aGk" } }\n';
  const digest = t.mock.method(crypto.subtle, 'digest');
  for (const via of ['bound', 'handle', 'session']) {
    const bound = via === 'bound';
    const authorization = via === 'handle' ? `Bearer coffre_use_${'x'.repeat(43)}` : 'DPoP coffre_wl_test';
    const request = new Request('https://coffre.example/compute/market/dev', { method: 'POST', headers: { 'content-type': 'application/json', authorization }, body });
    const context = fake('SECRET', 'test-key');
    const gate = t.mock.fn(context.workload, async () => via === 'handle' ? null : ({ path: 'market/dev', principal: 'token:worker', hdr: null, nonce: null }));
    const response = await proxy.routes!.fetch(request, { ...context, bound, workload: gate });
    assert.equal(response.status, 200);
    assert.deepEqual(gate.mock.calls.map(call => call.arguments[1]), [{
      place: 'market/dev', counts: [{ key: 'mac per minute', windowMs: 60_000, most: 4 }],
      ...(via === 'session' ? { body: createHash('sha256').update(body).digest('hex') } : {}),
    }]);
    assert.deepEqual(digest.mock.calls.map(call => new TextDecoder().decode(call.arguments[1])), via === 'session' ? [body] : []);
  }
});

test('HMAC uses one salt and one base per request across 256 distinct purposes', async t => {
  const { env } = await run();
  const mac = used(env, 'derived-mac-a');
  const inputs = Array.from({ length: 256 }, (_, i) => ({ message: `event-${i}`, purpose: `purpose-${i}` }));
  const expected = await Promise.all(inputs.map(async ({ message, purpose }) => {
    const key = await deriveHkdfKey(Buffer.from(SECRETS.POLICY_SEAL_KEY, 'hex'), 'market', 'dev', 'derived-mac-a', purpose);
    return { signature: createHmac('sha256', key).update(message).digest('hex'), version: 1, alg: 'hs256' };
  }));
  const digest = t.mock.method(crypto.subtle, 'digest');
  const imported = t.mock.method(crypto.subtle, 'importKey');
  const derive = t.mock.method(crypto.subtle, 'deriveBits');
  const check = (usage: string) => {
    const salts = digest.mock.calls.filter(call => new TextDecoder().decode(call.arguments[1]) === 'coffre:hkdf:v1\0market\0dev\0derived-mac-a');
    const imports = imported.mock.calls.map(call => call.arguments);
    assert.equal(salts.length, 1);
    assert.equal(imports.filter(args => args[2] === 'HKDF').length, 1);
    assert.equal(derive.mock.callCount(), 256);
    assert.deepEqual(imports.filter(args => typeof args[2] === 'object' && args[2].name === 'HMAC').map(args => args[4]), inputs.map(() => [usage]));
    for (const method of [digest, imported, derive]) method.mock.resetCalls();
  };
  assert.deepEqual(await callsOf(async () => assert.deepEqual(await mac.signBatch(inputs), expected)), ['use']);
  check('sign');
  const checks = inputs.map((input, i) => ({ ...input, signature: expected[i]!.signature }));
  assert.deepEqual(await callsOf(async () => {
    assert.deepEqual(await mac.verifyBatch(checks), inputs.map(() => ({ valid: true, version: 1, stale: false })));
  }), ['use']);
  check('verify');
});

test('HMAC batches sign and verify 256 messages in one use, deriving once for each purpose', async (t) => {
  const { env } = await run();
  const inputs = Array.from({ length: 256 }, (_, i) => ({ message: `event-${i}`, purpose: i % 2 ? 'override' : undefined }));
  const derive = t.mock.method(crypto.subtle, 'deriveBits');
  const mac = used(env, 'derived-mac-a');
  const defaults = { purpose: 'shared' };
  const salt = createHash('sha256').update('coffre:hkdf:v1\0market\0dev\0derived-mac-a').digest();
  const expected = inputs.map(({ message, purpose }) => {
    const key = hkdfSync('sha256', Buffer.from(SECRETS.POLICY_SEAL_KEY, 'hex'), salt, purpose ?? defaults.purpose, 32);
    return { signature: createHmac('sha256', key).update(message).digest('hex'), version: 1, alg: 'hs256' };
  });
  const calls = await callsOf(async () => assert.deepEqual(await mac.signBatch(inputs, defaults), expected));
  assert.deepEqual(calls, ['use']);
  assert.equal(derive.mock.callCount(), 2);
  const items = inputs.map((input, i) => ({ ...input, signature: expected[i]!.signature, version: i % 2 ? 1 : undefined }));
  assert.deepEqual(await callsOf(async () => {
    assert.deepEqual(await mac.verifyBatch(items, defaults), items.map(() => ({ valid: true, version: 1, stale: false })));
  }), ['use']);
  assert.equal(derive.mock.callCount(), 4);

  const plain = used(env, 'sha512-mac');
  const binary = new Uint8Array([0, 0xff]);
  const signature = `sha512=${createHmac('sha512', Buffer.from(SECRETS.POLICY_SEAL_KEY, 'hex')).update(binary).digest('hex')}`;
  assert.deepEqual(await plain.signBatch([{ message: binary }]), [{ signature, version: 1, alg: 'hs512' }]);
  assert.deepEqual(await plain.verifyBatch([{ message: binary, signature }]), [{ valid: true, version: 1, stale: false }]);
});

test('a batch can pin v1 after 32 rotations without widening an unversioned item’s search', async () => {
  const token = generateToken('personal');
  await write(world, ...rows('credentials', credentialRow(token, ADA, { kind: 'personal', scope: JSON.stringify([{ projectId: market.id, environmentId: null, role: 'developer' }]) })));
  const { env } = await run();
  const mac = used(env, 'iframe-token-multi');
  const message = 'old webhook';
  const signature = await mac.sign(message);
  for (let version = 2; version <= 33; version++) {
    const response = await app.request('/api/secrets/market/dev', {
      method: 'PATCH', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ IFRAME_TOKEN_SECRET: `secret-v${version}` }),
    });
    assert.equal(response.status, 200);
  }
  world.memory.reads.clear();
  const item = { message, signature };
  assert.deepEqual(await mac.verifyBatch([item]), [{ valid: false }]);
  assert.deepEqual(await callsOf(async () => {
    assert.deepEqual(await mac.verifyBatch([item, { ...item, version: 1 }]), [{ valid: false }, { valid: true, version: 1, stale: true }]);
  }), ['use']);
});

test('a full 1 MiB HMAC batch fits with 256 escaped purposes and signatures', async () => {
  const { env } = await run();
  const mac = used(env, 'derived-mac-a');
  const message = Buffer.alloc(4096);
  const items = Array.from({ length: 256 }, () => ({ message, purpose: '"'.repeat(128) }));
  const signed = await mac.signBatch(items);
  const checks = items.map((item, i) => ({ ...item, signature: signed[i]!.signature }));
  assert.deepEqual(await mac.verifyBatch(checks), items.map(() => ({ valid: true, version: 1, stale: false })));
  checks[0]!.message = Buffer.alloc(4097);
  assert.deepEqual(await callsOf(async () => {
    await assert.rejects(mac.signBatch(checks.map(({ message, purpose }) => ({ message, purpose }))), /at most 1 MiB/);
    await assert.rejects(mac.verifyBatch(checks), /at most 1 MiB/);
  }), []);
});

test('HMAC batches validate all items and the total decoded size before opening the key', async () => {
  const post = (body: unknown, place = 'dev') => route(`/compute/market/${place}`, {
    method: 'POST', headers: { authorization: `Bearer ${handles[place]}`, 'content-type': 'application/json' }, body: JSON.stringify(body),
  });
  for (const operation of ['sign', 'verify'] as const) {
    const item = operation === 'sign' ? { message: '' } : { message: '', signature: '?' };
    for (const extra of [{ version: 1 }, { presign: {} }]) {
      assert.equal((await post({ [operation]: { credential: 'iframe-token', items: [item] }, ...extra })).status, 400);
    }
    const ask = (fields: Record<string, unknown>, credential = 'iframe-token') => post({ [operation]: { credential, ...fields } });
    for (const items of [[], Array(257).fill(item), null, {}, [null], [[]], [item, { ...item, typo: 1 }], [{ ...item, message: 'A' }], [{ ...item, message: '+' }]]) {
      assert.equal((await ask({ items })).status, 400);
    }
    for (const field of operation === 'sign' ? ['message', 'version', 'format', 'versions'] : ['message', 'version', 'signature', 'versions']) {
      assert.equal((await ask({ items: [item], [field]: null })).status, 400);
    }
    for (const field of operation === 'sign' ? [{ format: 'der' }, { signature: '' }, { version: 1 }] : [{ version: null }, { version: 0 }, { version: 2 ** 31 }, { signature: 0 }]) {
      assert.equal((await ask({ items: [item, { ...item, ...field }] })).status, 400);
    }
    assert.equal((await ask({ items: [item], purpose: 'extra' })).status, 400);
    assert.equal((await ask({ items: [item] }, 'derived-mac-a')).status, 400);
    assert.equal((await ask({ purpose: 'default', items: [{ ...item, purpose: null }] }, 'derived-mac-a')).status, 400);
    assert.equal((await ask({ purpose: '', items: [{ ...item, purpose: 'ok' }] }, 'derived-mac-a')).status, 400);
    const message = Buffer.alloc(32769).toString('base64url');
    assert.equal((await ask({ items: [{ ...item, message }, { ...item, message }] })).status, 413);
  }
  const privateKey = await post({ sign: { credential: 'dfns-key', items: [{ message: '' }] } });
  assert.equal(privateKey.status, 400);
  assert.match(await privateKey.text(), /HMAC signers/);
  assert.deepEqual(app.calls, []);

  for (const [place, credential] of [['garbled', 'policy-seal'], ['empty', 'iframe-token']]) {
    assert.equal((await post({ sign: { credential, items: [{ message: '' }] } }, place)).status, 409);
  }
});
