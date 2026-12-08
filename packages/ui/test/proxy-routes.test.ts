import test from 'node:test';
import assert from 'node:assert/strict';

import { CoffreError, createClient, type CoffreClient } from '@coffre/client';

import { failureMessage } from '../src/lib/coffre.ts';
import {
  changeFailure,
  definitionOf,
  draftOf,
  EMPTY_DRAFT,
  factsOf,
  hasOptions,
  saveRoute,
  summaryOf,
  type Definition,
  type Draft,
} from '../src/lib/proxy-routes.ts';
import { affects, createQueryClient, keys, loadSettings, queries } from '../src/lib/queries.ts';

const DIGEST = 'a'.repeat(64);

const stripe: Definition = {
  kind: 'credential',
  name: 'stripe',
  upstream: 'https://api.stripe.com/v1',
  inject: { kind: 'header', name: 'authorization', template: 'Bearer {STRIPE_API_KEY}' },
  placeholder: { kind: 'prefix', prefix: 'sk_test_' },
  methods: ['GET', 'POST'],
  paths: ['/v1/charges', '/v1/customers'],
  rules: [
    { verdict: 'deny', methods: '*', path: '/v1/charges/ch_secret/**' },
    { verdict: 'allow', methods: ['GET', 'POST'], path: '/v1/**' },
  ],
  limit: { perMinute: 120, perDay: 20000 },
};

const yousign: Definition = {
  kind: 'credential',
  name: 'yousign',
  upstream: { dev: 'https://api-sandbox.yousign.app/v3', prod: 'https://api.yousign.app/v3' },
  inject: { kind: 'basic', user: 'acme', password: '{YOUSIGN_PASSWORD}' },
};

const s3: Definition = {
  kind: 'credential',
  name: 's3',
  upstream: 'https://s3.eu-west-3.amazonaws.com',
  inject: {
    kind: 'sigv4',
    accessKeyId: '{AWS_ACCESS_KEY_ID}',
    secretAccessKey: '{AWS_SECRET_ACCESS_KEY}',
    sessionToken: '{AWS_SESSION_TOKEN}',
    region: 'eu-west-3',
    service: 's3',
  },
};

const db: Definition = { kind: 'tunnel', name: 'db', key: 'DATABASE_URL', hosts: ['db.acme.example', 'replica.acme.example'] };
const sumsub: Definition = {
  kind: 'signer',
  name: 'sumsub',
  signer: { kind: 'hmac', key: 'SUMSUB_SECRET_KEY', encoding: 'hex', keyEncoding: 'base64', prefix: 'v1,', maxBytes: 11534336, limit: { perMinute: 10 } },
};
const dfns: Definition = { kind: 'signer', name: 'dfns', signer: { kind: 'private-key', key: 'DFNS_PRIVATE_KEY', limit: { perDay: 500 } } };
const webhooks: Definition = { kind: 'verifier', name: 'yousign-webhooks', verifier: { kind: 'hmac', key: 'YOUSIGN_WEBHOOK_SECRET', encoding: 'hex', prefix: 'sha256=' } };
const billing: Definition = { kind: 'cipher', name: 'billing', cipher: { kind: 'aes-gcm', key: 'BILLING_TOKEN_KEY', keyEncoding: 'hex', maxBytes: 4096 } };

const draft = (changes: Partial<Draft>): Draft => ({ ...EMPTY_DRAFT, ...changes });
const problem = (changes: Partial<Draft>) => {
  const checked = definitionOf(draft(changes));
  assert.equal(checked.ok, false, `expected a problem with ${JSON.stringify(changes)}`);
  return checked.ok ? '' : checked.problem;
};

test('every kind of route opens in the form and saves back as it was', () => {
  for (const definition of [stripe, yousign, s3, db, sumsub, dfns, webhooks, billing]) {
    assert.deepEqual(definitionOf(draftOf(definition)), { ok: true, definition }, definition.name);
  }
});

test('what the server accepts and a list could split comes back as it was: a comma in a path, Basic with no username', () => {
  const commas: Definition = { ...stripe, paths: ['/v1/a,b', '/v1/a,/v2/b'] };
  const passwordOnly: Definition = { ...yousign, inject: { kind: 'basic', user: '', password: '{YOUSIGN_PASSWORD}' } };
  const constructor: Definition = { ...stripe, upstream: { constructor: 'https://api.stripe.com/v1' } };
  for (const definition of [commas, passwordOnly, constructor]) {
    assert.deepEqual(definitionOf(draftOf(definition)), { ok: true, definition }, definition.name);
  }
  assert.equal(summaryOf(passwordOnly), '2 environments: dev, prod · Basic, password only');
  assert.deepEqual(
    factsOf(passwordOnly).find((fact) => fact.label === 'Username'),
    { label: 'Username', value: 'None (password only)' },
  );
});

test('an HTTP credential is made from the form: a single upstream with every restriction', () => {
  const checked = definitionOf(
    draft({
      name: ' stripe ',
      upstream: 'https://api.stripe.com/v1',
      field: 'authorization',
      template: 'Bearer {STRIPE_API_KEY}',
      placeholder: 'prefix',
      prefix: 'sk_test_',
      methods: ['GET', 'POST'],
      paths: '/v1/charges\n\n /v1/customers \n',
      rules: [
        { verdict: 'deny', methods: '*', path: '/v1/charges/ch_secret/**' },
        { verdict: 'allow', methods: 'get, post', path: '/v1/**' },
      ],
      perMinute: '120',
      perDay: ' 20000 ',
    }),
  );
  assert.deepEqual(checked, { ok: true, definition: stripe });
});

test('per-environment upstreams skip empty rows and keep one URL each', () => {
  const checked = definitionOf(
    draft({
      name: 'yousign',
      upstreamMode: 'environments',
      upstreams: [
        { environment: 'prod', url: 'https://api.yousign.app/v3' },
        { environment: '', url: '' },
        { environment: 'dev', url: 'https://api-sandbox.yousign.app/v3' },
      ],
      inject: 'basic',
      user: 'acme',
      password: '{YOUSIGN_PASSWORD}',
    }),
  );
  assert.deepEqual(checked, {
    ok: true,
    definition: { ...yousign, upstream: { prod: 'https://api.yousign.app/v3', dev: 'https://api-sandbox.yousign.app/v3' } },
  });
  assert.match(
    problem({ name: 'x', upstreamMode: 'environments', upstreams: [{ environment: 'prod', url: 'https://a.example' }, { environment: 'prod', url: 'https://b.example' }], field: 'x', template: '{K}' }),
    /prod has two upstreams/,
  );
  assert.match(problem({ name: 'x', upstreamMode: 'environments', upstreams: [], field: 'x', template: '{K}' }), /at least one environment/);
  assert.match(problem({ name: 'x', upstreamMode: 'environments', upstreams: [{ environment: 'Prod', url: 'https://a.example' }], field: 'x', template: '{K}' }), /no environment name/);
});

test('the other kinds are made from the form, the key typed with or without braces', () => {
  assert.deepEqual(definitionOf(draft({ kind: 'tunnel', name: 'db', key: '{DATABASE_URL}', hosts: 'db.acme.example\nreplica.acme.example' })), { ok: true, definition: db });
  assert.deepEqual(definitionOf(draft({ kind: 'tunnel', name: 'db', key: 'DATABASE_URL' })), { ok: true, definition: { kind: 'tunnel', name: 'db', key: 'DATABASE_URL' } });
  assert.deepEqual(
    definitionOf(draft({ kind: 'signer', name: 'sumsub', key: 'SUMSUB_SECRET_KEY', keyEncoding: 'base64', signaturePrefix: 'v1,', maxBytes: '11534336', perMinute: '10' })),
    { ok: true, definition: sumsub },
  );
  assert.deepEqual(definitionOf(draft({ kind: 'signer', name: 'dfns', signer: 'private-key', key: 'DFNS_PRIVATE_KEY', signaturePrefix: 'ignored', perDay: '500' })), {
    ok: true,
    definition: dfns,
  });
  assert.deepEqual(definitionOf(draft({ kind: 'verifier', name: 'yousign-webhooks', key: 'YOUSIGN_WEBHOOK_SECRET', signaturePrefix: 'sha256=' })), { ok: true, definition: webhooks });
  assert.deepEqual(definitionOf(draft({ kind: 'cipher', name: 'billing', key: 'BILLING_TOKEN_KEY', maxBytes: '4096' })), { ok: true, definition: billing });
});

test('the form refuses what the server would, before sending it', () => {
  assert.match(problem({ name: 'Stripe' }), /^Name is lowercase letters/);
  assert.match(problem({ name: '9lives' }), /^Name is lowercase letters/);
  assert.match(problem({ name: 'a'.repeat(33) }), /^Name is lowercase letters/);
  assert.match(problem({ name: 'stripe' }), /^Upstream URL is required/);
  assert.match(problem({ name: 'stripe', upstream: 'api.stripe.com' }), /^Upstream URL is a URL/);
  assert.match(problem({ name: 'stripe', upstream: 'ftp://api.stripe.com' }), /https:\/\//);
  const upstream = 'https://api.stripe.com/v1';
  assert.match(problem({ name: 'stripe', upstream, field: 'authorization', template: 'Bearer sk_live_123' }), /^Header value names no key/);
  assert.match(problem({ name: 'stripe', upstream, field: '', template: '{K}' }), /^Header name is required/);
  assert.match(problem({ name: 'stripe', upstream, inject: 'basic', user: 'acme', password: 'hunter2' }), /^Password is one key in braces/);
  assert.match(problem({ name: 'stripe', upstream, inject: 'basic', user: 'acme', password: 'x{PASSWORD}' }), /^Password is one key in braces/);
  const sigv4 = { name: 's3', upstream, inject: 'sigv4' as const, accessKeyId: '{ID}', region: 'eu-west-3', service: 's3' };
  assert.match(problem({ ...sigv4, secretAccessKey: 'wJalrXUtnFEMI' }), /^Secret access key is one key in braces/);
  assert.match(problem({ ...sigv4, secretAccessKey: '{SECRET}', sessionToken: 'FQoGZXIvYXdz' }), /^Session token is one key in braces/);
  const header = { name: 'stripe', upstream, field: 'authorization', template: '{K}' };
  assert.match(problem({ ...header, paths: 'v1/charges' }), /^Each allowed path starts with \//);
  assert.match(problem({ ...header, rules: [{ verdict: 'allow', methods: 'GET', path: 'v1' }] }), /^Rule 1’s path starts with \//);
  assert.match(problem({ ...header, rules: [{ verdict: 'allow', methods: ' ', path: '/v1' }] }), /^Rule 1 names no method/);
  assert.match(problem({ ...header, placeholder: 'prefix', prefix: '' }), /^Placeholder prefix is required/);
  assert.match(problem({ ...header, perMinute: '1.5' }), /^Uses per minute is a whole number/);
  assert.match(problem({ ...header, perDay: '0' }), /^Uses per day is a whole number/);
  assert.match(problem({ kind: 'tunnel', name: 'db' }), /^Database URL key is required/);
  assert.match(problem({ kind: 'tunnel', name: 'db', key: 'postgres://u:p@db/x' }), /^Database URL key is a secret’s key/);
  assert.match(problem({ kind: 'verifier', name: 'hooks', key: 'SECRET', maxBytes: 'lots' }), /^Largest message \(bytes\) is a whole number/);
  assert.match(problem({ kind: 'cipher', name: 'billing' }), /^Key is required/);
});

test('the folded options open with a route that sets any, and stay folded for a new one', () => {
  assert.equal(hasOptions(EMPTY_DRAFT), false);
  assert.equal(hasOptions(draftOf(stripe)), true);
  assert.equal(hasOptions(draftOf(yousign)), false);
  assert.equal(hasOptions(draftOf(sumsub)), true);
  assert.equal(hasOptions(draftOf(dfns)), true);
  assert.equal(hasOptions(draftOf(webhooks)), true);
  assert.equal(hasOptions(draftOf({ ...webhooks, verifier: { kind: 'hmac', key: 'K', encoding: 'hex' } })), false);
  assert.equal(hasOptions(draftOf(billing)), true);
  assert.equal(hasOptions(draftOf(db)), false);
});

test('each route reads in one line', () => {
  assert.equal(summaryOf(stripe), 'api.stripe.com/v1 · authorization: Bearer {STRIPE_API_KEY} · GET, POST only · 2 paths · 2 rules · 120/min · 20,000/day');
  assert.equal(summaryOf(yousign), '2 environments: dev, prod · Basic acme');
  assert.equal(summaryOf({ ...yousign, upstream: { prod: 'https://api.yousign.app/v3' } }), '1 environment: prod · Basic acme');
  assert.equal(summaryOf(s3), 's3.eu-west-3.amazonaws.com · SigV4 s3 in eu-west-3');
  assert.equal(summaryOf(db), 'DATABASE_URL · db.acme.example, replica.acme.example');
  assert.equal(summaryOf({ kind: 'tunnel', name: 'db', key: 'DATABASE_URL' }), 'DATABASE_URL · any public host, by address');
  assert.equal(summaryOf(sumsub), 'SUMSUB_SECRET_KEY · HMAC, hex after v1, · 10/min');
  assert.equal(summaryOf(dfns), 'DFNS_PRIVATE_KEY · private key · 500/day');
  assert.equal(summaryOf(webhooks), 'YOUSIGN_WEBHOOK_SECRET · HMAC, hex after sha256=');
  assert.equal(summaryOf(billing), 'BILLING_TOKEN_KEY · AES-256-GCM, hex key');
});

test('a code route’s view says everything it is configured with, line by line', () => {
  const said = (definition: Definition) => factsOf(definition).map(({ label, value }) => `${label}: ${value}`);
  assert.deepEqual(said(stripe), [
    'Kind: HTTP credential',
    'Upstream: https://api.stripe.com/v1',
    'Key goes in: Header',
    'Header: authorization',
    'Value: Bearer {STRIPE_API_KEY}',
    'Placeholder: starts with sk_test_',
    'Methods: GET, POST',
    'Paths: /v1/charges, /v1/customers',
    'Rule 1: deny * /v1/charges/ch_secret/**',
    'Rule 2: allow GET, POST /v1/**',
    'Rate limit: 120/min, 20,000/day per workload',
  ]);
  // A literal password in code is never shown: the server sends it redacted.
  assert.deepEqual(said({ ...yousign, inject: { kind: 'basic', user: 'acme', password: '[redacted]' } }).slice(1), [
    'Upstream in dev: https://api-sandbox.yousign.app/v3',
    'Upstream in prod: https://api.yousign.app/v3',
    'Key goes in: Basic auth',
    'Username: acme',
    'Password: [redacted]',
  ]);
  assert.deepEqual(said(db).slice(1), ['Database URL key: DATABASE_URL', 'Hosts: db.acme.example, replica.acme.example']);
  assert.deepEqual(said(sumsub).slice(1), [
    'Type: HMAC-SHA256',
    'Secret key: SUMSUB_SECRET_KEY',
    'Signature encoding: hex',
    'Key encoding: base64',
    'Signature prefix: v1,',
    'Largest message: 11,534,336 bytes',
    'Rate limit: 10/min per workload',
  ]);
  assert.deepEqual(said(billing).slice(1), ['Key: BILLING_TOKEN_KEY', 'Key encoding: hex', 'Largest message: 4,096 bytes']);
});

/** A client whose every request is recorded and answered with `answer`. */
function recording(answer: () => Response) {
  const sent: { method: string; path: string; body: unknown }[] = [];
  const client = createClient({
    url: 'https://coffre.test',
    transport: async (request) => {
      sent.push({ method: request.method, path: new URL(request.url).pathname, body: request.body === null ? undefined : JSON.parse(await request.text()) });
      return answer();
    },
  });
  return { client, sent };
}
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

test('saving sends the definition with the digest the list was read with', async () => {
  const { client, sent } = recording(() => json(200, { name: 'billing', digest: 'c'.repeat(64), routeDigest: 'd'.repeat(64), savedAt: '2026-12-01T10:00:00.000Z' }));
  const saved = await saveRoute(client, draftOf(billing), DIGEST);
  assert.equal(saved.name, 'billing');
  assert.deepEqual(sent, [{ method: 'PUT', path: '/api/proxy/billing', body: { definition: billing, digest: DIGEST } }]);

  // A form with a problem sends nothing, and says it as the page shows a refusal.
  await assert.rejects(saveRoute(client, draft({ name: 'Bad Name' }), DIGEST), (error) => failureMessage(error).startsWith('Name is lowercase letters'));
  assert.equal(sent.length, 1);
});

test('a change made against a moved list says so and offers a reload; the server’s other refusals show as it words them', async () => {
  const { client } = recording(() =>
    json(409, { error: 'conflict', message: 'it changed since it was listed: written, rolled back, regenerated, renamed, archived or made a reference meanwhile. Nothing was written', reason: 'stale' }),
  );
  const stale = await saveRoute(client, draftOf(billing), DIGEST).catch((error: unknown) => error);
  assert.ok(stale instanceof CoffreError && stale.reason === 'stale');
  assert.deepEqual(changeFailure(stale), { message: 'Someone changed the proxy routes after this list was read. Nothing was written.', stale: true });

  assert.deepEqual(changeFailure(new CoffreError(409, 'conflict', 'this proxy route is configured in code')), { message: 'this proxy route is configured in code', stale: false });
  assert.deepEqual(changeFailure(new CoffreError(400, 'bad_request', "credentialProxy: s3 signs for a region and a service, eu-west-3 and s3")), {
    message: 's3 signs for a region and a service, eu-west-3 and s3',
    stale: false,
  });
  assert.equal(changeFailure(new CoffreError(403, 'forbidden', 'no')).stale, false);
});

test('nobody but an Owner of the whole instance is asked for the proxy routes', async () => {
  const calls: string[] = [];
  const client = { proxy: { list: async () => (calls.push('GET /proxy'), { digest: DIGEST, routes: [] }) } } as unknown as CoffreClient;
  const queryClient = createQueryClient();
  assert.equal(await queryClient.fetchQuery(queries.proxy(client, false)), null);
  assert.deepEqual(calls, []);
  assert.deepEqual(await queryClient.fetchQuery(queries.proxy(client, true)), { ok: true, digest: DIGEST, routes: [] });
  assert.deepEqual(calls, ['GET /proxy']);
  assert.deepEqual(affects.proxy(), [keys.proxy]);
});

test('Settings asks for the proxy routes for an Owner of the whole instance, and for nobody else', async () => {
  for (const [who, instanceRole, scope, asked] of [
    ['an Owner', 'owner', { projects: 'all', environments: 'all' }, true],
    ['a scoped Owner', 'owner', { projects: { only: ['market'] }, environments: 'all' }, false],
    ['an Admin', 'admin', { projects: 'all', environments: 'all' }, false],
  ] as const) {
    const calls: string[] = [];
    const answer = (route: string, value: unknown) => async () => (calls.push(route), value);
    const client = {
      auth: answer('GET /auth', { mode: 'signin', signin: null, access: null }),
      me: answer('GET /me', {
        principal: { type: 'user', id: 'ada@acme.example' },
        registered: true,
        tampered: false,
        instanceRole,
        scope,
        runsInstance: true,
        setsUpServices: true,
        canReadAudit: true,
        environments: [],
      }),
      projects: { list: answer('GET /projects', { projects: [] }) },
      members: { list: answer('GET /members', { members: [], removed: [] }) },
      settings: { get: answer('GET /settings', { serviceAccounts: { projects: 'all', environments: 'all' } }) },
      audit: { keys: answer('GET /audit/keys', { kek: { id: 'k', provider: 'local' }, previous: [] }) },
      roles: { list: answer('GET /roles', { roles: [], instanceRoles: [], editable: false }) },
      proxy: { list: answer('GET /proxy', { digest: DIGEST, routes: [] }) },
    } as unknown as CoffreClient;
    await loadSettings(createQueryClient(), client);
    assert.equal(calls.includes('GET /proxy'), asked, who);
  }
});
