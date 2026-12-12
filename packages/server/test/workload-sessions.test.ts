import { parseJson } from '@coffre/client';
import type { JsonObject } from '@coffre/client';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { after, beforeEach, test } from 'node:test';

import { createProof, generateProofKey, thumbprint, type ProofKey } from '@coffre/client/dpop';
import { generateToken, github, signin } from '@coffre/core/identity';
import { rowsOf } from '@coffre/db/dialect';
import {  binding, credential, emptyDatabase, environment, grant, instance, principal, project, role, rows, secret, session, value, write } from '@coffre/vault/testing';
import { sql } from 'drizzle-orm';

import '../src/api/router.ts';
import { routes } from '../src/api/routes.ts';
import { unservedRoutes } from '../src/api/routes/unserved.ts';
import { processGates } from '../src/gate.ts';
import type { CoffrePlugin, PluginContext, WorkloadUse } from '../src/plugins.ts';
import { signedUrl } from '../src/sessions.ts';
import { processLimits } from '../src/workloads/limits.ts';
import { openApp, PUBLIC_URL } from './app-fixture.ts';

const DEPLOY = 'token:deploy';

const seen: { caller: WorkloadUse | null; context: PluginContext }[] = [];
const probe: CoffrePlugin = {
  name: 'probe',
  routes: {
    prefix: '/probe',
    async fetch(request, coffre) {
      const caller = await coffre.workload(request, { place: 'market/prod' });
      seen.push({ caller, context: coffre });
      return new Response(JSON.stringify({ caller: caller?.principal ?? null }), { headers: { 'content-type': 'application/json' } });
    },
  },
};

let gates = processGates();
const auth = signin({ providers: [github({ clientId: 'gh-id', clientSecret: 'gh-secret' })], workloads: { limits: processLimits({ perSource: 100_000, total: 100_000 }) }, mcp: { limits: processLimits({ perSource: 100_000, perConnection: 100_000, total: 100_000 }) } });
const app = await openApp({ auth, workloads: {}, gates: (service) => gates(service), plugins: [probe] });
const { world } = app;
after(() => app.close());

const market = project('market');
const prod = environment(market, 'prod');
const VIEWER = JSON.stringify([{ projectId: market.id, environmentId: null, role: 'viewer' }]);
const STRIPE = 'STRIPE_SECRET_KEY';

let token: string;
let key: ProofKey;
let keyed: ReturnType<typeof binding>;
const SERVICE_TOKEN = 'deploy-token';

beforeEach(async () => {
  await emptyDatabase(world.owner);
  for (const kept of [world.memory.reads, world.memory.callers, world.memory.logged, world.memory.touched, world.refused]) kept.clear();
  gates = processGates();
  seen.length = 0;
  key = await generateProofKey();
  token = generateToken('workload');
  keyed = binding(DEPLOY, { policy: '{}', scope: VIEWER });
  await write(
    world,
    ...rows('policy', instance()),
    ...rows('roles', role(true, 'owner', ['secret.read']), role(true, 'member', []), role(false, 'viewer', ['secret.read', 'secret.use'], [])),
    ...rows('projects', market),
    ...rows('environments', prod),
    ...rows('secrets', value(world, secret(prod, STRIPE), 'sk_live_1')),
    ...rows('principals', principal(DEPLOY)),
    ...rows('grants', grant(DEPLOY, 'viewer', { project: market })),
    ...rows('bindings', keyed),
    ...rows('credentials',
      session(token, keyed, { jkt: await thumbprint(key.jwk), scope: VIEWER, places: JSON.stringify([{ environmentId: prod.id }]), expiresAt: new Date(Date.now() + 3_600_000) }),
      credential(SERVICE_TOKEN, DEPLOY, { scope: VIEWER })),
  );
  await app.request('/livez');
  await app.request('/api/me', { headers: { authorization: 'Bearer nobody' } });
  app.calls.length = 0;
});

type Answer = { status: number; body: { error?: string; reason?: string; message?: string; caller?: string | null; principal?: { id: string } } };
const read = async (response: Response): Promise<Answer> => {
  const text = await response.text();
  return { status: response.status, body: text === '' ? {} : (parseJson(text) as Answer['body']) };
};

async function asSession(method: string, url: string, options: { body?: string; signed?: string } = {}): Promise<Answer> {
  const proof = await createProof(key, { method, url: options.signed ?? url, token, nonce: await gates(DEPLOY).nonce() });
  const path = url.startsWith(PUBLIC_URL) ? url.slice(PUBLIC_URL.length) : url;
  return read(await app.request(path, { method, headers: { authorization: `DPoP ${token}`, dpop: proof, ...(options.body === undefined ? {} : { 'content-type': 'application/json' }) }, ...(options.body === undefined ? {} : { body: options.body }) }));
}

async function asToken(method: string, path: string, body?: string): Promise<Answer> {
  return read(await app.request(path, { method, headers: { authorization: `Bearer ${SERVICE_TOKEN}`, ...(body === undefined ? {} : { 'content-type': 'application/json' }) }, ...(body === undefined ? {} : { body }) }));
}

const NOTHING = randomUUID();
const PARAMS: Record<string, string> = {
  name: 'new-route', project: 'market', environment: 'prod', key: STRIPE, folder: 'shared', member: DEPLOY, id: NOTHING, code: 'BCDF-GHJK',
  role: 'viewer', target: encodeURIComponent(`service:${DEPLOY.slice('token:'.length)}`), enrollment: NOTHING,
};
const PERSON_ONLY = [
  'GET /sessions', 'GET /identities', 'GET /device-logins/:code', 'POST /device-logins/:code',
  'GET /proxy', 'PUT /proxy/:name', 'DELETE /proxy/:name',
  'GET /oauth/authorizations', 'POST /oauth/authorizations', 'POST /handles', 'POST /members/:member/tokens',
];

const ROLE = { name: 'Viewer', description: '', permissions: ['secret.read', 'secret.use'], protected: [] };
const BODIES: JsonObject = {
  'PATCH /access/:member': { 'market/prod': 'viewer' },
  'PUT /roles/:role': ROLE,
  'PUT /instance-roles/:role': ROLE,
  'PUT /proxy/:name': { digest: '0'.repeat(64), definition: { name: 'new-route', kind: 'tunnel', key: 'DATABASE_URL' } },
  'DELETE /proxy/:name': { digest: '0'.repeat(64) },
  'PUT /settings': { serviceAccounts: {} },
  'PATCH /projects/:project/:environment': { protected: true },
  'POST /device-logins/:code': { approve: true },
  'POST /oauth/authorizations': { request: {}, approve: true },
  'POST /handles': { label: 'run', paths: ['market/prod'] },
  'POST /members/:member/tokens': { label: 'more', expiresInDays: 1 },
};

const holdings = async () => (await rowsOf<{ credentials: number; bindings: number; grants: number }>(world.owner, sql`
  SELECT (SELECT count(*)::int FROM credentials) AS credentials, (SELECT count(*)::int FROM bindings) AS bindings, (SELECT count(*)::int FROM grants) AS grants
`))[0]!;

test("a session reaches every route of the API as its service's own token does, and none only a person reaches; it issues nothing and changes no one's access", async () => {
  const before = await holdings();
  const served = Object.entries(routes).filter(([name, def]) => def !== unservedRoutes[name as keyof typeof unservedRoutes]).map(([name]) => name);
  assert.ok(served.length > 50, `${served.length} routes`);
  const answers = new Map<string, Answer>();
  const differ: string[] = [];
  for (const name of served) {
    const [method, pattern] = name.split(' ') as [string, string];
    const path = `/api${pattern.replace(/:([a-z]+)/g, (_, param: string) => PARAMS[param] ?? assert.fail(`no value for :${param} in ${name}`))}`;
    const body = method === 'GET' || (method === 'DELETE' && !(name in BODIES)) ? undefined : JSON.stringify(BODIES[name] ?? {});
    const [held, issued] = [await asSession(method, `${PUBLIC_URL}${path}`, body === undefined ? {} : { body }), await asToken(method, path, body)];
    answers.set(name, held);
    const shown = (answer: Answer) => `${answer.status} ${answer.body.error ?? ''} ${answer.body.reason ?? ''}`;
    if (shown(held) !== shown(issued)) differ.push(`${name}: session ${shown(held)}, token ${shown(issued)}`);
  }
  const cannot = ([name, refused]: [string, string]) => `${name}: session 403 forbidden workload_cannot_issue, token 403 ${refused}`;
  assert.deepEqual(differ, ([
    ['PUT /members/:member', 'vault_refused no_access'],
    ['DELETE /members/:member', 'vault_refused no_access'],
    ['PATCH /access/:member', 'vault_refused no_access'],
    ['PUT /roles/:role', 'vault_refused no_access'],
    ['DELETE /roles/:role', 'vault_refused no_access'],
    ['PUT /settings', 'vault_refused no_access'],
    ['DELETE /freezes/:target', 'vault_refused no_access'],
    ['POST /members/:member/tokens', 'vault_refused no_access'],
    ['POST /handles', 'forbidden not_a_person'],
  ] as [string, string][]).map(cannot));
  for (const name of ['GET /me', 'GET /projects', 'GET /secrets/:project/:environment']) assert.equal(answers.get(name)!.status, 200, name);
  assert.deepEqual([answers.get('GET /apps')!.status, (answers.get('GET /apps')!.body as { apps?: unknown[] }).apps], [200, []]);
  for (const name of PERSON_ONLY) {
    const answer = answers.get(name)!;
    assert.ok([401, 403].includes(answer.status), `${name}: ${answer.status} ${JSON.stringify(answer.body)}`);
  }
  assert.deepEqual(await holdings(), before);
  const own = `/api/members/${DEPLOY}/bindings/${keyed.id}`;
  for (const answer of [await asSession('DELETE', `${PUBLIC_URL}${own}`), await asToken('DELETE', own)]) assert.deepEqual([answer.status, answer.body.reason], [403, 'no_access']);
  const [standing] = await rowsOf<{ revoked: boolean }>(world.owner, sql`SELECT revoked_at IS NOT NULL AS revoked FROM bindings WHERE id = ${keyed.id}`);
  assert.equal(standing!.revoked, false);
  assert.equal((await asSession('GET', `${PUBLIC_URL}/api/me`)).status, 200);
});

test("`use` takes back only the caller coffre made for its own request: not a lookalike, nor one another request's context made", async () => {
  const use = (context: PluginContext, caller: WorkloadUse) => context.use(caller, { path: 'market/prod', keys: [STRIPE], purpose: 'use', upstream: { credential: 'probe' } });
  assert.deepEqual((await read(await app.request('/probe', { method: 'POST' }))).body, { caller: null });
  const first = await asSession('POST', `${PUBLIC_URL}/probe`);
  assert.deepEqual([first.status, first.body.caller], [200, DEPLOY]);
  const earlier = seen.at(-1)! as { caller: WorkloadUse; context: PluginContext };
  assert.equal((await use(earlier.context, earlier.caller)).values[STRIPE], 'sk_live_1');
  const calls = app.calls.length;
  await assert.rejects(use(earlier.context, { ...earlier.caller }), { status: 401 });
  assert.equal(app.calls.length, calls, 'no vault call');
  assert.equal((await asSession('POST', `${PUBLIC_URL}/probe`)).status, 200);
  const later = seen.at(-1)! as { caller: WorkloadUse; context: PluginContext };
  assert.equal((await use(later.context, later.caller)).values[STRIPE], 'sk_live_1');
  await assert.rejects(use(later.context, earlier.caller), { status: 401 });
  await assert.rejects(use(earlier.context, later.caller), { status: 401 });
  assert.equal(app.calls.length, calls + 1, 'one vault call: the later caller\'s own use');
});

test("a plugin that asks `workload` for prod and uses staging gets the vault's answer for staging: refused, nothing logged, for a session scoped to prod", async () => {
  const staging = environment(market, 'staging');
  await write(world, ...rows('environments', staging), ...rows('secrets', value(world, secret(staging, STRIPE), 'sk_live_staging')));
  const entries = async () => (await rowsOf<{ n: number }>(world.owner, sql`SELECT ((SELECT count(*) FROM log) + (SELECT count(*) FROM log_pending))::int AS n`))[0]!.n;
  const useStaging = (made: { caller: WorkloadUse | null; context: PluginContext }) => made.context.use(made.caller!, { path: 'market/staging', keys: [STRIPE], purpose: 'use', upstream: { credential: 'probe' } });
  const ONLY_PROD = JSON.stringify([{ projectId: market.id, environmentId: prod.id, role: 'viewer' }]);
  const all = token;
  token = generateToken('workload');
  await write(world, ...rows('credentials', session(token, keyed, { jkt: await thumbprint(key.jwk), scope: ONLY_PROD, places: JSON.stringify([{ environmentId: prod.id }]), expiresAt: new Date(Date.now() + 3_600_000) })));

  assert.equal((await asSession('POST', `${PUBLIC_URL}/probe`)).status, 200);
  const prodOnly = seen.at(-1)!;
  assert.equal(prodOnly.caller!.path, 'market/prod');
  const logged = await entries();
  const refused = await useStaging(prodOnly).then(() => null, (error: { status: number; reason?: string }) => [error.status, error.reason]);
  assert.deepEqual(refused, [403, 'no_access']);
  assert.equal(await entries(), logged, 'nothing logged');

  token = all;
  assert.equal((await asSession('POST', `${PUBLIC_URL}/probe`)).status, 200);
  const project = seen.at(-1)!;
  assert.equal(project.caller!.path, 'market/prod');
  const used = await useStaging(project);
  assert.deepEqual([used.values[STRIPE], used.environment.path], ['sk_live_staging', 'market/staging']);
  assert.equal(await entries(), logged + 1, "the use's one entry");
});

test("a proof signs the request on coffre's public URL, its path and query as received, whatever host it came in on; one naming that host is refused", async () => {
  const inside = 'http://10.0.0.7:8080/api/me?full=1';
  const signed = `${PUBLIC_URL}/api/me?full=1`;
  assert.equal(signedUrl(new Request(inside), PUBLIC_URL), signed);
  assert.equal(signedUrl(new Request('http://10.0.0.7:8080//evil.example/api/me'), PUBLIC_URL), `${PUBLIC_URL}//evil.example/api/me`);
  const taken = await asSession('GET', inside, { signed });
  assert.deepEqual([taken.status, taken.body.principal?.id], [200, 'deploy']);
  const calls = app.calls.length;
  const refused = await asSession('GET', inside);
  assert.deepEqual([refused.status, refused.body.error], [401, 'unauthenticated'], JSON.stringify(refused.body));
  assert.equal(app.calls.length, calls);
});
