import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { createHmac } from 'node:crypto';
import { after, beforeEach, test } from 'node:test';

import { createClient } from '@coffre/client';
import { createProof, generateProofKey, thumbprint } from '@coffre/client/dpop';
import { enrollment, workload } from '@coffre/client/workload';
import { PERMISSIONS } from '@coffre/core/access';
import { generateToken, github, signin, type WorkloadAlert } from '@coffre/core/identity';
import { amend, binding, credential, emptyDatabase, environment, grant, instance, principal, project, role, rows, secret, session, user, value, write } from '@coffre/vault/testing';
import { sql } from 'drizzle-orm';

import { processGates } from '../src/gate.ts';
import { header, hmac } from '../src/plugins/credential-proxy.ts';
import { processLimits } from '../src/workloads/limits.ts';
import { listening, openApp, PUBLIC_URL } from './app-fixture.ts';
import { testProxy } from './proxy-source.ts';

const target = 'token:app';
const deploy = 'token:deploy';
const owner = user('owner');
const market = project('market');
const prod = environment(market, 'prod');
const scope = JSON.stringify([{ projectId: market.id, environmentId: prod.id, role: 'viewer' }]);
const alerts: WorkloadAlert[] = [];
const gates = processGates();
const auth = signin({ providers: [github({ clientId: 'gh', clientSecret: 'secret' })], workloads: {
  limits: processLimits({ perSource: 150 }), alert: a => alerts.push(a),
} });
const proxy = testProxy({
  credentials: { upstream: { upstream: 'https://test.example', inject: header('authorization', 'Bearer {KEY}'), egress: {
    async fetch(_url, init) { return new Response(new Headers(init.headers).get('authorization') === 'Bearer shared' ? 'ok' : 'wrong credential'); },
  } } },
  signers: { webhook: hmac('KEY', { encoding: 'hex' }) },
});
const app = await openApp({ auth, workloads: {}, gates, plugins: [proxy] });
const { world } = app;
after(() => app.close());

const api = (token: string) => createClient({ url: PUBLIC_URL, headers: () => ({ authorization: `Bearer ${token}` }), transport: async req =>
  app.request(req.url, { method: req.method, headers: req.headers, body: await req.text() || undefined }) });
const manager = api('owner-cli');
const ci = api('deploy-token');
const guest = api('outsider-cli');

beforeEach(async () => {
  await Promise.all(app.tracked.splice(0));
  await emptyDatabase(world.owner);
  for (const cache of [world.memory.reads, world.memory.callers, world.memory.logged, world.memory.touched, world.refused]) cache.clear();
  alerts.length = 0;
  await write(world,
    ...rows('policy', instance()), ...rows('projects', market), ...rows('environments', prod),
    ...rows('principals', principal(owner, { role: 'owner' }), principal(deploy), principal(target), principal(user('outsider'))),
    ...rows('roles', role(true, 'owner', [...PERMISSIONS]), role(true, 'member', []), role(false, 'viewer', ['secret.read', 'secret.use'])),
    ...rows('grants', grant(target, 'viewer', { environment: prod }), grant(deploy, 'viewer', { environment: prod })),
    ...rows('credentials', credential('owner-cli', owner), credential('deploy-token', deploy, { scope }), credential('outsider-cli', user('outsider'))),
    ...rows('secrets', value(world, secret(prod, 'KEY'), 'shared', { sensitive: true })),
  );
});

async function createBinding() {
  const policy = { replicas: 1, overlapMinutes: 1, sources: ['192.0.2.0/24'], mintedBy: deploy, reads: { 'market/prod': '*' } };
  return (await manager.bindings.create(target, { profile: 'enrollment', claims: {}, policy })).binding.id;
}

const key = await generateProofKey();
const exchange = async (code: string) => {
  const path = '/api/auth/workload';
  const dpop = await createProof(key, { method: 'POST', url: PUBLIC_URL + path });
  return app.request(path, { method: 'POST', headers: { dpop }, body: JSON.stringify({ service: target, proof: { enrollment: code } }) });
};
async function asSession(token: string, path: string, service = target) {
  const dpop = await createProof(key, { method: 'POST', url: PUBLIC_URL + path, token, nonce: await gates(service).nonce() });
  return app.request(path, { method: 'POST', headers: { dpop, authorization: `DPoP ${token}` } });
}
const renew = '/api/auth/workload/renew';
const fetchApp: typeof fetch = (input, init) => app.request(input instanceof Request ? input.url : String(input), init);

test('enrollment reaches use and compute, retries a full code, renews and drains on promotion', { timeout: 65_000 }, async t => {
  const served = await listening(app);
  t.after(served.close);
  const home = await mkdtemp(join(tmpdir(), 'coffre-enrollment-'));
  t.after(() => rm(home, { recursive: true, force: true }));
  await mkdir(join(home, '.coffre'), { mode: 0o700 });
  const session = { mode: 'signin', token: 'owner-cli', expiresAt: new Date(Date.now() + 3600000).toISOString(), obtainedAt: new Date().toISOString() };
  await writeFile(join(home, '.coffre', 'credentials.json'), JSON.stringify({ version: 2, current: served.origin, instances: { [served.origin]: session } }), { mode: 0o600 });
  const main = new URL('../../cli/src/main.ts', import.meta.url).pathname;
  const cli = (...args: string[]) => promisify(execFile)(process.execPath, ['--conditions=coffre:source', main, ...args], { env: { ...process.env, HOME: home }, timeout: 15_000 });
  await cli('trust', 'app', '--enrollment', '--replicas', '1', '--source', '192.0.2.0/24', '--minted-by', 'deploy', '--apply');
  const [binding] = (await ci.bindings.list(target)).bindings;
  assert.ok(binding);
  const id = binding.id;
  const first = JSON.parse((await cli('enroll', 'app', '--expires', '1h', '--json')).stdout) as { id: string; code: string; hint: string; expiresAt: string };
  assert.match(first.code, /^coffre_enr_[\w-]{43}$/);
  assert.equal(first.hint, 'coffre_enr_…' + first.code.slice(-4));
  const options = { url: PUBLIC_URL, service: target, proof: enrollment(first.code), fetch: fetchApp, sigterm: false };
  const sdk = await workload(options);
  t.after(() => sdk.close());
  assert.equal(await (await sdk.credential('upstream').fetch('/health')).text(), 'ok');
  assert.equal(await sdk.credential('webhook').sign('one'), createHmac('sha256', 'shared').update('one').digest('hex'));
  const second = await exchange(first.code);
  assert.equal(second.status, 200);
  const { token, expiresAt } = await second.json() as { token: string; expiresAt: string };
  assert.ok(Math.abs(Date.parse(expiresAt) - Date.now() - 90_000) < 5000);
  assert.equal((await asSession(token, renew)).status, 200);
  const full = await exchange(first.code);
  assert.equal(full.status, 429);
  assert.equal(full.headers.get('retry-after'), '30');
  assert.equal((await full.json() as { reason: string }).reason, 'full');
  const [listed] = (await ci.enrollments.list(target, id)).enrollments;
  assert.ok(listed);
  assert.deepEqual(Object.keys(listed).sort(), ['activeSessions', 'createdAt', 'createdBy', 'expiresAt', 'hint', 'id', 'supersededAt']);
  assert.deepEqual([listed.id, listed.hint, listed.activeSessions, listed.createdBy], [first.id, first.hint, 2, owner]);
  let onFull!: () => void;
  const waiting = new Promise<void>(resolve => { onFull = resolve; });
  const replacement = workload({ ...options, log: line => { if (line.includes('waiting')) onFull(); } });
  await Promise.race([waiting, replacement.then(() => assert.fail('full code unexpectedly admitted'))]);
  await sdk.close();
  const admitted = await replacement;
  t.after(() => admitted.close());
  const next = await ci.enrollments.mint(target, id);
  const promotion = await ci.enrollments.promote(target, id, next.id);
  assert.deepEqual(promotion.superseded, [first.id]);
  const history = (await manager.enrollments.list(target, id)).enrollments;
  assert.equal(history.find(row => row.id === first.id)?.supersededAt, promotion.promotedAt);
  assert.equal(history.find(row => row.id === next.id)?.supersededAt, null);
  for (const refused of [await asSession(token, renew), await exchange(first.code)]) {
    assert.equal(refused.status, 401);
    assert.equal((await refused.json() as { reason: string }).reason, 'superseded');
  }
  await Promise.all(app.tracked);
  const enrolled = alerts.filter(a => a.kind === 'enrolled');
  assert.equal(enrolled.length, 3);
  assert.ok(enrolled.every(a => a.service === target && a.binding === id && a.ip === '192.0.2.7' && a.text.includes(first.hint) && a.text.includes(first.id)));
  assert.ok(!JSON.stringify([alerts, app.inputs]).includes(first.code));
});

test('mint is bounded by the minter, and enrolled and narrowed sessions cannot manage another binding', async () => {
  const id = await createBinding();
  const byOwner = await manager.enrollments.mint(target, id);
  const byCi = await ci.enrollments.mint(target, id);
  assert.ok(byOwner.scope.some(grant => grant.sensitive));
  assert.ok(byCi.scope.length > 0 && byCi.scope.every(grant => !grant.sensitive));
  const sessionFrom = async (code: string) => workload({ url: PUBLIC_URL, service: target, proof: enrollment(code), fetch: fetchApp, sigterm: false });
  const privileged = await sessionFrom(byOwner.code);
  try { assert.equal(await privileged.read('KEY'), 'shared'); } finally { await privileged.close(); }
  const held = await sessionFrom(byCi.code);
  try {
    await assert.rejects(held.read('KEY'), { status: 403, reason: 'use_only' });
  } finally { await held.close(); }
  for (const op of [() => guest.enrollments.mint(target, id), () => guest.enrollments.promote(target, id, byCi.id), () => guest.enrollments.list(target, id)]) {
    await assert.rejects(op(), { status: 403, reason: 'no_access' });
  }
  // Designate the first service as minter on a second binding. Its enrolled session is still ineligible.
  const second = (await manager.bindings.create(deploy, { profile: 'enrollment', claims: {}, policy: { replicas: 1, mintedBy: target } })).binding.id;
  const code = await manager.enrollments.mint(deploy, second);
  const root = await exchange(byOwner.code);
  const { token } = await root.json() as { token: string };
  const ciBinding = binding(deploy, { scope, policy: '{}' });
  const parent = session(generateToken('workload'), ciBinding, { scope });
  const child = generateToken('workload');
  await write(world, ...rows('bindings', ciBinding), ...rows('credentials', parent, session(child, ciBinding, { scope, jkt: await thumbprint(key.jwk), ancestors: JSON.stringify([parent.id]) })));
  for (const [service, credential, member, bindingId, enrollmentId] of [[target, token, deploy, second, code.id], [deploy, child, target, id, byCi.id]] as const) {
    const path = `/api/members/${member}/bindings/${bindingId}/enrollments`;
    for (const url of [path, `${path}/${enrollmentId}/promote`]) {
      const result = await asSession(credential, url, service);
      assert.equal(result.status, 403);
      assert.match((await result.json() as { reason: string }).reason, /^(no_access|narrowed)$/);
    }
  }
});

test('renewal checks overlapping roots and freezes their binding', async () => {
  const id = await createBinding();
  const code = await ci.enrollments.mint(target, id);
  const first = await exchange(code.code);
  const { token } = await first.json() as { token: string };
  assert.equal((await exchange(code.code)).status, 200);
  await Promise.all(app.tracked);
  // Both roots have been live for longer than the configured one-minute overlap.
  await amend(world, 'credentials', sql`enrollment_id = ${code.id}`, { createdAt: new Date(Date.now() - 65_000) });
  assert.equal((await asSession(token, renew)).status, 200);
  await Promise.all(app.tracked);
  assert.deepEqual((await manager.freezes.list()).freezes.map(f => f.target), ['binding:' + id]);
  const refused = await exchange(code.code);
  assert.equal(refused.status, 401);
  assert.equal((await refused.json() as { reason: string }).reason, 'frozen');
});

test('mint enforces the binding lifetime, and source and expiry refusals retain their SDK reasons', async () => {
  const id = await createBinding();
  for (const input of [{ expiresInSeconds: 1 }, { expiresInSeconds: 40 * 86400 }, { expiresInSeconds: 60, expiresAt: new Date().toISOString() }]) {
    await assert.rejects(manager.enrollments.mint(target, id, input), { status: 400 });
  }
  const end = new Date(Date.now() + 3600_000).toISOString();
  const issued = await manager.enrollments.mint(target, id, { expiresAt: end });
  assert.equal(issued.expiresAt, end);
  await amend(world, 'enrollmentCodes', sql`id = ${issued.id}`, { expiresAt: new Date(Date.now() - 1000) });
  const expired = await exchange(issued.code);
  assert.equal(expired.status, 401);
  assert.equal((await expired.json() as { reason: string }).reason, 'expired');
  const outside = (await manager.bindings.create(target, { profile: 'enrollment', claims: {}, policy: { replicas: 1, sources: ['198.51.100.0/24'] } })).binding.id;
  const code = await manager.enrollments.mint(target, outside);
  const refused = await exchange(code.code);
  assert.equal(refused.status, 401);
  assert.equal((await refused.json() as { reason: string }).reason, 'no_match');
  assert.deepEqual((await ci.bindings.list(target)).bindings.map(binding => binding.id), [id]);
});
