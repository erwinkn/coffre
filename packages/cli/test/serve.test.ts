// `coffre serve` and `coffre --service <name> run`, key-bound, against the
// fake coffre (workload-fake.ts), which checks every proof as the server
// does: what the app sends the local listener reaches coffre signed and as
// sent, a tunnel's upgrade is signed, and the session ends with the process.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { once } from 'node:events';
import { request } from 'node:http';
import { connect as connectTcp } from 'node:net';
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { credential } from '@coffre/client/credential';
import { postgresClient } from '@coffre/db/connect';

import { fakeCoffre, fakePostgres } from './workload-fake.ts';

const MAIN = new URL('../src/main.ts', import.meta.url).pathname;
const CODE = `coffre_enr_${'k'.repeat(43)}`;

function cli(t: test.TestContext, args: string[], stdin = CODE, saved?: object): { child: ChildProcess; stderr: () => string; stdout: () => string } {
  const home = mkdtempSync(join(tmpdir(), 'coffre-serve-'));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  if (saved !== undefined) {
    mkdirSync(join(home, '.coffre'), { mode: 0o700 });
    writeFileSync(join(home, '.coffre', 'credentials.json'), JSON.stringify(saved), { mode: 0o600 });
  }
  const env = { ...Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.startsWith('COFFRE_') && !key.startsWith('ACTIONS_'))), COFFRE_STATE_DIR: home, HOME: home };
  // From the package, whose dependencies a run's command imports.
  const child = spawn(process.execPath, ['--conditions=coffre:source', MAIN, ...args], { env, cwd: new URL('..', import.meta.url).pathname, stdio: ['pipe', 'pipe', 'pipe'] });
  t.after(() => child.kill('SIGKILL'));
  child.stdin!.end(stdin);
  let [stdout, stderr] = ['', ''];
  child.stdout!.setEncoding('utf8').on('data', (data: string) => (stdout += data));
  child.stderr!.setEncoding('utf8').on('data', (data: string) => (stderr += data));
  return { child, stderr: () => stderr, stdout: () => stdout };
}

/** Waits until the process has said `pattern` on stderr, and gives the match. */
async function said(run: ReturnType<typeof cli>, pattern: RegExp): Promise<RegExpMatchArray> {
  for (let i = 0; i < 200; i++) {
    const match = pattern.exec(run.stderr());
    if (match !== null) return match;
    if (run.child.exitCode !== null) break;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  assert.fail(`never said ${pattern}: ${run.stderr()}`);
}

test("coffre serve forwards the app's requests signed, as sent, carries a tunnel, and logs out on SIGTERM", async (t) => {
  const database = await fakePostgres();
  t.after(() => database.close());
  const coffre = await fakeCoffre({ database });
  t.after(() => coffre.close());
  const run = cli(t, ['serve', '--url', coffre.url, '--service', 'api-prod', '--proof', 'enrollment', '--listen', '127.0.0.1:0', '--tunnel', 'db=127.0.0.1:0']);
  const [, listener] = await said(run, /(http:\/\/127\.0\.0\.1:\d+)\/use\/<credential>/);
  const [, databaseUrl] = await said(run, /db on (postgres:\/\/\S+)/);

  const response = await fetch(`${listener}/use/openai/chat/completions?stream=false`, {
    method: 'POST',
    headers: { authorization: 'Bearer coffre', 'content-type': 'application/json', 'openai-organization': 'org-1' },
    body: JSON.stringify({ model: 'gpt-x' }),
  });
  assert.equal(response.status, 200);
  const sent = coffre.forwarded.at(-1)!;
  assert.equal(sent.path, '/use/openai/chat/completions');
  assert.equal(sent.query, 'stream=false');
  assert.equal(sent.body, '{"model":"gpt-x"}');
  // What the app set, and what Node's fetch added for it: never the app's stand-in key, nor the transport's.
  assert.equal(sent.headers['content-type'], 'application/json');
  assert.equal(sent.headers['openai-organization'], 'org-1');
  assert.equal(sent.headers.authorization, undefined);
  assert.equal(sent.headers.host, undefined);
  assert.equal((await fetch(`${listener}/api/me`)).status, 404);

  // No password: the sidecar's boundary is the pod.
  assert.match(databaseUrl!, /^postgres:\/\/app@127\.0\.0\.1:\d+\/app\?sslmode=disable$/);
  const client = postgresClient(databaseUrl!, { max: 1 });
  assert.deepEqual([...await client.unsafe('select three')], [{ value: 'select three' }]);
  await client.end();

  run.child.kill('SIGTERM');
  const [code] = await once(run.child, 'exit');
  assert.equal(code, 0, run.stderr());
  assert.equal(coffre.log.at(-1), 'POST /api/auth/logout 200');
  assert.ok(coffre.log.includes('GET /use/market/prod/db upgrade'), coffre.log.join('\n'));
});

test("coffre serve's /read/ answers what read does, the value alone and no-store; a key it only uses, or a place it does not reach, gets no value; no value reaches its output", async (t) => {
  // A key's PEM, byte for byte: its newlines and its last one kept, as an app's config wants it.
  const ROOT = '-----BEGIN PRIVATE KEY-----\nclé-5f1c-root\n-----END PRIVATE KEY-----\n';
  const [WEBHOOK, SID, APP] = ['whsec_canary_7d2e', 'AC_canary_0193', 'market-staging-canary'];
  const coffre = await fakeCoffre({
    places: ['market/prod', 'market/staging'],
    plan: (place) =>
      place === 'market/prod'
        ? { environment: place, values: { ROOT_ENCRYPTION_KEY: ROOT, STRIPE_WEBHOOK_SECRET: WEBHOOK, TWILIO_SID: SID }, credentials: ['stripe'], tunnels: {}, useOnly: ['STRIPE_SECRET_KEY'] }
        : { environment: place, values: { APP_NAME: APP }, credentials: [], tunnels: {}, useOnly: [] },
  });
  t.after(() => coffre.close());
  const run = cli(t, ['serve', '--url', coffre.url, '--service', 'api-prod', '--proof', 'enrollment', '--place', 'market/prod', '--listen', '127.0.0.1:0']);
  const [, listener] = await said(run, /(http:\/\/127\.0\.0\.1:\d+)\/use\/<credential>/);
  assert.match(run.stderr(), /\/read\/<key> answers a value it reads/);
  const got = async (path: string, init?: RequestInit) => {
    const response = await fetch(`${listener}${path}`, init);
    return { status: response.status, type: response.headers.get('content-type'), cache: response.headers.get('cache-control'), body: await response.text() };
  };

  assert.deepEqual(await got('/read/market/prod/ROOT_ENCRYPTION_KEY'), { status: 200, type: 'text/plain; charset=utf-8', cache: 'no-store', body: ROOT });
  assert.equal((await got('/read/market/prod/STRIPE_WEBHOOK_SECRET')).body, WEBHOOK);
  // A bare key is in --place; another place the session reaches, by its path, percent-encoded or not.
  assert.equal((await got('/read/TWILIO_SID')).body, SID);
  assert.equal((await got('/read/market/%73taging/APP_NAME')).body, APP);
  // Each read is one call to coffre: the plan, signed, as the SDK's read asks it.
  assert.deepEqual(coffre.log.filter((line) => line.startsWith('GET /use/')), ['GET /use/_place/market/prod 200', 'GET /use/_place/market/prod 200', 'GET /use/_place/market/prod 200', 'GET /use/_place/market/staging 200']);

  // What the session only uses, or does not hold, is refused as read refuses it: 403 use_only, and no value.
  const refused = await got('/read/market/prod/STRIPE_SECRET_KEY');
  assert.deepEqual([refused.status, refused.cache, JSON.parse(refused.body)], [403, 'no-store', {
    error: 'forbidden',
    reason: 'use_only',
    message: 'api-prod reads no STRIPE_SECRET_KEY in market/prod: it reads plain values and those its binding lists in reads, and uses every other through coffre',
  }]);
  assert.equal((await got('/read/market/staging/TWILIO_SID')).status, 403);
  // A place it does not reach is never asked about: coffre sees no request for it.
  const calls = coffre.log.length;
  const outside = await got('/read/market/dev/TWILIO_SID');
  assert.deepEqual([outside.status, JSON.parse(outside.body).message], [404, 'api-prod reaches market/prod, market/staging, not market/dev']);
  for (const path of ['/read/', '/read/market/TWILIO_SID', '/read/a/b/c/KEY', '/read/market/prod/%2F', '/read/market/prod/']) assert.equal((await got(path)).status, 404, path);
  assert.equal((await got('/read/%E0%A4%A')).status, 400);
  const posted = await fetch(`${listener}/read/TWILIO_SID`, { method: 'POST', body: 'x' });
  assert.deepEqual([posted.status, posted.headers.get('allow')], [405, 'GET']);
  assert.equal(coffre.log.length, calls);

  // Without --place, a session of two environments names the one in the path.
  const unplaced = cli(t, ['serve', '--url', coffre.url, '--service', 'api-prod', '--proof', 'enrollment', '--listen', '127.0.0.1:0']);
  const [, other] = await said(unplaced, /(http:\/\/127\.0\.0\.1:\d+)\/use\/<credential>/);
  const bare = await fetch(`${other}/read/TWILIO_SID`);
  assert.deepEqual([bare.status, ((await bare.json()) as { message: string }).message], [400, 'api-prod reaches market/prod, market/staging: name the one, /read/<project>/<env>/TWILIO_SID, or start coffre serve with --place']);
  assert.equal(await (await fetch(`${other}/read/market/prod/TWILIO_SID`)).text(), SID);

  for (const each of [run, unplaced]) {
    each.child.kill('SIGTERM');
    assert.equal((await once(each.child, 'exit'))[0], 0, each.stderr());
    const output = each.stdout() + each.stderr();
    for (const value of [ROOT, 'clé-5f1c-root', WEBHOOK, SID, APP]) assert.ok(!output.includes(value), `the sidecar wrote ${value} out: ${output}`);
  }
});

test("coffre serve's /read/<key> reads in a session's one environment; a plan that is none, or for another place, gets a 502 in the sidecar's words, never use_only; a refusal keeps no word of coffre's answer", async (t) => {
  const [SID, ODD, CUT, SHAPED] = ['AC_canary_0193', 'canary-odd-91c2', 'canary-cut-4a7e', 'canary_shaped_5d1e'];
  let plan: Record<string, unknown> = { environment: 'market/prod', values: { TWILIO_SID: SID }, credentials: [], tunnels: {} };
  let status = 200;
  const coffre = await fakeCoffre({ places: ['market/prod'], plan: () => plan, planStatus: () => status });
  t.after(() => coffre.close());
  const run = cli(t, ['serve', '--url', coffre.url, '--service', 'api-prod', '--proof', 'enrollment', '--listen', '127.0.0.1:0']);
  const [, listener] = await said(run, /(http:\/\/127\.0\.0\.1:\d+)\/use\/<credential>/);
  const got = async (path: string) => {
    const response = await fetch(`${listener}${path}`);
    return { status: response.status, body: await response.text() };
  };
  assert.deepEqual(await got('/read/TWILIO_SID'), { status: 200, body: SID });
  // A value that is no string, beside the one asked for or as it; a plan with no values, or none at all; one for
  // another place, as an older coffre's credential at the path could answer: coffre's answer is broken, not a refusal.
  const broken = [];
  for (const each of [
    { environment: 'market/prod', values: { TWILIO_SID: SID, ODD: [ODD] } },
    { environment: 'market/prod', values: { TWILIO_SID: [ODD] } },
    { environment: 'market/prod', credentials: [CUT] },
    { environment: 'market/prod', values: CUT },
    { environment: 'market/staging', values: { TWILIO_SID: CUT } },
    { values: { TWILIO_SID: CUT } },
  ]) {
    plan = each;
    broken.push(await got('/read/TWILIO_SID'));
  }
  for (const { status, body } of broken) {
    assert.equal(status, 502, body);
    assert.ok(!body.includes(ODD) && !body.includes(CUT) && !body.includes(SID) && !body.includes('use_only'), body);
    assert.equal(JSON.parse(body).message, 'coffre gave no answer to read TWILIO_SID in market/prod');
  }
  // A refusal keeps its status and codes; its words, whatever they quote, stay out.
  status = 429;
  plan = { error: 'too_many_requests', reason: 'limit', message: `past the limit, says ${CUT}` };
  const limited = await got('/read/TWILIO_SID');
  assert.deepEqual([limited.status, JSON.parse(limited.body)], [429, { error: 'too_many_requests', reason: 'limit', message: 'coffre refused api-prod its plan for market/prod (limit): status 429' }]);
  status = 502;
  plan = { error: `bad ${CUT}`, reason: CUT.toUpperCase(), message: CUT };
  const upstream = await got('/read/TWILIO_SID');
  assert.deepEqual([upstream.status, JSON.parse(upstream.body)], [502, { error: 'refused', message: 'coffre refused api-prod its plan for market/prod: status 502' }]);
  // Codes are those coffre's API names: a value shaped like one is no code.
  status = 403;
  plan = { error: SHAPED, reason: SHAPED, message: SHAPED };
  const shaped = await got('/read/TWILIO_SID');
  assert.deepEqual([shaped.status, JSON.parse(shaped.body)], [403, { error: 'refused', message: 'coffre refused api-prod its plan for market/prod: status 403' }]);
  // A redirect is no plan, followed nowhere, though it points back at coffre and its body is one.
  status = 302;
  plan = { environment: 'market/prod', values: { TWILIO_SID: CUT }, credentials: [], tunnels: {} };
  const asked = coffre.log.length;
  const redirected = await got('/read/TWILIO_SID');
  assert.deepEqual([redirected.status, JSON.parse(redirected.body).message], [502, 'coffre gave no answer to read TWILIO_SID in market/prod']);
  assert.deepEqual(coffre.log.slice(asked), ['GET /use/_place/market/prod 302']);
  // A success that is not a 200 is no plan, though its body is one: a 206's is part of one.
  status = 206;
  const partial = await got('/read/TWILIO_SID');
  assert.deepEqual([partial.status, JSON.parse(partial.body).message], [502, 'coffre gave no answer to read TWILIO_SID in market/prod']);
  run.child.kill('SIGTERM');
  assert.equal((await once(run.child, 'exit'))[0], 0, run.stderr());
  const output = run.stdout() + run.stderr();
  for (const value of [SID, ODD, CUT, SHAPED]) assert.ok(!output.includes(value), `the sidecar wrote ${value} out: ${output}`);
});

test('coffre serve on a Unix socket: only its owner may connect', async (t) => {
  const coffre = await fakeCoffre();
  t.after(() => coffre.close());
  const dir = mkdtempSync(join(tmpdir(), 'coffre-sock-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const socketPath = join(dir, 'api.sock');
  const run = cli(t, ['--url', coffre.url, 'serve', '--service', 'api-prod', '--proof', 'enrollment', '--listen', `unix:${socketPath}`]);
  await said(run, /unix:.*\/use\/<credential>/);
  assert.equal(statSync(socketPath).mode & 0o777, 0o600);
  const status = await new Promise<number>((resolve, reject) => {
    request({ socketPath, path: '/use/openai/models', headers: { accept: 'application/json' } }, (res) => (res.resume(), resolve(res.statusCode!))).on('error', reject).end();
  });
  assert.equal(status, 200);
  assert.deepEqual(coffre.forwarded.at(-1)!.headers, { accept: 'application/json' });
});

test('coffre serve refuses a proof it does not know, and an address it cannot read', async (t) => {
  const bad = cli(t, ['serve', '--url', 'http://127.0.0.1:1', '--service', 'api-prod', '--proof', 'carrier-pigeon']);
  await once(bad.child, 'exit');
  assert.match(bad.stderr(), /--proof carrier-pigeon: a proof is one of kubernetes/);
  const where = cli(t, ['serve', '--url', 'http://127.0.0.1:1', '--service', 'api-prod', '--proof', 'aws', '--listen', 'nowhere']);
  await once(where.child, 'exit');
  assert.match(where.stderr(), /--listen nowhere: an address is <host>:<port>/);
});

test("a service's run, key-bound: the values it may read, its credentials and databases through local listeners, and what it no longer holds, said", async (t) => {
  const database = await fakePostgres();
  t.after(() => database.close());
  let url = '';
  const coffre = await fakeCoffre({
    database,
    get plan() {
      return {
        environment: 'market/prod',
        values: { TWILIO_SID: 'AC012' },
        credentials: ['openai'],
        tunnels: { db: { key: 'DATABASE_URL', url: `${url.replace(/^http/, 'ws')}/use/market/prod/db` } },
        left: ['STRIPE_SECRET_KEY'],
      };
    },
  });
  url = coffre.url;
  t.after(() => coffre.close());
  const app = `
    const { credential } = await import('@coffre/client/credential');
    const { postgresClient } = await import('@coffre/db/connect');
    const models = await credential('openai').fetch('/models', { headers: { accept: 'application/json' } });
    const client = postgresClient(process.env.DATABASE_URL, { max: 1 });
    const rows = await client.unsafe('select four');
    await client.end();
    console.log(JSON.stringify({ sid: process.env.TWILIO_SID, credentials: JSON.parse(process.env.COFFRE_CREDENTIALS), models: models.status, rows }));
  `;
  const run = cli(t, ['--url', coffre.url, '--service', 'api-prod', 'run', '--proof', 'enrollment', '--', process.execPath, '--conditions=coffre:source', '--input-type=module', '-e', app]);
  const [code] = await once(run.child, 'exit');
  assert.equal(code, 0, run.stderr());
  const printed = JSON.parse(run.stdout()) as { sid: string; credentials: Record<string, string>; models: number; rows: unknown };
  assert.equal(printed.sid, 'AC012');
  assert.match(printed.credentials.openai!, /^http:\/\/127\.0\.0\.1:\d+\/use\/market\/prod\/openai$/);
  assert.equal(printed.models, 200);
  assert.deepEqual(printed.rows, [{ value: 'select four' }]);
  assert.match(run.stderr(), /market\/prod: STRIPE_SECRET_KEY is used through coffre now; list it in the binding's reads if this job must hold it/);
  // What the app's fetch sent, signed; the handle header `credential()` sends empty is coffre's own, and goes nowhere.
  const sent = coffre.forwarded.find((each) => each.path === '/use/market/prod/openai/models')!;
  assert.equal(sent.headers.accept, 'application/json');
  assert.ok(!('x-coffre-handle' in sent.headers) && !('authorization' in sent.headers), JSON.stringify(sent.headers));
  assert.deepEqual(coffre.log, [
    'POST /api/auth/workload 200',
    'GET /use/_place/market/prod 200',
    'GET /use/market/prod/openai/models 200',
    'GET /use/market/prod/db upgrade',
    'POST /api/auth/logout 200',
  ]);
});

test('--proof oidc:<file> sends the ID token the file holds, read at the sign-in, as a platform that keeps it fresh writes it; no file, and it says so', async (t) => {
  const proofs: Record<string, unknown>[] = [];
  const coffre = await fakeCoffre({ exchange: (proof) => (proofs.push(proof), null) });
  t.after(() => coffre.close());
  const dir = mkdtempSync(join(tmpdir(), 'coffre-oidc-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, 'oidc.jwt'), 'eyJ.capy.token\n');
  const run = cli(t, ['--url', coffre.url, '--service', 'api-prod', 'run', '--proof', `oidc:${join(dir, 'oidc.jwt')}`, 'market/prod', '--', process.execPath, '-e', ''], '');
  const [code] = await once(run.child, 'exit');
  assert.equal(code, 0, run.stderr());
  assert.deepEqual(proofs, [{ oidc: 'eyJ.capy.token' }]);
  const missing = cli(t, ['--url', coffre.url, '--service', 'api-prod', 'run', '--proof', `oidc:${join(dir, 'none.jwt')}`, 'market/prod', '--', process.execPath, '-e', ''], '');
  const [failed] = await once(missing.child, 'exit');
  assert.equal(failed, 1);
  assert.match(missing.stderr(), /no ID token at .*none\.jwt \(ENOENT\)/);
  writeFileSync(join(dir, 'empty.jwt'), '\n');
  const empty = cli(t, ['--url', coffre.url, '--service', 'api-prod', 'run', '--proof', `oidc:${join(dir, 'empty.jwt')}`, 'market/prod', '--', process.execPath, '-e', ''], '');
  assert.equal((await once(empty.child, 'exit'))[0], 1);
  assert.match(empty.stderr(), /no ID token at .*empty\.jwt: the file is empty/);
  // An unset variable leaves `oidc:` alone: a usage error, never a prompt for a token.
  const unnamed = cli(t, ['--url', coffre.url, '--service', 'api-prod', 'run', '--proof', 'oidc:', 'market/prod', '--', process.execPath, '-e', ''], '');
  assert.notEqual((await once(unnamed.child, 'exit'))[0], 0);
  assert.match(unnamed.stderr(), /--proof oidc:<file> names the file holding the ID token/);
  assert.equal(proofs.length, 1);
});

test("a service's run falls back to the bearer exchange where the instance has no key-bound sessions yet", async (t) => {
  const coffre = await fakeCoffre({ exchange: () => ({ status: 501, body: { error: 'not_implemented' } }) });
  t.after(() => coffre.close());
  const run = cli(t, ['--url', coffre.url, '--service', 'api-prod', 'run', '--proof', 'enrollment', 'market/prod', '--', process.execPath, '-e', '']);
  const [code] = await once(run.child, 'exit');
  // The bearer path's exchange trades the run's ID token, which a job outside GitHub Actions lacks.
  assert.equal(code, 1);
  assert.deepEqual(coffre.log, ['POST /api/auth/workload 501']);
  assert.match(run.stderr(), /--service signs in with the run's ID token, and there is none/);
});

test("Cloudflare Access in front of /use/: a run's plan says browsers only, an answer the proxy relays stays the app's, and serve goes by its own --url", async (t) => {
  // Access in front of the plan, coffre's own answer: the run says what 0.16.0 does there, not that it got no plan.
  const planned = await fakeCoffre({ access: (path) => path === '/use/_place/market/prod' });
  t.after(() => planned.close());
  const run = cli(t, ['--url', planned.url, '--service', 'api-prod', 'run', '--proof', 'enrollment', 'market/prod', '--', process.execPath, '-e', '']);
  const [code] = await once(run.child, 'exit');
  assert.equal(code, 1);
  assert.match(run.stderr(), new RegExp(`coffre: ${planned.url} is behind Cloudflare Access, where coffre 0\\.16\\.0 signs people in through the browser only; the CLI and machines come back in 0\\.16\\.x\n$`));
  assert.deepEqual(planned.log, ['POST /api/auth/workload 200', 'GET /use/_place/market/prod access']);

  const cleanup = await fakeCoffre({ access: (path) => path === '/api/auth/logout' });
  t.after(() => cleanup.close());
  const misplaced = cli(t, ['serve', '--url', cleanup.url, '--service', 'api-prod', '--proof', 'enrollment', '--place', 'market/dev']);
  await once(misplaced.child, 'exit');
  assert.match(misplaced.stderr(), /reaches market\/prod, not market\/dev/);
  assert.ok(cleanup.log.includes('POST /api/auth/logout access'));

  // An upstream behind an Access of its own, through the sidecar: its login redirect is the app's answer, and the sidecar
  // stays up. Its default instance, another one behind Access as a 0.14 session says, is not the one it names.
  const relayed = await fakeCoffre({ upstream: () => ({ status: 302, headers: { location: 'https://partner.cloudflareaccess.com/cdn-cgi/access/login/api.partner.example' } }) });
  t.after(() => relayed.close());
  const other = 'https://secrets.acme.example';
  const serve = cli(t, ['serve', '--url', relayed.url, '--service', 'api-prod', '--proof', 'enrollment', '--listen', '127.0.0.1:0'], CODE, {
    version: 2,
    current: other,
    instances: { [other]: { mode: 'cloudflare', obtainedAt: '2026-09-01T00:00:00Z' } },
  });
  const [, listener] = await said(serve, /(http:\/\/127\.0\.0\.1:\d+)\/use\/<credential>/);
  const response = await fetch(`${listener}/use/partner/orders`, { redirect: 'manual' });
  assert.equal(response.status, 302);
  assert.equal(response.headers.get('location'), 'https://partner.cloudflareaccess.com/cdn-cgi/access/login/api.partner.example');
  assert.equal(serve.child.exitCode, null, serve.stderr());
  assert.doesNotMatch(serve.stderr(), /is behind Cloudflare Access/);
  assert.deepEqual(relayed.forwarded.map(({ path }) => path), ['/use/partner/orders']);

  // Access in front of coffre after the sidecar signed in: the read it answered gets a 502, the sidecar says why once, and
  // stays up for the requests it can still carry.
  const later = await fakeCoffre({ access: (path) => path === '/use/' || path === '/use/_place/market/prod' });
  t.after(() => later.close());
  const sidecar = cli(t, ['serve', '--url', later.url, '--service', 'api-prod', '--proof', 'enrollment', '--listen', '127.0.0.1:0']);
  const [, at] = await said(sidecar, /(http:\/\/127\.0\.0\.1:\d+)\/use\/<credential>/);
  assert.equal((await fetch(`${at}/use/`, { redirect: 'manual' })).status, 302);
  await said(sidecar, /is behind Cloudflare Access/);
  for (let i = 0; i < 2; i++) {
    const read = await fetch(`${at}/read/TWILIO_SID`);
    assert.deepEqual([read.status, (await read.json()).message], [502, 'coffre gave no answer to read TWILIO_SID in market/prod']);
  }
  assert.equal((await fetch(`${at}/use/openai/v1/models`)).status, 200);
  assert.equal(sidecar.child.exitCode, null, sidecar.stderr());
  assert.equal(sidecar.stderr().split(`coffre: ${later.url} is behind Cloudflare Access`).length, 2, sidecar.stderr());

  // Its other form, coffre's own 401 for a credential behind Access: the read gets it, its reason kept, and the same once.
  const json = await fakeCoffre({ planStatus: () => 401, plan: () => ({ error: 'unauthenticated', reason: 'browsers_only', message: 'browsers only' }) });
  t.after(() => json.close());
  const behind = cli(t, ['serve', '--url', json.url, '--service', 'api-prod', '--proof', 'enrollment', '--listen', '127.0.0.1:0']);
  const [, there] = await said(behind, /(http:\/\/127\.0\.0\.1:\d+)\/use\/<credential>/);
  for (let i = 0; i < 2; i++) {
    const read = await fetch(`${there}/read/TWILIO_SID`);
    assert.deepEqual([read.status, await read.json()], [401, { error: 'unauthenticated', reason: 'browsers_only', message: 'coffre refused api-prod its plan for market/prod (browsers_only): status 401' }]);
  }
  assert.equal((await fetch(`${there}/use/openai/v1/models`)).status, 200);
  assert.equal(behind.child.exitCode, null, behind.stderr());
  assert.equal(behind.stderr().split(`coffre: ${json.url} is behind Cloudflare Access`).length, 2, behind.stderr());
});

test("coffre serve's bare /read/<key> names a session's places, never a string coffre sent among them that is no place", async (t) => {
  const CUT = 'canary place 3c9e';
  const coffre = await fakeCoffre({ places: ['market/prod', 'market/staging', CUT] });
  t.after(() => coffre.close());
  const run = cli(t, ['serve', '--url', coffre.url, '--service', 'api-prod', '--proof', 'enrollment', '--listen', '127.0.0.1:0']);
  const [, listener] = await said(run, /(http:\/\/127\.0\.0\.1:\d+)\/use\/<credential>/);
  const read = await fetch(`${listener}/read/TWILIO_SID`);
  assert.deepEqual([read.status, (await read.json()).message], [400, 'api-prod reaches market/prod, market/staging: name the one, /read/<project>/<env>/TWILIO_SID, or start coffre serve with --place']);
  run.child.kill('SIGTERM');
  await once(run.child, 'exit');
  assert.ok(!(run.stdout() + run.stderr()).includes(CUT), run.stdout() + run.stderr());
});

test("coffre serve's /read/ while its session is proved again: a 200 with no session gets a 502, never that 200, and an approval's link stays out of its output", async (t) => {
  const CUT = 'canary-approve-6b0d';
  const coffre = await fakeCoffre({
    lifetimeMs: 5_500,
    exchange: (_proof, _jkt, attempt) => (attempt === 1 ? null : attempt === 2 ? { status: 202, body: { pending: 's1', approve: `${CUT}` } } : { status: 200, body: { error: 'forbidden', message: CUT } }),
  });
  t.after(() => coffre.close());
  const run = cli(t, ['serve', '--url', coffre.url, '--service', 'api-prod', '--proof', 'enrollment', '--listen', '127.0.0.1:0']);
  const [, listener] = await said(run, /(http:\/\/127\.0\.0\.1:\d+)\/use\/<credential>/);
  // The session's expiry is near at once: the read proves it again first, which waits on approval once, then gets a 200 with none.
  await new Promise((resolve) => setTimeout(resolve, 600));
  const read = await fetch(`${listener}/read/TWILIO_SID`);
  const body = await read.text();
  assert.deepEqual([read.status, JSON.parse(body).message], [502, 'coffre gave no answer to read TWILIO_SID in market/prod']);
  assert.ok(!body.includes(CUT), body);
  run.child.kill('SIGTERM');
  await once(run.child, 'exit');
  const output = run.stdout() + run.stderr();
  assert.match(output, /waits for a person to approve it in coffre/);
  assert.ok(!output.includes(CUT), output);
});

test('coffre serve sends no proof to an instance outside TLS, and survives a request with no URL; --place picks the environment of its tunnels', async (t) => {
  const plain = cli(t, ['serve', '--url', 'http://192.0.2.1:7300', '--service', 'api-prod', '--proof', 'enrollment']);
  const [code] = await once(plain.child, 'exit');
  assert.equal(code, 1);
  assert.match(plain.stderr(), /not a coffre address|https/);

  const database = await fakePostgres();
  t.after(() => database.close());
  const coffre = await fakeCoffre({ database, places: ['market/prod', 'market/staging'] });
  t.after(() => coffre.close());
  const run = cli(t, ['serve', '--url', coffre.url, '--service', 'api-prod', '--proof', 'enrollment', '--place', 'market/staging', '--listen', '127.0.0.1:0', '--tunnel', 'db=127.0.0.1:0']);
  const [, listener] = await said(run, /(http:\/\/127\.0\.0\.1:\d+)\/use\/<credential>/);
  const [, databaseUrl] = await said(run, /db on (postgres:\/\/\S+)/);
  // A request target no URL parser takes: answered 400, and the sidecar goes on.
  const raw = connectTcp(Number(new URL(listener!).port), '127.0.0.1');
  raw.end('GET http://[ HTTP/1.1\r\nhost: x\r\n\r\n');
  let answer = '';
  for await (const chunk of raw) answer += String(chunk);
  assert.match(answer, /^HTTP\/1\.1 400/);
  assert.equal((await fetch(`${listener}/use/market/staging/openai/models`)).status, 200);
  const client = postgresClient(databaseUrl!, { max: 1 });
  assert.deepEqual([...await client.unsafe('select five')], [{ value: 'select five' }]);
  await client.end();
  assert.ok(coffre.log.includes('GET /use/market/staging/db upgrade'), coffre.log.join('\n'));
});

test("a service's run refuses a plan whose tunnels name no key for their URL", async (t) => {
  const coffre = await fakeCoffre({ plan: { environment: 'market/prod', values: {}, credentials: [], tunnels: ['db'] } });
  t.after(() => coffre.close());
  const run = cli(t, ['--url', coffre.url, '--service', 'api-prod', 'run', '--proof', 'enrollment', '--', process.execPath, '-e', '']);
  const [code] = await once(run.child, 'exit');
  assert.equal(code, 1);
  assert.match(run.stderr(), /names its tunnels without the key each URL goes in/);
  assert.equal(coffre.log.at(-1), 'POST /api/auth/logout 200');
});

test('through the sidecar: a redirect within coffre comes back to it, a SigV4 upload streams past the buffered limit, and a refused upgrade gives the next one its nonce', async (t) => {
  const database = await fakePostgres();
  t.after(() => database.close());
  let url = '';
  const coffre = await fakeCoffre({
    database,
    sigv4: ['s3'],
    upstream: (sent) =>
      sent.path === '/use/openai/start' ? { status: 302, headers: { location: `${url}/use/openai/next?x=1` } } : { status: 200, body: { path: sent.path, size: sent.body.length } },
  });
  url = coffre.url;
  t.after(() => coffre.close());
  const run = cli(t, ['serve', '--url', coffre.url, '--service', 'api-prod', '--proof', 'enrollment', '--listen', '127.0.0.1:0', '--tunnel', 'db=127.0.0.1:0']);
  const [, listener] = await said(run, /(http:\/\/127\.0\.0\.1:\d+)\/use\/<credential>/);
  const [, databaseUrl] = await said(run, /db on (postgres:\/\/\S+)/);

  const followed = await fetch(`${listener}/use/openai/start`);
  assert.deepEqual(await followed.json(), { path: '/use/openai/next', size: 0 });

  const size = 17 * 1024 * 1024;
  const upload = await fetch(`${listener}/use/s3/bucket/big`, { method: 'PUT', headers: { 'x-amz-content-sha256': 'UNSIGNED-PAYLOAD' }, body: new Uint8Array(size) });
  assert.deepEqual(await upload.json(), { path: '/use/s3/bucket/big', size });
  // With the length it says, which coffre streams it by: without one, coffre would read it whole, and refuse it past 16 MiB.
  assert.equal(coffre.forwarded.at(-1)!.length, String(size));

  // The gate restarts: the next upgrade is refused for its nonce, and the one after it signs with the nonce that refusal gave.
  // The sidecar closes the app's connection it could not carry: that query fails, and the next connection answers.
  coffre.gate.restart();
  const client = postgresClient(databaseUrl!, { max: 1 });
  await assert.rejects(client.unsafe('select five'), { code: 'CONNECTION_CLOSED' });
  assert.deepEqual([...await client.unsafe('select six')], [{ value: 'select six' }]);
  await client.end();
  assert.deepEqual(coffre.log.filter((line) => line.startsWith('GET /use/market/prod/db')), ['GET /use/market/prod/db use_dpop_nonce', 'GET /use/market/prod/db upgrade']);
});

/** The most the process has held in memory so far, in bytes (Linux's VmHWM); null where /proc does not say. */
function peak(pid: number): number | null {
  try {
    return Number(/VmHWM:\s+(\d+) kB/.exec(readFileSync(`/proc/${pid}/status`, 'utf8'))![1]) * 1024;
  } catch {
    return null;
  }
}

test('through the sidecar, a 55 MB document is held once, in memory, hashed as it comes, and streamed to coffre with its Content-Digest; sent again from the chunks for a fresh nonce', { timeout: 120_000 }, async (t) => {
  const coffre = await fakeCoffre({ upstream: (sent) => ({ status: 200, body: { size: Number(sent.length), sha256: sent.sha256 } }) });
  t.after(() => coffre.close());
  const run = cli(t, ['serve', '--url', coffre.url, '--service', 'api-prod', '--proof', 'enrollment', '--listen', '127.0.0.1:0']);
  const [, listener] = await said(run, /(http:\/\/127\.0\.0\.1:\d+)\/use\/<credential>/);
  const boundary = '----coffre5f1c';
  const body = Buffer.concat([
    Buffer.from(`--${boundary}\r\ncontent-disposition: form-data; name="file"; filename="contract.pdf"\r\ncontent-type: application/pdf\r\n\r\n`),
    randomBytes(55_000_000),
    Buffer.from(`\r\n--${boundary}\r\ncontent-disposition: form-data; name="nature"\r\n\r\nsignable_document\r\n--${boundary}--\r\n`),
  ]);
  const sha256 = createHash('sha256').update(body).digest();
  const before = peak(run.child.pid!);
  const sent = await fetch(`${listener}/use/yousign/v3/signature_requests/sr-1/documents`, { method: 'POST', headers: { 'content-type': `multipart/form-data; boundary=${boundary}` }, body });
  assert.deepEqual(await sent.json(), { size: body.length, sha256: sha256.toString('hex') });
  const forwarded = coffre.forwarded.at(-1)!;
  assert.equal(forwarded.headers['content-digest'], `sha-256=:${sha256.toString('base64')}:`);
  assert.equal(forwarded.headers['content-type'], `multipart/form-data; boundary=${boundary}`);
  assert.equal(forwarded.length, String(body.length));
  // One copy of the body, and some room (70 MB here): one buffer of it handed to the SDK, which reads it whole, grew by 430 MB.
  const after = peak(run.child.pid!);
  if (before !== null && after !== null) assert.ok(after - before < 1.5 * body.length, `the sidecar grew by ${after - before} bytes for a body of ${body.length}`);

  // An app's own digest of another algorithm stays, beside the sidecar's, which the body streams by; a sha-256 that is none is refused here.
  const sha512 = `sha-512=:${createHash('sha512').update('a receipt').digest('base64')}:`;
  const own = await fetch(`${listener}/use/yousign/v3/receipts`, { method: 'POST', headers: { 'content-digest': sha512 }, body: 'a receipt' });
  assert.equal(own.status, 200, await own.text());
  assert.equal(coffre.forwarded.at(-1)!.headers['content-digest'], `${sha512}, sha-256=:${createHash('sha256').update('a receipt').digest('base64')}:`);
  const malformed = await fetch(`${listener}/use/yousign/v3/receipts`, { method: 'POST', headers: { 'content-digest': 'sha-256=:bm90IGEgZGlnZXN0:' }, body: 'a receipt' });
  assert.equal(malformed.status, 400);
  assert.match(((await malformed.json()) as { message: string }).message, /Content-Digest declares a body's SHA-256 once/);
  // The app's own SHA-256 of other bytes: refused here, nothing sent to coffre.
  const forwardedBefore = coffre.forwarded.length;
  const wrong = await fetch(`${listener}/use/yousign/v3/receipts`, { method: 'POST', headers: { 'content-digest': `sha-256=:${createHash('sha256').update('another receipt').digest('base64')}:` }, body: 'a receipt' });
  assert.deepEqual([wrong.status, ((await wrong.json()) as { message: string }).message], [400, 'the body is not what its Content-Digest says']);
  assert.equal(coffre.forwarded.length, forwardedBefore);

  // An empty POST declares the empty body's digest, and streams as any other.
  const empty = await fetch(`${listener}/use/yousign/v3/ping`, { method: 'POST' });
  assert.deepEqual(await empty.json(), { size: 0, sha256: createHash('sha256').digest('hex') });

  // The gate restarts: the stream, refused for its nonce, goes again from the chunks the sidecar holds, signed with the new one.
  coffre.gate.restart();
  const again = await fetch(`${listener}/use/yousign/v3/documents`, { method: 'POST', body: 'a small document' });
  assert.equal(again.status, 200, await again.text());
  assert.deepEqual(coffre.log.filter((line) => line.startsWith('POST /use/yousign/v3/documents')), ['POST /use/yousign/v3/documents use_dpop_nonce', 'POST /use/yousign/v3/documents 200']);

  // Past 95 MiB, refused by the sidecar itself, before a byte goes to coffre: as it reads past it, or at once when its length says so.
  const forwards = coffre.forwarded.length;
  const over = new Uint8Array(95 * 1024 * 1024 + 1);
  const huge = await fetch(`${listener}/use/yousign/v3/documents`, { method: 'POST', body: new ReadableStream({ start: (out) => (out.enqueue(over), out.close()) }), duplex: 'half' } as RequestInit);
  assert.equal(huge.status, 413);
  assert.match(((await huge.json()) as { message: string }).message, /at most 95 MiB/);
  const refusedAtOnce = await new Promise<number>((resolve, reject) => {
    const asked = request(`${listener}/use/yousign/v3/documents`, { method: 'POST', headers: { 'content-length': String(over.length) } }, (answered) => {
      answered.resume();
      resolve(answered.statusCode!);
      asked.destroy();
    });
    asked.on('error', reject);
    // Nothing of the body is sent: the answer comes before it.
    asked.flushHeaders();
  });
  assert.equal(refusedAtOnce, 413);
  assert.equal(coffre.forwarded.length, forwards);
});

test("through the sidecar, a raw message to sign, from credential(name).sign past 1 MiB, streams to coffre with its Content-Digest, never held", { timeout: 120_000 }, async (t) => {
  const coffre = await fakeCoffre({ upstream: (sent) => ({ status: 200, body: { signature: `${sent.query}:${sent.sha256}:${sent.length}` } }) });
  t.after(() => coffre.close());
  const run = cli(t, ['serve', '--url', coffre.url, '--service', 'api-prod', '--proof', 'enrollment', '--listen', '127.0.0.1:0']);
  const [, listener] = await said(run, /(http:\/\/127\.0\.0\.1:\d+)\/use\/<credential>/);
  // What `coffre serve` gives the app: each credential at the listener, and no handle.
  const sumsub = credential('sumsub-key', { COFFRE_CREDENTIALS: JSON.stringify({ 'sumsub-key': `${listener}/use/market/prod/sumsub-key` }), COFFRE_HANDLE: '' });
  const message = randomBytes(10 * 1024 * 1024);
  const sha256 = createHash('sha256').update(message).digest();
  assert.equal(await sumsub.sign(message), `sign=sumsub-key:${sha256.toString('hex')}:${message.length}`);
  const forwarded = coffre.forwarded.at(-1)!;
  assert.deepEqual([forwarded.path, forwarded.headers['content-digest'], forwarded.headers['content-type']], ['/use/_place/market/prod', `sha-256=:${sha256.toString('base64')}:`, 'application/octet-stream']);
  // At 1 MiB, JSON, as before.
  await sumsub.sign(message.subarray(0, 1024 * 1024));
  assert.equal(coffre.forwarded.at(-1)!.headers['content-type'], 'application/json');
  // Streamed, not held: coffre has 6 MiB of it before the app sends past 8 MiB, which a sidecar reading it whole would wait
  // for. At the place's own URL, as the SDK sends it, and at the one a credential's name may share.
  for (const place of ['/use/_place/market/prod', '/use/market/prod']) {
    const start = coffre.received;
    let sent = 0;
    const body = new ReadableStream<Uint8Array>({
      pull: async (out) => {
        if (sent >= message.length) return out.close();
        for (let waited = 0; sent === 8 * 1024 * 1024 && coffre.received - start < 6 * 1024 * 1024; waited += 10) {
          if (waited > 20_000) return out.error(new Error(`coffre got ${coffre.received - start} bytes while the sidecar held the rest`));
          await new Promise((resolve) => setTimeout(resolve, 10));
        }
        out.enqueue(message.subarray(sent, sent + 1024 * 1024));
        sent += 1024 * 1024;
      },
    });
    const streamed = await fetch(`${listener}${place}?sign=sumsub-key`, { method: 'POST', headers: { 'content-type': 'application/octet-stream', 'content-length': String(message.length), 'content-digest': `sha-256=:${sha256.toString('base64')}:` }, body, duplex: 'half' } as RequestInit);
    assert.deepEqual(await streamed.json(), { signature: `sign=sumsub-key:${sha256.toString('hex')}:${message.length}` });
    assert.equal(coffre.forwarded.at(-1)!.path, place);
  }
});

test("a service's run refuses a credential two of its environments name, and a run stopped before its command starts logs out first", async (t) => {
  const coffre = await fakeCoffre({ places: ['market/prod', 'market/staging'], plan: (place) => ({ environment: place, values: {}, credentials: ['openai'], tunnels: {} }) });
  t.after(() => coffre.close());
  const both = cli(t, ['--url', coffre.url, '--service', 'api-prod', 'run', '--proof', 'enrollment', '--', process.execPath, '-e', '']);
  const [code] = await once(both.child, 'exit');
  assert.equal(code, 1);
  assert.match(both.stderr(), /both define openai: a credential comes from one environment only/);

  const slow = await fakeCoffre({ planDelayMs: 10_000 });
  t.after(() => slow.close());
  const run = cli(t, ['--url', slow.url, '--service', 'api-prod', 'run', '--proof', 'enrollment', '--', process.execPath, '-e', '']);
  // Stopped while its plan is being asked for: the session exists, the command does not yet.
  for (let i = 0; i < 200 && !slow.log.some((line) => line.endsWith(' waiting')); i++) await new Promise((resolve) => setTimeout(resolve, 50));
  run.child.kill('SIGTERM');
  const [exit, signal] = await once(run.child, 'exit');
  assert.deepEqual([exit, signal], [null, 'SIGTERM']);
  assert.ok(slow.log.includes('POST /api/auth/logout 200'), slow.log.join('\n'));
});
