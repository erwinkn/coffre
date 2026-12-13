import assert from 'node:assert/strict';
import test from 'node:test';
import { CoffreError, enrollment, oidc, workload } from '../src/workload.ts';

const url = 'https://coffre.example';
const service = 'worker';
const proof = oidc(() => 'token');
const session = (ms: number) => Response.json({
  token: 'session', expiresAt: new Date(Date.now() + ms), notAfter: new Date(Date.now() + ms), places: ['p/dev'],
});
const busy = (seconds: number) => Response.json({ reason: 'full' }, { status: 429, headers: { 'retry-after': String(seconds) } });

test('an exchange stops at the remaining budget without shortening Retry-After', async t => {
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'] });
  let calls = 0;
  const fetch = async () => {
    calls++;
    t.mock.timers.tick(1001);
    return busy(299);
  };
  await assert.rejects(workload({ url, service, proof, fetch }), (e) => e instanceof CoffreError && e.reason === 'full');
  assert.equal(calls, 1);
});

for (const status of [202, 429]) {
  test(`an oversized Retry-After stops a ${status} exchange immediately`, async t => {
    t.mock.timers.enable({ apis: ['Date', 'setTimeout'] });
    const fetch = async () => Response.json({ reason: status === 202 ? 'pending' : 'full' }, { status, headers: { 'retry-after': '601' } });
    await assert.rejects(workload({ url, service, proof, fetch }), CoffreError);
  });
}

test('losing a session during backoff replaces the scheduled retry when the next proof succeeds', { timeout: 5000 }, async t => {
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'] });
  let exchanges = 0;
  let proofs = 0;
  const proof = oidc(() => String(++proofs));
  let replaced!: () => void;
  const replacement = new Promise<void>(resolve => { replaced = resolve; });
  const fetch: typeof globalThis.fetch = async input => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    if (url.endsWith('/renew')) return Response.json({}, { status: 401 });
    if (!url.endsWith('/workload')) return Response.json({});
    exchanges++;
    if (exchanges === 1) return session(5000);
    if (exchanges === 2) return Response.json({}, { status: 503, headers: { 'retry-after': '30' } });
    replaced();
    return session(3_600_000);
  };
  const handle = await workload({ url, service, proof, fetch });
  t.after(() => handle.close());
  await assert.rejects(handle.fetch(handle.url('first')), CoffreError);
  t.mock.timers.tick(2500);
  await replacement;
  await handle.fetch(handle.url('second'));
  t.mock.timers.tick(50_000);
  assert.equal(proofs, 3);
  await handle.fetch(handle.url('third'));
  assert.equal(exchanges, 3);
});

for (const fixed of [true, false]) {
  test(`expired ${fixed ? 'fixed enrollment stops' : 'platform proof retries until closed'}`, async t => {
    t.mock.timers.enable({ apis: ['Date', 'setTimeout'] });
    let exchanges = 0;
    const fetch: typeof globalThis.fetch = async input => {
      if (!(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url).endsWith('/workload')) return Response.json({});
      return ++exchanges === 1 ? session(4000) : Response.json({ reason: 'expired' }, { status: 401 });
    };
    const handle = await workload({ url, service, proof: fixed ? enrollment('coffre_enr_test') : proof, fetch });
    const check = () => assert.rejects(handle.fetch(handle.url('test')), (e) => e instanceof CoffreError && e.reason === 'expired');
    await check();
    t.mock.timers.tick(1500);
    await check();
    assert.equal(exchanges, fixed ? 2 : 3);
    await handle.close();
    t.mock.timers.tick(60_000);
    assert.equal(exchanges, fixed ? 2 : 3);
  });
}

test('closing during proof acquisition stops a late answer before another exchange', { timeout: 5000 }, async t => {
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'] });
  let release!: (token: string) => void;
  let exchanges = 0;
  let started!: () => void;
  const waiting = new Promise<void>(resolve => { started = resolve; });
  const proof = oidc(() => exchanges === 0 ? 'first' : new Promise<string>(resolve => {
    release = resolve;
    started();
  }));
  const fetch: typeof globalThis.fetch = async input => {
    if (!(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url).endsWith('/workload')) return Response.json({});
    exchanges++;
    return session(4000);
  };
  const handle = await workload({ url, service, proof, fetch });
  const result = assert.rejects(handle.fetch(handle.url('test')), { name: 'AbortError' });
  await waiting;
  await handle.close();
  release('late');
  await result;
  assert.equal(exchanges, 1);
});
