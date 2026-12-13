import { pluginContext } from './plugin-context.ts';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { proxyRoutesDigest } from '@coffre/core/vault';
import { proxyReader, type ProxyRow } from '../src/db/queries/proxy.ts';
import { credentialProxy, header, mergeProxyRows, prefix, proxyConfig, proxyRoutes } from '../src/proxy.ts';

test('cold invocations read independently, warm invocations keep only a settled snapshot, and invalidation detaches a late refresh', async (t) => {
  const plugin = proxyRoutes({});
  const scope = [plugin];
  const reads: Array<(rows: ProxyRow[]) => void> = [];
  const tracked: Promise<unknown>[] = [];
  let now = 100;
  t.mock.method(Date, 'now', () => now);
  const ctx = pluginContext({
    [proxyReader]: { scope, track: (work: Promise<unknown>) => tracked.push(work), read: () => new Promise<ProxyRow[]>((resolve) => reads.push(resolve)) },
    workload: async () => null,
    held: async () => ({ personal: false, items: [], routes: proxyRoutesDigest([]) }),
    publicUrl: 'https://coffre.example',
  });
  const call = () => plugin.routes!.fetch(new Request('https://coffre.example/use/market/dev', { headers: { authorization: 'Bearer coffre_use_' + 'a'.repeat(43) } }), ctx);

  const first = call();
  const second = call();
  assert.equal(reads.length, 2);
  reads[1]!([]);
  assert.equal((await second).status, 200);
  assert.equal((await call()).status, 200);
  reads[0]!([]);
  assert.equal((await first).status, 200);
  now += 59_999;
  assert.equal((await call()).status, 200);
  assert.equal(reads.length, 2);

  now++;
  assert.equal((await call()).status, 200);
  assert.equal((await call()).status, 200);
  assert.equal(tracked.length, 1);
  assert.equal(reads.length, 3);

  proxyConfig(scope).invalidate(scope);
  reads[2]!([]);
  await tracked[0];
  const cold = call();
  assert.equal(reads.length, 4, 'the invalidated refresh cannot repopulate the cache');
  reads[3]!([]);
  assert.equal((await cold).status, 200);
});

test('cacheSeconds controls background proxy_routes refresh interval and cacheSeconds: 0 disables snapshot reuse', async (t) => {
  let now = 1000;
  t.mock.method(Date, 'now', () => now);
  const setup = (cacheSeconds: number) => {
    const plugin = proxyRoutes({ cacheSeconds });
    const scope = [plugin];
    let reads = 0;
    const tracked: Promise<unknown>[] = [];
    const ctx = pluginContext({
      [proxyReader]: { scope, track: (work: Promise<unknown>) => tracked.push(work), read: async () => (++reads, []) },
      workload: async () => null,
      held: async () => ({ personal: false, items: [], routes: proxyRoutesDigest([]) }),
      publicUrl: 'https://coffre.example',
    });
    const call = () => plugin.routes!.fetch(new Request('https://coffre.example/use/market/dev', { headers: { authorization: 'Bearer coffre_use_' + 'b'.repeat(43) } }), ctx);
    return { call, reads: () => reads, tracked };
  };

  const five = setup(5);
  assert.equal((await five.call()).status, 200);
  assert.equal(five.reads(), 1);
  now += 4999;
  assert.equal((await five.call()).status, 200);
  assert.equal(five.reads(), 1);
  now += 1;
  assert.equal((await five.call()).status, 200);
  await Promise.all(five.tracked);
  assert.equal(five.reads(), 2);

  const zero = setup(0);
  assert.equal((await zero.call()).status, 200);
  assert.equal((await zero.call()).status, 200);
  assert.equal(zero.reads(), 2);
  assert.equal(zero.tracked.length, 0);
});

test('malformed, shadowed and conflicting rows leave the code routes usable', (t) => {
  const config = proxyConfig([credentialProxy({ credentials: {
    code: { upstream: 'https://code.example', inject: header('x-key', '{KEY}'), placeholder: prefix('sk_') },
  } })]);
  const signer = (name: string, key: string) => JSON.stringify({ kind: 'signer', name, signer: { kind: 'private-key', key } });
  const row = (name: string, definition: string) => ({ name, definition, savedAt: new Date(), savedBy: 'user:owner', digest: createHash('sha256').update(definition).digest('hex') });
  const warn = t.mock.method(console, 'warn', () => {});
  const { maps, stored } = mergeProxyRows(config, [
    row('code', signer('code', 'OK')), row('conflict', signer('conflict', 'KEY')), row('bad', '{'),
    row('wrong', signer('different', 'OK')), { ...row('digest', signer('digest', 'OK')), digest: '0'.repeat(64) }, row('good', signer('good', 'OK')),
  ]);
  assert.deepEqual([...maps.entries.values()].filter((e) => e.kind === 'credential').map((e) => e.name), ['code']);
  assert.deepEqual([...stored.keys()], ['good']);
  assert.deepEqual([...maps.entries.values()].filter((e) => e.kind === 'signer').map((e) => e.name), ['good']);
  assert.equal(warn.mock.callCount(), 5);
});
