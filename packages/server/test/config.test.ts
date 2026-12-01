import test from 'node:test';
import assert from 'node:assert/strict';

import { cloudflareAccess, github, signin } from '@coffre/core/identity';

import { credentialProxy, header } from '../src/plugins/credential-proxy.ts';
import type { PluginContext } from '../src/plugins.ts';
import { resolveConfig, type CoffreConfig } from '../src/config.ts';

const vault = {} as CoffreConfig['vault'];
const auditChainKey = Buffer.alloc(32, 7).toString('base64');

const base: CoffreConfig = {
  publicUrl: 'https://secrets.acme.example',
  vault,
  auth: cloudflareAccess({ teamDomain: 'acme.cloudflareaccess.com', audience: 'coffre-aud' }),
  auditChainKey,
};

test('a deployment as the docs write it resolves', () => {
  const resolved = resolveConfig(base);
  assert.equal(resolved.publicUrl, 'https://secrets.acme.example');
  assert.equal(resolved.auth.mode, 'cloudflare');
  assert.equal(resolved.auditChainKey.length, 32);
});

test('sign-in callbacks are built on the public URL', () => {
  const resolved = resolveConfig({
    ...base,
    auth: signin({ providers: [github({ clientId: 'id', clientSecret: 'secret', organization: 'acme' })] }),
  });
  assert.equal(resolved.auth.mode, 'signin');
  if (resolved.auth.mode === 'signin') assert.equal(resolved.auth.signin.publicUrl, 'https://secrets.acme.example');
});

test('a bad configuration fails on start, naming what is wrong', () => {
  const cases: [Partial<CoffreConfig>, RegExp][] = [
    [{ publicUrl: 'http://secrets.acme.example' }, /HTTPS/],
    [{ publicUrl: 'https://secrets.acme.example/coffre' }, /public URL/],
    [{ auditChainKey: Buffer.alloc(16).toString('base64') }, /auditChainKey must be 32 bytes.*got 16/],
    [{ auditChainKey: undefined as never }, /auditChainKey/],
    [{ vault: undefined as never }, /vault is required/],
  ];
  for (const [change, message] of cases) {
    assert.throws(() => resolveConfig({ ...base, ...change }), message, JSON.stringify(change));
  }
});

test('a value is flagged for rotation after a year, unless the deployment says otherwise or turns it off', () => {
  assert.equal(resolveConfig(base).rotateAfterDays, 365);
  assert.equal(resolveConfig({ ...base, rotateAfterDays: 90 }).rotateAfterDays, 90);
  assert.equal(resolveConfig({ ...base, rotateAfterDays: null }).rotateAfterDays, null);
  for (const days of [0, -1, 1.5, Number.NaN, '90' as never]) {
    assert.throws(() => resolveConfig({ ...base, rotateAfterDays: days }), /rotateAfterDays must be a whole number of days/, String(days));
  }
});

test('auth constructors refuse what cannot be right', () => {
  assert.throws(() => cloudflareAccess({ teamDomain: 'acme.example.com', audience: 'aud' }), /cloudflareaccess\.com/);
  assert.throws(() => signin({ providers: [] }), /provider/);
  // Loopback is the one place plain HTTP is fine.
  const local = resolveConfig({
    ...base,
    publicUrl: 'http://127.0.0.1:3080',
    auth: signin({ providers: [github({ clientId: 'id', clientSecret: 'secret' })] }),
  });
  assert.equal(local.auth.mode, 'signin');
});

test('the proxy is built in, and accepts definitions from either deployment option', async () => {
  const options = { credentials: { example: { upstream: 'https://api.example', inject: header('x-key', '{KEY}') } } };
  const legacy = credentialProxy(options);
  for (const [config, names] of [[{}, []], [{ proxy: options }, ['example']], [{ plugins: [legacy] }, ['example']]] as const) {
    const [proxy] = resolveConfig({ ...base, ...config }).plugins;
    const fetch = (path: string) => proxy!.routes!.fetch(new Request(base.publicUrl + path), {} as PluginContext);
    assert.deepEqual(await (await fetch('/use')).json(), { proxy: 'coffre', credentials: names });
    assert.equal((await fetch('/compute')).status, 405);
  }
  assert.throws(() => resolveConfig({ ...base, proxy: {}, plugins: [legacy] }), /configure proxy or plugins/);
});
