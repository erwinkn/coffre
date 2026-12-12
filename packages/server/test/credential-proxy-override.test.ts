import { pluginContext } from './plugin-context.ts';
import assert from 'node:assert/strict';
import test from 'node:test';

import { bodyDigest, contentDigest } from '@coffre/client/dpop';
import type { Constraints } from '@coffre/core/identity';

import type { PluginContext, UseAsked, WorkloadUse } from '../src/plugins.ts';
import { credentialProxy, header, sigv4, type Credential } from '../src/plugins/credential-proxy.ts';

const PUBLIC = 'https://coffre.example';
const HANDLE = `coffre_use_${'h'.repeat(43)}`;
const SESSION = `coffre_wl_${'w'.repeat(43)}`;
const later = () => new Date(Date.now() + 3_600_000).toISOString();
const SECRET = 'sk_live_0123456789abcdef';

function fake(opened: string[], constraints: Constraints | null, hdr: string[]): PluginContext {
  const workload: WorkloadUse = { principal: 'service:api', hdr, nonce: 'n', path: 'market/dev' };
  return pluginContext({
    publicUrl: PUBLIC,
    workload: async (request: Request) => (request.headers.get('authorization')?.startsWith('DPoP ') ? workload : null),
    handle: async () => ({ expiresAt: later(), paths: ['market/dev'] }),
    use: async (who: unknown, asked: UseAsked) => {
      opened.push(...asked.keys);
      return {
        values: Object.fromEntries(asked.keys.map((key) => [key, `${SECRET}${key}`])),
        plain: [],
        expiresAt: later(),
        environment: { path: 'market/dev', personal: false },
        workload: typeof who === 'string' ? null : { policy: {}, constraints },
      };
    },
  });
}

function proxy(credential: Partial<Credential>, constraints: Constraints | null = null, hdr = ['content-type', 'x-http-method-override']) {
  const reached: { method: string; url: URL; headers: Headers; body: string }[] = [];
  const opened: string[] = [];
  const egress = { fetch: async (url: URL, init: RequestInit) => {
    reached.push({ method: init.method!, url, headers: new Headers(init.headers), body: init.body == null ? '' : await new Response(init.body).text() });
    return new Response('ok');
  } };
  const plugin = credentialProxy({
    cacheSeconds: 0,
    credentials: {
      api: { upstream: 'https://api.example/v1', inject: header('x-api-key', '{KEY}'), egress, ...credential },
      s3: { upstream: 'https://s3.eu-west-3.example', inject: sigv4({ accessKeyId: '{AK}', secretAccessKey: '{SK}', region: 'eu-west-3', service: 's3' }), ...credential },
    },
  });
  const coffre = fake(opened, constraints, hdr);
  const ask = async (path: string, init: RequestInit & { as?: 'handle' | 'workload' | 'bearer' } = {}) => {
    const headers = new Headers(init.headers);
    if (init.as === 'workload') headers.set('authorization', `DPoP ${SESSION}`);
    else if (init.as === 'bearer') headers.set('authorization', `Bearer ${HANDLE}`);
    else headers.set('x-coffre-handle', HANDLE);
    const request = new Request(`${PUBLIC}/use${path}`, { ...init, headers });
    const answer = await plugin.routes!.fetch(request, coffre);
    return { status: answer.status, body: await answer.text(), read: request.bodyUsed };
  };
  return { reached, opened, ask };
}

const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const JSON_TYPE = { 'content-type': 'application/json' };
const REFUSED = /api takes GET, POST alone, and this request names a method in `[^`]+`, which an upstream may act on instead of its own/;

function multipart(parts: [disposition: string, value: string][]): { headers: Record<string, string>; body: string } {
  const boundary = 'b0undary';
  const body = `${parts.map(([disposition, value]) => `--${boundary}\r\nContent-Disposition: form-data; ${disposition}\r\n\r\n${value}\r\n`).join('')}--${boundary}--\r\n`;
  return { headers: { 'content-type': `multipart/form-data; boundary=${boundary}` }, body };
}

test("a request that carries a method override, where the credential's methods are limited, is refused, 405, before anything opens, whatever it names", async () => {
  const { reached, opened, ask } = proxy({ methods: ['GET', 'POST'], paths: ['/items'] });
  const asks: [string, RequestInit][] = [
    ['/items/1', { headers: { 'x-http-method-override': 'DELETE' } }],
    ['/items/1', { headers: { 'X.HTTP.Method.Override': 'DELETE' } }],
    ['/items/1', { headers: { 'X-HTTP-Method': 'delete' } }],
    ['/items/1', { headers: { 'x-method-override': ' Delete ' } }],
    ['/items/1', { headers: { x_http_method_override: 'DELETE' } }],
    ['/items/1', { headers: { 'x-dw-http-method-override': 'DELETE' } }],
    ['/items/1', { headers: { 'x-http-method-override': 'POST' } }],
    ['/items/1', { headers: { 'x-http-method-override': 'GET, DELETE' } }],
    ['/items/1', { headers: { 'x-http-method-override': '' } }],
    ['/items/1?_method=', {}],
    ['/items/1?_method', {}],
    ['/items/1?_method=GET', {}],
    ['/items/1?_method=DELETE', {}],
    ['/items/1?_METHOD=delete', {}],
    ['/items/1?.method=DELETE', {}],
    ['/items/1?%20_method=DELETE', {}],
    ['/items/1?_method%20=DELETE', {}],
    ['/items/1?a=1;_method=DELETE', {}],
    ['/items/1?%5Fmethod=DELETE', {}],
    ['/items/1?_HttpMethod=PATCH', {}],
    ['/items/1?%24httpMethod=DELETE', {}],
    ['/items/1?$httpMethod=DELETE', {}],
    ['/items/1?X-HTTP-Method-Override=DELETE', {}],
    ['/items/1?x_http_method=DELETE', {}],
  ];
  for (const [path, init] of asks) {
    const answer = await ask(`/market/dev/api${path}`, { method: 'POST', ...init });
    assert.equal(answer.status, 405, `${path} ${JSON.stringify(init)}: ${answer.body}`);
    assert.match(answer.body, REFUSED);
  }
  assert.equal((await ask('/market/dev/api/items/1?_method=DELETE')).status, 405);
  assert.equal((await ask('/market/dev/api/other?_method=POST', { method: 'POST' })).status, 403);
  assert.equal(reached.length, 0);
  assert.deepEqual(opened, [], 'refused before any value opens');
});

test('a credential with no methods looks for no override: it goes on as it came', async () => {
  const { reached, ask } = proxy({});
  assert.equal((await ask('/market/dev/api/x?_method=DELETE', { method: 'POST', headers: { 'x-http-method-override': 'DELETE' } })).status, 200);
  assert.equal(reached[0]!.headers.get('x-http-method-override'), 'DELETE');
  assert.equal(reached[0]!.url.search, '?_method=DELETE');
});

test('what is no override goes on: a parameter named otherwise, a JSON-RPC method', async () => {
  const { reached, ask } = proxy({ methods: ['POST', 'PUT'] });
  const asks: [string, RequestInit][] = [
    ['/rpc/1?method=getMe', { method: 'POST' }],
    ['/rpc/1?methods=x&my_method=DELETE&_methodx=DELETE&a=_method', { method: 'POST' }],
    ['/rpc/1', { method: 'POST', headers: { ...JSON_TYPE, 'x-method': 'DELETE' }, body: '{"jsonrpc":"2.0","method":"eth_call","params":[],"id":1}' }],
    ['/rpc/1', { method: 'POST', headers: { _method: 'metadata' } }],
  ];
  for (const [path, init] of asks) assert.equal((await ask(`/market/dev/api${path}`, init)).status, 200, `${path} ${JSON.stringify(init)}`);
  assert.equal(reached.length, asks.length);
});

test('a query of a long run of spaces is read in linear time', async () => {
  const { ask } = proxy({ methods: ['POST'] });
  const started = performance.now();
  const answer = await ask(`/market/dev/api/items/1?x${'+'.repeat(200_000)}z=method&${'a&'.repeat(50_000)}`, { method: 'POST' });
  assert.equal(answer.status, 200, answer.body);
  assert.ok(performance.now() - started < 1_000, `${Math.round(performance.now() - started)} ms`);
});

test('a POST that streams, its digest declared, is refused for its override header before its body is read, and streams as before without one', async () => {
  const { reached, ask } = proxy({ methods: ['POST'] });
  const body = JSON.stringify({ text: 'x'.repeat(100_000) });
  const streaming = async (extra: Record<string, string> = {}) => ({
    method: 'POST', body, headers: { ...JSON_TYPE, ...extra, 'content-length': String(Buffer.byteLength(body)), 'content-digest': contentDigest(await bodyDigest(body)) },
  });
  const refused = await ask('/market/dev/api/items/1', await streaming({ 'x-http-method-override': 'DELETE' }));
  assert.equal(refused.status, 405, refused.body);
  assert.equal(refused.read, false, 'refused before its body is read');
  const whole = await ask('/market/dev/api/items/1?_method=DELETE', { method: 'POST', headers: JSON_TYPE, body });
  assert.equal(whole.status, 405, whole.body);
  assert.equal(whole.read, false);
  assert.equal((await ask('/market/dev/api/items/1', await streaming())).status, 200);
  assert.equal(reached.length, 1);
  assert.equal(reached[0]!.body, body);
});

test("a narrowed session's methods refuse an override too; a workload's is read from what goes upstream", async () => {
  const { reached, opened, ask } = proxy({}, { methods: ['POST'] });
  for (const [path, init] of [['/items/1', { headers: { 'x-http-method-override': 'POST' } }], ['/items/1?_method=DELETE', {}]] as [string, RequestInit][]) {
    const answer = await ask(`/market/dev/api${path}`, { method: 'POST', as: 'workload', ...init });
    assert.equal(answer.status, 403, `${path}: ${answer.body}`);
    assert.match(answer.body, /this narrowed session takes POST alone, and this request names a method in/);
    assert.match(answer.body, /narrowed/);
  }
  assert.equal(reached.length, 0);
  assert.equal(opened.length, 2, 'the use is made before the session refuses, as for its own method');
  assert.equal((await ask('/market/dev/api/items/1', { method: 'POST', as: 'workload' })).status, 200);
  const listed = proxy({ methods: ['POST'] });
  assert.equal((await listed.ask('/market/dev/api/items/1', { method: 'POST', as: 'workload', headers: { 'x-http-method-override': 'DELETE' } })).status, 405);
  const queried = await listed.ask('/market/dev/api/items/1?_HttpMethod=DELETE', { method: 'POST', as: 'workload', headers: JSON_TYPE, body: '{}' });
  assert.equal(queried.status, 405, queried.body);
  assert.equal(queried.read, false);
  assert.deepEqual(listed.opened, []);
  const unsigned = proxy({ methods: ['POST'] }, null, ['content-type']);
  assert.equal((await unsigned.ask('/market/dev/api/items/1', { method: 'POST', as: 'workload', headers: { 'x-method-override': 'DELETE' } })).status, 200);
  assert.equal(unsigned.reached[0]!.headers.get('x-method-override'), null);
  const paths = proxy({}, { paths: ['/v1/items'] });
  assert.equal((await paths.ask('/market/dev/api/items/1', { method: 'POST', as: 'workload', headers: { 'x-http-method-override': 'DELETE' } })).status, 200);
  assert.equal(paths.reached[0]!.headers.get('x-http-method-override'), 'DELETE');
});

test("a presigned URL's query is held as a request's: an override is refused where the credential's or the session's methods are limited", async () => {
  const presign = (query: Record<string, string>) => ({ method: 'POST', headers: JSON_TYPE, body: JSON.stringify({ presign: { credential: 's3', path: '/bucket/a.pdf', query } }) });
  const listed = proxy({ methods: ['GET'] });
  for (const query of [{ _method: 'GET' }, { 'X-HTTP-Method-Override': 'PUT' }, { $httpMethod: 'DELETE' }] as Record<string, string>[]) {
    const refused = await listed.ask('/market/dev', { ...presign(query), as: 'bearer' });
    assert.equal(refused.status, 405, refused.body);
    assert.match(refused.body, /s3 takes GET alone, and this request names a method in/);
  }
  assert.deepEqual(listed.opened, []);
  const made = await listed.ask('/market/dev', { ...presign({ 'response-content-type': 'application/pdf' }), as: 'bearer' });
  assert.equal(made.status, 200, made.body);
  const session = proxy({}, { methods: ['GET'] });
  const narrowed = await session.ask('/market/dev', { ...presign({ _method: 'GET' }), as: 'workload' });
  assert.equal(narrowed.status, 403, narrowed.body);
  assert.match(narrowed.body, /this narrowed session takes GET alone/);
  assert.equal((await session.ask('/market/dev', { ...presign({}), as: 'workload' })).status, 200);
});

test('a _method field in a body is not read: it goes on as it came, even where the credential limits its methods', async () => {
  const { reached, opened, ask } = proxy({ methods: ['POST'] });
  const bodies: RequestInit[] = [
    { headers: FORM, body: 'name=x&_method=DELETE' },
    multipart([['name="_method"', 'DELETE']]),
    { headers: JSON_TYPE, body: '{"_method":"DELETE"}' },
  ];
  for (const init of bodies) {
    const answer = await ask('/market/dev/api/items/1', { method: 'POST', ...init });
    assert.equal(answer.status, 200, `${JSON.stringify(init)}: ${answer.body}`);
    assert.equal(reached.at(-1)!.method, 'POST');
    assert.equal(reached.at(-1)!.body, init.body);
  }
  assert.equal(reached.length, bodies.length);
  assert.equal(opened.length, bodies.length);
});
