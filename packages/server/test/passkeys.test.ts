import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { randomUUID } from 'node:crypto';
import { deriveKey, signin, unseal, seal, type SigninProvider } from '@coffre/core/identity';
import { credential, emptyDatabase, identity, instance, principal, role, rows, softwareAuthenticator, user, write } from '@coffre/vault/testing';
import { openApp, PUBLIC_URL, SESSION } from './app-fixture.ts';
import { passkeyCosts } from './passkey-costs.ts';

const provider: SigninProvider = {
  id: 'test', label: 'Test', issuer: 'https://id.example', brand: 'oidc',
  async start() { return { url: new URL(this.issuer), pending: { state: randomUUID(), codeVerifier: '', nonce: null } }; },
  async finish(url) {
    const subject = url.searchParams.get('subject')!;
    return { subject, emails: [subject + '@acme.example'], name: null };
  },
};
const app = await openApp({ auth: signin({ providers: [provider] }), passkeys: 'optional' });
after(() => app.close());
before(async () => {
  await emptyDatabase(app.world.owner);
  await write(app.world, ...rows('policy', instance()), ...rows('roles', role(true, 'owner', ['secret.read']), role(true, 'member', [])),
    ...rows('principals', principal(user('ada'))));
  await app.request('/api/auth');
});

const cookie = (response: Response, name: string) => {
  const pair = response.headers.getSetCookie().find(line => line.startsWith(name + '='))?.split(';')[0];
  assert.ok(pair, 'missing ' + name);
  return pair;
};
const pendingName = '__Host-coffre_passkey';
async function callback(subject: string, session = '', link = false) {
  const start = await app.request('/auth/signin/test?' + (link ? 'link=1' : 'next=/account'), { headers: { cookie: session } });
  return app.request('/auth/callback/test?subject=' + subject, { headers: { cookie: [cookie(start, '__Host-coffre_signin'), session].join('; ') } });
}
function api(method: string, path: string, session: string, body?: unknown) {
  return app.request('/api' + path, { method, headers: { origin: PUBLIC_URL, cookie: session }, body: JSON.stringify(body) });
}
async function checked(key: keyof typeof passkeyCosts, session: string, body?: unknown, path = key.split(' ')[1]!) {
  const calls = app.calls.length;
  const statements = app.statements;
  const response = await api(key.split(' ')[0]!, path, session, body);
  assert.equal(response.status, 200, await response.clone().text());
  assert.deepEqual([app.calls.slice(calls), app.statements - statements], passkeyCosts[key], key);
  return response;
}
async function challenge(session: string, act: 'add' | 'confirm') {
  return (await (await checked('POST /auth/challenge', session, { act })).json()).challenge as string;
}

test('OAuth enrollment and assertion, guarded writes, key replacement and Owner reset', async t => {
  assert.deepEqual(await (await checked('GET /auth/passkey', '')).json(), { pending: null });
  assert.equal((await api('POST', '/auth/passkey', '', {})).status, 400);
  const key = softwareAuthenticator();
  const first = await callback('root');
  assert.equal(first.headers.get('location'), '/auth/passkey');
  const enrollment = cookie(first, pendingName);
  const pending = (await (await checked('GET /auth/passkey', enrollment)).json()).pending;
  assert.equal(pending.step, 'enroll');
  assert.equal(pending.origin, PUBLIC_URL);
  const passkey = key.registration(PUBLIC_URL, pending.challenge);
  const enrolled = await checked('POST /auth/passkey', enrollment, { passkey });
  assert.deepEqual(await enrolled.json(), { next: '/account' });
  assert.match(cookie(enrolled, pendingName), /=$/);
  const retry = cookie(await callback('root'), pendingName);
  const { pending: assertion } = await (await checked('GET /auth/passkey', retry)).json();
  assert.equal(assertion.step, 'assert');
  const touch = key.assertion(PUBLIC_URL, assertion.challenge);
  const signinKey = deriveKey(Buffer.alloc(32, 3), 'signin-state/v1');
  const saved = unseal<{ challenge: string }>(signinKey, retry.slice(pendingName.length + 1))!;
  const expired = pendingName + '=' + seal(signinKey, saved, -1);
  assert.deepEqual(await (await checked('GET /auth/passkey', expired)).json(), { pending: null });
  const bytes = Buffer.from(saved.challenge, 'base64url');
  bytes[bytes.length - 1]! ^= 1;
  const bad = bytes.toString('base64url');
  const altered = pendingName + '=' + seal(signinKey, { ...saved, challenge: bad }, 300);
  const calls = app.calls.length;
  for (const [session, body] of [[retry, { passkey }], [altered, { touch: { ...touch, challenge: bad } }]] as const) {
    const rejected = await api('POST', '/auth/passkey', session, body);
    assert.equal((await rejected.json()).reason, 'touch_failed');
    assert.equal(app.calls.length, calls);
  }
  const crossSite = await app.request('/api/auth/passkey', { method: 'POST', headers: { cookie: retry, origin: 'https://other.example' }, body: JSON.stringify({ touch }) });
  assert.equal(crossSite.status, 403);
  assert.equal(app.calls.length, calls);
  const wrong = await api('POST', '/auth/passkey', retry, { touch: softwareAuthenticator().assertion(PUBLIC_URL, assertion.challenge) });
  assert.equal((await wrong.json()).reason, 'touch_failed');
  assert.deepEqual(wrong.headers.getSetCookie(), []);
  const unavailable = t.mock.method(app.vault, 'change', async () => ({ refused: 'adopting' }));
  const again = await api('POST', '/auth/passkey', retry, { touch });
  assert.equal(again.status, 503);
  assert.deepEqual(again.headers.getSetCookie(), []);
  unavailable.mock.restore();
  const signed = await checked('POST /auth/passkey', retry, { touch });
  const owner = cookie(signed, SESSION);
  const replay = await api('POST', '/auth/passkey', retry, { touch });
  assert.equal((await replay.json()).reason, 'replayed');
  assert.match(cookie(replay, pendingName), /=$/);
  const staleAccount = identity(user('root'));
  await write(app.world, ...rows('identities', staleAccount), ...rows('credentials', credential('stale-owner', user('root'), {
    kind: 'browser', identityId: staleAccount.id, confirmedAt: new Date(Date.now() - 31 * 60_000),
  })));
  const staleOwner = SESSION + '=stale-owner';
  assert.equal((await (await api('PUT', '/members/user:bo@acme.example', staleOwner, {})).json()).reason, 'fresh_check_required');
  const confirmed = await checked('POST /auth/confirm', staleOwner, { touch: key.assertion(PUBLIC_URL, await challenge(staleOwner, 'confirm')) });
  assert.deepEqual(confirmed.headers.getSetCookie(), []);
  assert.equal((await api('PUT', '/members/user:bo@acme.example', staleOwner, {})).status, 200);
  const replaced = cookie(await callback('ada'), SESSION);
  assert.equal((await api('GET', '/me', replaced)).status, 200);
  const ada = cookie(await callback('ada', replaced), SESSION);
  assert.equal((await api('GET', '/me', replaced)).status, 401);
  assert.equal((await callback('other', ada, true)).headers.get('location'), '/account?error=add_passkey');
  const previous = cookie(await callback('ada'), SESSION);
  assert.equal((await api('GET', '/me', previous)).status, 200);
  const adasKey = softwareAuthenticator();
  const { id } = await (await checked('POST /passkeys', ada, { passkey: adasKey.registration(PUBLIC_URL, await challenge(ada, 'add')) })).json();
  assert.equal((await api('GET', '/me', previous)).status, 401);
  assert.equal((await (await api('GET', '/sessions', ada)).json()).sessions.length, 1);
  assert.equal((await callback('other', ada, true)).headers.get('location'), '/account?linked=test');
  const otherPending = cookie(await callback('ada'), pendingName);
  const otherChallenge = (await (await checked('GET /auth/passkey', otherPending)).json()).pending.challenge;
  const other = cookie(await checked('POST /auth/passkey', otherPending, { touch: adasKey.assertion(PUBLIC_URL, otherChallenge) }), SESSION);
  const renamed = await checked('PATCH /passkeys/:id', ada, { name: 'Laptop' }, '/passkeys/' + id);
  assert.equal((await renamed.json()).name, 'Laptop');
  assert.equal((await (await checked('GET /passkeys', ada)).json()).passkeys[0].name, 'Laptop');
  assert.equal((await api('GET', '/me', other)).status, 200);
  const removed = await checked('DELETE /passkeys/:id', ada, undefined, '/passkeys/' + id);
  const replacement = cookie(removed, SESSION);
  assert.equal((await api('GET', '/me', other)).status, 401);
  assert.equal((await (await api('GET', '/sessions', replacement)).json()).sessions.length, 1);
  await checked('POST /passkeys', replacement, { passkey: softwareAuthenticator().registration(PUBLIC_URL, await challenge(replacement, 'add')) });
  assert.equal((await (await api('GET', '/members/' + user('ada'), owner)).json()).passkeyCount, 1);
  await checked('DELETE /members/:member/passkeys', owner, undefined, '/members/' + user('ada') + '/passkeys');
  const reset = cookie(await callback('ada'), SESSION);
  const listed = await (await checked('GET /passkeys', reset)).json();
  assert.equal(listed.resetNotice.by, user('root'));
  assert.deepEqual(listed.passkeys, []);
});

test('browser reads slide once after five minutes and leave stale sessions stale', async () => {
  const of = user('slider');
  const account = identity(of);
  const now = Date.now();
  await write(app.world, ...rows('principals', principal(of, { passkeys: 1 })), ...rows('identities', account),
    ...rows('credentials', ...[1, 10, 31].map(minutes => credential('slide' + minutes, of, { kind: 'browser', identityId: account.id, confirmedAt: new Date(now - minutes * 60_000) }))));
  const callsBefore = app.calls.length;
  await app.request('/api/me', { headers: { cookie: SESSION + '=slide10', 'sec-fetch-site': 'cross-site' } });
  assert.deepEqual(app.calls.slice(callsBefore), ['caller']);
  for (const minutes of [1, 10, 31]) {
    const session = SESSION + '=slide' + minutes;
    const calls = app.calls.length;
    const me = await (await api('GET', '/me', session)).json();
    assert.deepEqual(app.calls.slice(calls), minutes === 10 ? ['caller', 'change'] : ['caller']);
    if (minutes === 10) {
      assert.ok(Date.parse(me.passkeys.confirmedAt) >= now);
      const again = app.calls.length;
      await api('GET', '/me', session);
      assert.deepEqual(app.calls.slice(again), ['caller']);
    } else assert.equal(Date.parse(me.passkeys.confirmedAt), now - minutes * 60_000);
    if (minutes === 31) assert.equal((await callback('another', session, true)).headers.get('location'), '/account?error=fresh_check_required');
  }
});

test('older vault callers can still read /me and a missing passkey operation answers 404', async t => {
  const who = app.vault.caller.bind(app.vault);
  t.mock.method(app.vault, 'caller', async (input: Parameters<typeof who>[0]) => {
    const result = await who(input);
    if ('refused' in result) return result;
    const { passkeys: _, ...legacy } = result;
    return legacy;
  });
  const of = user('legacy');
  const account = identity(of);
  await write(app.world, ...rows('principals', principal(of)), ...rows('identities', account),
    ...rows('credentials', credential('legacy-web', of, { kind: 'browser', identityId: account.id })));
  const session = SESSION + '=legacy-web';
  const me = await api('GET', '/me', session);
  assert.equal((await me.json()).passkeys, null);
  const path = '/passkeys/' + randomUUID();
  const rename = () => api('PATCH', path, session, { name: 'Laptop' });
  assert.equal((await api('POST', '/auth/challenge', session, { act: 'add' })).status, 404);
  const unknownOp = 'a change names an operation the contract has';
  for (const error of [new TypeError(unknownOp), new Error('vault change: ' + unknownOp)]) {
    const change = t.mock.method(app.vault, 'change', () => { throw error; });
    const missing = await rename();
    assert.equal(missing.status, 404);
    assert.equal((await missing.json()).reason, 'passkeys_unsupported');
    change.mock.restore();
  }
});
