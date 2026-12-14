import assert from 'node:assert/strict';
import { after, afterEach, beforeEach, test } from 'node:test';
import { randomBytes, randomUUID } from 'node:crypto';

import { PERMISSIONS, ROLES } from '@coffre/core/access';
import { drawChallenge, type PasskeyPolicy } from '@coffre/core/passkeys';
import type { Asked } from '@coffre/core/vault';
import { passkeys } from '@coffre/db/schema';
import { resolveVaultConfig } from '../src/config.ts';
import { openVault } from '../src/vault.ts';
import { Signer } from '../src/signer.ts';
import { memoryOf } from '../src/use.ts';
import { emptyDatabase, memoryStore, openTestVault } from './database.ts';
import { softwareAuthenticator } from './passkeys-software.ts';
import { credential, environment, grant, instance, principal, project, role, rows, tokenOf, user, write } from './world.ts';

const world = await openTestVault();
after(() => world.close());
const origin = 'https://vault.example';
const person = user('ada');
const owner = user('bo');
const key = randomBytes(32);
const challenge = (purpose: string, age = 0) => drawChallenge(key, purpose, world.now() - age);
const signinChallenge = (ceremony: 'enroll' | 'assert', subject: string, age = 0) => challenge(`signin:${ceremony}:github:github-issuer:${subject}`, age);
const ready = (policy: PasskeyPolicy) => openVault(world.db, { ...world, memory: memoryOf(0), passkeys: policy }, world);
const from = { ip: null, request: null };
const session = (label = randomUUID() as string) => ({ token: tokenOf(label).toString('hex'), minutes: 1440, label });
const shown = (label: string) => ({ ...from, proof: null, token: session(label).token });
const signin = (id: string, label: string, passkey?: Asked<'signin'>['passkey']): Asked<'signin'> => ({
  ...from, op: 'signin', account: { provider: 'github', issuer: 'github-issuer', subject: id, emails: [id.slice(5)] }, replaces: null, session: session(label), ...(passkey === undefined ? {} : { passkey }),
});
const unwrap = <T>(result: { answer: T } | { refused: string }) => {
  assert.ok('answer' in result, JSON.stringify(result));
  return result.answer;
};
test('passkey policy defaults to off and rejects invalid settings', () => {
  const config = { workloads: null, owners: ['bo@example.com'], kek: { id: 'key', key: randomBytes(32).toString('base64') } };
  assert.equal(resolveVaultConfig(config).passkeys, 'off');
  assert.throws(() => resolveVaultConfig({ ...config, passkeys: 'sometimes' as never }), /passkeys/);
});

let signer: Signer;
beforeEach(async () => {
  await emptyDatabase(world.owner);
  world.woken.length = 0;
  world.refused.clear();
  signer = await Signer.open({ ...world, store: memoryStore(), keepUsesDays: 90 });
  await write(world, ...rows('policy', instance()), ...rows('roles', role(true, 'owner', [...PERMISSIONS]), role(true, 'member', [])),
    ...rows('principals', principal(person), principal(owner, { role: 'owner' })), ...rows('credentials', credential('cli', person), credential('personal', person, { kind: 'personal', scope: '[]' })));
});

afterEach(async () => {
  for (const hash of world.woken.splice(0)) await signer.wake(hash);
  await signer.run(true);
  assert.deepEqual(await signer.take(), []);
});

for (const policy of ['off', 'optional', 'required'] as const) test(`two-step sign-in under ${policy}`, async () => {
  const vault = ready(policy);
  for (const id of [owner, person]) {
    const authenticator = softwareAuthenticator();
    const before = world.woken.length;
    if (id === person) for (const label of ['cli', 'personal']) assert.equal('refused' in await vault.caller(shown(label)), policy === 'required');
    const first = await vault.change(signin(id, 'first' + id));
    if (policy === 'required' || (policy === 'optional' && id === owner)) {
      assert.deepEqual(first, { refused: 'passkey_needed' });
      assert.equal(world.woken.length, before);
    } else unwrap(first);
    const add = authenticator.registration(origin, signinChallenge('enroll', id));
    unwrap(await vault.change(signin(id, 'enroll' + id, { origin, add })));
    if (id === person) for (const label of ['cli', 'personal']) assert.equal('refused' in await vault.caller(shown(label)), false);
    assert.deepEqual(await vault.change(signin(id, 'retried', { origin, add })), { refused: 'replayed' });
    const newAdd = authenticator.registration(origin, signinChallenge('enroll', id));
    assert.deepEqual(await vault.change(signin(id, 'another', { origin, add: newAdd })), { refused: 'touch_required' });
    const next = await vault.change(signin(id, 'again' + id));
    if (policy !== 'off') assert.deepEqual(next, { refused: 'touch_required' });
    else unwrap(next);
    const assertion = (age = 0) => authenticator.assertion(origin, signinChallenge('assert', id, age));
    const touch = assertion();
    unwrap(await vault.change(signin(id, 'signed' + id, { origin, touch })));
    assert.deepEqual(await vault.change(signin(id, 'replay', { origin, touch })), { refused: 'replayed' });
    const flags = Buffer.from(touch.authenticatorData, 'base64url');
    flags[32] = (flags[32] ?? 0) & ~4;
    for (const invalid of [{ origin: 'https://other.example', touch }, { origin, touch: assertion(300001) },
      { origin, touch: { ...touch, signature: 'bad' } }, { origin, touch: { ...touch, authenticatorData: flags.toString('base64url') } }]) {
      assert.deepEqual(await vault.change(signin(id, 'invalid', invalid)), { refused: 'touch_failed' });
    }
  }
});

test('sign-in challenges belong to the OAuth account even when two accounts resolve to the same member', async () => {
  const vault = ready('required');
  const device = softwareAuthenticator();
  const first = signin(person, 'first');
  const other = { ...first.account, subject: 'second-account' };
  const add = device.registration(origin, signinChallenge('enroll', first.account.subject));
  assert.deepEqual(await vault.change({ ...first, account: other, passkey: { origin, add } }), { refused: 'touch_failed' });
  unwrap(await vault.change({ ...first, passkey: { origin, add } }));
  unwrap(await vault.change({ ...shown('first'), op: 'account.link', account: other }));
  const touch = device.assertion(origin, signinChallenge('assert', first.account.subject));
  const next = signin(person, 'next', { origin, touch });
  assert.deepEqual(await vault.change({ ...next, account: other }), { refused: 'touch_failed' });
  assert.equal(unwrap(await vault.change(next)).principal, person);
});

test('first enrollment confirms only this browser, and confirmation and extension keep its credential', async () => {
  const vault = ready('optional');
  const authenticator = softwareAuthenticator();
  const { credential: id } = unwrap(await vault.change(signin(person, 'web')));
  unwrap(await vault.change(signin(person, 'old')));
  const add = authenticator.registration(origin, challenge('add:' + id));
  const added = unwrap(await vault.change({ ...shown('web'), op: 'passkey.add', passkey: add, origin }));
  assert.deepEqual(await vault.change({ ...shown('web'), op: 'passkey.add', passkey: add, origin }), { refused: 'replayed' });
  assert.deepEqual(await vault.caller(shown('old')), { refused: 'unauthenticated' });
  for (const token of ['cli', 'personal']) assert.equal('refused' in await vault.caller(shown(token)), false);
  const extend = () => vault.change({ ...shown('web'), op: 'passkey.extend' }).then(unwrap);
  const checkNoop = async () => {
    const before = world.woken.length;
    assert.equal((await extend()).extended, false);
    assert.equal(world.woken.length, before);
  };
  await checkNoop();
  world.tick(300000);
  assert.deepEqual(await extend(), { extended: true, confirmedAt: new Date(world.now()).toISOString() });
  world.tick(300000);
  unwrap(await vault.change({ ...shown('cli'), op: 'passkey.rename', passkey: added.id, name: 'Laptop' }));
  unwrap(await vault.change({ ...shown('web'), op: 'passkey.rename', passkey: added.id, name: 'My key' }));
  await checkNoop();
  world.tick(1800001);
  await checkNoop();
  const another = softwareAuthenticator().registration(origin, challenge('add:' + id));
  assert.deepEqual(await vault.change({ ...shown('web'), op: 'passkey.add', origin, passkey: another }), { refused: 'fresh_check_required' });
  const touch = authenticator.assertion(origin, challenge('confirm:' + id));
  unwrap(await vault.change({ ...shown('web'), op: 'passkey.confirm', origin, touch }));
  assert.deepEqual(await vault.change({ ...shown('web'), op: 'passkey.confirm', origin, touch }), { refused: 'replayed' });
  const caller = await vault.caller(shown('web'));
  assert.ok(!('refused' in caller));
  assert.equal(caller.credential.id, id);
  assert.deepEqual(caller.passkeys, { policy: 'optional', enrolled: true, confirmedAt: new Date(world.now()).toISOString() });
  assert.deepEqual(await vault.change({ ...shown('web'), op: 'passkey.add', origin, passkey: authenticator.registration(origin, challenge('add:' + id)) }), { refused: 'exists' });
});

test('removal replaces the current browser and resets other browser sessions', async () => {
  const vault = ready('optional');
  const authenticator = softwareAuthenticator();
  unwrap(await vault.change(signin(person, 'web', { origin, add: authenticator.registration(origin, signinChallenge('enroll', person)) })));
  unwrap(await vault.change(signin(person, 'other', { origin, touch: authenticator.assertion(origin, signinChallenge('assert', person)) })));
  const [row] = await world.db.select().from(passkeys);
  assert.deepEqual(await vault.change({ ...shown('web'), op: 'passkey.remove', member: person, passkey: null }), { refused: 'no_access' });
  assert.deepEqual(await vault.change({ ...shown('web'), op: 'passkey.remove', member: owner, passkey: null }), { refused: 'no_access' });
  const remove = { ...shown('web'), op: 'passkey.remove' as const, member: person, passkey: row!.id, session: session('replacement') };
  assert.deepEqual(await ready('required').change(remove), { refused: 'last_passkey' });
  world.tick(1);
  unwrap(await vault.change(remove));
  for (const token of ['web', 'other']) assert.deepEqual(await vault.caller(shown(token)), { refused: 'unauthenticated' });
  for (const token of ['replacement', 'cli', 'personal']) assert.equal('refused' in await vault.caller(shown(token)), false);
});

test('a fresh Owner resets another member and removal and readmission leave their old generation behind', async () => {
  const vault = ready('optional');
  const bo = softwareAuthenticator();
  const ada = softwareAuthenticator();
  unwrap(await vault.change(signin(owner, 'owner', { origin, add: bo.registration(origin, signinChallenge('enroll', owner)) })));
  const enroll = () => ada.registration(origin, signinChallenge('enroll', person));
  unwrap(await vault.change(signin(person, 'web', { origin, add: enroll() })));
  world.tick(1);
  const reset = { ...shown('owner'), op: 'passkey.remove' as const, member: person, passkey: null };
  unwrap(await vault.change(reset));
  assert.deepEqual(await vault.caller(shown('web')), { refused: 'unauthenticated' });
  assert.deepEqual(await vault.change(reset), { refused: 'no_passkeys' });
  unwrap(await vault.change(signin(person, 'new', { origin, add: softwareAuthenticator().registration(origin, signinChallenge('enroll', person)) })));
  unwrap(await vault.change({ ...shown('owner'), op: 'member.remove', principal: person }));
  unwrap(await vault.change({ ...shown('owner'), op: 'member.put', principal: person, role: 'member', scope: null }));
  unwrap(await vault.change(signin(person, 'readmitted')));
  const called = await vault.caller(shown('readmitted'));
  assert.ok(!('refused' in called));
  assert.equal(called.passkeys.enrolled, false);
});

test('enrollment stops at ten keys and off allows recovery removal from an unconfirmed browser', async () => {
  const vault = ready('optional');
  const { credential: id } = unwrap(await vault.change(signin(person, 'web')));
  const add = async () => vault.change({ ...shown('web'), op: 'passkey.add', origin, passkey: softwareAuthenticator().registration(origin, challenge('add:' + id)) });
  for (let n = 0; n < 10; n++) unwrap(await add());
  assert.deepEqual(await add(), { refused: 'too_many_passkeys' });
  const off = ready('off');
  unwrap(await off.change(signin(person, 'recovery')));
  const [row] = await world.db.select().from(passkeys);
  assert.deepEqual(unwrap(await off.change({ ...shown('recovery'), op: 'passkey.remove', member: person, passkey: row!.id, session: session('recover') })), { remaining: 9 });
  const called = await off.caller(shown('recover'));
  assert.ok(!('refused' in called));
  assert.equal(called.passkeys.confirmedAt, null);
  assert.deepEqual(await ready('required').caller(shown('recover')), { refused: 'unauthenticated' });
});

test('freshness follows authorization for the core list, with exceptions for revocations and personal tokens', async () => {
  const market = project('market');
  const service = 'token:deploy';
  const admin = { projectId: market.id, environmentId: null, role: 'admin', permissions: { normal: PERMISSIONS, protected: PERMISSIONS } };
  await write(world, ...rows('projects', market), ...rows('roles', role(false, 'viewer', ['secret.read']), role(false, 'admin', [...PERMISSIONS])),
    ...rows('principals', principal(service), principal(user('other'), { role: 'owner' })),
    ...rows('grants', grant(service, 'admin', { project: market }), grant(owner, 'admin', { project: market })),
    ...rows('credentials', credential('bo-cli', owner), credential('bo-pat', owner, { kind: 'personal', scope: JSON.stringify([admin]) }),
      credential('svc', service, { kind: 'service', scope: JSON.stringify([admin]) })));
  const optional = ready('optional');
  const off = ready('off');
  unwrap(await off.change(signin(owner, 'initial')));
  const scope = { projects: 'all', environments: 'all' } as const;
  const place = { project: 'market', environment: null, expiresAt: null, role: 'viewer' };
  const guarded = [
    { op: 'member.put', principal: user('new'), role: 'member', scope: null },
    { op: 'member.remove', principal: user('other') },
    { op: 'access.grant', principal: person, changes: [place] },
    { op: 'access.grant', admit: true, principal: 'token:new', changes: [{ ...place, role: null }] },
    { op: 'policy.change', instance: false, role: 'release', definition: ROLES.viewer },
    { op: 'settings.change', serviceAccounts: scope },
    { op: 'token.create', kind: 'service', member: service, credential: session(), hint: 'coffre_svc_…Ab_9', scope: null },
    { op: 'token.bind', member: service, binding: { profile: 'custom', issuer: 'https://id.example', claims: { sub: 'service' }, keys: { uri: 'https://id.example/keys' }, label: null, policy: null, scope: null, replaces: [] } },
    { op: 'account.link', account: { provider: 'oidc', subject: '123', issuer: 'localhost', emails: [] } },
  ] satisfies import('@coffre/core/vault').Change[];
  const weigh = (vault: ReturnType<typeof ready>, label: string, input: typeof guarded[number]) => vault.weigh({ ...shown(label), ...input });
  for (const input of guarded) {
    assert.ok('answer' in await weigh(off, 'initial', input), input.op);
    assert.deepEqual(await weigh(optional, 'initial', input), { refused: 'add_passkey' }, input.op);
  }
  const key = softwareAuthenticator();
  unwrap(await optional.change(signin(owner, 'fresh', { origin, add: key.registration(origin, signinChallenge('enroll', owner)) })));
  for (const input of guarded) assert.ok('answer' in await weigh(optional, 'fresh', input), input.op);
  world.tick(1800001);
  for (const input of guarded) assert.deepEqual(await weigh(optional, 'fresh', input), { refused: 'fresh_check_required' }, input.op);
  const grantChange = { op: 'access.grant', principal: person, changes: [place] } as const;
  for (const label of ['bo-cli', 'bo-pat']) assert.deepEqual(await optional.weigh({ ...shown(label), ...grantChange, changes: [place] }), { refused: 'fresh_check_required' });
  unwrap(await optional.weigh({ ...shown('svc'), ...grantChange, changes: [place] }));
  unwrap(await optional.weigh({ ...shown('fresh'), op: 'member.remove', principal: person }));
  unwrap(await optional.weigh({ ...shown('fresh'), ...grantChange, changes: [{ ...place, role: null }] }));
  unwrap(await optional.weigh({ ...shown('fresh'), op: 'token.create', kind: 'personal', member: owner, hint: 'coffre_pat_…Ab_9', scope: { market: 'viewer' }, credential: session() }));
  assert.deepEqual(await optional.weigh({ ...shown('cli'), op: 'settings.change', serviceAccounts: scope }), { refused: 'no_access' });
});

test('use and peek apply passkey standing to a handle through its maker', async () => {
  const market = project('market');
  const prod = environment(market, 'prod');
  const scope = JSON.stringify([{ projectId: market.id, environmentId: null, role: 'viewer', permissions: { normal: ['secret.use'], protected: ['secret.use'] } }]);
  const optional = ready('optional');
  const { credential: id } = unwrap(await optional.change(signin(person, 'web')));
  await write(world, ...rows('projects', market), ...rows('environments', prod), ...rows('roles', role(false, 'viewer', ['secret.use'])),
    ...rows('grants', grant(person, 'viewer', { project: market })), ...rows('credentials', credential('legacy', person, { kind: 'handle', scope }),
      credential('made', person, { kind: 'handle', scope, ancestors: JSON.stringify([id]) })));
  const check = async (policy: PasskeyPolicy, label: string, stands: boolean) => {
    const vault = ready(policy);
    const input = { ...shown(label), project: 'market', environment: 'prod', mine: false, purpose: 'use' as const, keys: [], upstream: null };
    for (const result of [await vault.peek(input), await vault.use(input)]) {
      assert.equal('refused' in result && result.refused === 'unauthenticated', !stands, label + ' under ' + policy);
    }
  };
  for (const label of ['legacy', 'made']) {
    await check('off', label, true);
    await check('optional', label, true);
    await check('required', label, false);
  }
  const key = softwareAuthenticator();
  const added = unwrap(await optional.change({ ...shown('web'), op: 'passkey.add', origin, passkey: key.registration(origin, challenge('add:' + id)) }));
  await check('optional', 'legacy', false);
  await check('required', 'made', true);
  world.tick(1);
  unwrap(await optional.change({ ...shown('web'), op: 'passkey.remove', member: person, passkey: added.id }));
  await check('optional', 'made', false);
});
