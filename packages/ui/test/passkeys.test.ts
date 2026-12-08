import test from 'node:test';
import assert from 'node:assert/strict';

import { CoffreError, createClient } from '@coffre/client';

import { failureMessage } from '../src/lib/coffre.ts';
import { freshBeforehand, StepUp, stepUpTransport } from '../src/lib/step-up.ts';
import { aaguidOf, assertPasskey, base64url, bytesOf, createPasskey, PasskeyFailure } from '../src/lib/webauthn.ts';

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
const refused = (reason: string) => json(403, { error: 'vault_refused', message: 'refused', reason });

/** A client whose requests go through the step-up to `answer`, and what each request sent. */
function stepped(prompt: StepUp, answer: (request: Request, nth: number) => Response) {
  const sent: string[] = [];
  const send = (async (request: Request) => {
    sent.push(`${request.method} ${new URL(request.url).pathname} ${await request.text()}`);
    return answer(request, sent.length);
  }) as typeof fetch;
  return { client: createClient({ url: 'https://coffre.test', transport: stepUpTransport('https://coffre.test', prompt, send) }), sent };
}

test('a change refused for a passkey goes again, once, after the touch, with the same body', async () => {
  const prompt = new StepUp();
  const { client, sent } = stepped(prompt, (_, nth) => (nth === 1 ? refused('fresh_check_required') : json(200, { remaining: 0 })));
  const removing = client.passkeys.reset('user:ada@acme.example');
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(prompt.current(), 'fresh_check_required', 'the prompt opens, asking for a touch');
  prompt.settle(true);
  assert.deepEqual(await removing, { remaining: 0 });
  assert.equal(sent.length, 2);
  assert.equal(sent[0], sent[1], 'the retry is the same request');
  assert.equal(prompt.current(), null, 'and the prompt is closed');
});

test('calls refused while the prompt is open wait on it: one touch for all', async () => {
  const prompt = new StepUp();
  let opened = 0;
  prompt.subscribe(() => prompt.current() !== null && opened++);
  const fresh = new Set<string>();
  const { client } = stepped(prompt, (request) => {
    const path = new URL(request.url).pathname;
    if (fresh.has(path)) return json(200, { remaining: 1 });
    fresh.add(path);
    return refused('add_passkey');
  });
  const calls = [client.passkeys.reset('user:a@acme.example'), client.passkeys.reset('user:b@acme.example')];
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(prompt.current(), 'add_passkey');
  prompt.settle(true);
  assert.deepEqual(await Promise.all(calls), [{ remaining: 1 }, { remaining: 1 }]);
  assert.equal(opened, 1, 'one prompt, not one per call');
});

test('cancelling leaves the refusal as it was, worded, and asks nothing again', async () => {
  const prompt = new StepUp();
  const { client, sent } = stepped(prompt, () => refused('fresh_check_required'));
  const removing = client.passkeys.reset('user:ada@acme.example');
  await new Promise((resolve) => setTimeout(resolve, 0));
  prompt.settle(false);
  const error = await removing.catch((caught: unknown) => caught);
  assert.ok(error instanceof CoffreError && error.reason === 'fresh_check_required');
  assert.match(failureMessage(error), /passkey/);
  assert.equal(sent.length, 1, 'no retry after a cancel');
});

test('a retry refused again fails, without a second prompt', async () => {
  const prompt = new StepUp();
  let asked = 0;
  prompt.subscribe(() => prompt.current() !== null && asked++ === 0 && queueMicrotask(() => prompt.settle(true)));
  const { client, sent } = stepped(prompt, () => refused('fresh_check_required'));
  await assert.rejects(client.passkeys.reset('user:ada@acme.example'), (error: unknown) => error instanceof CoffreError && error.status === 403);
  assert.equal(sent.length, 2);
  assert.equal(asked, 1);
});

test('any other refusal passes through untouched', async () => {
  const prompt = new StepUp();
  const { client, sent } = stepped(prompt, () => json(403, { error: 'forbidden', message: 'no grant', reason: 'no_grant' }));
  await assert.rejects(client.passkeys.reset('user:ada@acme.example'), (error: unknown) => error instanceof CoffreError && error.reason === 'no_grant');
  assert.equal(prompt.current(), null);
  assert.equal(sent.length, 1);
});

test('a read is never guarded: it goes once, and opens no prompt', async () => {
  const prompt = new StepUp();
  const { client, sent } = stepped(prompt, () => refused('fresh_check_required'));
  await assert.rejects(client.passkeys.list(), (error: unknown) => error instanceof CoffreError && error.reason === 'fresh_check_required');
  assert.equal(prompt.current(), null);
  assert.equal(sent.length, 1);
  assert.match(sent[0]!, /^GET /);
});

test('before a change that leaves the page, the touch is asked only when the session is stale', async () => {
  const prompt = new StepUp();
  const now = Date.parse('2026-12-01T12:00:00Z');
  const minutesAgo = (minutes: number) => new Date(now - minutes * 60_000).toISOString();
  assert.equal(await freshBeforehand(null, now, prompt), true, 'nothing to ask behind Access or of an old vault');
  assert.equal(await freshBeforehand({ policy: 'off', enrolled: true, confirmedAt: null }, now, prompt), true);
  assert.equal(await freshBeforehand({ policy: 'optional', enrolled: true, confirmedAt: minutesAgo(29) }, now, prompt), true);
  const stale = freshBeforehand({ policy: 'optional', enrolled: true, confirmedAt: minutesAgo(31) }, now, prompt);
  assert.equal(prompt.current(), 'fresh_check_required');
  prompt.settle(false);
  assert.equal(await stale, false);
  const none = freshBeforehand({ policy: 'optional', enrolled: false, confirmedAt: null }, now, prompt);
  assert.equal(prompt.current(), 'add_passkey', 'someone with none is offered one');
  prompt.settle(true);
  assert.equal(await none, true);
});

/** A browser whose `navigator.credentials` answers with `credential`, or throws `error`; what it was asked. */
function fakeBrowser(answer: { credential?: unknown; error?: Error }) {
  const asked: { get?: CredentialRequestOptions; create?: CredentialCreationOptions } = {};
  const reply = async () => {
    if (answer.error) throw answer.error;
    return answer.credential;
  };
  Object.defineProperty(globalThis, 'window', { value: { isSecureContext: true, PublicKeyCredential: function () {} }, configurable: true });
  Object.defineProperty(globalThis, 'navigator', {
    value: {
      credentials: {
        get: (options: CredentialRequestOptions) => ((asked.get = options), reply()),
        create: (options: CredentialCreationOptions) => ((asked.create = options), reply()),
      },
    },
    configurable: true,
  });
  return asked;
}

const bytes = (...values: number[]) => new Uint8Array(values).buffer;
const CHALLENGE = base64url(new Uint8Array(73).fill(7));
const CEREMONY = { challenge: CHALLENGE, rpId: 'coffre.acme.example', origin: 'https://coffre.acme.example' };

test('base64url goes both ways, unpadded', () => {
  for (const length of [0, 1, 2, 3, 73]) {
    const raw = Uint8Array.from({ length }, (_, i) => (i * 37 + 251) % 256);
    const text = base64url(raw);
    assert.doesNotMatch(text, /[=+/]/);
    assert.deepEqual([...bytesOf(text)], [...raw]);
  }
});

test('a touch asks for user verification and sends each field as base64url', async (t) => {
  t.after(() => Reflect.deleteProperty(globalThis, 'window'));
  const asked = fakeBrowser({
    credential: { type: 'public-key', rawId: bytes(1, 2, 3), response: { clientDataJSON: bytes(4), authenticatorData: bytes(5, 6), signature: bytes(255) } },
  });
  const touch = await assertPasskey(CEREMONY);
  assert.deepEqual(touch, { origin: CEREMONY.origin, challenge: CHALLENGE, credential: 'AQID', clientData: 'BA', authenticatorData: 'BQY', signature: '_w' });
  assert.equal(asked.get?.publicKey?.userVerification, 'required');
  assert.equal(asked.get?.publicKey?.rpId, 'coffre.acme.example');
  assert.deepEqual([...new Uint8Array(asked.get!.publicKey!.challenge as Uint8Array)], [...bytesOf(CHALLENGE)]);
});

test('a new passkey is named after its authenticator, from the AAGUID in its data', async (t) => {
  t.after(() => Reflect.deleteProperty(globalThis, 'window'));
  // iCloud Keychain's AAGUID, at bytes 37 to 53.
  const data = new Uint8Array(55);
  data.set([0xdd, 0x4e, 0xc2, 0x89, 0xe0, 0x1d, 0x41, 0xc9, 0xbb, 0x89, 0x70, 0xfa, 0x84, 0x5d, 0x4b, 0xf2], 37);
  assert.equal(aaguidOf(data), 'dd4ec289-e01d-41c9-bb89-70fa845d4bf2');
  const response = { clientDataJSON: bytes(9), getPublicKey: () => bytes(48, 42), getPublicKeyAlgorithm: () => -7, getAuthenticatorData: () => data.buffer };
  const asked = fakeBrowser({ credential: { type: 'public-key', rawId: bytes(1), response } });
  const made = await createPasskey({ ...CEREMONY, userName: 'ada@acme.example' });
  assert.equal(made.name, 'iCloud Keychain');
  assert.equal(made.algorithm, -7);
  assert.equal(made.publicKey, 'MCo');
  const options = asked.create!.publicKey!;
  assert.deepEqual(options.pubKeyCredParams.map(({ alg }) => alg), [-8, -7, -257]);
  assert.equal(options.authenticatorSelection?.residentKey, 'required');
  assert.equal(options.authenticatorSelection?.userVerification, 'required');
  assert.equal(options.attestation, 'none');
  assert.equal((await createPasskey({ ...CEREMONY, userName: 'ada@acme.example', name: '  Work laptop ' })).name, 'Work laptop');
  // An authenticator the directory does not name: numbered.
  data.fill(0, 37, 53);
  assert.equal((await createPasskey({ ...CEREMONY, userName: 'ada@acme.example', index: 2 })).name, 'Passkey 2');
});

test('a refused or unsupported ceremony says why, in words the page shows as they are', async (t) => {
  t.after(() => Reflect.deleteProperty(globalThis, 'window'));
  const cases: [Error, RegExp][] = [
    [Object.assign(new Error('x'), { name: 'NotAllowedError' }), /closed, timed out, or refused/],
    [Object.assign(new Error('x'), { name: 'AbortError' }), /cancelled/],
    [Object.assign(new Error('x'), { name: 'SecurityError' }), /address/],
  ];
  for (const [error, said] of cases) {
    fakeBrowser({ error });
    const failure = await assertPasskey(CEREMONY).catch((caught: unknown) => caught);
    assert.ok(failure instanceof PasskeyFailure);
    assert.match(failureMessage(failure), said);
  }
  // A browser without the accessors coffre reads the key by.
  fakeBrowser({ credential: { type: 'public-key', rawId: bytes(1), response: { clientDataJSON: bytes(1) } } });
  await assert.rejects(createPasskey({ ...CEREMONY, userName: 'ada@acme.example' }), /cannot add a passkey/);
  Object.defineProperty(globalThis, 'window', { value: { isSecureContext: false, PublicKeyCredential: function () {} }, configurable: true });
  await assert.rejects(assertPasskey(CEREMONY), /cannot use passkeys here/);
});
