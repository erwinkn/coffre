import assert from 'node:assert/strict';
import test from 'node:test';
import { credential, type Decrypted, type Signed, type Verified } from '../src/credential.ts';
import { CoffreError, measureWireBytes, oidc, workload } from '../src/workload.ts';

const wire = { iv: 'AQ', ciphertext: 'Ag', tag: 'Aw' };
const sealed = { iv: Uint8Array.of(1), ciphertext: Uint8Array.of(2), tag: Uint8Array.of(3), version: 1 };
const metadata = { version: 2, alg: 'a256gcm' };
const opened = { plaintext: 'BA', version: 1, stale: true };
const signed = { signature: 'sig', version: 2, alg: 'hs256' };
const verified = { valid: true, version: 1, stale: true };

for (const transport of ['handle', 'workload']) {
  test(`${transport} compute retains JSON order, overloads and response errors`, async t => {
    let reply: unknown;
    let status = 200;
    let request = '';
    const url = 'https://proxy.example';
    const send: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      if (url.endsWith('/api/auth/workload')) {
        return Response.json({ token: 'coffre_wl_x', tokenType: 'DPoP', expiresAt: new Date(Date.now() + 3600e3), notAfter: new Date(Date.now() + 86400e3), places: ['p/dev'] });
      }
      if (!url.includes('/compute')) return Response.json({});
      request = await new Request(input, init).text();
      return reply === undefined ? new Response('bad JSON', { status }) : Response.json(reply, { status });
    };
    const handle = transport === 'handle';
    const session = handle ? undefined : await workload({ url, service: 'api', proof: oidc('jwt'), fetch: send });
    t.after(() => session?.close());
    const box = session?.credential('box') ?? credential('box', { COFFRE_CREDENTIALS: JSON.stringify({ box: url + '/use/p/dev/box' }), COFFRE_HANDLE: 'h' }, send);
    const sent = (expected: unknown) => assert.equal(request, JSON.stringify(expected));

    reply = { ...wire, alg: 'other', version: 1 };
    assert.deepEqual(await box.encrypt('é', 'a'), sealed);
    sent({ encrypt: { credential: 'box', plaintext: 'w6k', aad: 'YQ' } });
    reply = opened;
    const bytes: Uint8Array | null = await box.decrypt(sealed, Uint8Array.of(1));
    assert.deepEqual(bytes, Uint8Array.of(4));
    sent({ decrypt: { credential: 'box', ...wire, aad: 'AQ', version: 1 } });
    const details: Decrypted | null = await box.decrypt(sealed, { aad: 'a', purpose: 'p', version: 3, details: true });
    assert.deepEqual(details, { ...opened, plaintext: bytes });
    sent({ decrypt: { credential: 'box', ...wire, aad: 'YQ', purpose: 'p', version: 3 } });
    reply = { ciphertext: null };
    assert.equal(await box.rewrap(sealed, { aad: 'a', purpose: 'p' }), null);
    sent({ rewrap: { credential: 'box', ...wire, version: 1, aad: 'YQ', purpose: 'p' } });

    reply = { items: [{ ...wire, ...metadata }] };
    assert.deepEqual(await box.encryptBatch([{ plaintext: 'b', aad: 'a', purpose: 'p' }], { purpose: 'd' }), [{ ...sealed, ...metadata }]);
    sent({ encrypt: { credential: 'box', purpose: 'd', items: [{ plaintext: 'Yg', aad: 'YQ', purpose: 'p' }] } });
    const items = [{ ...sealed, aad: 'a', purpose: 'p' }, sealed];
    const batch = { credential: 'box', purpose: 'd', items: [{ ...wire, version: 1, aad: 'YQ', purpose: 'p' }, { ...wire, version: 1 }] };
    reply = { items: [opened, { plaintext: null }] };
    const plainBatch: (Uint8Array | null)[] = await box.decryptBatch(items);
    assert.deepEqual(plainBatch, [bytes, null]);
    const detailedBatch: (Decrypted | null)[] = await box.decryptBatch(items, { purpose: 'd', details: true });
    assert.deepEqual(detailedBatch, [details, null]);
    sent({ decrypt: batch });
    reply = { items: [{ ciphertext: null }, { ...wire, ...metadata }] };
    assert.deepEqual(await box.rewrapBatch(items, { purpose: 'd' }), [null, { ...sealed, ...metadata }]);
    sent({ rewrap: batch });

    reply = { ...signed, kid: 'v2' };
    const signature: string = await box.sign('m');
    assert.equal(signature, 'sig');
    const signDetails: Signed = await box.sign('m', { purpose: 'p', format: 'der', details: true });
    assert.deepEqual(signDetails, reply);
    sent({ sign: { credential: 'box', message: 'bQ', purpose: 'p', format: 'der' } });
    reply = verified;
    const valid: boolean = await box.verify('m', 's');
    assert.equal(valid, true);
    const verdict: Verified = await box.verify('m', 's', { purpose: 'p', version: 1, details: true });
    assert.deepEqual(verdict, verified);
    sent({ verify: { credential: 'box', message: 'bQ', signature: 's', purpose: 'p', version: 1 } });
    reply = { items: [signed] };
    assert.deepEqual(await box.signBatch([{ message: 'm', purpose: 'p' }], { purpose: 'd' }), [signed]);
    sent({ sign: { credential: 'box', items: [{ message: 'bQ', purpose: 'p' }], purpose: 'd' } });
    const verdicts = [{ valid: false }, verified];
    reply = { items: verdicts };
    assert.deepEqual(await box.verifyBatch([{ message: 'm', signature: 's', version: 1, purpose: 'p' }, { message: 'n', signature: 't' }], { purpose: 'd' }), verdicts);
    sent({ verify: { credential: 'box', items: [{ message: 'bQ', signature: 's', version: 1, purpose: 'p' }, { message: 'bg', signature: 't' }], purpose: 'd' } });
    reply = { keys: [{ kid: 'v2' }] };
    assert.deepEqual(await box.jwks(), reply);
    sent({ jwks: { credential: 'box' } });

    const fails = (call: Promise<unknown>, message: string, suffix = '') =>
      assert.rejects(call, { name: 'Error', message: 'coffre ' + message + (handle ? suffix : '') });
    reply = { message: 'oops' };
    await fails(box.jwks(), 'answered no jwks', ': oops');
    await fails(box.sign('m'), 'signed nothing', ': oops');
    await fails(box.verify('m', 's'), 'verified nothing', ': oops');
    reply = { signature: null };
    if (handle) assert.equal(await box.sign('m'), null);
    else await fails(box.sign('m'), 'signed nothing');
    reply = { items: [] };
    await fails(box.decryptBatch(items), 'decrypted nothing', ': 200');
    await fails(box.signBatch([{ message: 'm' }]), 'signed nothing');
    reply = { items: [wire] };
    await fails(box.encryptBatch([{ plaintext: 'm' }]), 'encrypted nothing', ': malformed ciphertext response');
    await fails(box.decryptBatch([sealed]), 'decrypted nothing', ': malformed batch item');
    reply = { plaintext: 'AB' };
    await fails(box.decrypt(sealed), 'decrypted nothing: its answer is no base64url');
    reply = { plaintext: 'AA' };
    await fails(box.decrypt(sealed, { details: true }), 'decrypted nothing: missing version metadata');
    reply = undefined;
    if (handle) await assert.rejects(box.sign('m'), SyntaxError);
    else await assert.rejects(box.sign('m'), { name: 'CoffreError', status: 200, message: 'coffre signed nothing: status 200' });
    status = 403;
    reply = { error: 'forbidden', reason: 'no_grant', message: 'denied' };
    if (handle) await fails(box.jwks(), 'answered no jwks: denied');
    else await assert.rejects(box.jwks(), new CoffreError(403, 'forbidden', 'coffre answered jwks for nothing (no_grant): denied', 'no_grant'));
  });
}

test('measureWireBytes matches JSON.stringify base64url byte length across binary, unicode and batch shapes', () => {
  const reference = (operation: string, given: object) => {
    let encoded = 0;
    const envelope = JSON.stringify({ [operation]: given }, (_, field: unknown) => {
      if (!(field instanceof Uint8Array)) return field;
      encoded += Math.ceil((field.byteLength * 4) / 3);
      return '';
    });
    return Buffer.byteLength(envelope) + encoded;
  };
  const cases: [string, object][] = [
    ['jwks', { credential: 'ed25519' }],
    ['sign', { credential: 'mac', message: new Uint8Array(0), purpose: 'a"b\\c\n\t\x00é😀\ud800' }],
    ['sign', { credential: 'mac', message: new Uint8Array(1), format: 'der' }],
    ['sign', { credential: 'mac', message: new Uint8Array(2), purpose: undefined }],
    ['sign', { credential: 'mac', message: new Uint8Array(1024), purpose: 'shared' }],
    ['presign', { credential: 'r2', path: '/bucket/key', method: 'GET', expiresIn: 900, query: { 'response-content-disposition': 'attachment; filename="a.txt"' } }],
    ['encrypt', { credential: 'box', purpose: 'batch', items: Array.from({ length: 256 }, (_, i) => ({ plaintext: new Uint8Array(i % 17), aad: new Uint8Array((i + 1) % 5), purpose: `p-${i}` })) }],
    ['decrypt', { credential: 'box', iv: new Uint8Array(12), ciphertext: new Uint8Array(33), tag: new Uint8Array(16), version: 42 }],
  ];
  for (const [op, given] of cases) assert.equal(measureWireBytes(op, given), reference(op, given), op);
});
