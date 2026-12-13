import { fromBase64 } from '../src/json.ts';
import assert from 'node:assert/strict';
import test from 'node:test';
import { base64url, fromBase64url, generateProofKey, importProofKey, thumbprint } from '../src/dpop.ts';

function canonical(text: string) {
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) return null;
  const bytes = Uint8Array.from(fromBase64(text.replace(/-/g, '+').replace(/_/g, '/')), char => char.charCodeAt(0));
  return base64url(bytes) === text ? bytes : null;
}

test('only canonical base64url spellings decode, including every possible final sextet', () => {
  for (const length of [0, 1, 2, 3, 4, 5, 6, 32, 64 * 1024]) {
    const bytes = Uint8Array.from({ length }, (_, i) => i % 256);
    const text = base64url(bytes);
    const decoded = fromBase64url(text);
    assert.deepEqual(decoded, bytes);
    assert.equal(decoded.buffer.byteLength, length);
    assert.notEqual(fromBase64url(text)?.buffer, decoded.buffer);
    for (const last of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_') {
      const candidate = text.slice(0, -1) + last;
      assert.deepEqual(fromBase64url(candidate), canonical(candidate), `length ${length}, last ${last}`);
    }
  }
  for (let i = 0; i < 256; i++) {
    const bytes = Uint8Array.of(i);
    assert.deepEqual(fromBase64url(base64url(bytes)), bytes);
    for (let n = 0; n <= 6; n++) {
      const text = 'A'.repeat(n) + String.fromCharCode(i);
      assert.deepEqual(fromBase64url(text), canonical(text));
    }
  }
  for (const text of ['AB', 'AAB', 'AA==', 'AAA=', 'A A', 'AA\n', 'é', '🗝️', 'A中A']) assert.equal(fromBase64url(text), null);
  const unicode = 'é🗝️中';
  assert.deepEqual(fromBase64url(base64url(unicode)), new TextEncoder().encode(unicode));
});

test('thumbprint and importProofKey reuse settled P-256 (x, y) LRU entries without caching invalid points', async (t) => {
  const pair = await generateProofKey();
  const digest = t.mock.method(crypto.subtle, 'digest');
  const imported = t.mock.method(crypto.subtle, 'importKey');

  const jkt1 = await thumbprint(pair.jwk);
  const key1 = await importProofKey(pair.jwk);
  assert.equal(digest.mock.callCount(), 1);
  assert.equal(imported.mock.callCount(), 1);

  const jkt2 = await thumbprint({ kty: 'EC', crv: 'P-256', x: pair.jwk.x, y: pair.jwk.y });
  const key2 = await importProofKey({ kty: 'EC', crv: 'P-256', x: pair.jwk.x, y: pair.jwk.y });
  assert.equal(jkt2, jkt1);
  assert.equal(key2, key1);
  assert.equal(digest.mock.callCount(), 1, 'warm thumbprint hits settled LRU');
  assert.equal(imported.mock.callCount(), 1, 'warm importProofKey hits settled LRU');

  const bad = { kty: 'EC' as const, crv: 'P-256' as const, x: base64url(new Uint8Array(32)), y: base64url(new Uint8Array(32)) };
  await assert.rejects(importProofKey(bad));
  await assert.rejects(importProofKey(bad));
  assert.equal(imported.mock.callCount(), 3, 'invalid P-256 point is never cached');
});
