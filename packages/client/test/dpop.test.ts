import assert from 'node:assert/strict';
import test from 'node:test';
import { base64url, fromBase64url } from '../src/dpop.ts';

// Reference check from the original decoder, including the full round trip.
function canonical(text: string) {
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) return null;
  const bytes = Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), char => char.charCodeAt(0));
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
