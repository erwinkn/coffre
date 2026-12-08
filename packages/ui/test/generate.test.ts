import test from 'node:test';
import assert from 'node:assert/strict';

import { PAIRS } from '@coffre/core/recipe';

import { pairLabel, pairNameProblem } from '../src/lib/generate.ts';

// The values and their recipes are @coffre/core/recipe's, tested there.

test('every key pair option labels cleanly with no curve for Ed25519', () => {
  assert.equal(pairLabel({ algorithm: 'Ed25519' }), 'Ed25519');
  assert.equal(pairLabel({ algorithm: 'ECDSA', curve: 'P-256' }), 'ECDSA, P-256');
  assert.equal(pairLabel({ algorithm: 'ECDH', curve: 'P-384' }), 'ECDH, P-384');
  for (const pair of PAIRS) {
    const label = pairLabel(pair);
    assert.ok(!label.includes('undefined'), label);
  }
});

test("a key pair's two names are each a secret's name, and differ", () => {
  assert.equal(pairNameProblem('JWT_PRIVATE_KEY', 'JWT_PUBLIC_KEY'), null);
  assert.equal(pairNameProblem('', 'JWT_PUBLIC_KEY'), 'Give each key a name.');
  assert.equal(pairNameProblem('JWT', 'JWT'), 'The two keys need different names.');
  assert.equal(pairNameProblem('JWT', 'JWT-PUBLIC'), 'JWT-PUBLIC: Letters, digits and underscores only.');
});
