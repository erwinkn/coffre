import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  isPrincipalId,
  isServicePrincipal,
  isUserPrincipal,
  isUuid,
  newBindingId,
  newCredentialId,
  newEnvironmentId,
  newProjectId,
  newSecretId,
  parseBindingId,
  parseCredentialId,
  parseEnvironmentId,
  parsePrincipalId,
  parseProjectId,
  parseSecretId,
  parseServicePrincipalId,
  parseUserPrincipalId,
  principalIdSchema,
  projectIdSchema,
  proxyRouteNameSchema,
  sha256HexSchema,
  type EnvironmentId,
  type ProjectId,
} from '../src/brands.ts';
import { fromBase64Url, sha256Base64Url, sha256Bytes, sha256Hex, toBase64Url } from '../src/encoding.ts';
import { errorChain, errorCode, errorMessage, errorName } from '../src/errors.ts';
import { isRefusalCode, REFUSAL_CODES } from '../src/vault.ts';

test('UUID brand generators, parsers, and Zod schemas validate canonical lowercase UUIDs', () => {
  const projectId: ProjectId = newProjectId();
  const environmentId: EnvironmentId = newEnvironmentId();
  assert.ok(isUuid(projectId));
  assert.ok(isUuid(environmentId));
  assert.equal(parseProjectId(projectId), projectId);
  assert.equal(parseEnvironmentId(environmentId), environmentId);
  assert.equal(parseSecretId(newSecretId()) !== null, true);
  assert.equal(parseBindingId(newBindingId()) !== null, true);
  assert.equal(parseCredentialId(newCredentialId()) !== null, true);
  assert.equal(parseProjectId('not-a-uuid'), null);
  assert.equal(parseProjectId(projectId.toUpperCase()), null);
  assert.equal(projectIdSchema.safeParse(projectId).success, true);
  assert.equal(projectIdSchema.parse(projectId.toUpperCase()), projectId);
  assert.equal(projectIdSchema.safeParse('nope').success, false);
});

test('principal guards and parsers separate user and service principals', () => {
  assert.equal(isUserPrincipal('user:ada@acme.example'), true);
  assert.equal(isUserPrincipal('token:deploy'), false);
  assert.equal(isUserPrincipal('user:'), false);
  assert.equal(isUserPrincipal('user:bad space'), false);
  assert.equal(isServicePrincipal('token:deploy'), true);
  assert.equal(isServicePrincipal('user:ada@acme.example'), false);
  assert.equal(isPrincipalId('user:ada@acme.example'), true);
  assert.equal(isPrincipalId('token:deploy'), true);
  assert.equal(isPrincipalId('other:x'), false);
  assert.equal(parseUserPrincipalId('user:ada@acme.example'), 'user:ada@acme.example');
  assert.equal(parseUserPrincipalId('token:deploy'), null);
  assert.equal(parseServicePrincipalId('token:deploy'), 'token:deploy');
  assert.equal(parseServicePrincipalId('user:ada@acme.example'), null);
  assert.equal(parsePrincipalId('token:deploy'), 'token:deploy');
  assert.equal(parsePrincipalId('invalid'), null);
  assert.equal(principalIdSchema.safeParse('user:ada@acme.example').success, true);
  assert.equal(principalIdSchema.safeParse('token:deploy').success, true);
  assert.equal(principalIdSchema.safeParse('nope').success, false);
  assert.equal(proxyRouteNameSchema.safeParse('payments-v2').success, true);
  assert.equal(proxyRouteNameSchema.safeParse('1bad').success, false);
});

test('encoding helpers round-trip base64url and produce branded SHA-256 digests', () => {
  const encoded = toBase64Url('hello coffre');
  assert.equal(fromBase64Url(encoded).toString('utf8'), 'hello coffre');
  const hex = sha256Hex('abc');
  assert.equal(hex, 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.equal(sha256HexSchema.safeParse(hex).success, true);
  assert.equal(sha256Bytes('abc').length, 32);
  assert.equal(sha256Base64Url('abc'), toBase64Url(sha256Bytes('abc')));
});

test('error helpers extract message, name, code, and bounded cause chains safely', () => {
  const root = Object.assign(new Error('root cause'), { code: 'ECONNREFUSED' });
  const outer = new Error('outer failure', { cause: root });
  assert.equal(errorMessage(outer), 'outer failure');
  assert.equal(errorMessage({ message: 'plain object' }), 'plain object');
  assert.equal(errorMessage('raw string'), 'raw string');
  assert.equal(errorName(outer), 'Error');
  assert.equal(errorName({ name: 'CustomError' }), 'CustomError');
  assert.equal(errorName('nope'), undefined);
  assert.equal(errorCode(root), 'ECONNREFUSED');
  assert.equal(errorCode(outer), undefined);
  assert.deepEqual(errorChain(outer), [outer, root]);
  assert.deepEqual(errorChain('not an object'), []);
});

test('REFUSAL_CODES is duplicate-free and matches isRefusalCode', () => {
  const unique = new Set(REFUSAL_CODES);
  assert.equal(unique.size, REFUSAL_CODES.length);
  for (const code of REFUSAL_CODES) assert.equal(isRefusalCode(code), true, code);
  assert.equal(isRefusalCode('not_a_real_refusal_code'), false);
});
