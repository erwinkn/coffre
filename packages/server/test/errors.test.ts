import { test } from 'node:test';
import assert from 'node:assert/strict';

import { KekCancelledError, KekRefusedError, KekUnavailableError } from '@coffre/core/kek';
import { z } from 'zod';

import { toErrorBody } from '../src/api/errors.ts';
import { errorResponse } from '../src/http.ts';

test('a key service that does not answer is 503 unavailable, by its name across RPC; one that refuses coffre is a 500', (t) => {
  const logged: unknown[][] = [];
  t.mock.method(console, 'error', (...args: unknown[]) => void logged.push(args));
  const UNAVAILABLE = { status: 503, body: { error: 'unavailable', message: 'coffre cannot reach what it depends on right now; try again in a moment' } };
  const crossed = (name: string, message: string) => Object.assign(new Error(message), { name });
  for (const error of [
    new KekUnavailableError('KMS Decrypt failed 3 times: ThrottlingException'),
    new KekCancelledError(true),
    crossed('KekUnavailableError', 'KMS Encrypt failed: KMSInternalException'),
    crossed('KekCancelledError', 'key operation was cancelled'),
    new Error('the vault failed the call', { cause: crossed('KekUnavailableError', 'the key service is down') }),
  ]) {
    assert.deepEqual(toErrorBody(error), UNAVAILABLE, error.message);
    assert.equal(errorResponse(error).headers.get('retry-after'), '5');
  }
  assert.deepEqual(logged.map(([label]) => label), Array(10).fill('a key service did not answer'));
  logged.length = 0;
  for (const error of [new KekRefusedError('KMS Decrypt failed: AccessDeniedException'), crossed('KekRefusedError', 'KMS Encrypt failed: DisabledException'),
    new Error('the vault failed the call', { cause: new KekRefusedError('KMS decrypted under another key', true) })]) {
    assert.deepEqual(toErrorBody(error), { status: 500, body: { error: 'internal_error', message: 'something went wrong; see the server log' } }, error.message);
  }
  assert.deepEqual(logged.map(([label, line]) => [label, (line as { name: string }).name]), [['unhandled API error', 'KekRefusedError'], ['unhandled API error', 'KekRefusedError'], ['unhandled API error', 'Error']]);
  assert.equal(toErrorBody(new Error('KekUnavailableError')).status, 500);
});

test('a request that does not parse is 400 bad_request, led by where it failed, whatever that path is named', () => {
  const said = (schema: z.ZodType, input: unknown) => {
    const parsed = schema.safeParse(input);
    assert.ok(!parsed.success);
    const { status, body } = toErrorBody(parsed.error);
    return [status, body.error, body.message];
  };
  assert.deepEqual(said(z.record(z.string(), z.string()), { A: 1 }), [400, 'bad_request', 'A: Invalid input: expected string, received number']);
  assert.deepEqual(said(z.record(z.string(), z.object({ n: z.number() })), { '': { n: 'x' } }), [400, 'bad_request', '"".n: Invalid input: expected number, received string']);
  assert.deepEqual(said(z.object({ '': z.number() }), { '': 'x' })[2], '"": Invalid input: expected number, received string');
  assert.deepEqual(said(z.string(), 1), [400, 'bad_request', 'Invalid input: expected string, received number']);
});
