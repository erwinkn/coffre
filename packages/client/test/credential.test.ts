import test from 'node:test';
import assert from 'node:assert/strict';
import { credential } from '../src/credential.ts';
import { JSON_MESSAGE_BYTES } from '../src/dpop.ts';

const url = 'https://proxy.example/use/project/dev/files';
const env = { COFFRE_CREDENTIALS: JSON.stringify({ files: url }), COFFRE_HANDLE: 'handle' };

test('a handle is sent only to a path within the credential', async () => {
  const sent: string[] = [];
  const files = credential('files', env, async (input) => {
    sent.push(input);
    return new Response();
  });
  for (const path of ['..', '/%2e%2e/other']) await assert.rejects(files.fetch(path), /leaves files's URL/);
  await files.fetch('/a/../b?q=1');
  assert.deepEqual(sent, [`${url}/b?q=1`]);
});

test('a gateway error retains its HTTP status for both JSON and raw signing requests', async () => {
  const files = credential('files', env, async () => new Response('Bad Gateway', { status: 502 }));
  await assert.rejects(files.sign('small'), /coffre signed nothing: 502/);
  await assert.rejects(files.sign(new Uint8Array(JSON_MESSAGE_BYTES + 1)), /coffre signed nothing: 502/);
});

test('a successful HTTP status preserves a JSON body error', async () => {
  const files = credential('files', env, async () => new Response('invalid JSON'));
  await assert.rejects(files.sign('small'), SyntaxError);
  await assert.rejects(files.sign(new Uint8Array(JSON_MESSAGE_BYTES + 1)), SyntaxError);
});
