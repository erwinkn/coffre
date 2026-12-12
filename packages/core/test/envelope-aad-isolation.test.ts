import test from 'node:test';
import assert from 'node:assert/strict';
import { createCipheriv, createDecipheriv, randomBytes, randomUUID } from 'node:crypto';

import { seal, open } from '../src/envelope.ts';
import type { SecretContext } from '../src/context.ts';
import { KekRegistry } from '../src/kek/registry.ts';
import type { KekProvider, WrappedDek } from '../src/kek/types.ts';

class ContextBlindKekProvider implements KekProvider {
  readonly provider = 'context-blind-test-only';
  readonly keyId = 'blind-1';
  readonly keyVersion = '1';

  readonly #kek = randomBytes(32);

  async wrap(dek: Buffer, _ctx: SecretContext): Promise<WrappedDek> {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.#kek, iv);
    const body = Buffer.concat([cipher.update(dek), cipher.final()]);
    return {
      kekProvider: this.provider,
      kekId: this.keyId,
      kekVersion: this.keyVersion,
      bytes: Buffer.concat([iv, cipher.getAuthTag(), body]),
    };
  }

  async unwrap(wrapped: WrappedDek, _ctx: SecretContext): Promise<Buffer> {
    const iv = wrapped.bytes.subarray(0, 12);
    const tag = wrapped.bytes.subarray(12, 28);
    const body = wrapped.bytes.subarray(28);
    const decipher = createDecipheriv('aes-256-gcm', this.#kek, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(body), decipher.final()]);
  }
}

test('the envelope AAD alone blocks cross-environment relocation', async () => {
  const projectId = randomUUID();
  const secretId = randomUUID();
  const dev = { projectId, environmentId: randomUUID(), secretId, version: 1 } satisfies SecretContext;
  const prod = { projectId, environmentId: randomUUID(), secretId, version: 1 } satisfies SecretContext;

  const keks = new KekRegistry(new ContextBlindKekProvider());

  const envelope = await seal(Buffer.from('dev-only-value', 'utf8'), dev, keks);

  assert.deepEqual(await open(envelope, dev, keks), Buffer.from('dev-only-value', 'utf8'));

  await assert.rejects(
    () => open(envelope, prod, keks),
    /unable to authenticate data/,
    'the envelope AAD must reject a relocated ciphertext on its own',
  );
});
