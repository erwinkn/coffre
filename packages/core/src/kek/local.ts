import { createCipheriv, createDecipheriv, createSecretKey, randomBytes, timingSafeEqual, type KeyObject } from 'node:crypto';
import type { SecretContext } from '../context.ts';
import { encodeAad } from '../context.ts';
import { checkOperation } from './cancellation.ts';
import { DEK_BYTES, KekBadClaimError, type KeyOperation, type KekProvider, type WrappedDek } from './types.ts';

const IV_BYTES = 12;
const TAG_BYTES = 16;
const KEK_BYTES = 32;

export class LocalKekProvider implements KekProvider {
  readonly provider = 'local';
  readonly keyId: string;
  readonly keyVersion: string;

  readonly #kek: KeyObject;

  constructor(kek: Buffer, keyId: string, keyVersion: string = '1') {
    if (kek.length !== KEK_BYTES) {
      throw new Error(`a local vault key must be ${KEK_BYTES} bytes, got ${kek.length}`);
    }
    this.#kek = createSecretKey(kek);
    this.keyId = keyId;
    this.keyVersion = keyVersion;
  }

  static fromBase64(encoded: string, keyId: string, keyVersion = '1'): LocalKekProvider {
    return new LocalKekProvider(Buffer.from(encoded, 'base64'), keyId, keyVersion);
  }

  static generate(keyId: string, keyVersion = '1'): LocalKekProvider {
    return new LocalKekProvider(randomBytes(KEK_BYTES), keyId, keyVersion);
  }

  #wrapAad(ctx: SecretContext): Buffer {
    return Buffer.concat([
      encodeAad(ctx),
      Buffer.from(`|${this.provider}|${this.keyId}|${this.keyVersion}`, 'utf8'),
    ]);
  }

  async wrap(dek: Buffer, ctx: SecretContext, operation?: KeyOperation): Promise<WrappedDek> {
    checkOperation(operation);
    if (dek.length !== DEK_BYTES) {
      throw new Error(`DEK must be ${DEK_BYTES} bytes, got ${dek.length}`);
    }

    const iv = randomBytes(IV_BYTES);
    const cipher = createCipheriv('aes-256-gcm', this.#kek, iv);
    cipher.setAAD(this.#wrapAad(ctx));

    const body = Buffer.concat([cipher.update(dek), cipher.final()]);

    return {
      kekProvider: this.provider,
      kekId: this.keyId,
      kekVersion: this.keyVersion,
      bytes: Buffer.concat([iv, cipher.getAuthTag(), body]),
    };
  }

  async unwrap(wrapped: WrappedDek, ctx: SecretContext, operation?: KeyOperation): Promise<Buffer> {
    checkOperation(operation);
    if (wrapped.kekProvider !== this.provider || wrapped.kekId !== this.keyId || wrapped.kekVersion !== this.keyVersion) {
      throw new KekBadClaimError(
        `wrapped DEK is for ${wrapped.kekProvider}:${wrapped.kekId} version ${wrapped.kekVersion}, not ${this.provider}:${this.keyId} version ${this.keyVersion}`,
      );
    }
    if (wrapped.bytes.length !== IV_BYTES + TAG_BYTES + DEK_BYTES) {
      throw new KekBadClaimError('wrapped DEK has the wrong length');
    }

    const iv = wrapped.bytes.subarray(0, IV_BYTES);
    const tag = wrapped.bytes.subarray(IV_BYTES, IV_BYTES + TAG_BYTES);
    const body = wrapped.bytes.subarray(IV_BYTES + TAG_BYTES);

    const decipher = createDecipheriv('aes-256-gcm', this.#kek, iv);
    decipher.setAAD(this.#wrapAad(ctx));
    decipher.setAuthTag(tag);

    let dek: Buffer;
    const partial = decipher.update(body);
    try {
      dek = Buffer.concat([partial, decipher.final()]);
    } catch {
      throw new KekBadClaimError('wrapped DEK does not open under this context');
    } finally {
      partial.fill(0);
    }

    if (dek.length !== DEK_BYTES) {
      dek.fill(0);
      throw new KekBadClaimError('unwrapped DEK has the wrong length');
    }
    return dek;
  }
}

export function equalBytes(a: Buffer, b: Buffer): boolean {
  return a.length === b.length && timingSafeEqual(a, b);
}
