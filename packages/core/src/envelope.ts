import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import type { SecretContext } from './context.ts';
import { encodeAad } from './context.ts';
import type { KekRegistry } from './kek/registry.ts';
import { DEK_BYTES } from './kek/types.ts';

export * from './context.ts';

const IV_BYTES = 12;
const TAG_BYTES = 16;

export const ENVELOPE_VERSION = 2;

export type Envelope = {
  envelopeVersion: number;
  kekProvider: string;
  kekId: string;
  kekVersion: string;
  wrappedDek: Buffer;
  iv: Buffer;
  authTag: Buffer;
  ciphertext: Buffer;
};

export type Sealed = Pick<Envelope, 'iv' | 'authTag' | 'ciphertext'>;

export function freshDek(): Buffer {
  return randomBytes(DEK_BYTES);
}

export function encrypt(plaintext: Buffer, ctx: SecretIds, dek: Buffer): Sealed {
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv('aes-256-gcm', dek, iv);
  cipher.setAAD(valueAad(ctx));
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { iv, authTag: cipher.getAuthTag(), ciphertext };
}

export function decrypt(envelope: Sealed, ctx: SecretIds, dek: Buffer): Buffer {
  if (envelope.iv.length !== IV_BYTES) {
    throw new Error('envelope IV has the wrong length');
  }
  if (envelope.authTag.length !== TAG_BYTES) {
    throw new Error('envelope auth tag has the wrong length');
  }
  const decipher = createDecipheriv('aes-256-gcm', dek, envelope.iv);
  decipher.setAAD(valueAad(ctx));
  decipher.setAuthTag(envelope.authTag);
  return Buffer.concat([decipher.update(envelope.ciphertext), decipher.final()]);
}

export type SecretIds = Pick<SecretContext, 'projectId' | 'environmentId' | 'secretId'>;

function valueAad(ctx: SecretIds): Buffer {
  return encodeAad({ projectId: ctx.projectId, environmentId: ctx.environmentId, secretId: ctx.secretId });
}

export type NumberedContext = SecretContext & { version: number };

export async function seal(
  plaintext: Buffer,
  ctx: NumberedContext,
  keks: KekRegistry,
): Promise<Envelope> {
  requireNumber(ctx);
  const dek = freshDek();
  try {
    const sealed = encrypt(plaintext, ctx, dek);
    const wrapped = await keks.wrap(dek, ctx);
    return {
      ...sealed,
      envelopeVersion: ENVELOPE_VERSION,
      kekProvider: wrapped.kekProvider,
      kekId: wrapped.kekId,
      kekVersion: wrapped.kekVersion,
      wrappedDek: wrapped.bytes,
    };
  } finally {
    dek.fill(0);
  }
}

export async function open(
  envelope: Envelope,
  ctx: NumberedContext,
  keks: KekRegistry,
): Promise<Buffer> {
  if (envelope.envelopeVersion !== ENVELOPE_VERSION) {
    throw new Error(`unsupported envelope version: ${envelope.envelopeVersion}`);
  }
  requireNumber(ctx);
  const dek = await keks.unwrap(
    {
      kekProvider: envelope.kekProvider,
      kekId: envelope.kekId,
      kekVersion: envelope.kekVersion,
      bytes: envelope.wrappedDek,
    },
    ctx,
  );
  try {
    return decrypt(envelope, ctx, dek);
  } finally {
    dek.fill(0);
  }
}

function requireNumber(ctx: SecretContext): void {
  if (ctx.version === undefined) throw new Error("a value is sealed and opened under its version's number");
}
