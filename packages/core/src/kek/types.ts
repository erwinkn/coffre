import type { SecretContext } from '../context.ts';

export type WrappedDek = {
  kekProvider: string;
  kekId: string;
  kekVersion: string;
  bytes: Buffer;
};

export type KeyOperation = { deadline: number; signal: AbortSignal };

export interface KekProvider {
  readonly provider: string;
  readonly keyId: string;
  readonly keyVersion: string;

  wrap(dek: Buffer, ctx: SecretContext, operation?: KeyOperation): Promise<WrappedDek>;
  unwrap(wrapped: WrappedDek, ctx: SecretContext, operation?: KeyOperation): Promise<Buffer>;
}

export const DEK_BYTES = 32;

export class KekUnavailableError extends Error {
  override readonly name: string = 'KekUnavailableError';

  readonly uncertain: boolean;

  constructor(message: string, uncertain = false) {
    super(message);
    this.uncertain = uncertain;
  }
}

export class KekCancelledError extends KekUnavailableError {
  override readonly name = 'KekCancelledError';

  constructor(uncertain = false) {
    super('key operation was cancelled', uncertain);
  }
}

export class KekRefusedError extends KekUnavailableError {
  override readonly name = 'KekRefusedError';
}

export class KekBadClaimError extends Error {
  override readonly name = 'KekBadClaimError';
}
