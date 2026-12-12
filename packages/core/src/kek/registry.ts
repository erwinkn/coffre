import type { SecretContext } from '../context.ts';
import type { KekProvider, WrappedDek, KeyOperation } from './types.ts';

function refOf(provider: string, keyId: string): string {
  return `${provider}:${keyId}`;
}

export class KekRegistry {
  readonly #byRef = new Map<string, KekProvider>();
  readonly #primary: KekProvider;

  constructor(primary: KekProvider, additional: readonly KekProvider[] = []) {
    this.#primary = primary;
    for (const provider of [primary, ...additional]) {
      const ref = refOf(provider.provider, provider.keyId);
      if (this.#byRef.has(ref)) {
        throw new Error(`duplicate vault key in registry: ${ref}`);
      }
      this.#byRef.set(ref, provider);
    }
  }

  get primary(): KekProvider {
    return this.#primary;
  }

  get all(): KekProvider[] {
    return [...this.#byRef.values()];
  }

  providerOf(wrapped: Pick<WrappedDek, 'kekProvider' | 'kekId'>): KekProvider | undefined {
    return this.#byRef.get(refOf(wrapped.kekProvider, wrapped.kekId));
  }

  wrap(dek: Buffer, ctx: SecretContext, operation?: KeyOperation): Promise<WrappedDek> {
    return this.#primary.wrap(dek, ctx, operation);
  }

  unwrap(wrapped: WrappedDek, ctx: SecretContext, operation?: KeyOperation): Promise<Buffer> {
    const ref = refOf(wrapped.kekProvider, wrapped.kekId);
    const provider = this.#byRef.get(ref);
    if (!provider) {
      throw new Error(`no vault key configured for ${ref} (kek or previousKeks in the vault's config); cannot unwrap`);
    }
    return provider.unwrap(wrapped, ctx, operation);
  }
}
