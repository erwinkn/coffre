import type { Vault } from '@coffre/core/vault';

export function refusingVault(asked: string[] = []): Vault {
  const unexpected = (method: keyof Vault) => async () => {
    asked.push(method);
    throw new Error(`the vault was asked ${method}`);
  };
  return {
    use: unexpected('use'),
    peek: unexpected('peek'),
    change: unexpected('change'),
    weigh: unexpected('weigh'),
    caller: unexpected('caller'),
    about: unexpected('about'),
  };
}
