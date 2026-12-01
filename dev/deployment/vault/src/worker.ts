// The vault Worker `pnpm dev` runs beside the app, as examples/workers does.
import { postgres, vault } from '@coffre/vault/cloudflare';

// The signer's Durable Object, configured as the vault below is: ../wrangler.jsonc binds it as SIGNER.
export { CoffreSigner } from '@coffre/vault/cloudflare';

type Env = {
  VAULT_HYPERDRIVE: { connectionString: string };
  COFFRE_VAULT_KEY_ID: string;
  COFFRE_VAULT_KEY: string;
  COFFRE_OWNERS: string;
  COFFRE_DEV_PASSKEYS?: 'off' | 'optional' | 'required';
};

export default vault((env: Env) => ({
  database: postgres(env.VAULT_HYPERDRIVE),
  kek: { id: env.COFFRE_VAULT_KEY_ID, key: env.COFFRE_VAULT_KEY },
  owners: env.COFFRE_OWNERS.split(','),
  // dev/start.sh's COFFRE_DEV_PASSKEYS, off unless set: a passkey needs localhost or HTTPS, never 127.0.0.1.
  passkeys: env.COFFRE_DEV_PASSKEYS ?? 'off',
  // The app's signin({ workloads }), said to the vault too: null refuses every CI run.
  workloads: {},
}));
