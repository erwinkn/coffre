// The vault Worker: the keys, and the members and grants, which it decides
// on in the app's database through its own login. It has no route of its
// own; only the app Worker's service binding reaches it.
import { postgres, vault } from '@coffre/vault/cloudflare';

// The signer's Durable Object, configured as the vault below is: vault/wrangler.jsonc binds it as SIGNER.
export { CoffreSigner } from '@coffre/vault/cloudflare';

type Env = {
  VAULT_HYPERDRIVE: Hyperdrive;
  VAULT_KEY_ID: string;
  VAULT_KEY: string;
  OWNERS: string;
  PASSKEYS: 'off' | 'optional' | 'required';
};

export default vault((env: Env) => ({
  database: postgres(env.VAULT_HYPERDRIVE),
  kek: { id: env.VAULT_KEY_ID, key: env.VAULT_KEY },
  // After a rotation, the vault keys before it, so the data keys they wrapped
  // still open and the records signed under them before it still verify:
  // previousKeks: [{ id: 'vault-2026-04-01-k7q2xm', key: env.OLD_VAULT_KEY }],
  // The Owners of the whole instance, whatever its database says: nobody demotes them while listed.
  owners: env.OWNERS.split(',').map((email) => email.trim()),
  // Passkeys, as vault/wrangler.jsonc sets them: off, optional or required.
  passkeys: env.PASSKEYS,
  // CI runs and apps signing in as services, which app/src/coffre.ts's
  // signin({ workloads }) lets in: the vault decides on them, and with null
  // here it refuses every one. Say useOnly or noReads here as the app does.
  workloads: {},
  // The vault derives its signing key from the vault key. With a key a key
  // service holds, such as awsKms(…), it needs one of its own: signingKey: env.SIGNING_KEY.
  // After restoring a backup, a new name for the signer's object, which goes
  // on from the restored log (docs/restore.md): signerName: 'signer-2026-11-14',
}));
