// A raw sign in workerd, as on Cloudflare (`credential-proxy-sign-workers.test.ts`): the credential proxy's own route,
// with an `hmac()` signer whose `maxBytes` is the ceiling, 12 MiB, and a stand-in for coffre's side that opens
// the secret the suite gives it (`SUMSUB_SECRET_KEY`) for any handle. The body is read as the platform gives it.
import type { PluginContext, UseAsked } from '../../src/plugins.ts';
import { aesGcm, credentialProxy, hmac, privateKey } from '../../src/plugins/credential-proxy.ts';

type Env = { SUMSUB_SECRET_KEY: string; ED_PRIVATE_KEY: string; P256_PRIVATE_KEY: string; AES_ROOT_KEY: string };

const proxy = credentialProxy({
  credentials: {},
  signers: {
    'sumsub-key': hmac('SUMSUB_SECRET_KEY', { encoding: 'hex', maxBytes: 12 * 1024 * 1024 }),
    'hkdf-mac': hmac('SUMSUB_SECRET_KEY', { encoding: 'hex', hkdf: true }),
    'auth-key': privateKey('AUTH_PRIVATE_KEY'),
  },
  ciphers: {
    'hkdf-cipher': aesGcm('AES_ROOT_KEY', { keyEncoding: 'hex', hkdf: true }),
  },
});

const contextOf = (env: Env) =>
  ({
    publicUrl: 'https://secrets.acme.example',
    // A handle's request is no workload's.
    workload: async () => null,
    use: async (_caller: unknown, asked: UseAsked) => {
      const expiresAt = new Date(Date.now() + 3_600_000).toISOString();
      if (asked.keys[0] === 'AUTH_PRIVATE_KEY') {
        const live = [
          { value: env.ED_PRIVATE_KEY, version: 2, currentVersion: 2, plain: false },
          { value: env.P256_PRIVATE_KEY, version: 1, currentVersion: 2, plain: false },
        ];
        return {
          values: { AUTH_PRIVATE_KEY: env.ED_PRIVATE_KEY },
          plain: [],
          versions: { AUTH_PRIVATE_KEY: { version: 2, currentVersion: 2 } },
          live: { AUTH_PRIVATE_KEY: live },
          environment: { path: 'market/dev', personal: false },
          expiresAt,
          workload: null,
        };
      }
      const key = asked.keys[0]!;
      const value = key === 'AES_ROOT_KEY' ? env.AES_ROOT_KEY : env.SUMSUB_SECRET_KEY;
      return {
        values: { [key]: value },
        plain: [],
        versions: { [key]: { version: 1, currentVersion: 1 } },
        live: { [key]: [{ value, version: 1, currentVersion: 1, plain: false }] },
        environment: { path: 'market/dev', personal: false },
        expiresAt,
        workload: null,
      };
    },
  }) as unknown as PluginContext;

export default {
  fetch: (request: Request, env: Env) => proxy.routes!.fetch(request, contextOf(env)),
};
