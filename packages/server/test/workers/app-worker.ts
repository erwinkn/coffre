import type { CoffreBinding } from '@coffre/client/workload';
import { github, signin } from '@coffre/core/identity';
import { derivedSigningKey, KekUnavailableError, LocalKekProvider, type KekProvider } from '@coffre/core/kek';
import { postgres as vaultDatabase, vault } from '@coffre/vault/cloudflare';

import { createCoffre, postgres, type GatesNamespace, type SocketsNamespace, type Vault as VaultBinding, type WaitUntil } from '../../src/cloudflare.ts';
import { credentialProxy, postgres as tunnel } from '../../src/plugins/credential-proxy.ts';
import { vaultKv } from '../../src/plugins/vault-kv.ts';
import { processLimits } from '../../src/workloads/limits.ts';
import { credentials } from './credentials.ts';

export { CoffreSigner } from '@coffre/vault/cloudflare';

type Env = {
  HYPERDRIVE: { connectionString: string };
  VAULT_HYPERDRIVE: { connectionString: string };
  APP_KEY: string;
  VAULT_KEY: string;
  VAULT: VaultBinding;
  GATES: GatesNamespace;
  SOCKETS: SocketsNamespace;
  COFFRE_EDGE: CoffreBinding;
  COFFRE_TOKEN_EDGE: CoffreBinding;
  COFFRE_KEYS: CoffreBinding;
  COFFRE_GHOST: CoffreBinding;
  COFFRE_NO_PROPS: CoffreBinding;
};

const outage = { answers: Infinity, calls: 0 };

function keyService(key: string): KekProvider {
  const local = LocalKekProvider.fromBase64(key, 'app-workers-test');
  const call = <T>(run: () => Promise<T>): Promise<T> => {
    outage.calls += 1;
    if (outage.answers-- > 0) return run();
    outage.answers = Infinity;
    return Promise.reject(new KekUnavailableError('KMS Decrypt failed 3 times: KMSInternalException'));
  };
  return {
    provider: local.provider, keyId: local.keyId, keyVersion: local.keyVersion,
    wrap: (...args) => call(() => local.wrap(...args)),
    unwrap: (...args) => call(() => local.unwrap(...args)),
  };
}

export const Vault = vault((env: Env) => ({
  database: vaultDatabase(env.VAULT_HYPERDRIVE as never),
  kek: keyService(env.VAULT_KEY),
  signingKey: derivedSigningKey(Buffer.from(env.VAULT_KEY, 'base64')).toString('base64'),
  owners: ['root@acme.example'],
  workloads: {},
}));

const coffre = createCoffre((env: Env) => ({
  publicUrl: 'https://secrets.acme.example',
  database: postgres(env.HYPERDRIVE as never),
  vault: env.VAULT,
  auth: signin({ providers: [github({ clientId: 'gh-id', clientSecret: 'gh-secret' })], workloads: { limits: processLimits() } }),
  auditChainKey: env.APP_KEY,
  gates: env.GATES,
  sockets: env.SOCKETS,
  plugins: [
    credentialProxy({
      ...credentials,
      tunnels: { db: tunnel('TUNNEL_URL') },
      insecureUpstreams: true,
      recheckSeconds: 1,
    }),
    vaultKv(),
  ],
}));

export const CoffreGates = coffre.Gates;
export const CoffreSockets = coffre.Sockets;
export const CoffreWorkload = coffre.Workload;

export default {
  async fetch(request: Request, env: Env, ctx: WaitUntil): Promise<Response> {
    if (new URL(request.url).pathname === '/key-service') {
      if (request.method === 'POST') Object.assign(outage, { answers: Number(await request.text()), calls: 0 });
      return Response.json({ calls: outage.calls });
    }
    const through = /^\/as\/([A-Z_]+)(\/.*)$/.exec(new URL(request.url).pathname);
    if (through !== null) {
      const binding = env[through[1] as keyof Env] as CoffreBinding;
      return binding.fetch(new Request(`https://coffre${through[2]}${new URL(request.url).search}`, request));
    }
    const rpc = /^\/rpc\/([A-Z_]+)$/.exec(new URL(request.url).pathname);
    if (rpc !== null) {
      const text = await request.text();
      let call;
      try {
        call = JSON.parse(text, (_, value: unknown) => {
          if (typeof value !== 'object' || value === null) return value;
          if ('bytes' in value) return new Uint8Array(Buffer.from(value.bytes as string, 'base64'));
          return 'number' in value ? Number(value.number) : value;
        });
      } catch {
        return new Response('invalid RPC request', { status: 400 });
      }
      const { method, args } = call as { method: 'sign' | 'verify' | 'presign' | 'jwks' | 'encrypt' | 'decrypt' | 'rewrap' | 'signBatch' | 'verifyBatch' | 'encryptBatch' | 'decryptBatch' | 'rewrapBatch'; args: unknown[] };
      const binding = env[rpc[1] as keyof Env] as CoffreBinding;
      try {
        const value = await (binding[method] as (...args: unknown[]) => ReturnType<CoffreBinding[typeof method]>)(...args);
        const body = JSON.stringify({ value }, (_, v: unknown) => (v instanceof Uint8Array ? { bytes: Buffer.from(v).toString('base64') } : v));
        return new Response(body, { headers: { 'content-type': 'application/json' } });
      } catch (error) {
        const { name, message, status, code, reason } = error as Error & { status?: number; code?: string; reason?: string };
        return Response.json({ thrown: { name, message, status, code, reason } });
      }
    }
    const socket = coffre.upgrade(request, env);
    if (socket !== null) return socket;
    const scope = coffre.request(env, ctx).coffre;
    return scope.respond(request, async (page) => {
      if (new URL(request.url).pathname !== '/page') return scope.route(request);
      const [first, second] = await Promise.all([page.client.me(), page.client.me()]);
      return Response.json({ who: first.principal.id, same: JSON.stringify(first) === JSON.stringify(second) });
    });
  },
};
