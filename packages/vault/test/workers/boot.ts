import type { JsonObject, JsonValue } from '@coffre/core/schemas';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import type { Account, Peeked, Used } from '@coffre/core/vault';
import { unstable_dev, type Unstable_DevWorker } from 'wrangler';

export type Answer = { status: number; body: Used & { refused?: string; error?: string } };
type Written = { status: number; body: { answer?: { keys: Record<string, { version: number; nature: string }>; outcomes: JsonObject }; refused?: string; error?: string } };
type SignerStatus = { checked: number; standing: unknown[]; adopted: boolean; adoption: { at: number; error: string } | null; took: { at: number; said: string } | null; asked: number };

export type WorkerKeys = { id: string; key: string; signingKey?: string };

type Booted = { signer?: boolean; signerName?: string; ping?: true; state?: string };

export type VaultWorker = {
  reveal(bearer: string, path: string, keys: string[] | null): Promise<Answer>;
  peek(bearer: string, path: string, keys: string[] | null): Promise<{ status: number; body: Peeked }>;
  write(bearer: string, path: string, values: Record<string, string>): Promise<Written>;
  signin(account: Account, bearer: string): Promise<{ status: number; body: { answer?: { principal: string }; refused?: string; error?: string } }>;
  status(name?: string): Promise<SignerStatus>;
  object(name: string, ask: 'kept' | 'ring'): Promise<JsonValue>;
  post(path: string, body?: unknown): Promise<{ error?: string }>;
  get(path: string): Promise<JsonValue>;
  stop(): Promise<void>;
};

export async function vaultWorker(database: string, keys: WorkerKeys, { signer = true, signerName, ping, state }: Booted = {}): Promise<VaultWorker> {
  const dir = mkdtempSync(join(tmpdir(), 'coffre-vault-worker-'));
  const name = 'coffre-vault-workers-test';
  writeFileSync(
    join(dir, 'wrangler.json'),
    JSON.stringify({
      name,
      compatibility_date: '2026-08-06',
      compatibility_flags: ['nodejs_compat'],
      vars: { VAULT_KEY_ID: keys.id, VAULT_KEY: keys.key, ...(keys.signingKey === undefined ? {} : { SIGNING_KEY: keys.signingKey }), ...(signerName === undefined ? {} : { SIGNER_NAME: signerName }), ...(ping === undefined ? {} : { PING: 'true' }) },
      hyperdrive: [{ binding: 'VAULT_HYPERDRIVE', id: 'vault-workers-test', localConnectionString: database }],
      services: [{ binding: 'VAULT', service: name, entrypoint: 'Vault' }],
      durable_objects: { bindings: signer ? [{ name: 'SIGNER', class_name: 'CoffreSigner' }] : [] },
      migrations: [{ tag: 'signer', new_sqlite_classes: ['CoffreSigner'] }],
    }),
  );
  process.env.WRANGLER_BUILD_CONDITIONS = 'coffre:source,workerd,worker,browser';
  let worker: Unstable_DevWorker;
  try {
    worker = await unstable_dev(fileURLToPath(new URL('./vault-worker.ts', import.meta.url)), {
      config: join(dir, 'wrangler.json'),
      local: true, ip: '127.0.0.1', port: 0, inspectorPort: 0, ...(state === undefined ? { persist: false } : { persistTo: state }), logLevel: 'error',
      experimental: { disableExperimentalWarning: true, disableDevRegistry: true },
    });
  } catch (error) {
    rmSync(dir, { recursive: true, force: true });
    throw error;
  }
  const call = async <T>(path: string, method: string, body: unknown, bearer?: string) => {
    const response = await worker.fetch(path, { method, headers: bearer === undefined ? {} : { authorization: `Bearer ${bearer}` }, body: JSON.stringify(body), signal: AbortSignal.timeout(20_000) });
    return { status: response.status, body: (await response.json()) as T };
  };
  return {
    reveal: (bearer, path, keys) => call('/reveals', 'POST', { path, keys }, bearer),
    peek: (bearer, path, keys) => call('/reveals', 'PUT', { path, keys }, bearer),
    write: (bearer, path, values) => call('/secrets', 'PATCH', { path, values }, bearer),
    signin: (account, bearer) => call('/signin', 'POST', { account }, bearer),
    status: async (name) => (await call<SignerStatus>('/signer', 'POST', { name })).body,
    object: async (name, ask) => (await call<JsonValue>('/signer', 'POST', { name, ask })).body,
    post: async (path, body = {}) => (await call<{ error?: string }>(path, 'POST', body)).body,
    get: async (path) => (await worker.fetch(path, { signal: AbortSignal.timeout(20_000) })).json() as Promise<JsonValue>,
    async stop() {
      await worker.stop();
      rmSync(dir, { recursive: true, force: true });
    },
  };
}
