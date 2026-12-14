import { once } from 'node:events';
import { createServer } from 'node:http';
import { github, signin, type Auth } from '@coffre/core/identity';
import type { Vault } from '@coffre/core/vault';
import { createDatabase, type Database } from '@coffre/db';
import { checkDatabaseUrl, postgresClient } from '@coffre/db/connect';
import { APP_URL, openConfiguredVault, type TestVault } from '@coffre/vault/testing';

import type { PageContext } from '../src/scope.ts';
import { resolveConfig } from '../src/config.ts';
import { createRuntime } from '../src/runtime.ts';
import type { Gates } from '../src/gate.ts';
import type { CoffrePlugin, Routes, SocketSession } from '../src/plugins.ts';
import { requestScope } from '../src/scope.ts';
import { admitSocket } from '../src/socket-admission.ts';
import { FetchRefused, type WorkloadTransport } from '../src/workloads/transport.ts';
import { watched } from './db/postgres-pool.ts';

export const PUBLIC_URL = 'https://secrets.acme.example';
export const SESSION = '__Host-coffre_session';

export type TestApp = {
  world: TestVault;
  vault: Vault;
  routes: Routes;
  calls: string[];
  inputs: unknown[];
  beforeChange: { next: ((input: unknown) => Promise<void>) | null };
  readonly statements: number;
  executed: unknown[];
  answered: unknown[][];
  tracked: Promise<unknown>[];
  readonly sent: { readonly statements: number; readonly rows: number };
  request(path: string, init?: RequestInit): Promise<Response>;
  socket(path: string, init?: RequestInit): Promise<Response | SocketSession>;
  render<T>(init: RequestInit, page: (context: PageContext) => Promise<T>): Promise<Response>;
  close(): Promise<void>;
};

const FETCHES_NOTHING: WorkloadTransport = { json: (url) => Promise.reject(new FetchRefused(url, "this test fetches nothing")) };

export async function openApp({ database, publicUrl = PUBLIC_URL, auth = signin({ providers: [github({ clientId: 'gh-id', clientSecret: 'gh-secret' })] }), transport, workloads, passkeys, gates = null, plugins }: { database?: string; publicUrl?: string; auth?: Auth; passkeys?: 'off' | 'required' | 'optional'; transport?: WorkloadTransport; workloads?: { noReads?: boolean; useOnly?: boolean }; gates?: Gates | null; plugins?: readonly CoffrePlugin[] } = {}): Promise<TestApp> {
  const { world, vault } = await openConfiguredVault({ ...(passkeys === undefined ? {} : { passkeys }), kek: { id: 'app-test', key: Buffer.alloc(32, 9).toString('base64') }, owners: ['root@acme.example'], workloads: workloads ?? null });
  const url = new URL(APP_URL);
  if (database !== undefined) url.pathname = `/${database}`;
  checkDatabaseUrl(url.href);
  const sent = { statements: 0, rows: 0 };
  const client = watched(postgresClient(url.href, { max: 10, idle_timeout: 10 }), ({ rows }) => {
    sent.statements += 1;
    sent.rows += rows;
  });
  const app = { db: createDatabase(client), close: () => client.end() };
  const calls: string[] = [];
  const inputs: unknown[] = [];
  let statements = 0;
  const executed: unknown[] = [];
  const answered: unknown[][] = [];
  const counted = new Proxy(app.db, {
    get(target, name) {
      const member = target[name as keyof typeof target] as unknown;
      if (typeof member !== 'function' || !['execute', 'select', 'insert', 'update', 'delete', 'transaction'].includes(String(name))) return member;
      return (...args: unknown[]) => {
        statements += 1;
        const result = member.apply(target, args);
        if (name !== 'execute') return result;
        executed.push(args[0]);
        const at = answered.push([]) - 1;
        return (result as Promise<Iterable<unknown>>).then((rows) => {
          answered[at] = [...rows];
          return rows;
        });
      };
    },
  }) as Database;
  const beforeChange: TestApp['beforeChange'] = { next: null };
  const recorded = new Proxy(vault, {
    get: (target, name: keyof Vault) => async (input: never) => {
      calls.push(name);
      inputs.push(input);
      const before = name === 'change' ? beforeChange.next : null;
      if (before !== null) {
        beforeChange.next = null;
        await before(input);
      }
      // Safety: The recorder forwards the unchanged input to the selected Vault method.
      return (target[name] as (input: never) => ReturnType<Vault[keyof Vault]>)(input);
    },
  });
  const config = resolveConfig({
    publicUrl,
    vault: recorded,
    auth,
    auditChainKey: Buffer.alloc(32, 3).toString('base64'),
    ...(plugins === undefined ? {} : { plugins }),
  });
  const tracked: Promise<unknown>[] = [];
  const runtime = createRuntime(config, counted, recorded, { transport: transport ?? FETCHES_NOTHING, gates });
  const scope = requestScope(runtime, () => '192.0.2.7', (work) => tracked.push(work));
  return {
    world,
    vault,
    routes: runtime.routes,
    calls,
    inputs,
    beforeChange,
    get statements() {
      return statements;
    },
    executed,
    answered,
    tracked,
    sent,
    request(path, init) {
      const request = new Request(/^https?:\/\//.test(path) ? path : `${publicUrl}${path}`, init);
      return scope.respond(request, (page) => page.coffre.route(request));
    },
    socket(path, init) {
      return admitSocket(new Request(`${publicUrl}${path}`, init), runtime, '192.0.2.7', { track: (work) => tracked.push(work) });
    },
    render(init, page) {
      return scope.respond(new Request(`${publicUrl}/projects`, init), async (context) => Response.json(await page(context)));
    },
    close: async () => void (await Promise.all([app.close(), world.close()])),
  };
}

export async function listening(app: Pick<TestApp, 'request'>): Promise<{ origin: string; close: () => Promise<void> }> {
  const server = createServer((req, res) => {
    void (async () => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    const headers = new Headers();
    for (const [name, value] of Object.entries(req.headers)) if (typeof value === 'string') headers.set(name, value);
    const answered = await app.request(req.url!, { method: req.method!, headers, ...(chunks.length === 0 ? {} : { body: Buffer.concat(chunks) }) });
    res.writeHead(answered.status, Object.fromEntries(answered.headers)).end(Buffer.from(await answered.arrayBuffer()));
    })();
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address() as { port: number };
  return { origin: `http://127.0.0.1:${port}`, close: () => new Promise((resolve) => (server.close(() => resolve()), server.closeAllConnections())) };
}
