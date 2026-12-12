import { createDatabase } from '@coffre/db';
import { HyperdrivePool, type PostgresDatabase } from '@coffre/db/hyperdrive';

import { cloudflareSourceIp } from './auth.ts';
import { CoffreGates, workersGates, type GatesNamespace } from './cloudflare-gates.ts';
import { forwardSocket, IDLE_DATABASE_MS, socketsObject, type SocketsNamespace } from './cloudflare-sockets.ts';
import { resolveConfig, type CoffreConfig, type ResolvedConfig } from './config.ts';
import type { Gates } from './gate.ts';
import { takesSocket } from './plugins.ts';
import { createRuntime } from './runtime.ts';
import { requestScope, type CoffreContext } from './scope.ts';
import { admitSocket } from './socket-admission.ts';
import { workloadEntrypoint, type WorkloadEntrypoint } from './cloudflare-workload.ts';
import { fetchTransport } from './workloads/transport.ts';

export { postgres, type PostgresDatabase } from '@coffre/db/hyperdrive';

export type WorkersConfig = CoffreConfig & {
  database: PostgresDatabase;
  gates?: GatesNamespace;
  sockets?: SocketsNamespace;
};

export type WaitUntil = { waitUntil(promise: Promise<unknown>): void };

class CoffreAnchor {}

export type CoffreWorker<Env> = {
  request(env: Env, ctx: WaitUntil): CoffreContext;
  scheduled(controller: unknown, env: Env, ctx: WaitUntil): Promise<void>;
  upgrade(request: Request, env: Env): Promise<Response> | null;
  Sockets: ReturnType<typeof socketsObject<Env>>;
  Anchor: typeof CoffreAnchor;
  Gates: typeof CoffreGates;
  Workload: WorkloadEntrypoint<Env>;
};

export function createCoffre<Env>(configure: (env: Env) => WorkersConfig): CoffreWorker<Env> {
  const configs = new WeakMap<object, { config: WorkersConfig; resolved: ResolvedConfig; gates: Gates | null }>();

  function configured(env: Env) {
    let entry = configs.get(env as object);
    if (entry === undefined) {
      const config = configure(env);
      entry = { config, resolved: resolveConfig(config), gates: config.gates === undefined ? null : workersGates(config.gates) };
      configs.set(env as object, entry);
    }
    return entry;
  }

  return {
    request(env, ctx) {
      const entry = configured(env);
      const pool = new HyperdrivePool(entry.config.database.hyperdrive.connectionString);
      const runtime = createRuntime(entry.resolved, createDatabase(pool), entry.config.vault, { transport: fetchTransport(), gates: entry.gates });
      const left: Promise<unknown>[] = [];
      let closing: Promise<void> | undefined;
      const close = (work: Promise<unknown>) => {
        left.push(work);
        closing ??= (async () => {
          while (left.length > 0) await Promise.allSettled(left.splice(0));
          await pool.end();
        })();
        ctx.waitUntil(closing);
      };
      return { coffre: requestScope(runtime, cloudflareSourceIp, close) };
    },
    async scheduled() {},
    upgrade(request, env) {
      if (request.headers.get('upgrade')?.toLowerCase() !== 'websocket') return null;
      const { config, resolved } = configured(env);
      if (!takesSocket(request, resolved.plugins)) return null;
      if (config.sockets === undefined) return Promise.resolve(new Response('this deployment hosts no WebSockets: its configuration names no sockets binding', { status: 501 }));
      return forwardSocket(request, config.sockets);
    },
    Sockets: socketsObject<Env>((env, state) => {
      const { config, resolved, gates } = configured(env);
      const pool = new HyperdrivePool(config.database.hyperdrive.connectionString, { closeIdleMs: IDLE_DATABASE_MS });
      const runtime = createRuntime(resolved, createDatabase(pool), config.vault, { transport: fetchTransport(), gates });
      return (request, sourceIp, hold) => admitSocket(request, runtime, sourceIp, { hold, track: (work) => state.waitUntil(work) });
    }),
    Anchor: CoffreAnchor,
    Gates: CoffreGates,
    Workload: workloadEntrypoint<Env>((env) => {
      const { config, resolved, gates } = configured(env);
      const pool = new HyperdrivePool(config.database.hyperdrive.connectionString);
      return { runtime: createRuntime(resolved, createDatabase(pool), config.vault, { transport: fetchTransport(), gates }), end: () => pool.end().then(() => {}) };
    }),
  };
}
