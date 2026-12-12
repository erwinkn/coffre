import type { IncomingMessage } from 'node:http';
import type { Duplex } from 'node:stream';

import { openDatabase } from '@coffre/db/connect';
import { migrateDatabase } from '@coffre/db/migrate';

import { runScheduled, settleKey, walkAuditBacklog } from './app.ts';
import { resolveConfig, type CoffreConfig } from './config.ts';
import { processGates } from './gate.ts';
import { logged } from '@coffre/db/dialect';
import { upgrade } from './node-sockets.ts';
import { createRuntime, type CoffreRuntime } from './runtime.ts';
import { requestScope, type CoffreContext } from './scope.ts';
import { nodeTransport } from './workloads/node-transport.ts';

export * from './index.ts';
export type { CoffreContext, CoffreRequest, PageContext, Preferences } from './scope.ts';
export { processLimits } from './workloads/limits.ts';

export function migrate(database: string): Promise<void> {
  return migrateDatabase(database);
}

export type CoffreNode = {
  request(request: Request): CoffreContext;
  schedule(): void;
  upgrade(request: IncomingMessage, socket: Duplex, head: Buffer): void;
};

const SCHEDULE_MINUTES = 5;

const BACKLOG_WALKS = 100;

const BACKLOG_MARGIN_MS = 30_000;

export function createCoffre(config: NodeConfig): CoffreNode {
  const resolved = checkNodeConfig(config);
  let runtime: Promise<CoffreRuntime> | undefined;
  const ready = () =>
    (runtime ??= openDatabase(config.database).then((database) => {
      const rt = createRuntime(resolved, database.db, config.vault, nodeTransport(), undefined, processGates());
      void settleKey(rt);
      return rt;
    }));
  let timer: NodeJS.Timeout | undefined;
  return {
    request(request) {
      const sourceIp = (request as { ip?: string }).ip ?? null;
      const scope = ready().then((rt) => requestScope(rt, () => sourceIp));
      return {
        coffre: {
          route: async (req) => (await scope).route(req),
          respond: async (req, render) => (await scope).respond(req, render),
        },
      };
    },
    upgrade(incoming, socket, head) {
      socket.on('error', () => socket.destroy());
      ready()
        .then((rt) => upgrade(rt, incoming, socket, head))
        .catch((error: unknown) => {
          console.error('a WebSocket failed', logged(error));
          socket.destroy();
        });
    },
    schedule() {
      if (timer !== undefined) return;
      const tick = () => {
        const until = Date.now() + SCHEDULE_MINUTES * 60_000 - BACKLOG_MARGIN_MS;
        return ready()
          .then(async (rt) => {
            const ran = await runScheduled(rt).then(() => null, (error: unknown) => error);
            await walkAuditBacklog(rt, BACKLOG_WALKS, until).catch((error: unknown) => console.error('the audit backlog could not be walked', logged(error)));
            if (ran !== null) throw ran;
          })
          .catch((error: unknown) => console.error('scheduled job failed', logged(error)));
      };
      void tick();
      timer = setInterval(tick, SCHEDULE_MINUTES * 60_000);
      timer.unref();
    },
  };
}

export type NodeConfig = CoffreConfig & {
  database: string;
  clientAddress?: (request: Request) => string | null;
};

function checkNodeConfig(options: NodeConfig) {
  const config = resolveConfig(options);
  if (typeof options.database !== 'string' || options.database.length === 0) {
    throw new Error('database must be a URL: postgres://…');
  }
  return config;
}
