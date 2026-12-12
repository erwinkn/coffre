import { pluginContext } from '../plugin-context.ts';
import { CoffreError } from '@coffre/client';

import { forwardSocket, socketsObject, type SocketsNamespace } from '../../src/cloudflare-sockets.ts';
import { inTime } from '../../src/socket-admission.ts';
import type { WorkersSocket } from '../../src/workers-socket.ts';
import { credentialProxy, postgres, type Network } from '../../src/plugins/credential-proxy.ts';

type Env = { SOCKETS: SocketsNamespace; DATABASE_URL: string };

const REVOKED = `coffre_use_${'r'.repeat(43)}`;

const REFUSED = `coffre_use_${'f'.repeat(43)}`;

const SLOW = `coffre_use_${'s'.repeat(43)}`;

const TURNS = `coffre_use_${'t'.repeat(43)}`;

const TOGETHER = `coffre_use_${'g'.repeat(43)}`;

const LOADED = `coffre_use_${'l'.repeat(43)}`;

const REPLICA = '10.9.8.7';

let together = 0;
let warm = false;
const most = { cold: 0, warm: 0 };

export const CoffreSockets = socketsObject<Env>((env) => {
  const port = Number(new URL(env.DATABASE_URL).port);
  const network: Network = {
    connect: async (address) => {
      if (address !== `${REPLICA}:5432`) throw new Error(`the binding reaches ${REPLICA}:5432 only, not ${address}`);
      const { connect } = (await import('cloudflare:sockets' as string)) as { connect: (address: { hostname: string; port: number }) => WorkersSocket };
      return connect({ hostname: '127.0.0.1', port });
    },
  };
  const stalled: Network = {
    connect: () => ({
      readable: new ReadableStream(),
      writable: new WritableStream({ write: () => new Promise(() => undefined) }),
      opened: Promise.resolve(),
      closed: new Promise(() => undefined),
      close: async () => undefined,
      startTls: () => {
        throw new Error('plaintext only');
      },
    }),
  };
  const proxy = credentialProxy({
    credentials: {},
    tunnels: {
      db: postgres('DATABASE_URL'),
      replica: postgres('REPLICA_URL', { hosts: [REPLICA], connect: network }),
      stall: postgres('STALL_URL', { hosts: ['10.9.8.9'], connect: stalled }),
    },
    insecureUpstreams: true,
    recheckSeconds: 0.5,
  });
  const uses = new Map<string, number>();
  let refusals = 0;
  let reading: Promise<void> = Promise.resolve();
  const real = new URL(env.DATABASE_URL);
  const replica = `postgres://${real.username}:${real.password}@${REPLICA}:5432${real.pathname}?sslmode=disable`;
  const coffre = pluginContext({
    publicUrl: 'https://secrets.acme.example',
    workload: async () => null,
    handle: async (handle: string) => {
      await new Promise((resolve) => setTimeout(resolve, handle === LOADED ? 20_000 : 20));
      if (handle === REFUSED && (refusals += 1) <= 33) throw new CoffreError(401, 'unauthorized', 'not yet');
      return { expiresAt: new Date(Date.now() + 3_600_000).toISOString(), paths: ['market/dev'] };
    },
    use: async (handle) => {
      if (typeof handle !== 'string') throw new Error('expected a handle');
      if (handle === TURNS) await (reading = reading.then(() => new Promise((resolve) => setTimeout(resolve, 500))));
      if (asked(handle) > 3) throw new CoffreError(401, 'unauthorized', 'the handle was revoked');
      return {
        values: { DATABASE_URL: `${env.DATABASE_URL}?sslmode=disable`, REPLICA_URL: replica, STALL_URL: 'postgres://u:p@10.9.8.9:5432/d?sslmode=disable' },
        plain: [],
        expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
        environment: { path: 'market/dev', personal: false },
        workload: null,
      };
    },
    stands: async (handle) => typeof handle === 'string' && asked(handle) <= 3,
  });
  function asked(handle: string): number {
    if (handle !== REVOKED) return 0;
    const count = (uses.get(handle) ?? 0) + 1;
    uses.set(handle, count);
    return count;
  }
  return (request, _, hold) => {
    if (request.headers.get('authorization') === `Bearer ${TOGETHER}`) return Promise.resolve(new Response(JSON.stringify(most), { status: 409 }));
    if (request.headers.get('authorization') === `Bearer ${SLOW}`) {
      hold(new Promise((resolve) => setTimeout(resolve, 1000)));
      return Promise.resolve(new Response('coffre took too long to decide', { status: 503 }));
    }
    if (request.headers.get('authorization') !== `Bearer ${TURNS}`) return inTime(proxy.routes!.socket!(request, coffre), hold);
    const when = warm ? 'warm' : 'cold';
    most[when] = Math.max(most[when], (together += 1));
    return inTime(proxy.routes!.socket!(request, coffre), hold)
      .then((answer) => ((warm ||= !(answer instanceof Response)), answer))
      .finally(() => (together -= 1));
  };
});

export default {
  fetch: (request: Request, env: Env) => forwardSocket(request, env.SOCKETS),
};
