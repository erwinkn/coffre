import { cloudflareSourceIp } from './auth.ts';
import type { Connect, Pipe, SocketSession } from './plugins.ts';
import { workersSocket, type WorkersSocket } from './workers-socket.ts';

export type SocketsNamespace<Id = unknown> = {
  idFromName(name: string): Id;
  get(id: Id): { fetch(request: Request): Promise<Response> };
};

type ObjectState = { waitUntil(promise: Promise<unknown>): void };

export type Admit = (request: Request, sourceIp: string | null, hold: (deciding: Promise<unknown>) => void) => Promise<Response | SocketSession>;

export const FLOW = 'coffre-tunnel-flow';
const WINDOW = 1024 * 1024;
const MOST_HELD = 2 * WINDOW;
const MOST_SESSIONS = 32;
const MOST_DECIDING_MS = 60_000;
const COUNT_EVERY = 128 * 1024;
const ADMITTING = 4;
const MOST_WAITING_MS = 15_000;

export async function forwardSocket(request: Request, sockets: SocketsNamespace): Promise<Response> {
  const refused = refusal(request);
  if (refused !== null) return refused;
  const [, scheme, token] = CREDENTIAL.exec(request.headers.get('authorization')!)!;
  const segments = new URL(request.url).pathname.split('/').map((segment) => {
    try {
      return decodeURIComponent(segment);
    } catch {
      return segment;
    }
  });
  const named = scheme!.toLowerCase() === 'bearer' ? `${JSON.stringify(segments)}\n${token}` : `${JSON.stringify(segments)}\ndpop\n${token}`;
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(named));
  const name = [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
  return sockets.get(sockets.idFromName(name)).fetch(request);
}

const CREDENTIAL = /^(Bearer|DPoP)\s+(\S+)$/i;

function refusal(request: Request): Response | null {
  if (request.headers.get(FLOW) !== 'credit') {
    return new Response(`this coffre's WebSockets pace their bytes (${FLOW}: credit), as coffre 0.11 and later do: update the CLI`, { status: 426 });
  }
  if (!CREDENTIAL.test(request.headers.get('authorization') ?? '')) return new Response('send a bearer token, or a workload\'s session with its proof', { status: 401 });
  return null;
}

export const IDLE_DATABASE_MS = 10_000;

export function socketsObject<Env>(admission: (env: Env, state: ObjectState) => Admit) {
  return class CoffreSockets {
    readonly #state: ObjectState;
    readonly #env: Env;
    #admit: Admit | undefined;
    #open = 0;
    #admitting = 0;
    readonly #waiting: (() => void)[] = [];
    #warm = false;
    #stalled = false;
    constructor(state: ObjectState, env: Env) {
      this.#state = state;
      this.#env = env;
    }
    async fetch(request: Request): Promise<Response> {
      const refused = refusal(request);
      if (refused !== null) return refused;
      if (this.#open >= MOST_SESSIONS) {
        return new Response(`this run holds ${MOST_SESSIONS} connections here already, each up to three windows of the object's memory: close some, or make the pool smaller`, { status: 503 });
      }
      this.#open += 1;
      let session: Promise<void> | undefined;
      let deciding: Promise<unknown> = Promise.resolve();
      await this.#turn();
      try {
        this.#admit ??= admission(this.#env, this.#state);
        const answer = await this.#admit(request, cloudflareSourceIp(request), (decided) => {
          deciding = decided;
        });
        if (answer instanceof Response) return answer;
        this.#warm = true;
        const pair = new (globalThis as typeof globalThis & { WebSocketPair: new () => Record<0 | 1, WorkersWebSocket> }).WebSocketPair();
        const server = pair[1];
        server.accept();
        server.binaryType = 'arraybuffer';
        const client = fromWebSocket(server);
        session = Promise.resolve()
          .then(() => answer(client, connect))
          .catch(() => undefined)
          .finally(() => {
            this.#open -= 1;
            client.close();
          });
        this.#state.waitUntil(session);
        return new Response(null, { status: 101, webSocket: pair[0] } as ResponseInit);
      } finally {
        this.#next();
        if (session === undefined) {
          let late: ReturnType<typeof setTimeout> | undefined;
          const free = () => {
            clearTimeout(late);
            this.#open -= 1;
          };
          void Promise.race([deciding, new Promise<void>((resolve) => (late = setTimeout(resolve, MOST_DECIDING_MS)))]).then(free, free);
        }
      }
    }
    #allowed(): number {
      return this.#warm || this.#stalled ? ADMITTING : 1;
    }
    async #turn(): Promise<void> {
      if (this.#admitting < this.#allowed()) {
        this.#admitting += 1;
        return;
      }
      let late: ReturnType<typeof setTimeout> | undefined;
      let given!: () => void;
      const turn = new Promise<void>((resolve) => (given = resolve));
      this.#waiting.push(given);
      const waited = await Promise.race([turn.then(() => false), new Promise<boolean>((resolve) => (late = setTimeout(() => resolve(true), MOST_WAITING_MS)))]);
      clearTimeout(late);
      if (!waited) return;
      this.#stalled = true;
      this.#give();
      await turn;
    }
    #next(): void {
      this.#admitting -= 1;
      this.#give();
    }
    #give(): void {
      while (this.#waiting.length > 0 && this.#admitting < this.#allowed()) {
        this.#admitting += 1;
        this.#waiting.shift()!();
      }
    }
  };
}

export type WorkersWebSocket = {
  accept(): void;
  binaryType: 'blob' | 'arraybuffer';
  send(data: Uint8Array | string): void;
  close(code?: number, reason?: string): void;
  addEventListener(type: 'message', listener: (event: { data: ArrayBuffer | string }) => void): void;
  addEventListener(type: 'close' | 'error', listener: () => void): void;
};

export function fromWebSocket(ws: WorkersWebSocket): Pipe {
  let ended!: () => void;
  const closed = new Promise<void>((resolve) => (ended = resolve));
  let done = false;
  const queue: Uint8Array[] = [];
  let queued = 0;
  let taken = 0;
  let uncounted = 0;
  let arrived: (() => void) | null = null;
  let counted: (() => void) | null = null;
  const wake = () => {
    arrived?.();
    counted?.();
    arrived = counted = null;
  };
  const end = (code: number | null = 1000, reason?: string) => {
    if (done) return;
    done = true;
    try {
      if (code !== null) ws.close(code, reason);
    } catch {
      return;
    } finally {
      wake();
      ended();
    }
  };
  ws.addEventListener('message', ({ data }) => {
    if (done) return;
    if (typeof data === 'string') {
      const count = Number(data);
      if (!/^\d{1,10}$/.test(data) || count > uncounted) return end(1008, 'a count of bytes it was not sent');
      uncounted -= count;
      wake();
      return;
    }
    if (data.byteLength === 0) return;
    if (queued + taken + data.byteLength > MOST_HELD) return end(1008, 'past its window');
    queue.push(new Uint8Array(data));
    queued += data.byteLength;
    wake();
  });
  ws.addEventListener('close', () => end(null));
  ws.addEventListener('error', () => end(null));
  ws.send('0');
  const readable = new ReadableStream<Uint8Array>(
    {
      async pull(controller) {
        while (queue.length === 0 && !done) await new Promise<void>((resolve) => (arrived = resolve));
        const chunk = queue.shift();
        if (chunk === undefined) return controller.close();
        queued -= chunk.length;
        controller.enqueue(chunk);
        taken += chunk.length;
        if (taken < COUNT_EVERY) return;
        try {
          ws.send(String(taken));
          taken = 0;
        } catch {
          end();
        }
      },
      cancel: () => end(),
    },
    { highWaterMark: 0 },
  );
  const writable = new WritableStream<Uint8Array>({
    async write(chunk) {
      while (uncounted >= WINDOW && !done) await new Promise<void>((resolve) => (counted = resolve));
      if (done) throw new Error('the WebSocket closed');
      ws.send(chunk);
      uncounted += chunk.length;
    },
    close: () => end(),
    abort: () => end(),
  });
  return { readable, writable, close: () => end(), closed };
}

const connect: Connect = async (host, port, signal) => {
  if (signal?.aborted) throw new Error('the session ended');
  const { connect: tcp } = (await import('cloudflare:sockets' as string)) as { connect: (address: { hostname: string; port: number }, options: { secureTransport: 'starttls' }) => WorkersSocket };
  return workersSocket(tcp({ hostname: host, port }, { secureTransport: 'starttls' }), signal);
};
