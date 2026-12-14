import { createServer, type Socket } from 'node:net';

import { decodeJson, isJsonObject } from '@coffre/client';
import { upgradeHeaders, upgradeRefused, type Workload } from '@coffre/client/workload';
import { WebSocket } from 'ws';

import { messageOf, portOf } from './boundary.ts';

export type Tunnel = { key: string; url: string };

const HIGH_WATER = 1024 * 1024;

const FLOW = 'coffre-tunnel-flow';
const WINDOW = 1024 * 1024;
const COUNT_EVERY = 128 * 1024;
const KEEPALIVE_MS = 30_000;
const HANDSHAKE_MS = 70_000;

export async function listen(
  tunnel: Tunnel,
  as: string | Workload,
  { keepaliveMs = KEEPALIVE_MS, handshakeMs = HANDSHAKE_MS, address = { host: '127.0.0.1', port: 0 } } = {},
): Promise<{ url: string; close: () => void }> {
  const sockets = new Set<Socket>();
  const said = new Set<string>();
  const server = createServer((socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    const ws = new WebSocket(tunnel.url, { headers: { ...(typeof as === 'string' ? { authorization: `Bearer ${as}` } : {}), [FLOW]: 'credit' }, handshakeTimeout: handshakeMs, finishRequest: signed(as, tunnel.url) });
    carry(socket, ws, keepaliveMs);
    ws.on('unexpected-response', (request, response) => {
      if (typeof as !== 'string') upgradeRefused(as);
      let body = '';
      response.setEncoding('utf8');
      response.on('data', (chunk: string) => (body = (body + chunk).slice(0, 1000)));
      response.on('end', () => {
        const decoded = decodeJson(body);
        const detail = decoded.ok && isJsonObject(decoded.value) ? decoded.value.message : undefined;
        const message = typeof detail === 'string' ? detail : body.trim();
        const refusal = `(${response.statusCode})${message === '' ? '' : `: ${message}`}`;
        if (!said.has(refusal)) {
          said.add(refusal);
          process.stderr.write(`coffre: the tunnel for ${tunnel.key} was refused ${refusal}\n`);
        }
        request.destroy();
        socket.destroy();
      });
    });
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(address.port, address.host, () => resolve());
  });
  server.unref();
  const port = portOf(server);
  return {
    url: `postgres://app${typeof as === 'string' ? `:${encodeURIComponent(as)}` : ''}@${address.host.includes(':') ? `[${address.host}]` : address.host}:${port}/app?sslmode=disable`,
    close: () => {
      for (const socket of sockets) socket.destroy();
      server.close();
    },
  };
}

type Events = Pick<import('node:events').EventEmitter, 'on'>;
type Stream = Events & {
  destroyed: boolean;
  pause(): void;
  resume(): void;
  destroy(): void;
  write(data: Buffer, flushed: () => void): boolean;
};
type Peer = Events & Pick<WebSocket, 'bufferedAmount' | 'isPaused' | 'ping' | 'close' | 'terminate' | 'pause' | 'resume'> & {
  readyState: number;
  send(data: string, done: () => void): void;
  send(data: Buffer, options: { binary: boolean }, done: () => void): void;
};

export function carry(socket: Stream, ws: Peer, keepaliveMs: number): void {
  socket.pause();
  let pacing: boolean | null = null;
  let uncounted = 0;
  let taken = 0;
  let owed = 0;
  let answered = true;
  const held = () => ws.bufferedAmount >= HIGH_WATER || (pacing !== false && uncounted >= WINDOW);
  const count = () => {
    if (ws.readyState !== WebSocket.OPEN) return;
    ws.send(String(taken), () => undefined);
    owed -= taken;
    taken = 0;
  };
  ws.on('open', () => socket.resume());
  ws.on('pong', () => (answered = true));
  const keepalive = setInterval(() => {
    if (ws.readyState !== WebSocket.OPEN) return;
    if (!answered && !ws.isPaused) return ws.terminate();
    answered = false;
    ws.ping();
    count();
  }, keepaliveMs);
  keepalive.unref();
  socket.on('data', (chunk: Buffer) => {
    uncounted += chunk.length;
    ws.send(chunk, { binary: true }, () => {
      if (!held()) socket.resume();
    });
    if (held()) socket.pause();
  });
  ws.on('message', (data: Buffer, binary: boolean) => {
    if (!binary) {
      const text = data.toString();
      const counted = Number(text);
      if (pacing === false || !/^\d{1,10}$/.test(text) || counted > uncounted) return ws.terminate();
      pacing = true;
      uncounted -= counted;
      if (!held()) socket.resume();
      return;
    }
    if (pacing === null) {
      pacing = false;
      if (!held()) socket.resume();
    }
    owed += data.length;
    if (pacing === true && owed > 2 * WINDOW) return ws.terminate();
    if (socket.destroyed) return;
    const flushed = socket.write(data, () => {
      taken += data.length;
      if (taken >= COUNT_EVERY) count();
    });
    if (!flushed && pacing === false) ws.pause();
  });
  socket.on('drain', () => ws.resume());
  ws.on('close', () => {
    clearInterval(keepalive);
    socket.destroy();
  });
  ws.on('error', () => socket.destroy());
  socket.on('close', () => {
    clearInterval(keepalive);
    ws.close();
  });
  socket.on('error', () => ws.terminate());
}

function signed(as: string | Workload, url: string): ((request: import('node:http').ClientRequest) => void) | undefined {
  if (typeof as === 'string') return undefined;
  return (request) => {
    upgradeHeaders(as, url).then(
      (headers) => {
        for (const [name, value] of Object.entries(headers)) request.setHeader(name, value);
        request.end();
      },
      (error: unknown) => request.destroy(error instanceof Error ? error : new Error(messageOf(error))),
    );
  };
}
