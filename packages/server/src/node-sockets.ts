import type { IncomingMessage } from 'node:http';
import { connect as tcp, type Socket as NetSocket } from 'node:net';
import { connect as tls } from 'node:tls';
import type { Duplex } from 'node:stream';

import { WebSocketServer, type WebSocket } from 'ws';

import type { Connect, Pipe, Socket } from './plugins.ts';
import type { CoffreRuntime } from './runtime.ts';
import { admitSocket } from './socket-admission.ts';

const sockets = new WebSocketServer({ noServer: true, maxPayload: 16 * 1024 * 1024 });

const FRAMING = new Set(['connection', 'content-length', 'transfer-encoding', 'keep-alive', 'upgrade']);

export async function upgrade(runtime: CoffreRuntime, incoming: IncomingMessage, socket: Duplex, head: Buffer): Promise<void> {
  const ignore = () => socket.destroy();
  socket.on('error', ignore);
  socket.once('end', ignore);
  const headers = new Headers();
  for (const [name, value] of Object.entries(incoming.headers)) if (typeof value === 'string') headers.set(name, value);
  const request = new Request(new URL(incoming.url ?? '/', runtime.publicUrl), { headers });
  const answer = await admitSocket(request, runtime, incoming.socket.remoteAddress ?? null);
  if (socket.destroyed) return;
  if (answer instanceof Response) {
    void Promise.allSettled([answer.body?.cancel()]);
    const headers = [...answer.headers].filter(([name]) => !FRAMING.has(name)).map(([name, value]) => `${name}: ${value}\r\n`).join('');
    const gone = setTimeout(() => socket.destroy(), 1000);
    gone.unref();
    socket.once('close', () => clearTimeout(gone));
    socket.end(`HTTP/1.1 ${answer.status} ${answer.statusText || 'Refused'}\r\n${headers}content-length: 0\r\nconnection: close\r\n\r\n`, 'latin1', () => socket.destroy());
    return;
  }
  const session = answer;
  if (socket.destroyed) return;
  socket.off('end', ignore);
  sockets.handleUpgrade(incoming, socket, head, (ws) => {
    socket.off('error', ignore);
    const terminate = () => ws.terminate();
    void session(fromWebSocket(ws), connect).then(terminate, terminate);
  });
}

function fromWebSocket(ws: WebSocket): Pipe {
  const closed = new Promise<void>((resolve) => ws.once('close', () => resolve()));
  let done = false;
  let stop = () => {};
  const readable = new ReadableStream<Uint8Array>({
    start(controller) {
      const finish = (end: () => void) => {
        if (done) return;
        done = true;
        ws.off('message', deliver);
        try {
          end();
        } catch {
          return;
        }
      };
      const deliver = (data: Buffer, binary: boolean) => {
        if (!binary || done || data.length === 0) return;
        controller.enqueue(new Uint8Array(data));
        if ((controller.desiredSize ?? 1) <= 0) ws.pause();
      };
      ws.on('message', deliver);
      ws.on('close', () => finish(() => controller.close()));
      ws.on('error', (error) => finish(() => controller.error(error)));
      stop = () => finish(() => undefined);
    },
    pull: () => ws.resume(),
    cancel: () => {
      stop();
      ws.terminate();
    },
  }, { highWaterMark: 8 });
  const writable = new WritableStream<Uint8Array>({
    write: (chunk) => new Promise<void>((resolve, reject) => ws.send(chunk, { binary: true }, (error) => (error ? reject(error) : resolve()))),
    close: () => ws.close(),
    abort: () => ws.terminate(),
  });
  return { readable, writable, close: () => ws.terminate(), closed };
}

const connect: Connect = (host, port, signal) =>
  new Promise<Socket>((resolve, reject) => {
    if (signal?.aborted) return reject(new Error('the session ended'));
    const socket = tcp({ host, port });
    const abort = () => {
      socket.destroy();
      reject(new Error('the session ended'));
    };
    signal?.addEventListener('abort', abort, { once: true });
    socket.once('error', reject);
    socket.once('connect', () => {
      socket.off('error', reject);
      signal?.removeEventListener('abort', abort);
      resolve(fromNetSocket(socket));
    });
  });

function fromNetSocket(socket: NetSocket | ReturnType<typeof tls>): Socket {
  type Listener = (...args: any[]) => void;
  const listeners: [string, Listener][] = [];
  let done = false;
  const on = (event: string, listener: Listener) => {
    listeners.push([event, listener]);
    socket.on(event, listener);
  };
  const readable = new ReadableStream<Uint8Array>(
    {
      start(controller) {
        on('data', (chunk: Buffer) => {
          if (done) return;
          controller.enqueue(new Uint8Array(chunk));
          if ((controller.desiredSize ?? 1) <= 0) socket.pause();
        });
        on('end', () => {
          done = true;
          try {
            controller.close();
          } catch {
            return;
          }
        });
        on('error', (error: Error) => {
          done = true;
          try {
            controller.error(error);
          } catch {
            return;
          }
        });
      },
      pull: () => void socket.resume(),
      cancel: () => {
        done = true;
        socket.destroy();
      },
    },
    { highWaterMark: 8 },
  );
  const writable = new WritableStream<Uint8Array>({
    write: (chunk) => new Promise<void>((resolve, reject) => socket.write(chunk, (error) => (error ? reject(error) : resolve()))),
    close: () => void socket.end(),
    abort: () => void socket.destroy(),
  });
  const closed = new Promise<void>((resolve) => socket.once('close', () => resolve()));
  return {
    readable,
    writable,
    closed,
    close: () => void socket.destroy(),
    startTls: (servername) =>
      new Promise<Pipe>((resolve, reject) => {
        for (const [event, listener] of listeners) socket.off(event, listener);
        socket.pause();
        const secure = tls({ socket: socket as NetSocket, servername });
        secure.once('error', reject);
        secure.once('secureConnect', () => {
          secure.off('error', reject);
          resolve(fromNetSocket(secure));
        });
      }),
  };
}
