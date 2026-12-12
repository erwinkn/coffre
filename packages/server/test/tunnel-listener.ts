import { once } from 'node:events';
import { connect as tcp, createServer, type AddressInfo, type Server, type Socket } from 'node:net';

import { postgresSession, type PostgresClient } from '@coffre/db/connect';
import { WebSocket } from 'ws';

export const WINDOW = 1024 * 1024;

export async function tunnelListener(url: string, handle: string): Promise<{ port: number; close(): void }> {
  const listener: Server = createServer((socket: Socket) => {
    socket.pause();
    const ws = new WebSocket(url, { headers: { authorization: `Bearer ${handle}`, 'coffre-tunnel-flow': 'credit' } });
    let uncounted = 0;
    let taken = 0;
    ws.on('open', () => socket.resume());
    socket.on('data', (chunk: Buffer) => {
      uncounted += chunk.length;
      ws.send(chunk);
      if (uncounted >= WINDOW) socket.pause();
    });
    ws.on('message', (data: Buffer, binary: boolean) => {
      if (!binary) {
        uncounted -= Number(data.toString());
        if (uncounted < WINDOW) socket.resume();
        return;
      }
      socket.write(data, () => {
        taken += data.length;
        if (taken >= 64 * 1024 && ws.readyState === WebSocket.OPEN) {
          ws.send(String(taken));
          taken = 0;
        }
      });
    });
    ws.on('close', () => socket.destroy());
    ws.on('error', () => socket.destroy());
    socket.on('close', () => ws.close());
    socket.on('error', () => ws.terminate());
  });
  listener.listen(0, '127.0.0.1');
  await once(listener, 'listening');
  return { port: (listener.address() as AddressInfo).port, close: () => listener.close() };
}

export type AppClient = PostgresClient & { ended: Promise<number> };

export function appClient(port: number, password: string): AppClient {
  let ended!: (at: number) => void;
  const client = postgresSession(`postgres://app:${password}@127.0.0.1:${port}/app`, {
    socket: () => tcp({ host: '127.0.0.1', port }),
    onclose: () => ended(Date.now()),
  });
  return Object.assign(client, { ended: new Promise<number>((resolve) => (ended = resolve)) });
}
