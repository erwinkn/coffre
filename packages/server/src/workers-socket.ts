import type { Pipe, Socket } from './plugins.ts';

export type WorkersSocket = {
  readable: ReadableStream<Uint8Array>;
  writable: WritableStream<Uint8Array>;
  opened: Promise<unknown>;
  closed: Promise<void>;
  close(): Promise<void>;
  startTls(): WorkersSocket;
};

const pipeOf = (socket: WorkersSocket): Pipe => ({
  readable: socket.readable,
  writable: socket.writable,
  close: () => void socket.close().catch(() => undefined),
  closed: socket.closed.then(
    () => undefined,
    () => undefined,
  ),
});

export async function workersSocket(dialled: WorkersSocket | Promise<WorkersSocket>, signal?: AbortSignal): Promise<Socket> {
  const socket = await opened(dialled, signal);
  return {
    ...pipeOf(socket),
    startTls: async () => pipeOf(await opened(socket.startTls(), signal)),
  };
}

function opened(dialled: WorkersSocket | Promise<WorkersSocket>, signal?: AbortSignal): Promise<WorkersSocket> {
  const coming = Promise.resolve(dialled);
  const open = coming.then(async (socket) => {
    await socket.opened;
    return socket;
  });
  if (signal === undefined) return open;
  return new Promise<WorkersSocket>((resolve, reject) => {
    const abort = () => {
      reject(new Error('the session ended'));
      coming.then((socket) => socket.close().catch(() => undefined), () => undefined);
    };
    if (signal.aborted) return abort();
    signal.addEventListener('abort', abort, { once: true });
    open.then(
      (socket) => {
        signal.removeEventListener('abort', abort);
        resolve(socket);
      },
      (error: unknown) => {
        signal.removeEventListener('abort', abort);
        reject(error);
      },
    );
  });
}
