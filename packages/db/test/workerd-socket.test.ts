import test from 'node:test';
import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { setTimeout as sleep } from 'node:timers/promises';

import { WorkerdSocket } from '../src/postgres-js/platform.workerd.ts';

function stuck() {
  const done: string[] = [];
  const raw = {
    readable: new ReadableStream<Uint8Array>({ cancel: () => void done.push('reads cancelled') }),
    writable: new WritableStream<Uint8Array>({ write: () => new Promise<void>(() => {}) }),
    closed: new Promise<void>(() => {}),
    close: async () => {
      done.push('closed');
    },
    startTls: () => {
      throw new Error('no TLS here');
    },
  };
  return { raw, done };
}

test("destroyed, a socket aborts its writes, a write stuck under backpressure or not, then closes, and says so once; ended, it waits for its write (reviews r2 and r3 of #438, T170)", async () => {
  const { raw, done } = stuck();
  const socket = new WorkerdSocket();
  socket.raw = raw;
  socket.writer = raw.writable.getWriter();
  const abort = socket.writer.abort.bind(socket.writer);
  socket.writer.abort = (reason?: unknown) => {
    done.push('writes aborted');
    return abort(reason);
  };
  socket.reader = raw.readable.getReader();
  const said: string[] = [];
  socket.on('close', () => said.push('close'));
  socket.on('error', () => said.push('error'));
  socket.write(Buffer.from('Q'));
  await socket.end(Buffer.from('X'));
  await sleep(10);
  assert.deepEqual(done, []);
  socket.destroy();
  socket.destroy();
  await sleep(10);
  assert.deepEqual(done, ['writes aborted', 'reads cancelled', 'closed'], 'nothing buffered left to send before the close');
  assert.deepEqual(said, ['close']);
});

test('destroyed while it opens, before its raw socket is made, a socket says it closed, once, a task later', async () => {
  const socket = new WorkerdSocket();
  let closed = 0;
  socket.on('close', () => (closed += 1));
  socket.readyState = 'opening';
  socket.destroy();
  assert.equal(closed, 0, 'a task later, as Node says it');
  await sleep(10);
  assert.deepEqual([closed, socket.destroyed, socket.readyState], [1, true, 'closed']);
});
