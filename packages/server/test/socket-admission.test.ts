import test, { mock } from 'node:test';
import assert from 'node:assert/strict';

import type { CoffreRuntime } from '../src/runtime.ts';
import { admitSocket } from '../src/socket-admission.ts';

const ORIGIN = 'https://coffre.test';

const poolFull = () => new Error('Failed query: select 1', { cause: Object.assign(new Error('Timed out while waiting for an open slot in the pool.'), { code: '58000', severity: 'FATAL' }) });

function runtimeOf(failure: () => Error, socket: () => Promise<Response>, migrated = false): CoffreRuntime {
  const fails = () => {
    throw failure();
  };
  const db: object = { execute: async () => fails(), select: () => ({ from: async () => fails() }) };
  // Safety: This test reaches only the migration check and the failing database methods.
  const runtime: Pick<CoffreRuntime, 'db' | 'plugins'> & { schema: { migrated: boolean } } = { db: db as CoffreRuntime['db'], schema: { migrated }, plugins: [{ name: 'sockets', routes: { prefix: '/sockets', fetch: async () => new Response(), socket } }] };
  // Safety: Admission only needs the migration flag, plugins and the failing database.
  return runtime as CoffreRuntime;
}

test("a pool with no connection to give, at the migration door, refuses a plugin's WebSocket with 503 and Retry-After, and its plugin is never asked", async () => {
  let asked = false;
  const answer = await admitSocket(new Request(`${ORIGIN}/sockets/x`), runtimeOf(poolFull, async () => ((asked = true), new Response('admitted'))), null);
  assert.ok(answer instanceof Response);
  assert.deepEqual([answer.status, answer.headers.get('retry-after'), ((await answer.json()) as { error: string }).error], [503, '5', 'unavailable']);
  assert.equal(asked, false);
});

test('a plugin that meets a full pool while it admits is 503 with Retry-After too; one that fails otherwise, 500', async () => {
  const full = await admitSocket(new Request(`${ORIGIN}/sockets/x`), runtimeOf(poolFull, async () => Promise.reject(poolFull()), true), null);
  assert.ok(full instanceof Response);
  assert.deepEqual([full.status, full.headers.get('retry-after')], [503, '5']);
  const broken = await admitSocket(new Request(`${ORIGIN}/sockets/x`), runtimeOf(poolFull, async () => Promise.reject(new Error('a bug')), true), null);
  assert.ok(broken instanceof Response);
  assert.deepEqual([broken.status, await broken.text()], [500, 'the plugin failed']);
});

test('a plugin that takes 20 s to admit a WebSocket, as under a burst of runs at once, is let in; one undecided at 45 s is refused, 503 with Retry-After', async () => {
  let decide: ((answer: Response) => void) | undefined;
  const runtime = runtimeOf(poolFull, () => new Promise<Response>((resolve) => (decide = resolve)), true);
  const admit = () => admitSocket(new Request(`${ORIGIN}/sockets/x`), runtime, null) as Promise<Response>;
  const turn = () => new Promise((resolve) => setImmediate(resolve));
  mock.timers.enable({ apis: ['setTimeout'] });
  try {
    const slow = admit();
    while (decide === undefined) await turn();
    mock.timers.tick(20_000);
    decide(new Response('admitted'));
    assert.equal(await (await slow).text(), 'admitted');
    decide = undefined;
    let settled = false;
    const stuck = admit().finally(() => (settled = true));
    while (decide === undefined) await turn();
    mock.timers.tick(44_999);
    await turn();
    assert.equal(settled, false, 'still deciding a moment before 45 s');
    mock.timers.tick(1);
    await turn();
    assert.equal(settled, true, 'refused at 45 s');
    const refused = await stuck;
    assert.deepEqual([refused.status, refused.headers.get('retry-after'), await refused.text()], [503, '5', 'coffre took too long to decide']);
  } finally {
    mock.timers.reset();
  }
});
