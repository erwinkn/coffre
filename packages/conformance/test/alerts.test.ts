import assert from 'node:assert/strict';
import test from 'node:test';

import { alerted, duringAlerts, type Hold } from '../src/checks/storage.ts';
import type { Deployment } from '../src/harness.ts';

test('a row already named by the signer stays in place through the cut, even on failure', async () => {
  const events: string[] = [];
  const deployment = { output: () => '- row ["grants","one"]:\n- row ["grants","two"]:' } as Deployment;
  const row = (id: string) => async (hold: Hold) => {
    events.push(`stage ${id}`);
    await alerted(deployment, hold, 'grants', id);
    events.push(`restore ${id}`);
  };
  await assert.rejects(duringAlerts([
    row('one'),
    async () => { events.push('skipped'); },
    row('two'),
  ], async () => {
    await new Promise((resolve) => setImmediate(resolve));
    events.push('cut');
    throw new Error('cut failed');
  }), /cut failed/);
  assert.deepEqual(events, ['stage one', 'skipped', 'stage two', 'cut', 'restore one', 'restore two']);
});

test('each row needs its own alert, even after the cut has been restored', async () => {
  let probes = 0;
  const deployment = { output: () => {
    probes++;
    return probes === 1 ? '- row ["grants","two"]:' : '- row ["grants","one"]:';
  } } as Deployment;
  await duringAlerts([(hold) => alerted(deployment, hold, 'grants', 'one')], async () => {
    assert.equal(probes, 1);
  });
  assert.equal(probes, 2);
});
