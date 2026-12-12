import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import test from 'node:test';

import { runSteps, StepFailed } from '../src/steps.ts';
import { Cancelled } from '../src/tty.ts';

test('provisioning reports each completed step once, skips disabled steps and stops at a failed check', async () => {
  const out = new PassThrough();
  await assert.rejects(runSteps(out, () => null, () => 'safe description',
    ['Inspect', async () => ({ text: 'Ready', details: ['found'] }), (progress) => progress.print('inspected')],
    false,
    ['Connect', async () => { throw new Error('private detail'); }, () => assert.fail('reported a failed step')],
    ['Apply', async () => assert.fail('applied after a failed check')],
  ), StepFailed);
  assert.equal(String(out.read()), '✓ Ready\n  found\ninspected\n✗ Connect\n  safe description\n');
});

test('cancellation interrupts the plan and keeps its distinct exit path', async () => {
  const out = new PassThrough();
  await assert.rejects(runSteps(out, () => null, () => assert.fail('described cancellation as a failure'),
    ['Confirm', async () => { throw new Cancelled(); }],
    ['Apply', async () => assert.fail('applied after cancellation')],
  ), Cancelled);
  assert.equal(String(out.read()), '✗ Confirm: cancelled\n');
});
