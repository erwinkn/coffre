import assert from 'node:assert/strict';
import test from 'node:test';

import { apply, json, UsageError } from '../src/flags.ts';
import { command, type Io } from '../src/registry.ts';

const offline = () => assert.fail('unexpected connection');

function capture() {
  const lines: string[] = [];
  const io: Io = { out: { write: (text) => lines.push(text) }, err: { write: (text) => assert.fail(text) } };
  return { io, lines };
}

test('flags and arity are checked before running a command, even for four required arguments', async () => {
  const check = command({
    flags: json, args: ['one', 'two', 'three', 'four'],
    run() { return assert.fail('unexpected invocation'); },
  });
  await assert.rejects(check(offline, ['a', 'b', 'c']), new UsageError('name four'));
  await assert.rejects(check(offline, ['a', 'b', 'c', 'd', 'e']), new UsageError('too many arguments: e'));
  await assert.rejects(check(offline, ['--unknown']), { code: 'ERR_PARSE_ARGS_UNKNOWN_OPTION' });
});

test('the renderer gets the typed result in human mode only, and JSON retains its shape and newline', async () => {
  const { io, lines } = capture();
  let renders = 0;
  const check = command({
    flags: json, args: ['one', 'two', 'three', 'four'],
    run(_flags, [, , , last]) { return { last: last.toUpperCase() }; },
    render({ last }) { renders++; return last; },
  });
  await check(offline, ['a', 'b', 'c', 'd'], io);
  await check(offline, ['--json', 'a', 'b', 'c', 'd'], io);
  assert.deepEqual(lines, ['D\n', '{\n  "last": "D"\n}\n']);
  assert.equal(renders, 1);
});

test('preview never saves and apply renders only the result of one save', async () => {
  const { io, lines } = capture();
  let saves = 0;
  const check = command({
    flags: apply, args: [],
    run(_flags, _args, _connect, output) {
      return output.savePlan(async () => ++saves, (value) => value === null ? 'preview\n' : `saved ${value}\n`);
    },
  });
  await check(offline, [], io);
  assert.equal(saves, 0);
  await check(offline, ['--apply'], io);
  assert.deepEqual(lines, ['preview\nRun it again with --apply to save it.\n', 'saved 1\n']);
});
