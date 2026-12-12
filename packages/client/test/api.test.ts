import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { generate, shareTypes } from '../scripts/generate-api.ts';

// api.ts is the generator's output, never edited by hand: a route added, removed or changed on the server fails
// this until `pnpm --filter @coffre/client generate` has written it again.
test('api.ts is what the route table says today', () => {
  const written = readFileSync(new URL('../src/api.ts', import.meta.url), 'utf8');
  assert.ok(written === generate(), 'packages/client/src/api.ts is out of date: run `pnpm --filter @coffre/client generate`');
});

test('wire aliases keep recursive names, tuples and the distinction between absent and nullable', () => {
  const branch = `{
  value?: string | null;
  next: Branch[];
}`;
  const required = branch.replace('value?', 'value');
  const source = `export type Pair = [${branch}, ${required}];
export type List = (null | ${required})[];
export type Branch = ${branch};
export type WireValue = string;
`;
  assert.equal(shareTypes(source), `export type Pair = [Branch, WireValue2];
export type List = (null | WireValue2)[];
export type Branch = ${branch};
export type WireValue = string;

type WireValue2 = ${required};
`);
});
