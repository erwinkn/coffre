import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { generate, shareTypes } from '../scripts/generate-api.ts';

test('api.ts is what the route table says today', () => {
  const written = readFileSync(new URL('../src/api.ts', import.meta.url), 'utf8');
  const generated = generate();
  if (written !== generated) {
    const a = written.split('\n');
    const b = generated.split('\n');
    const diffs: string[] = [];
    for (let i = 0; i < Math.max(a.length, b.length) && diffs.length < 15; i++) {
      if (a[i] !== b[i]) diffs.push(`L${i + 1}\n- ${a[i]}\n+ ${b[i]}`);
    }
    assert.fail(`packages/client/src/api.ts is out of date: run \`pnpm --filter @coffre/client generate\`\n${diffs.join('\n')}`);
  }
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

test('wire aliases intern repeated long union literals and simplify array parens', () => {
  const source = `export type First = {
  permissions: ("audit.read" | "secret.read" | "secret.write")[];
  sensitivity: "plain" | "secret" | "sensitive";
};
export type Second = {
  id: string;
  permissions: ("audit.read" | "secret.read" | "secret.write")[];
  sensitivity: "plain" | "secret" | "sensitive";
};
`;
  assert.equal(shareTypes(source), `export type First = {
  permissions: WirePermissions[];
  sensitivity: WireSensitivity;
};
export type Second = {
  id: string;
  permissions: WirePermissions[];
  sensitivity: WireSensitivity;
};

type WirePermissions = "audit.read" | "secret.read" | "secret.write";

type WireSensitivity = "plain" | "secret" | "sensitive";
`);
});
