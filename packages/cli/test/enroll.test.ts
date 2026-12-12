import { parseJson } from '@coffre/client';
import assert from 'node:assert/strict';
import test from 'node:test';

import { createClient } from '@coffre/client';

import { enroll } from '../src/enroll.ts';

const code = 'coffre_enr_fixture';
const issued = { id: 'release', hint: 'coffre_enr_…ture', expiresAt: '2027-01-01T12:00:00Z', code };
const listing = { id: issued.id, hint: issued.hint, expiresAt: issued.expiresAt, createdBy: 'token:ci', createdAt: '2027-01-01T00:00:00Z', supersededAt: null, activeSessions: 2 };

function fixture(count = 1) {
  const calls: [string, string, unknown][] = [];
  let out = '', err = '';
  const client = createClient({ url: 'https://coffre.example', transport: async request => {
    const path = new URL(request.url).pathname;
    const body = await request.text();
    calls.push([request.method, path, body && parseJson(body)]);
    if (path.endsWith('/bindings')) return Response.json({ bindings: [
      { profile: 'github', id: 'github' }, ...Array.from({ length: count }, () => ({ profile: 'enrollment', id: 'binding' })),
    ] });
    if (path.endsWith('/promote')) return Response.json({ promoted: issued.id, superseded: ['old'], promotedAt: listing.createdAt });
    return Response.json(request.method === 'GET' ? { enrollments: [listing] } : issued);
  } });
  return { calls, run: async (args: string[]) => {
    await enroll(() => client, ['api', ...args], { out: { write: t => out += t }, err: { write: t => err += t } });
    return { out, err };
  } };
}

test('mint selects the one enrollment binding and reserves stdout for the code', async () => {
  const cli = fixture();
  const result = await cli.run(['--expires', '4h']);
  assert.equal(result.out, code + '\n');
  assert.match(result.err, /release expires/);
  assert.ok(!result.err.includes(code));
  assert.deepEqual(cli.calls, [
    ['GET', '/api/members/token%3Aapi/bindings', ''],
    ['POST', '/api/members/token%3Aapi/bindings/binding/enrollments', { expiresInSeconds: 14400 }],
  ]);
  assert.deepEqual(parseJson((await fixture().run(['--json'])).out), issued);
});

test('enroll lists session counts, promotes by ID and asks for a binding on ambiguous discovery', async () => {
  assert.match((await fixture().run(['--list'])).out, /release  coffre_enr_…ture .*  -  2/);
  const cli = fixture(2);
  assert.match((await cli.run(['--binding', 'chosen', '--promote', 'release'])).out, /Promoted release/);
  assert.deepEqual(cli.calls, [['POST', '/api/members/token%3Aapi/bindings/chosen/enrollments/release/promote', {}]]);
  for (const n of [0, 2]) {
    const unknown = fixture(n);
    await assert.rejects(unknown.run([]), /specify --binding <id>/);
    assert.equal(unknown.calls.length, 1);
  }
  for (const args of [['--list', '--expires', '2h'], ['--list', '--promote', 'release'], ['--revoke'], ['--expires', 'tomorrow']]) {
    const invalid = fixture();
    await assert.rejects(invalid.run(args));
    assert.equal(invalid.calls.length, 0);
  }
});
