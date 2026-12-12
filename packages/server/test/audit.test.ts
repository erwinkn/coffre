import assert from 'node:assert/strict';
import { after, beforeEach, test } from 'node:test';

import { derivedSigningKey, keyCheckOf } from '@coffre/core/kek';
import type { Queryable } from '@coffre/db';
import { rowsOf } from '@coffre/db/dialect';
import { sql } from 'drizzle-orm';

import { credential, emptyDatabase, environment, grant, instance, principal, project, role, rows, signerOf, user, write } from '@coffre/vault/testing';

import { judgeProofs } from '@coffre/client';

import { holesOf } from '../src/api/audit.ts';
import { logStretch, stretchOf } from '../src/db/queries/audit.ts';
import { openApp } from './app-fixture.ts';

const app = await openApp();
const { world } = app;
after(() => app.close());

const [ada, al, aud, bo, cy, ed] = ['ada', 'al', 'aud', 'bo', 'cy', 'ed'].map(user) as [string, string, string, string, string, string];

type Entry = { seq: number; action: string; decision: string; reason: string | null; actorId: string; project: string | null; environment: string | null; key: string | null; version: number | null; detail: boolean; proof: string; token: { id: string; label: string } | null; operationId: string | null; requestId: string | null; secrets: { key: string | null; version: number | null }[] | null };
type Page = { entries: Entry[]; more: boolean; next: number | null; hidden?: { action: string; count: number }[]; head: { size: number; signedAt: string } | null; holes: { above: number | null; below: number | null; kept: number; aging: number }[] | null };
type Body = { error?: string; reason?: string; message?: string } & Record<string, unknown>;

const call = async (label: string, method: string, path: string, body?: unknown): Promise<[number, Body]> => {
  const got = await app.request(`/api${path}`, { method, headers: { authorization: `Bearer ${label}` }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
  return [got.status, (await got.json()) as Body];
};
async function page(label: string, query = ''): Promise<[Page, string[], number]> {
  const [calls, statements] = [app.calls.length, app.statements];
  const [status, body] = await call(label, 'GET', `/audit${query}`);
  assert.equal(status, 200, JSON.stringify(body));
  return [body as unknown as Page, app.calls.slice(calls), app.statements - statements];
}
const brief = (listed: Page) => listed.entries.map((entry) => `${entry.action} ${[entry.project, entry.environment, entry.key].filter((part) => part !== null).join('/')} ${entry.proof}`.replace('  ', ' '));
const log = async () => rowsOf<{ seq: number; kept: boolean; leaf: number; action: string }>(world.owner, sql`SELECT seq::float8 AS seq, kept, leaf::float8 AS leaf, body::jsonb ->> 'action' AS action FROM log ORDER BY seq DESC`);

let sign: () => Promise<void>;
beforeEach(async () => {
  await emptyDatabase(world.owner);
  for (const kept of [world.memory.reads, world.memory.callers, world.memory.logged, world.memory.touched, world.refused]) kept.clear();
  world.woken.length = 0;
  ({ sign } = await signerOf(world));
  const [market, billing] = [project('market'), project('billing')];
  const dev = environment(market, 'dev');
  await write(
    world,
    ...rows('projects', market, billing),
    ...rows('environments', environment(market, 'prod'), environment(market, 'staging', { protected: true }), dev, environment(billing, 'prod')),
    ...rows('roles',
      role(false, 'viewer', ['secret.read'], []),
      role(false, 'lead', ['secret.read', 'secret.write', 'environment.manage', 'audit.read'], []),
      role(false, 'watcher', ['secret.read', 'audit.read'], []),
      role(true, 'owner', ['secret.read', 'secret.write', 'environment.manage', 'project.manage', 'grant.manage', 'audit.read']),
      role(true, 'admin', ['secret.read', 'secret.write', 'environment.manage', 'project.manage', 'grant.manage', 'audit.read']),
      role(true, 'auditor', ['audit.read']),
      role(true, 'member', [])),
    ...rows('principals', principal(ada), principal(al, { role: 'admin', scope: JSON.stringify({ projects: { only: [market.id] }, environments: 'all' }) }), principal(aud, { role: 'auditor' }), principal(bo), principal(cy, { role: 'owner' }), principal(ed), principal('token:ci')),
    ...rows('policy', instance()),
    ...rows('grants', grant(ada, 'viewer', { project: market }), grant(bo, 'lead', { project: market }), grant('token:ci', 'viewer', { project: billing }), grant(ed, 'watcher', { environment: dev })),
    ...rows('credentials', ...[ada, al, aud, bo, cy, ed].map((who) => credential(`${who.slice(5, who.indexOf('@'))}-cli`, who))),
  );
  for (const [label, method, path, body] of [
    ['cy-cli', 'PUT', '/projects/shop', { name: 'Shop' }],
    ['cy-cli', 'PUT', '/projects/market/qa', {}],
    ['cy-cli', 'PATCH', '/projects/market', { folder: 'apps' }],
    ['cy-cli', 'PATCH', '/secrets/market/dev', { API_KEY: 'v1' }],
    ['cy-cli', 'PATCH', '/secrets/market/staging', { TOKEN: 's1' }],
    ['cy-cli', 'PATCH', '/secrets/billing/prod', { X: 'x1' }],
    ['cy-cli', 'POST', '/members/token:ci/tokens', { label: 'deploy', expiresInDays: 1 }],
    ['bo-cli', 'POST', '/reveals', { path: 'market/dev/API_KEY' }],
  ] as const) {
    const [status, answer] = await call(label, method, path, body);
    assert.equal(status, 200, `${method} ${path}: ${JSON.stringify(answer)}`);
  }
  assert.equal((await call('ada-cli', 'PUT', '/projects/nope', {}))[0], 403);
  await sign();
  app.calls.length = 0;
});

const ALL = [
  'project.create proven',
  'secret.read market/dev/API_KEY proven',
  'secret.write billing/prod/X proven',
  'secret.write market/staging/TOKEN proven',
  'secret.write market/dev/API_KEY proven',
  'project.move market proven',
  'environment.create market/qa proven',
  'project.create shop proven',
  'test.write proven',
];

test('the whole log, newest first, each entry proven against the head the vault signed: one call to the vault, two statements', async () => {
  const [listed, calls, statements] = await page('aud-cli');
  assert.deepEqual(brief(listed), ALL);
  assert.deepEqual([calls, statements], [['caller'], 2], 'the caller with the head, then the stretch, then its tiles and names');
  assert.equal(listed.head?.size, 10);
  assert.deepEqual(listed.holes, []);
  assert.deepEqual(listed.hidden, [{ action: 'token.create', count: 1 }]);
  assert.deepEqual([listed.more, listed.next], [false, null]);
  const [refusal, read] = listed.entries;
  assert.deepEqual([refusal!.decision, refusal!.reason, refusal!.actorId], ['deny', 'no_access', 'ada@acme.example']);
  assert.deepEqual([read!.actorId, read!.key, read!.version], ['bo@acme.example', 'API_KEY', 1]);
  assert.deepEqual(brief((await page('aud-cli', '?decision=deny'))[0]), ['project.create proven']);
  const [detailed] = await page('aud-cli', '?detail=1');
  assert.deepEqual(detailed.entries.map((entry) => entry.action).slice(0, 3), ['project.create', 'secret.read', 'token.create']);
  assert.equal(detailed.hidden, undefined);
});

test('an entry past the head is not proven: an older head put back leaves the newest outside it, and no head leaves every one', async () => {
  const [old] = await rowsOf<Record<string, unknown>>(world.owner, sql`SELECT * FROM log_head`);
  assert.equal((await call('cy-cli', 'PATCH', '/secrets/market/prod', { LATE: 'l1' }))[0], 200);
  await sign();
  assert.deepEqual(brief((await page('aud-cli'))[0]).slice(0, 2), ['secret.write market/prod/LATE proven', 'project.create proven']);
  await world.owner.execute(sql`UPDATE log_head SET size = ${old!.size}, kept_size = ${old!.kept_size}, kept_root = ${old!.kept_root}, aging_size = ${old!.aging_size}, aging_root = ${old!.aging_root}, aging_from = ${old!.aging_from}, signed_at = ${old!.signed_at}, mac = ${old!.mac}`);
  const [stale] = await page('aud-cli');
  assert.deepEqual(brief(stale), ['secret.write market/prod/LATE unproven', ...ALL]);
  assert.deepEqual([stale.head?.size, stale.holes], [10, []], 'past the head is outside it: no hole');
  await world.owner.execute(sql`DELETE FROM log_head`);
  const [none] = await page('aud-cli');
  assert.ok(none.entries.every((entry) => entry.proof === 'unproven'));
  assert.deepEqual([none.head, none.holes], [null, null]);
});

test('an entry edited within the head fails its proof, and so does one whose tiles a writer cut', async () => {
  await world.owner.execute(sql`UPDATE log SET body = replace(body, '"slug":"shop"', '"slug":"shoq"') WHERE body LIKE '%"action":"project.create"%' AND kept`);
  const [edited] = await page('aud-cli');
  assert.deepEqual(brief(edited), [...ALL.slice(0, -2), 'project.create shop failed', ALL.at(-1)]);
  await world.owner.execute(sql`UPDATE log SET body = regexp_replace(body, '"at":[0-9.e+]+', '"at":100000000000000000000') WHERE body LIKE '%"action":"project.create"%' AND kept`);
  const [timeless] = await page('aud-cli');
  const created = timeless.entries.find((entry) => entry.action === 'project.create' && entry.decision === 'allow')!;
  assert.deepEqual([(created as Entry & { occurredAt: string }).occurredAt, created.proof], ['', 'failed']);
  await world.owner.execute(sql`UPDATE log SET body = replace(replace(body, '"action":"project.create"', '"action":{"toString":null}'), '"actor":"', '"actor":{"toString":null},"was":"') WHERE body LIKE '%"slug":"shoq"%' AND kept`);
  const [actionless] = await page('aud-cli');
  assert.deepEqual(actionless.entries.filter((entry) => entry.action === '').map((entry) => entry.proof), ['failed']);
  assert.equal((await page('aud-cli', '?actor=cy@acme.example'))[0].entries.every((entry) => entry.action !== ''), true);
  await world.owner.execute(sql`DELETE FROM log_tiles WHERE NOT kept`);
  assert.deepEqual((await page('aud-cli'))[0].entries.slice(0, 2).map((entry) => entry.proof), ['failed', 'failed']);
});

test("an entry moved past its own tree but within the other fails: its tree and leaf are columns a writer edits, and no entry the head numbered stands there", async () => {
  const [{ keptSize }] = (await rowsOf<{ keptSize: number }>(world.owner, sql`SELECT kept_size::float8 AS "keptSize" FROM log_head`)) as [{ keptSize: number }];
  const [refusal, read] = (await log()).map(({ seq }) => seq) as [number, number];
  await world.owner.execute(sql`UPDATE log SET body = replace(body, '"no_access"', '"bulk_limit"'), kept = true, leaf = ${keptSize} WHERE seq = ${refusal}`);
  const [moved] = await page('aud-cli');
  assert.deepEqual([moved.entries[0]!.reason, moved.entries[0]!.proof], ['bulk_limit', 'failed']);
  assert.deepEqual(moved.holes, [{ above: null, below: read, kept: 0, aging: 1 }]);
  await world.owner.execute(sql`UPDATE log SET seq = ${refusal + 1} WHERE seq = ${refusal}`);
  const [past] = await page('aud-cli');
  assert.deepEqual([past.entries[0]!.reason, past.entries[0]!.proof], ['bulk_limit', 'unproven']);
  assert.deepEqual(past.holes, [{ above: null, below: read, kept: 0, aging: 1 }]);
});

test('a deleted entry is a hole on a page of the whole log, by tree; a filtered page cannot see it', async () => {
  const entries = await log();
  const written = entries.find((entry) => entry.action === 'secret.write' && entry.kept)!;
  await world.owner.execute(sql`DELETE FROM log WHERE seq = ${written.seq}`);
  const [listed] = await page('aud-cli');
  assert.deepEqual(listed.holes, [{ above: written.seq + 1, below: written.seq - 1, kept: 1, aging: 0 }]);
  assert.equal(listed.entries.length, ALL.length - 1);
  await world.owner.execute(sql`DELETE FROM log WHERE seq = ${entries[0]!.seq}`);
  assert.deepEqual((await page('aud-cli'))[0].holes, [{ above: null, below: entries[1]!.seq, kept: 0, aging: 1 }, { above: written.seq + 1, below: written.seq - 1, kept: 1, aging: 0 }]);
  await world.owner.execute(sql`DELETE FROM log WHERE seq = 0`);
  assert.deepEqual((await page('aud-cli'))[0].holes?.at(-1), { above: 1, below: null, kept: 1, aging: 0 });
  assert.equal((await page('aud-cli', '?path=market'))[0].holes, null);
  assert.equal((await page('aud-cli', '?actor=cy@acme.example'))[0].holes, null);
});

test("the judgment `coffre verify instance` and conformance share holds these pages as they are: an edit failed, a deletion missing, an entry past the head no fault", async () => {
  const judged = async (query = '') => {
    const { head, numbered, proven, failed, misplaced, missing, racing } = judgeProofs((await page('aud-cli', query))[0] as unknown as Parameters<typeof judgeProofs>[0]);
    return { size: head?.size ?? null, numbered, proven, failed: failed.length, misplaced: misplaced.length, missing: missing?.length ?? null, racing };
  };
  assert.deepEqual(await judged('?detail=1&limit=200'), { size: 10, numbered: 10, proven: 10, failed: 0, misplaced: 0, missing: 0, racing: false });
  const [old] = await rowsOf<Record<string, unknown>>(world.owner, sql`SELECT * FROM log_head`);
  assert.equal((await call('cy-cli', 'PATCH', '/secrets/market/prod', { LATE: 'l1' }))[0], 200);
  await sign();
  await world.owner.execute(sql`UPDATE log_head SET size = ${old!.size}, kept_size = ${old!.kept_size}, kept_root = ${old!.kept_root}, aging_size = ${old!.aging_size}, aging_root = ${old!.aging_root}, aging_from = ${old!.aging_from}, signed_at = ${old!.signed_at}, mac = ${old!.mac}`);
  assert.deepEqual(await judged('?detail=1'), { size: 10, numbered: 10, proven: 10, failed: 0, misplaced: 0, missing: 0, racing: false });
  await world.owner.execute(sql`UPDATE log SET body = replace(body, '"slug":"shop"', '"slug":"shoq"') WHERE body LIKE '%"action":"project.create"%' AND kept`);
  assert.deepEqual(await judged('?detail=1'), { size: 10, numbered: 10, proven: 9, failed: 1, misplaced: 0, missing: 0, racing: false });
  const written = (await log()).find((entry) => entry.action === 'secret.write' && entry.kept && entry.seq < Number(old!.size))!;
  await world.owner.execute(sql`DELETE FROM log WHERE seq = ${written.seq}`);
  assert.deepEqual(await judged('?detail=1'), { size: 10, numbered: 9, proven: 8, failed: 1, misplaced: 0, missing: 1, racing: false });
  assert.equal((await judged('?path=market')).missing, null);
  await world.owner.execute(sql`DELETE FROM log_head`);
  assert.deepEqual(await judged('?detail=1'), { size: null, numbered: 0, proven: 0, failed: 0, misplaced: 0, missing: null, racing: true });
});

test('pages tile the log: each goes on from the last, a hole at the edge between two is found on the second', async () => {
  const seen: string[] = [];
  let next: number | null = null;
  let pages = 0;
  do {
    const [listed]: [Page, string[], number] = await page('aud-cli', `?limit=2${next === null ? '' : `&before=${next}`}`);
    seen.push(...brief(listed));
    assert.deepEqual(listed.holes, []);
    next = listed.next;
    pages += 1;
  } while (next !== null && pages < 20);
  assert.deepEqual(seen, ALL);
  assert.equal(pages, 5);
  const filtered: string[] = [];
  next = null;
  do {
    const [listed]: [Page, string[], number] = await page('bo-cli', `?path=market&limit=1${next === null ? '' : `&before=${next}`}`);
    filtered.push(...brief(listed));
    next = listed.next;
  } while (next !== null && filtered.length < 20);
  assert.deepEqual(filtered, brief((await page('bo-cli', '?path=market'))[0]));
  const scoped: string[] = [];
  next = null;
  do {
    const [listed]: [Page, string[], number] = await page('al-cli', `?limit=1${next === null ? '' : `&before=${next}`}`);
    scoped.push(...brief(listed));
    next = listed.next;
  } while (next !== null && scoped.length < 20);
  assert.deepEqual(scoped, brief((await page('al-cli'))[0]));
  const [denied] = await page('aud-cli', '?decision=deny&limit=5');
  assert.deepEqual([brief(denied), denied.more, denied.next], [['project.create proven'], false, null]);
  for (const query of ['?before=0', '?path=market&before=0']) {
    const [bottom] = await page('aud-cli', query);
    assert.deepEqual([bottom.entries, bottom.more, bottom.next], [[], false, null], query);
  }
  const refusal = (await page('aud-cli'))[0].entries[0]!.seq;
  const [empty] = await page('aud-cli', `?decision=deny&limit=1&before=${refusal}`);
  assert.deepEqual([empty.entries, empty.more, empty.next], [[], true, refusal - 2]);
  const [first] = await page('aud-cli', '?limit=2');
  await world.owner.execute(sql`DELETE FROM log WHERE seq = ${first.next! - 1}`);
  const [second] = await page('aud-cli', `?limit=2&before=${first.next}`);
  assert.deepEqual(second.holes?.map(({ above, below }) => [above, below]), [[first.next, first.next! - 2]]);
});

test('whoever does not read the whole log reads the entries of the places they hold audit.read at, every place an entry names, and nothing of the instance', async () => {
  const [scoped, , statements] = await page('al-cli');
  assert.deepEqual(brief(scoped), ['secret.read market/dev/API_KEY proven', 'secret.write market/staging/TOKEN proven', 'secret.write market/dev/API_KEY proven', 'project.move market proven', 'environment.create market/qa proven']);
  assert.deepEqual([scoped.holes, statements], [null, 3], 'their places, the stretch, its tiles and names');
  assert.deepEqual(scoped.hidden, []);
  assert.deepEqual(brief((await page('bo-cli'))[0]), ['secret.read market/dev/API_KEY proven', 'secret.write market/dev/API_KEY proven', 'project.move market proven', 'environment.create market/qa proven']);
  assert.deepEqual(brief((await page('ed-cli'))[0]), ['secret.read market/dev/API_KEY proven', 'secret.write market/dev/API_KEY proven']);
  assert.deepEqual(brief((await page('ed-cli', `?actor=${encodeURIComponent(cy)}`))[0]), ['secret.write market/dev/API_KEY proven']);
  assert.deepEqual((await page('al-cli', `?actor=${encodeURIComponent(ada)}`))[0].entries, []);
  const [calls, before] = [app.calls.length, app.statements];
  const [status, body] = await call('ada-cli', 'GET', '/audit');
  assert.deepEqual([status, body.error, app.calls.slice(calls), app.statements - before], [403, 'forbidden', ['caller'], 0]);
});

test('a path reads that place, an environment or a key of it; one the caller may not read is refused as one that is not there', async () => {
  assert.deepEqual(brief((await page('aud-cli', '?path=market/dev/API_KEY'))[0]), ['secret.read market/dev/API_KEY proven', 'secret.write market/dev/API_KEY proven']);
  const [environmentPage, , statements] = await page('bo-cli', '?path=market/dev');
  assert.deepEqual([brief(environmentPage), statements], [['secret.read market/dev/API_KEY proven', 'secret.write market/dev/API_KEY proven'], 3]);
  assert.deepEqual(brief((await page('aud-cli', '?path=billing'))[0]), ['secret.write billing/prod/X proven']);
  const [moved] = await rowsOf<{ seq: number; billing: string }>(world.owner, sql`SELECT l.seq::float8 AS seq, (SELECT id::text FROM projects WHERE slug = 'billing') AS billing FROM log l WHERE l.body LIKE '%"action":"project.move"%'`);
  await world.owner.execute(sql`INSERT INTO log_index (object, seq) VALUES (${`project:${moved!.billing}`}, ${moved!.seq})`);
  assert.deepEqual(brief((await page('aud-cli', '?path=billing'))[0]), ['secret.write billing/prod/X proven']);
  for (const path of ['market/staging', 'market/nowhere', 'billing', 'gone']) {
    const [status, body] = await call('bo-cli', 'GET', `/audit?path=${path}`);
    assert.deepEqual([status, body.error], [403, 'forbidden'], path);
  }
  for (const path of ['market/nowhere', 'gone', 'market/dev/NOPE']) assert.equal((await call('aud-cli', 'GET', `/audit?path=${path}`))[0], 404, path);
  for (const path of ['market/de%00v', 'Market', 'market/dev/a-b', 'market/dev/%ED%A0%80']) assert.equal((await call('aud-cli', 'GET', `/audit?path=${path}`))[0], 400, path);
});

test("a key's path finds each read that gave that key, an environment's whole read through each of its keys, and none that did not", async () => {
  assert.equal((await call('cy-cli', 'PATCH', '/secrets/market/dev', { OTHER: 'o1' }))[0], 200);
  assert.equal((await call('ed-cli', 'POST', '/reveals', { path: 'market/dev' }))[0], 200);
  assert.equal((await call('cy-cli', 'PATCH', '/secrets/market/dev', { LATER: 'l1' }))[0], 200);
  assert.equal((await call('ed-cli', 'POST', '/reveals', { path: 'market/dev/LATER' }))[0], 200);
  await sign();
  const reads = async (key: string) => (await page('aud-cli', `?path=market/dev/${key}`))[0].entries.filter((entry) => entry.action === 'secret.read' && entry.actorId === ed.slice('user:'.length));
  const [whole, ...rest] = await reads('API_KEY');
  assert.deepEqual([rest, [whole!.key, whole!.version, whole!.secrets]], [[], [null, null, [{ key: 'API_KEY', version: 1 }, { key: 'OTHER', version: 1 }]]]);
  assert.deepEqual(await reads('OTHER'), [whole]);
  const later = (await page('aud-cli', '?path=market/dev/LATER'))[0];
  assert.deepEqual(brief(later), ['secret.read market/dev/LATER proven', 'secret.write market/dev/LATER proven']);
  assert.ok(!later.entries.some((entry) => entry.seq === whole!.seq));
});

test('the longest path there is, 256 characters, reads its key; one character more names no key', async () => {
  const [project, environment, key] = ['p'.repeat(63), 'e'.repeat(63), `K${'_'.repeat(127)}`];
  for (const [method, path, body] of [['PUT', `/projects/${project}`, { name: 'Long' }], ['PUT', `/projects/${project}/${environment}`, {}], ['PATCH', `/secrets/${project}/${environment}`, { [key]: 'v' }]] as const) {
    const [status, answer] = await call('cy-cli', method, path, body);
    assert.equal(status, 200, `${method} ${path}: ${JSON.stringify(answer)}`);
  }
  await sign();
  const path = `${project}/${environment}/${key}`;
  assert.equal(path.length, 256);
  assert.deepEqual(brief((await page('aud-cli', `?path=${path}`))[0]), [`secret.write ${path} proven`]);
  assert.equal((await call('aud-cli', 'GET', `/audit?path=${path}_`))[0], 400);
});

test('an audit.read grant on an archived environment still reads its log, and /me still says it reads one', async () => {
  assert.equal((await call('cy-cli', 'PATCH', '/projects/market/dev', { archived: true }))[0], 200);
  await sign();
  const before = ['secret.read market/dev/API_KEY proven', 'secret.write market/dev/API_KEY proven'];
  for (const [query, shown] of [['', ['environment.archive market/dev proven', ...before]], ['?path=market/dev', ['environment.archive market/dev proven', ...before]], ['?path=market/dev/API_KEY', before]] as const) {
    assert.deepEqual(brief((await page('ed-cli', query))[0]), shown, query);
  }
  const [status, me] = await call('ed-cli', 'GET', '/me');
  assert.deepEqual([status, me.canReadAudit, me.environments], [200, true, []]);
});

test("an entry's operation is the request that wrote it, the one the read's or the change's answer names", async () => {
  const [, wrote] = await call('cy-cli', 'PATCH', '/secrets/market/dev', { API_KEY: 'v2' });
  const [, read] = await call('ed-cli', 'POST', '/reveals', { path: 'market/dev/API_KEY' });
  assert.ok(typeof wrote.operationId === 'string' && typeof read.operationId === 'string' && wrote.operationId !== read.operationId);
  await sign();
  const [newest] = await page('aud-cli', '?path=market/dev/API_KEY');
  const [reveal, write] = newest.entries;
  assert.deepEqual([reveal!.action, reveal!.operationId, reveal!.requestId], ['secret.read', read.operationId, read.operationId]);
  assert.deepEqual([write!.action, write!.operationId, write!.requestId], ['secret.write', wrote.operationId, wrote.operationId]);
});

test("an entry a personal token wrote names the token, by its id and label, a read's and a change's; its person's own session names none", async () => {
  const [made, issued] = await call('bo-cli', 'POST', `/members/${encodeURIComponent(bo)}/tokens`, { label: 'laptop', expiresInMinutes: 60, scope: { market: 'lead' } });
  assert.equal(made, 200, JSON.stringify(issued));
  const { id, token } = issued as unknown as { id: string; token: string };
  assert.equal((await call(token, 'PATCH', '/secrets/market/dev', { API_KEY: 'v2' }))[0], 200);
  assert.equal((await call(token, 'POST', '/reveals', { path: 'market/dev/API_KEY' }))[0], 200);
  await sign();
  const shown = (await page('aud-cli', '?path=market/dev/API_KEY'))[0].entries.filter((entry) => entry.actorId === bo.slice('user:'.length));
  const laptop = { id, label: 'laptop' };
  assert.deepEqual(shown.map((entry) => [entry.action, entry.token]), [['secret.read', laptop], ['secret.write', laptop], ['secret.read', null]]);
});

test("a path's entry that names another project too is the caller's if they read that one's log as well, and no one else's", async () => {
  const [billing] = await rowsOf<{ id: string }>(world.owner, sql`SELECT id::text AS id FROM projects WHERE slug = 'billing'`);
  await write(world, ...rows('grants', grant(bo, 'lead', { project: billing! })));
  for (const [method, path, body] of [['PATCH', '/projects/billing', { folder: 'apps' }], ['PATCH', '/folders/apps', { name: 'tools' }]] as const) {
    const [status, answer] = await call('cy-cli', method, path, body);
    assert.equal(status, 200, `${method} ${path}: ${JSON.stringify(answer)}`);
  }
  await sign();
  const refiles = async (label: string, query: string) => (await page(label, query))[0].entries.filter((entry) => entry.action === 'folder.refile').map((entry) => entry.proof);
  for (const query of ['', '?path=market', '?path=billing']) assert.deepEqual(await refiles('bo-cli', query), ['proven'], query);
  for (const query of ['', '?path=market']) assert.deepEqual(await refiles('al-cli', query), [], query);
});

test("a read through a reference is in its holder's log and its source's, each read by whoever reads that place's log alone", async () => {
  const [billing] = await rowsOf<{ id: string }>(world.owner, sql`SELECT id::text AS id FROM projects WHERE slug = 'billing'`);
  await write(world, ...rows('grants', grant(ada, 'lead', { project: billing! })));
  assert.equal((await call('cy-cli', 'PATCH', '/secrets/market/dev', { LINK: { ref: 'billing/prod/X' } }))[0], 200);
  assert.equal((await call('ed-cli', 'POST', '/reveals', { path: 'market/dev/LINK' }))[0], 200);
  await sign();
  const reads = async (label: string, query: string) => brief({ entries: (await page(label, query))[0].entries.filter((entry) => entry.action === 'secret.read' && entry.actorId === ed.slice('user:'.length)) } as Page);
  for (const query of ['?path=market/dev', '?path=market/dev/LINK', '']) assert.deepEqual(await reads('bo-cli', query), ['secret.read market/dev/LINK proven'], query);
  for (const query of ['?path=billing/prod', '?path=billing/prod/X', '?path=billing', '']) assert.deepEqual(await reads('ada-cli', query), ['secret.read billing/prod/X proven'], query);
  assert.deepEqual(await reads('aud-cli', ''), ['secret.read billing/prod/X proven', 'secret.read market/dev/LINK proven']);
});

test("a deleted project's log is read by its tombstone's slug, under the same rule as any path", async () => {
  const day = new Date().toISOString().slice(0, 10);
  for (const [method, path, body] of [['PATCH', '/projects/shop', { archived: true }], ['DELETE', '/projects/shop', undefined]] as const) {
    const [status, answer] = await call('cy-cli', method, path, body);
    assert.equal(status, 200, `${method} ${path}: ${JSON.stringify(answer)}`);
  }
  await sign();
  assert.deepEqual(brief((await page('aud-cli', `?path=shop~deleted-${day}`))[0]).slice(0, 1), [`project.delete shop~deleted-${day} proven`]);
  assert.deepEqual((await call('bo-cli', 'GET', `/audit?path=shop~deleted-${day}`))[0], 403);
  assert.deepEqual((await call('aud-cli', 'GET', `/audit?path=shop~deleted-${day}-2`))[0], 404);
  for (const path of ['shop~', 'shop~deleted-x', `shop~deleted-${day}-0`, `~deleted-${day}`]) assert.equal((await call('aud-cli', 'GET', `/audit?path=${path}`))[0], 400, path);
});

test('an actor, in full or bare, reads what they did, by the index and held to the body', async () => {
  for (const actor of ['user:bo@acme.example', 'BO@acme.example', 'bo@acme.example']) {
    assert.deepEqual(brief((await page('aud-cli', `?actor=${encodeURIComponent(actor)}`))[0]), ['secret.read market/dev/API_KEY proven'], actor);
  }
  const [made] = await rowsOf<{ seq: number }>(world.owner, sql`SELECT seq::float8 AS seq FROM log WHERE body LIKE '%"action":"project.create"%' AND kept`);
  await world.owner.execute(sql`INSERT INTO log_index (object, seq) VALUES (${`principal:${bo}`}, ${made!.seq})`);
  assert.deepEqual(brief((await page('aud-cli', `?actor=${encodeURIComponent(bo)}`))[0]), ['secret.read market/dev/API_KEY proven']);
  for (const actor of ['user:bo%00', 'bo%00', 'user:']) assert.equal((await call('aud-cli', 'GET', `/audit?actor=${actor}`))[0], 400, actor);
});

test("holes by the trees' counts: uses below the first not pruned are not missing, and those above are", () => {
  const head = { size: 8, keptSize: 3, keptRoot: '', agingSize: 5, agingRoot: '', agingFrom: 2, signedAt: '' };
  const at = (seq: number, kept: boolean, leaf: number) => ({ seq, kept, leaf, body: '' });
  const all = [at(7, false, 4), at(6, true, 2), at(5, false, 3), at(4, false, 2), at(3, true, 1), at(0, true, 0)];
  assert.deepEqual(holesOf(head, 'head', all, false), [], 'A0 and A1 pruned');
  assert.deepEqual(holesOf(head, 'head', all.filter((row) => row.seq !== 5), false), [{ above: 6, below: 4, kept: 0, aging: 1 }]);
  assert.deepEqual(holesOf(head, 'head', all.slice(0, -1), false), [{ above: 3, below: null, kept: 1, aging: 0 }]);
  assert.deepEqual(holesOf(head, 'head', all.slice(0, -1), true), []);
  assert.deepEqual(holesOf(head, at(7, false, 4), all.slice(2), false), [{ above: 7, below: 5, kept: 1, aging: 0 }]);
  assert.deepEqual(holesOf(head, null, all.slice(2), false), []);
});

test('a stretch by many objects streams them, reading twice its rows in index rows and one more per object, and any plan shows the same', async () => {
  await world.owner.execute(sql`INSERT INTO log (seq, kept, leaf, body) SELECT g, true, g, '{}' FROM generate_series(1000000, 1059999) g`);
  await world.owner.execute(sql`INSERT INTO log_index (object, seq) SELECT o, g FROM generate_series(1000000, 1059999) g, LATERAL (VALUES ('environment:e' || g % 200), ('project:p' || g % 200 / 20)) objects(o)`);
  await world.owner.execute(sql`ANALYZE log_index`);
  const objects = [...Array.from({ length: 10 }, (_, p) => `project:p${p}`), ...Array.from({ length: 200 }, (_, e) => `environment:e${e}`)];
  const at = { objects, below: null, rows: 1000 };
  const [plan] = await rowsOf<{ 'QUERY PLAN': [{ Plan: Node }] }>(world.owner, sql`EXPLAIN (ANALYZE, FORMAT JSON) ${stretchOf(at)}`);
  type Node = { 'Relation Name'?: string; 'Actual Rows': number; 'Actual Loops': number; Plans?: Node[] };
  const indexRows = (node: Node): number => (node['Relation Name'] === 'log_index' ? node['Actual Rows'] * node['Actual Loops'] : 0) + (node.Plans ?? []).reduce((sum, child) => sum + indexRows(child), 0);
  const read = indexRows(plan!['QUERY PLAN'][0].Plan);
  assert.ok(read <= 2 * 1000 + objects.length, `${read} index rows`);
  const ten = { objects: objects.slice(10, 20), below: null, rows: 1000 };
  const [tenPlan] = await rowsOf<{ 'QUERY PLAN': [{ Plan: Node }] }>(world.owner, sql`EXPLAIN (ANALYZE, FORMAT JSON) ${stretchOf(ten)}`);
  const tenRead = indexRows(tenPlan!['QUERY PLAN'][0].Plan);
  assert.ok(tenRead <= 10 * 300, `${tenRead} index rows`);
  assert.deepEqual(await logStretch(world.owner, ten).then(({ rows, more }) => [rows.length, rows[0]!.seq, rows.at(-1)!.seq, more]), [1000, 1059809, 1040000, true]);
  const projects = { objects: objects.slice(0, 10), below: null, rows: 1000 };
  const shownBy = (tx: Queryable) => logStretch(tx, projects).then(({ rows, more }) => [rows.length, rows[0]!.seq, rows.at(-1)!.seq, more]);
  const [projectPlan] = await rowsOf<{ 'QUERY PLAN': [{ Plan: Node }] }>(world.owner, sql`EXPLAIN (ANALYZE, FORMAT JSON) ${stretchOf(projects)}`);
  assert.ok(indexRows(projectPlan!['QUERY PLAN'][0].Plan) <= 2 * 1000 + 10, `${indexRows(projectPlan!['QUERY PLAN'][0].Plan)} index rows`);
  assert.deepEqual(await shownBy(world.owner), [1000, 1059999, 1059000, true]);
  await world.owner.transaction(async (tx) => {
    await tx.execute(sql`SET LOCAL enable_indexscan = off`);
    await tx.execute(sql`SET LOCAL enable_indexonlyscan = off`);
    const [sorted] = await rowsOf<{ 'QUERY PLAN': [{ Plan: Node }] }>(tx, sql`EXPLAIN (ANALYZE, FORMAT JSON) ${stretchOf(projects)}`);
    assert.equal(indexRows(sorted!['QUERY PLAN'][0].Plan), 60000);
    assert.deepEqual(await shownBy(tx), [1000, 1059999, 1059000, true]);
  });
  const stretch = await logStretch(world.owner, at);
  assert.deepEqual([stretch.rows.length, stretch.rows[0]!.seq, stretch.rows.at(-1)!.seq, stretch.more], [1000, 1059999, 1059000, true]);
  assert.deepEqual(await logStretch(world.owner, { objects: ['environment:e7'], below: 1000207, rows: 3 }).then(({ rows, more }) => [rows.map(({ seq }) => seq), more]), [[1000207, 1000007], false]);
});

test('a page about more places than the index is read by reads the log itself, and shows the same', async () => {
  await world.owner.execute(sql`
    INSERT INTO environments SELECT (jsonb_populate_record(NULL::environments, to_jsonb(e) || jsonb_build_object('id', gen_random_uuid(), 'slug', 'more-' || g, 'name', 'more-' || g))).*
    FROM environments e JOIN projects p ON p.id = e.project_id, generate_series(1, 10000) g WHERE p.slug = 'market' AND e.slug = 'prod'`);
  const [scoped, , statements] = await page('al-cli');
  assert.deepEqual(brief(scoped), ['secret.read market/dev/API_KEY proven', 'secret.write market/staging/TOKEN proven', 'secret.write market/dev/API_KEY proven', 'project.move market proven', 'environment.create market/qa proven']);
  assert.deepEqual([scoped.holes, scoped.more, statements], [null, false, 3]);
  const shown: string[] = [];
  let next: number | null = null;
  do {
    const [paged]: [Page, string[], number] = await page('al-cli', `?limit=2${next === null ? '' : `&before=${next}`}`);
    shown.push(...brief(paged));
    next = paged.next;
  } while (next !== null);
  assert.deepEqual(shown, brief(scoped));
});

test("what the keys an operator keeps are checked against: the vault's `about`, for whoever runs the instance alone, with no statement", async () => {
  const [calls, statements] = [app.calls.length, app.statements];
  assert.deepEqual(await call('cy-cli', 'GET', '/audit/keys'), [200, {
    kek: { provider: 'local', id: 'app-test' },
    previous: [],
    checks: [keyCheckOf(derivedSigningKey(Buffer.alloc(32, 9)))],
  }]);
  assert.deepEqual([app.calls.slice(calls), app.statements - statements], [['caller', 'about'], 0]);
  for (const label of ['al-cli', 'aud-cli', 'bo-cli']) {
    const [status, body] = await call(label, 'GET', '/audit/keys');
    assert.deepEqual([status, body.error], [403, 'forbidden'], label);
  }
});
