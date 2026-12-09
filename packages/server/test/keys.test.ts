// An environment's keys over HTTP on the 0.16 contract: the list, a key's versions, references and missing keys, each
// scoped by the vault's answer about its caller, never a value but a plain
// one's copy; and the environment's version, a `peek` of the vault's, the one
// a reveal answers. What each costs, request-cost.test.ts holds.
import assert from 'node:assert/strict';
import { after, beforeEach, test } from 'node:test';

import { KekUnavailableError } from '@coffre/core/kek';
import { describe as describeAudit, plain as plainAudit, type AuditEntry } from '@coffre/ui/audit-sentences';
import { credential, dismissed, emptyDatabase, environment, grant, principal, project, rewrite, role, rows, secret, tokenOf, user, value, write } from '@coffre/vault/testing';
import { rowsOf } from '@coffre/db/dialect';
import { sql } from 'drizzle-orm';

import { versionOf } from '../src/api/routes/secrets.ts';
import { openApp } from './app-fixture.ts';

const app = await openApp();
const { world } = app;
after(() => app.close());

const [ada, bo, cy, ed, fay, gus] = [user('ada'), user('bo'), user('cy'), user('ed'), user('fay'), user('gus')];
const [ci, cj] = ['token:ci', 'token:cj'];

/**
 * market:
 *   prod     A (secret), B (plain), S (sensitive), C (archived), E (no value), R (a reference to A); Y dismissed
 *   staging  protected: A, Y, Z
 *   dev      a fork of prod: its own A over prod's, D, B dismissed, S reset (its override archived)
 *   prod-ada Ada's personal config of prod: OWN
 *   old      archived: O
 * billing: prod, LINK a reference to market/prod/A; stale, DEAD a reference to market/prod/C, archived.
 *
 * Ada views market, Bo maintains it, Cy owns the instance, Ed views
 * market/dev alone, Fay contributes to market (uses, never reads), Gus
 * holds nothing. ci maintains market on a token an Owner issued, which
 * reads its sensitive values; cj maintains it on one that does not.
 */
let ids: Record<string, string> = {};
beforeEach(async () => {
  await emptyDatabase(world.owner);
  for (const kept of [world.memory.reads, world.memory.callers, world.memory.logged, world.memory.touched, world.refused]) kept.clear();
  const [market, billing] = [project('market'), project('billing')];
  const prod = environment(market, 'prod');
  const staging = environment(market, 'staging', { protected: true });
  const dev = environment(market, 'dev', { parentId: prod.id });
  const old = environment(market, 'old', { archivedAt: new Date(0) });
  const adas = environment(market, 'prod-ada', { parentId: prod.id, owner: ada });
  const [billed, stale] = [environment(billing, 'prod'), environment(billing, 'stale')];
  const a = value(world, secret(prod, 'A'), 'a');
  const b = value(world, secret(prod, 'B'), 'b', { plain: true });
  const c = value(world, secret(prod, 'C', { archivedAt: new Date(0) }), 'c');
  const [own, o] = [value(world, secret(adas, 'OWN'), 'own'), value(world, secret(old, 'O'), 'o')];
  const sensitive = value(world, secret(prod, 'S'), 's', { sensitive: true });
  ids = { s: sensitive.id, market: market.id, billing: billing.id, b: b.id, prod: prod.id, staging: staging.id, dev: dev.id, old: old.id, adas: adas.id, billed: billed.id, a: a.id, c: c.id, own: own.id, o: o.id };
  await write(
    world,
    ...rows('projects', market, billing),
    ...rows('environments', prod, staging, dev, old, adas, billed, stale),
    ...rows('secrets',
      a, b, sensitive, c, secret(prod, 'E'), secret(prod, 'R', { sourceId: a.id, folder: 'links', sourceSetBy: cy, sourceSetAt: new Date('2026-11-01T08:00:00Z') }),
      value(world, secret(staging, 'A'), 'sa'), value(world, secret(staging, 'Y'), 'y'), value(world, secret(staging, 'Z'), 'z', { plain: true }),
      value(world, secret(dev, 'A'), 'da'), value(world, secret(dev, 'D'), 'd'), value(world, secret(dev, 'S', { archivedAt: new Date(0) }), 'ds'),
      own, o,
      secret(billed, 'LINK', { sourceId: a.id }), secret(stale, 'DEAD', { sourceId: c.id })),
    ...rows('dismissedKeys', dismissed(dev, 'B'), dismissed(prod, 'Y')),
    ...rows('roles',
      role(false, 'viewer', ['secret.read'], []),
      role(false, 'contributor', ['secret.use', 'secret.write'], []),
      role(false, 'maintainer', ['secret.read', 'secret.write', 'environment.manage', 'project.manage']),
      role(true, 'owner', ['secret.read', 'secret.write', 'environment.manage', 'project.manage', 'grant.manage', 'audit.read']),
      role(true, 'member', [])),
    ...rows('principals', principal(ada), principal(bo), principal(cy, { role: 'owner' }), principal(ed), principal(fay), principal(gus), principal(ci), principal(cj)),
    ...rows('grants', grant(ada, 'viewer', { project: market }), grant(bo, 'maintainer', { project: market }), grant(ed, 'viewer', { environment: dev }), grant(fay, 'contributor', { project: market }), grant(ci, 'maintainer', { project: market }), grant(cj, 'maintainer', { project: market })),
    ...rows('credentials',
      ...[ada, bo, cy, ed, fay, gus].map((who) => credential(`${who.slice(5, who.indexOf('@'))}-cli`, who)),
      credential('ci-token', ci, { scope: JSON.stringify([{ projectId: market.id, environmentId: null, role: 'maintainer', sensitive: true }]) }),
      credential('cj-token', cj, { scope: JSON.stringify([{ projectId: market.id, environmentId: null, role: 'maintainer' }]) })),
  );
  await app.request('/livez');
  await app.request('/api/me', { headers: { authorization: 'Bearer nobody' } });
  app.calls.length = 0;
});

type Body = { error?: string; reason?: string; message?: string } & Record<string, unknown>;
const call = async (label: string, method: string, path: string, body?: unknown): Promise<[number, Body]> => {
  const got = await app.request(`/api${path}`, { method, headers: { authorization: `Bearer ${label}` }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
  return [got.status, (await got.json()) as Body];
};
async function cost<T>(run: () => Promise<T>): Promise<[T, string[], number]> {
  const [calls, statements] = [app.calls.length, app.statements];
  const result = await run();
  return [result, app.calls.slice(calls), app.statements - statements];
}
const refused = (answer: [number, Body]) => [answer[0], answer[1].error, answer[1].reason];
const NO_ACCESS = [403, 'vault_refused', 'no_access'];

type Key = { key: string; reference: { holder: string; source: string; state: string; version: number | null; canOpenSource: boolean } | null; folder: string | null; archived: boolean; version: number | null; versionId: string | null; updatedAt: string | null; updatedBy: string | null; generated: unknown; value: string | null; sensitivity: string | null; readable: boolean; parent: { from: string; state: string; changed: boolean; reset: boolean; held: boolean } | null };
type List = { permissions: string[]; keys: Key[]; parents: string[]; personal: { of: string; fallback: boolean } | null; protected: boolean; unprotectable: boolean; loosenable: boolean; rotateAfterDays: number | null };
const list = async (label: string, path: string) => {
  const [status, body] = await call(label, 'GET', `/secrets/${path}`);
  assert.equal(status, 200, JSON.stringify(body));
  return body as unknown as List;
};
/** Each key as `[key, version, sensitivity, readable, parent state and where from]`. */
const brief = (keys: Key[]) => keys.map((key) => [key.key, key.version, key.sensitivity, key.readable, key.parent === null ? null : `${key.parent.state} ${key.parent.from}${key.parent.reset ? ' reset' : ''}${key.parent.held ? '' : ' unheld'}`]);

test("an environment's keys: no value but a plain one's, each key readable as 0.14 said", async () => {
  const [status, body] = await call('ada-cli', 'GET', '/secrets/market/prod');
  assert.equal(status, 200, JSON.stringify(body));
  const listed = body as unknown as List;
  // A sensitive value is nobody's to see; an archived key or one with no value, nothing.
  assert.deepEqual(brief(listed.keys), [
    ['A', 1, 'secret', true, null],
    ['B', 1, 'plain', true, null],
    ['C', 1, 'secret', false, null],
    ['E', null, null, false, null],
    ['R', null, 'secret', true, null],
    ['S', 1, 'sensitive', false, null],
  ]);
  assert.deepEqual(listed.keys.map((key) => key.value), [null, 'b', null, null, null, null]);
  const [a, , c, , r] = listed.keys;
  assert.deepEqual([a!.updatedBy !== null, typeof a!.versionId, c!.archived, r!.folder], [true, 'string', true, 'links']);
  // A reference: its source, read live, as old as the version it reads.
  // Its source by its id too, which a value written over it says it replaces (`replaces: { source }`).
  const [held] = await rowsOf<{ source: string }>(world.owner, sql`SELECT source_id::text AS source FROM secrets WHERE key = 'R'`);
  assert.deepEqual({ ...r!.reference, id: undefined }, { id: undefined, holder: 'market/prod/R', source: 'market/prod/A', sourceId: held!.source, state: 'live', version: 1, createdBy: cy, createdAt: '2026-11-01T08:00:00.000Z', endedBy: null, endedAt: null, canOpenSource: true });
  assert.equal(r!.updatedAt, a!.updatedAt);
  assert.deepEqual([listed.permissions, listed.parents, listed.personal, listed.protected, listed.unprotectable, listed.loosenable, listed.rotateAfterDays], [['secret.read'], [], null, false, false, false, 365]);

  // A sensitive value is readable to nobody, as 0.14 listed it: not a service account on an Owner's token, which a reveal hands it, nor an Owner.
  for (const label of ['ci-token', 'cj-token', 'cy-cli']) assert.deepEqual((await list(label, 'market/prod')).keys.filter((key) => key.readable).map((key) => key.key), ['A', 'B', 'R'], label);
  // Fay uses and never reads: she lists the keys, and sees the plain one alone.
  const fays = await list('fay-cli', 'market/prod');
  assert.deepEqual([fays.keys.length, fays.keys.filter((key) => key.readable).map((key) => [key.key, key.value]), fays.permissions], [6, [['B', 'b']], ['secret.use', 'secret.write']]);
  // Bo maintains it; Cy owns the instance, who may loosen a sensitive value and take a protection off.
  assert.deepEqual([(await list('bo-cli', 'market/prod')).permissions, (await list('cy-cli', 'market/prod')).unprotectable, (await list('cy-cli', 'market/prod')).loosenable], [['secret.read', 'secret.write', 'environment.manage', 'project.manage'], true, true]);
  // staging is protected: as its row says.
  assert.equal((await list('bo-cli', 'market/staging')).protected, true);
});

test('a fork lists what it inherits, overrides and removed, and its version and age to a lister of the parent that holds it', async () => {
  const dev = await list('bo-cli', 'market/dev');
  assert.deepEqual(dev.parents, ['prod']);
  // B is dismissed here; S's override was reset to prod's, which a person is not handed.
  assert.deepEqual(brief(dev.keys), [
    ['A', 1, 'secret', true, 'overridden prod'],
    ['B', null, null, false, 'removed prod'],
    ['D', 1, 'secret', true, null],
    ['E', null, null, false, 'inherited prod'],
    ['R', null, 'secret', true, 'inherited prod'],
    ['S', 1, 'sensitive', false, 'inherited prod reset'],
  ]);
  assert.equal(dev.keys[0]!.parent!.changed, false);
  // prod's A written after dev's override of it: flagged.
  await world.owner.execute(sql`UPDATE secret_versions SET created_at = created_at + interval '1 day' WHERE secret_id = ${ids.a}`);
  assert.equal((await list('bo-cli', 'market/dev')).keys[0]!.parent!.changed, true);

  // Ed reads dev alone: prod's keys by name and standing, and nothing of their versions, nor readable through dev.
  const eds = await list('ed-cli', 'market/dev');
  assert.deepEqual(brief(eds.keys), [
    ['A', 1, 'secret', true, 'overridden prod'],
    ['B', null, null, false, 'removed prod'],
    ['D', 1, 'secret', true, null],
    ['E', null, null, false, 'inherited prod'],
    ['R', null, null, false, 'inherited prod'],
    ['S', null, null, false, 'inherited prod reset'],
  ]);
  assert.equal(eds.keys[0]!.parent!.changed, false);

  // A removal of a key no parent passes down any more: listed, to be restored, from the parent that stopped it.
  await world.owner.execute(sql`UPDATE secrets SET archived_at = now() WHERE environment_id = ${ids.prod} AND key = 'B'`);
  assert.deepEqual(brief((await list('bo-cli', 'market/dev')).keys).find(([key]) => key === 'B'), ['B', null, null, false, 'removed prod unheld']);
});

test("dev@me is the caller's personal config of dev, or dev while they have none", async () => {
  const hers = await list('ada-cli', 'market/prod@me');
  assert.deepEqual([hers.personal, hers.parents, hers.unprotectable], [{ of: 'prod', fallback: false }, ['prod'], false]);
  assert.deepEqual(brief(hers.keys), [
    ['A', 1, 'secret', true, 'inherited prod'],
    ['B', 1, 'plain', true, 'inherited prod'],
    ['E', null, null, false, 'inherited prod'],
    ['OWN', 1, 'secret', true, null],
    ['R', null, 'secret', true, 'inherited prod'],
    ['S', 1, 'sensitive', false, 'inherited prod'],
  ]);
  const his = await list('bo-cli', 'market/prod@me');
  assert.deepEqual([his.personal, his.parents, his.keys.map((key) => key.key)], [{ of: 'prod', fallback: true }, [], ['A', 'B', 'C', 'E', 'R', 'S']]);
  // A personal config is protected as its environment is.
  await world.owner.execute(sql`UPDATE environments SET protected = true WHERE id = ${ids.prod}`);
  assert.equal((await list('cy-cli', 'market/prod@me')).protected, true);
});

test('a place that is not there, one the caller holds nothing in and an archived one are the same refusal', async () => {
  const paths = ['/secrets/market/prod', '/secrets/market/prod/A/versions', '/projects/market/prod/missing', '/projects/market/prod/version'];
  for (const path of paths) {
    const [answer, calls, statements] = await cost(() => call('gus-cli', 'GET', path));
    // The version is the vault's alone.
    assert.deepEqual([refused(answer), calls, statements], [NO_ACCESS, ...(path.endsWith('/version') ? [['peek'], 0] : [['caller'], 1])], path);
  }
  for (const path of ['/secrets/market/nope', '/secrets/nope/prod', '/secrets/market/old', '/secrets/market/old/O/versions', '/projects/market/old/missing', '/projects/market/old/version', '/secrets/billing/prod']) {
    assert.deepEqual(refused(await call('ada-cli', 'GET', path)), NO_ACCESS, path);
  }
  // Ed reads dev alone: not prod, not staging.
  assert.deepEqual(refused(await call('ed-cli', 'GET', '/secrets/market/prod')), NO_ACCESS);
  // Ada views market, but not staging, which is protected.
  assert.deepEqual(refused(await call('ada-cli', 'GET', '/secrets/market/staging')), NO_ACCESS);
  // No one is asked about without a credential.
  const [anonymous] = await cost(() => app.request('/api/secrets/market/prod'));
  assert.equal(anonymous.status, 401);
});

test("a key's versions: the newest twenty, then older ones a page at a time, never a value", async () => {
  let h = value(world, secret({ id: ids.prod, projectId: ids.market }, 'H'), 'h1');
  await write(world, ...rows('secrets', h));
  for (let at = 2; at <= 22; at += 1) h = await rewrite(world, h, `h${at}`);
  const [status, body] = await call('ada-cli', 'GET', '/secrets/market/prod/H/versions');
  assert.equal(status, 200, JSON.stringify(body));
  type Version = { version: number; current: boolean; kek: string; plain: boolean; sensitivity: string; createdBy: string; recipe: string | null };
  const versions = body.versions as Version[];
  assert.deepEqual([body.key, body.archived, body.more, versions.map((version) => version.version)], ['H', false, true, Array.from({ length: 20 }, (_, index) => 22 - index)]);
  assert.deepEqual([versions[0]!.current, versions[1]!.current, versions[0]!.sensitivity, versions[0]!.plain, typeof versions[0]!.kek], [true, false, 'secret', false, 'string']);
  assert.ok(!JSON.stringify(body).includes('h22'));
  const [, older] = await call('ada-cli', 'GET', '/secrets/market/prod/H/versions?before=3');
  assert.deepEqual([(older.versions as Version[]).map((version) => version.version), older.more], [[2, 1], false]);
  // How each is kept; an archived key's history too.
  assert.deepEqual(((await call('ada-cli', 'GET', '/secrets/market/prod/B/versions'))[1].versions as Version[]).map((version) => [version.plain, version.sensitivity]), [[true, 'plain']]);
  assert.deepEqual(((await call('ada-cli', 'GET', '/secrets/market/prod/S/versions'))[1].versions as Version[]).map((version) => version.sensitivity), ['sensitive']);
  assert.equal((await call('ada-cli', 'GET', '/secrets/market/prod/C/versions'))[1].archived, true);
  // A recipe is told for the current version alone: an older one's is not kept.
  const made = value(world, secret({ id: ids.prod, projectId: ids.market }, 'MADE'), 'm1');
  await write(world, ...rows('secrets', made));
  await rewrite(world, made, 'm2');
  // The second was generated (the app reads rows without their MACs).
  await world.owner.execute(sql`UPDATE secrets SET recipe = 'bytes:32:hex' WHERE id = ${made.id}`);
  assert.deepEqual(((await call('ada-cli', 'GET', '/secrets/market/prod/MADE/versions'))[1].versions as Version[]).map((version) => [version.version, version.recipe]), [[2, 'bytes:32:hex'], [1, null]]);
  // Ada's own config's key; one the environment holds no row of, an inherited one included, is not found.
  assert.deepEqual(((await call('ada-cli', 'GET', '/secrets/market/prod@me/OWN/versions'))[1].versions as Version[]).length, 1);
  assert.deepEqual(refused(await call('ada-cli', 'GET', '/secrets/market/dev/E/versions')), [404, 'not_found', 'unknown_key']);
  assert.deepEqual(refused(await call('ada-cli', 'GET', '/secrets/market/prod/NOPE/versions')), [404, 'not_found', 'unknown_key']);
  for (const query of ['?before=0', '?before=x', '?limit=5']) assert.equal((await call('ada-cli', 'GET', `/secrets/market/prod/H/versions${query}`))[0], 400, query);
});

test('references into and out of a place, to whoever lists or manages either end', async () => {
  type Reference = { holder: string; source: string; state: string; version: number | null; readers: string[] | null; canBreak: boolean; holderArchived: boolean };
  const references = async (label: string, path: string) => {
    const [status, body] = await call(label, 'GET', `/references?path=${encodeURIComponent(path)}`);
    assert.equal(status, 200, JSON.stringify(body));
    return (body.references as Reference[]).map(({ holder, source, state, version, readers, canBreak, holderArchived }) => [holder, source, state, version, readers, canBreak, holderArchived]);
  };
  // Billing's, by the end in market Ada lists; market's own.
  assert.deepEqual(await references('ada-cli', 'market'), [
    ['billing/prod/LINK', 'market/prod/A', 'live', 1, null, false, false],
    ['billing/stale/DEAD', 'market/prod/C', 'source_archived', null, null, false, false],
    ['market/prod/R', 'market/prod/A', 'live', 1, null, false, false],
  ]);
  assert.deepEqual((await references('bo-cli', 'market/prod/A')).map(([holder, , , , , canBreak]) => [holder, canBreak]), [['billing/prod/LINK', false], ['market/prod/R', true]]);
  assert.deepEqual(await references('ada-cli', 'market/dev'), []);
  assert.deepEqual(await references('ada-cli', 'market/prod/NOPE'), []);
  // Cy runs the instance: billing's own, and may break any.
  assert.deepEqual((await references('cy-cli', 'billing')).map(([holder, , , , , canBreak]) => [holder, canBreak]), [['billing/prod/LINK', true], ['billing/stale/DEAD', true]]);
  // Billing is a place Ada holds nothing in, but the references she is shown by their end in market name it.
  assert.deepEqual((await references('ada-cli', 'billing')).map(([holder]) => holder), ['billing/prod/LINK', 'billing/stale/DEAD']);
  assert.deepEqual((await references('ada-cli', 'billing/prod')).map(([holder]) => holder), ['billing/prod/LINK']);
  // Ed views market/dev alone: a place he holds nothing in and is shown nothing of answers as one that is not there.
  assert.deepEqual([await references('ed-cli', 'market/dev'), await references('ed-cli', 'market/dev/NOPE')], [[], []]);
  const hidden = [['ed-cli', 'market/prod'], ['ed-cli', 'market/staging'], ['ed-cli', 'market/prod/A'], ['ed-cli', 'billing'], ['ed-cli', 'market/nope'], ['ed-cli', 'nope'], ['ada-cli', 'market/nope'], ['ada-cli', 'nope'], ['gus-cli', 'market']];
  for (const [label, path] of hidden) {
    const [answer, calls, statements] = await cost(() => call(label!, 'GET', `/references?path=${encodeURIComponent(path!)}`));
    assert.deepEqual([refused(answer), calls, statements], [NO_ACCESS, ['caller'], 1], `${label} ${path}`);
  }
  for (const path of ['', 'a/b/c/d', 'Market', 'market/prod/1X']) assert.equal((await call('ada-cli', 'GET', `/references?path=${encodeURIComponent(path)}`))[0], 400, path);
});

test("who reads through a reference: the members who read its holder's environment, to whoever manages either project's access", async () => {
  const [hal, ivy, jo, kim, max, nia, rex] = [user('hal'), user('ivy'), user('jo'), user('kim'), user('max'), user('nia'), user('rex')];
  const [market, billing] = [{ id: ids.market }, { id: ids.billing }];
  const [staging, adas] = [{ id: ids.staging, projectId: ids.market }, { id: ids.adas, projectId: ids.market }];
  // Nia views billing's dev alone, an environment no other reference names; her personal config of it holds one: the vault makes none,
  // but a stored one is read through its parent, and shown alike from either end.
  const billed = environment({ id: ids.billing }, 'dev');
  const nias = environment({ id: ids.billing }, 'dev-nia', { parentId: billed.id, owner: nia });
  await write(
    world,
    ...rows('environments', billed, nias),
    ...rows('secrets', secret(staging, 'SREF', { sourceId: ids.a }), secret(adas, 'MINE', { sourceId: ids.a }), secret(nias, 'NREF', { sourceId: ids.a })),
    ...rows('roles', role(false, 'admin', ['secret.read', 'grant.manage']), role(false, 'manager', ['grant.manage'])),
    // Hal administers billing, Ivy manages market's access and reads nothing, Max owns market alone; Jo's grant has ended,
    // Kim's is from before a removal, Rex is removed. cv is a service account viewing market.
    ...rows('principals', principal(hal), principal(ivy), principal(jo), principal(kim, { generation: 1 }), principal(max, { role: 'owner', scope: JSON.stringify({ projects: { only: [ids.market] }, environments: 'all' }) }), principal(nia), principal(rex, { status: 'removed' }), principal('token:cv')),
    ...rows('grants',
      grant(hal, 'admin', { project: billing }), grant(ivy, 'manager', { project: market }),
      grant(jo, 'viewer', { project: market }, { expiresAt: new Date(Date.UTC(2020, 0, 1)) }), grant(kim, 'viewer', { project: market }), grant(nia, 'viewer', { environment: billed }), grant(rex, 'viewer', { project: market }), grant('token:cv', 'viewer', { project: market })),
    ...rows('credentials', ...[hal, ivy].map((who) => credential(`${who.slice(5, who.indexOf('@'))}-cli`, who))),
  );
  const readers = async (label: string, path: string) => {
    const [status, body] = await call(label, 'GET', `/references?path=${encodeURIComponent(path)}`);
    assert.equal(status, 200, JSON.stringify(body));
    const shown = body.references as { holder: string; readers: string[] | null }[];
    return Object.fromEntries(shown.map(({ holder, readers }) => [holder, readers]));
  };
  // Prod's readers: by grant, a service account's too, and by an instance role whose scope takes market in. Staging is protected:
  // a person who views market holds nothing there, a service account holds its role's other column, a maintainer's role holds its
  // protected column. Ada's config is read by Ada alone.
  const inMarket = { 'market/prod/R': [ci, cj, 'token:cv', ada, bo, cy, max], 'market/staging/SREF': [ci, cj, 'token:cv', bo, cy, max], 'market/prod-ada/MINE': [ada] };
  const inBilling = { 'billing/dev-nia/NREF': [nia], 'billing/prod/LINK': [cy, hal], 'billing/stale/DEAD': [cy, hal] };
  // Ivy manages market's access: every reference with an end there, LINK's readers in billing too, as 0.14.7 showed them.
  assert.deepEqual(await readers('ivy-cli', 'market'), { ...inBilling, ...inMarket });
  // Hal manages billing's: its own references, whose sources are in market.
  assert.deepEqual(await readers('hal-cli', 'billing'), inBilling);
  assert.deepEqual(await readers('cy-cli', 'market/prod/A'), { 'billing/dev-nia/NREF': inBilling['billing/dev-nia/NREF'], 'billing/prod/LINK': inBilling['billing/prod/LINK'], 'market/prod-ada/MINE': inMarket['market/prod-ada/MINE'], 'market/prod/R': inMarket['market/prod/R'], 'market/staging/SREF': inMarket['market/staging/SREF'] });
  // Anyone else is shown none, at one statement; so is a manager shown no reference.
  assert.deepEqual(await readers('bo-cli', 'market/staging'), { 'market/staging/SREF': null });
  assert.deepEqual(await readers('ada-cli', 'market/prod/A'), { 'billing/dev-nia/NREF': null, 'billing/prod/LINK': null, 'market/prod-ada/MINE': null, 'market/prod/R': null, 'market/staging/SREF': null });
  assert.deepEqual(await readers('ivy-cli', 'market/dev'), {});
});

test("what an environment lacks of its siblings' keys, and what its team dismissed", async () => {
  const missing = async (label: string, path: string) => {
    const [status, body] = await call(label, 'GET', `/projects/${path}/missing`);
    assert.equal(status, 200, JSON.stringify(body));
    return body as { missing: { key: string; in: string[]; folder: string | null }[]; dismissed: { key: string; in: string[]; dismissedBy: string; dismissedAt: string }[] };
  };
  // Not dev's D: dev is prod's fork. Not OWN: Ada's config is nobody's sibling. Not O: old is archived.
  const prod = await missing('ada-cli', 'market/prod');
  assert.deepEqual([prod.missing, prod.dismissed.map(({ key, in: where }) => [key, where])], [[{ key: 'Z', in: ['staging'], folder: null }], [['Y', ['staging']]]]);
  // dev inherits prod's keys, so lacks only staging's, and B, which it dismissed.
  const dev = await missing('bo-cli', 'market/dev');
  assert.deepEqual([dev.missing.map(({ key, in: where }) => [key, where]), dev.dismissed.map(({ key, in: where }) => [key, where])], [[['Y', ['staging']], ['Z', ['staging']]], [['B', ['prod']]]]);
  // staging lacks what prod resolves to, and dev's own D.
  assert.deepEqual((await missing('bo-cli', 'market/staging')).missing.map(({ key, in: where }) => [key, where]), [['B', ['prod']], ['D', ['dev']], ['E', ['dev', 'prod']], ['R', ['dev', 'prod']], ['S', ['dev', 'prod']]]);
  // Ada's config inherits prod's keys and holds OWN: it lacks dev's D, which is no fork of it, and staging's, none of which it dismissed.
  assert.deepEqual((await missing('ada-cli', 'market/prod@me')).missing.map(({ key }) => key), ['D', 'Y', 'Z']);
});

test("dismissing a missing key, and restoring it, as 0.14.7 answered: one vault change and no statement of the app's, the list showing it apart", async () => {
  const dismissals = (label: string, path: string, patch: unknown) => cost(() => call(label, 'PATCH', `/projects/${path}/dismissals`, patch));
  const missing = async (path: string) => {
    const [, body] = await call('bo-cli', 'GET', `/projects/${path}/missing`);
    const { missing: lacking, dismissed } = body as { missing: { key: string }[]; dismissed: { key: string; dismissedBy: string }[] };
    return [lacking.map(({ key }) => key), dismissed.map(({ key, dismissedBy }) => [key, dismissedBy])];
  };
  // Dismissing takes writing: Ada views market.
  const [viewer, viewerCalls, viewerStatements] = await dismissals('ada-cli', 'market/prod', { Z: true });
  assert.deepEqual([refused(viewer), viewerCalls, viewerStatements], [NO_ACCESS, ['change'], 0]);
  // Bo dismisses prod's Z, which staging has; Y was dismissed already.
  const [[status, body], calls, statements] = await dismissals('bo-cli', 'market/prod', { Z: true, Y: true });
  assert.deepEqual([status, body.keys, typeof body.operationId, calls, statements], [200, { Z: 'dismissed', Y: 'unchanged' }, 'string', ['change'], 0]);
  assert.deepEqual(await missing('market/prod'), [[], [['Y', 'user:root@acme.example'], ['Z', bo]]]);
  // Restoring one brings it back to the list.
  const [restored] = await dismissals('bo-cli', 'market/prod', { Y: null });
  assert.deepEqual([restored[0], restored[1].keys], [200, { Y: 'restored' }]);
  assert.deepEqual(await missing('market/prod'), [['Y'], [['Z', bo]]]);
  // In a fork, a key it holds of its own is not removed: dev's A. One it inherits is, and a use there goes without it.
  const [held] = await dismissals('bo-cli', 'market/dev', { A: true });
  assert.deepEqual([held[0], held[1].reason], [409, 'held_here']);
  assert.match(held[1].message!, /market\/dev: .*reset it to what it inherits first/);
  assert.deepEqual((await dismissals('bo-cli', 'market/dev', { E: true }))[0][1].keys, { E: 'dismissed' });
  // dev@me is the caller's personal config: Bo has none, and a dismissal makes none.
  assert.deepEqual(refused((await dismissals('bo-cli', 'market/prod@me', { Z: true }))[0]), [404, 'not_found', 'no_config']);
  // A patch says `true` or `null` of at least one key, and of 2,000 at most, as every body: past that, it asks the vault nothing
  // (which refuses more itself, `too_many_dismissals`).
  for (const patch of [{}, { Z: false }, { Z: 'yes' }, { 'not a key': true }]) assert.equal((await dismissals('bo-cli', 'market/prod', patch))[0][0], 400, JSON.stringify(patch));
  const [many, manyCalls] = await dismissals('bo-cli', 'market/prod', Object.fromEntries(Array.from({ length: 2001 }, (_, i) => [`K_${i}`, true])));
  assert.deepEqual([many[0], manyCalls], [400, []]);
  assert.match(many[1].message!, /more than 2000 entries/);
  assert.deepEqual((await dismissals('bo-cli', 'market/prod', Object.fromEntries(Array.from({ length: 2000 }, (_, i) => [`K_${i}`, true]))))[0][0], 200);
});

test("marking keys' natures in place, as 0.14.7 answered: one vault change and no statement of the app's; looser only by an Owner, to a secret", async () => {
  const marks = (label: string, path: string, patch: unknown, query = '') => cost(() => call(label, 'PATCH', `/secrets/${path}${query}`, patch));
  const nature = async (path: string, key: string) => {
    const [, body] = await call('bo-cli', 'GET', `/secrets/${path}`);
    return (body.keys as { key: string; sensitivity: string | null; version: number | null }[]).find((entry) => entry.key === key);
  };
  // Bo, who maintains market, makes B (plain) a secret and A sensitive; S is sensitive already. Beside them, a value written.
  const [[status, body], calls, statements] = await marks('bo-cli', 'market/prod', { B: { sensitivity: 'secret' }, A: { sensitivity: 'sensitive' }, S: { sensitivity: 'sensitive' }, NEW: 'fake-new' });
  assert.deepEqual([status, body.keys, calls, statements], [200, { B: { version: 2, sensitivity: 'secret' }, A: { version: 2, sensitivity: 'sensitive' }, S: { version: 1, sensitivity: 'sensitive' }, NEW: { version: 1, sensitivity: 'secret' } }, ['change'], 0]);
  assert.deepEqual([(await nature('market/prod', 'B'))?.sensitivity, (await nature('market/prod', 'A'))?.sensitivity], ['secret', 'sensitive']);
  // A dry run says it would change, and writes nothing: one weighing.
  const [[weighed, would], weighCalls] = await marks('bo-cli', 'market/prod', { NEW: { sensitivity: 'sensitive' } }, '?dryRun=1');
  assert.deepEqual([weighed, would.keys, weighCalls], [200, { NEW: 'changed' }, ['weigh']]);
  assert.equal((await nature('market/prod', 'NEW'))?.sensitivity, 'secret');
  // Looser: a sensitive value a secret, by an Owner alone; plain, by nobody.
  const [notOwner] = await marks('bo-cli', 'market/prod', { S: { sensitivity: 'secret' } });
  assert.deepEqual(refused(notOwner), [409, 'conflict', 'not_owner']);
  assert.match(notOwner[1].message!, /unless an Owner of the project makes it one in place/);
  assert.deepEqual((await marks('cy-cli', 'market/prod', { S: { sensitivity: 'secret' } }))[0][1].keys, { S: { version: 2, sensitivity: 'secret' } });
  assert.deepEqual(refused((await marks('cy-cli', 'market/prod', { A: { sensitivity: 'plain' } }))[0]), [409, 'conflict', 'looser']);
  // Only a value the environment holds: a reference, a key dev inherits, a key with no value, an archived one.
  for (const [path, key, answer] of [['market/prod', 'R', [409, 'conflict', 'is_reference']], ['market/dev', 'R', [409, 'conflict', 'inherited_key']],
    ['market/prod', 'E', [404, 'not_found', 'no_value']], ['market/prod', 'C', [409, 'conflict', 'archived']]] as const) {
    assert.deepEqual(refused((await marks('bo-cli', path, { [key]: { sensitivity: 'sensitive' } }))[0]), answer, `${path}/${key}`);
  }
  // Viewing takes no writing; a nature that is none is a 400, which asks the vault nothing.
  assert.deepEqual(refused((await marks('ada-cli', 'market/prod', { A: { sensitivity: 'sensitive' } }))[0]), NO_ACCESS);
  const [bad, badCalls] = await marks('bo-cli', 'market/prod', { A: { sensitivity: 'public' } });
  assert.deepEqual([bad[0], badCalls], [400, []]);
});

test("a key service that gives out partway through a mark: 503 unavailable with when to ask again, nothing written, and the same request made whole once it answers", async () => {
  const patch = (body: unknown) => app.request('/api/secrets/market/prod', { method: 'PATCH', headers: { authorization: 'Bearer bo-cli' }, body: JSON.stringify(body) });
  assert.equal((await patch({ K1: 'one', K2: 'two', K3: 'three' })).status, 200);
  const versions = async () => (await rowsOf<{ n: number }>(world.owner, sql`SELECT count(*)::int AS n FROM secret_versions`))[0]!.n;
  const before = await versions();
  // Three keys, each opened then sealed again: six calls of the key service's, of which the fifth fails, as one gone down would.
  const { keks } = world;
  const [unwrap, wrap] = [keks.unwrap, keks.wrap];
  let calls = 0;
  const flaky = <A extends unknown[], T>(run: (...args: A) => Promise<T>) => (...args: A): Promise<T> => (++calls === 5 ? Promise.reject(new KekUnavailableError('KMS Decrypt failed 3 times: KMSInternalException')) : run.apply(keks, args));
  Object.assign(keks, { unwrap: flaky(unwrap), wrap: flaky(wrap) });
  const marks = { K1: { sensitivity: 'sensitive' }, K2: { sensitivity: 'sensitive' }, K3: { sensitivity: 'sensitive' } };
  let failed: Response;
  try {
    failed = await patch(marks);
  } finally {
    Object.assign(keks, { unwrap, wrap });
  }
  assert.deepEqual([failed.status, failed.headers.get('retry-after'), (await failed.json() as Body).error, calls], [503, '5', 'unavailable', 5]);
  assert.equal(await versions(), before);
  assert.deepEqual((await list('bo-cli', 'market/prod')).keys.filter((key) => key.key.startsWith('K')).map((key) => [key.key, key.version, key.sensitivity]), [['K1', 1, 'secret'], ['K2', 1, 'secret'], ['K3', 1, 'secret']]);
  // Asked again, the key service answering: all three marked.
  const again = await patch(marks);
  assert.deepEqual([again.status, (await again.json() as Body).keys], [200, { K1: { version: 2, sensitivity: 'sensitive' }, K2: { version: 2, sensitivity: 'sensitive' }, K3: { version: 2, sensitivity: 'sensitive' } }]);
  assert.equal(await versions(), before + 3);
});

/** A version, and a reveal of the whole environment, by the same caller: the same answer, or the same refusal. */
async function sameAsRead(label: string, path: string): Promise<string | null> {
  const [[status, body], calls] = await cost(() => call(label, 'GET', `/projects/${path}/version`));
  const [read] = await cost(() => call(label, 'POST', '/reveals', { path }));
  // A peek of the vault's, which opens and writes nothing.
  assert.deepEqual(calls, ['peek'], `${label} ${path}`);
  if (read[0] === 200) {
    assert.deepEqual([status, body.version], [200, read[1].version], `${label} ${path}: ${JSON.stringify(body)}`);
    return body.version as string;
  }
  assert.deepEqual(refused([status, body]), refused(read), `${label} ${path}`);
  return null;
}

test("an environment's version is the one a read of it answers, peeked without opening anything, and refused as that read would be", async () => {
  const answered = [
    ['ada-cli', 'market/prod'], ['ada-cli', 'market/dev'], ['ada-cli', 'market/prod@me'], ['bo-cli', 'market/prod@me'], ['bo-cli', 'market/dev'],
    ['ci-token', 'market/prod'], ['ci-token', 'market/dev'], ['cy-cli', 'billing/prod'], ['cy-cli', 'market/staging'],
  ];
  const versions = new Map<string, string | null>();
  for (const [label, path] of answered) versions.set(`${label} ${path}`, await sameAsRead(label!, path!));
  assert.ok([...versions.values()].every((version) => version !== null));
  // What each read is handed: Ada's config adds OWN; ci is handed S; Bo, with no config, is handed prod's.
  assert.notEqual(versions.get('ada-cli market/prod@me'), versions.get('ada-cli market/prod'));
  assert.notEqual(versions.get('ci-token market/prod'), versions.get('ada-cli market/prod'));
  assert.equal(versions.get('bo-cli market/prod@me'), versions.get('ada-cli market/prod'));
  // Refused as the read is: a parent Ed does not read, a sensitive value on a token no Owner issued, a reference whose source is archived, Fay, who only uses, and Gus.
  const refusals = [['ed-cli', 'market/dev'], ['cj-token', 'market/prod'], ['cy-cli', 'billing/stale'], ['fay-cli', 'market/prod'], ['gus-cli', 'market/prod'], ['ada-cli', 'market/nope'], ['ada-cli', 'market/old']];
  for (const [label, path] of refusals) assert.equal(await sameAsRead(label!, path!), null, `${label} ${path}`);
  assert.deepEqual(refused(await call('ed-cli', 'GET', '/projects/market/dev/version')), [403, 'forbidden', 'parent_unreadable']);
  assert.deepEqual(refused(await call('cy-cli', 'GET', '/projects/billing/stale/version')), [409, 'conflict', 'unreadable']);

  // A new value of A: a new version for whoever is handed it, through a reference too (dev inherits R, which reads A), and none for staging.
  const before = await sameAsRead('ada-cli', 'market/prod');
  const devBefore = await sameAsRead('ada-cli', 'market/dev');
  const linkBefore = await sameAsRead('cy-cli', 'billing/prod');
  const stagingBefore = await sameAsRead('cy-cli', 'market/staging');
  await rewrite(world, { id: ids.a }, 'a2');
  world.memory.reads.clear();
  assert.notEqual(await sameAsRead('ada-cli', 'market/prod'), before);
  const devAfter = await sameAsRead('ada-cli', 'market/dev');
  assert.notEqual(devAfter, devBefore);
  assert.notEqual(await sameAsRead('cy-cli', 'billing/prod'), linkBefore);
  assert.equal(await sameAsRead('cy-cli', 'market/staging'), stagingBefore);
  // dev's dismissal of B gone: it is handed prod's B, and its version changes.
  await world.owner.execute(sql`DELETE FROM dismissed_keys WHERE environment_id = ${ids.dev} AND key = 'B'`);
  world.memory.reads.clear();
  const devNow = await sameAsRead('ada-cli', 'market/dev');
  assert.notEqual(devNow, devAfter);

  // A row whose MAC is not the vault's is no row, to the version as to the reveal: dev without its D, and prod's R reading an A that is not there.
  await world.owner.execute(sql`UPDATE secrets SET mac = set_byte(mac, 35, (get_byte(mac, 35) + 1) % 256) WHERE environment_id = ${ids.dev} AND key = 'D'`);
  world.memory.reads.clear();
  const forged = await sameAsRead('ada-cli', 'market/dev');
  assert.ok(forged !== null && forged !== devNow);
  await world.owner.execute(sql`UPDATE secrets SET mac = set_byte(mac, 35, (get_byte(mac, 35) + 1) % 256) WHERE id = ${ids.a}`);
  world.memory.reads.clear();
  assert.equal(await sameAsRead('ada-cli', 'market/prod'), null);
  assert.deepEqual(refused(await call('ada-cli', 'GET', '/projects/market/prod/version')), [409, 'conflict', 'unreadable']);
});

test("a plain value's copy is listed, its own or through a live reference, and inherited to a lister of the parent; a secret's never, whatever its version carries", async () => {
  // A's version carries a copy it should not: A is a secret, and no copy of it is listed.
  await world.owner.execute(sql`UPDATE secret_versions SET plaintext = 'planted' WHERE secret_id = ${ids.a}`);
  // billing/prod's PLAIN reads prod's B; dev's dismissal of B is gone, so dev inherits it.
  await write(world, ...rows('secrets', secret({ id: ids.billed, projectId: ids.billing }, 'PLAIN', { sourceId: ids.b })));
  await world.owner.execute(sql`DELETE FROM dismissed_keys WHERE environment_id = ${ids.dev} AND key = 'B'`);
  const shown = async (label: string, path: string) => (await list(label, path)).keys.flatMap((key) => (key.value === null ? [] : [[key.key, key.value]]));
  for (const [label, path, values] of [
    ['ada-cli', 'market/prod', [['B', 'b']]], ['fay-cli', 'market/prod', [['B', 'b']]], ['cy-cli', 'billing/prod', [['PLAIN', 'b']]], ['bo-cli', 'market/dev', [['B', 'b']]], ['ada-cli', 'market/prod@me', [['B', 'b']]],
    // Ed lists dev and not prod: he is told B's name, not its value.
    ['ed-cli', 'market/dev', []],
    ['cy-cli', 'market/staging', [['Z', 'z']]],
  ] as const) assert.deepEqual(await shown(label, path), values, `${label} ${path}`);
  // A key's versions show no value, as 0.14's did.
  assert.ok(((await call('ada-cli', 'GET', '/secrets/market/prod/B/versions'))[1].versions as object[]).every((version) => !('value' in version)));
});

test("readable, as 0.14 said it: a Contributor's personal config reads its own values and none of its parent's; a sensitive value, nobody", async () => {
  const fays = environment({ id: ids.market }, 'dev-fay', { parentId: ids.dev, owner: fay });
  await write(world, ...rows('environments', fays), ...rows('secrets', value(world, secret(fays, 'MINE'), 'mine')));
  assert.deepEqual(brief((await list('fay-cli', 'market/dev@me')).keys).map(([key, , , readable]) => [key, readable]), [['A', false], ['D', false], ['E', false], ['MINE', true], ['R', false], ['S', false]]);
  // Cy owns the instance and reads everywhere: every value but the sensitive one, and none of what is archived or has none.
  assert.deepEqual((await list('cy-cli', 'market/dev')).keys.map((key) => [key.key, key.readable]), [['A', true], ['B', false], ['D', true], ['E', false], ['R', true], ['S', false]]);
});

test('the rules of a use, edge by edge: a chain too long or cut, references that cannot be read, a dismissal restored, a recipe', async () => {
  const [market, billing, prod, staging, old] = [{ id: ids.market }, { id: ids.billing }, { id: ids.prod, projectId: ids.market }, { id: ids.staging, projectId: ids.market }, { id: ids.old, projectId: ids.market }];
  const shelf = project('shelf', { archivedAt: new Date(0) });
  const shelved = environment(shelf, 'prod');
  const sh = value(world, secret(shelved, 'SH'), 'sh');
  // billing/prod's forks, four deep: b4 has one parent too many. Cy keeps a config of b3, the deepest a config may be, and one of b2 that holds a reference.
  const b1 = environment(billing, 'b1', { parentId: ids.billed });
  const b2 = environment(billing, 'b2', { parentId: b1.id });
  const b3 = environment(billing, 'b3', { parentId: b2.id });
  const b4 = environment(billing, 'b4', { parentId: b3.id });
  const [cy3, cy2] = [environment(billing, 'b3-cy', { parentId: b3.id, owner: cy }), environment(billing, 'b2-cy', { parentId: b2.id, owner: cy })];
  // References whose source is in a personal config, an archived environment, an archived project; one held in an archived environment.
  const [toPersonal, toOld, toShelf, gone] = [environment(billing, 'c-personal'), environment(billing, 'c-old'), environment(billing, 'c-shelf'), environment(billing, 'gone', { archivedAt: new Date(0) })];
  // Ed reads b-ed, a fork of billing/prod he alone is granted: its own AREF, to old's archived O, cannot be read, and the keys it inherits are his parent's, which he does not read: that is what he is told.
  const bed = environment(billing, 'b-ed', { parentId: ids.billed });
  // dev2 forks prod and holds a reference to C, archived; orphan forks old, archived; Bo keeps a config of staging, protected, and so does Ada, who reads no protected place; Cy keeps one of old.
  const [dev2, orphan, bos] = [environment(market, 'dev2', { parentId: ids.prod }), environment(market, 'orphan', { parentId: ids.old }), environment(market, 'staging-bo', { parentId: ids.staging, owner: bo })];
  const [adaStaging, cyOld] = [environment(market, 'staging-ada', { parentId: ids.staging, owner: ada }), environment(market, 'old-cy', { parentId: ids.old, owner: cy })];
  await write(
    world,
    ...rows('projects', shelf),
    ...rows('environments', shelved, b1, b2, b3, b4, cy3, cy2, toPersonal, toOld, toShelf, gone, dev2, orphan, bos, bed, adaStaging, cyOld),
    ...rows('secrets',
      sh, { ...value(world, secret({ id: ids.billed, projectId: ids.billing }, 'G'), 'g'), recipe: 'bytes:32:hex' }, value(world, secret(cy3, 'CYS'), 'cys'), secret(cy2, 'REF', { sourceId: ids.a }),
      secret(toPersonal, 'REFP', { sourceId: ids.own }), secret(toOld, 'REFO', { sourceId: ids.o }), secret(toShelf, 'REFS', { sourceId: sh.id }), secret(gone, 'GONE', { sourceId: ids.a }),
      secret(dev2, 'AREF', { sourceId: ids.c }), secret(bed, 'AREF', { sourceId: ids.o }), value(world, secret(bos, 'MINE'), 'mine'), value(world, secret(staging, 'C'), 'sc'),
      value(world, secret(adaStaging, 'AS'), 'as'), value(world, secret(cyOld, 'OC'), 'oc')),
    // b1 dismissed LINK, then restored it: it inherits it.
    ...rows('dismissedKeys', { ...dismissed(b1, 'LINK'), restoredAt: new Date(0), restoredBy: dismissed(b1, 'LINK').dismissedBy }),
    ...rows('grants', grant(ed, 'viewer', { environment: dev2 }), grant(ed, 'viewer', { environment: bed })),
  );
  void prod;
  void old;
  world.memory.reads.clear();
  world.memory.callers.clear();

  for (const [label, path] of [['cy-cli', 'billing/b1'], ['cy-cli', 'billing/b3'], ['cy-cli', 'billing/b3@me'], ['bo-cli', 'market/staging@me'], ['cy-cli', 'billing/prod']]) {
    assert.notEqual(await sameAsRead(label!, path!), null, `${label} ${path}`);
  }
  const refusals = [
    ['cy-cli', 'billing/b4', 409, 'broken_chain'], ['cy-cli', 'market/orphan', 409, 'broken_chain'], ['cy-cli', 'billing/b2@me', 409, 'unreadable'], ['cy-cli', 'billing/c-personal', 409, 'unreadable'],
    // Cy's config of b3 named by its own slug: no `@me`, so no fourth parent.
    ['cy-cli', 'billing/b3-cy', 409, 'broken_chain'],
    ['cy-cli', 'billing/c-old', 409, 'unreadable'], ['cy-cli', 'billing/c-shelf', 409, 'unreadable'], ['ed-cli', 'market/dev2', 403, 'parent_unreadable'], ['ed-cli', 'billing/b-ed', 403, 'parent_unreadable'], ['bo-cli', 'market/dev2', 409, 'unreadable'],
  ] as const;
  for (const [label, path, status, reason] of refusals) {
    assert.equal(await sameAsRead(label, path), null, `${label} ${path}`);
    assert.deepEqual(refused(await call(label, 'GET', `/projects/${path}/version`)).filter((_, index) => index !== 1), [status, reason], `${label} ${path}`);
  }

  // The list: a chain too long is cut, a config of the deepest is no Owner's to unprotect, Bo's config is protected as staging is.
  assert.deepEqual(refused(await call('cy-cli', 'GET', '/secrets/billing/b4')), [409, 'conflict', 'broken_chain']);
  assert.deepEqual(refused(await call('cy-cli', 'GET', '/secrets/billing/b3-cy')), [409, 'conflict', 'broken_chain']);
  // A fork of an archived environment inherits nothing, as a use refuses it.
  assert.deepEqual(refused(await call('cy-cli', 'GET', '/secrets/market/orphan')), [409, 'conflict', 'broken_chain']);
  // A personal config is read through its parent, however it is named: Ada's config of staging, protected, is no more hers than staging is; Cy's of old, archived, is no one's.
  for (const [label, path] of [['ada-cli', 'market/staging-ada'], ['ada-cli', 'market/staging@me'], ['cy-cli', 'market/old-cy']] as const) {
    const key = label === 'ada-cli' ? 'AS' : 'OC';
    assert.deepEqual(refused(await call(label, 'GET', `/secrets/${path}/${key}/versions`)), NO_ACCESS, `${label} ${path} versions`);
    assert.deepEqual(refused(await call(label, 'GET', `/secrets/${path}`)), NO_ACCESS, `${label} ${path}`);
    assert.deepEqual(refused(await call(label, 'GET', `/projects/${path}/version`)), NO_ACCESS, `${label} ${path} version`);
  }
  // Bo, who maintains market, reads his own config of staging's history, named either way.
  for (const path of ['market/staging-bo', 'market/staging@me']) assert.equal((await call('bo-cli', 'GET', `/secrets/${path}/MINE/versions`))[0], 200, path);
  // A reference held in a personal config reads nothing, as a use refuses it.
  assert.deepEqual((await list('cy-cli', 'billing/b2@me')).keys.filter((key) => key.key === 'REF').map((key) => [key.reference!.state, key.reference!.version, key.readable]), [['broken', null, false]]);
  const cys = await list('cy-cli', 'billing/b3@me');
  assert.deepEqual([cys.personal, cys.parents, cys.unprotectable, cys.keys.map((key) => key.key)], [{ of: 'b3', fallback: false }, ['b3', 'b2', 'b1', 'prod'], false, ['CYS', 'G', 'LINK']]);
  assert.deepEqual([(await list('bo-cli', 'market/staging@me')).protected, (await list('bo-cli', 'market/staging@me')).personal], [true, { of: 'staging', fallback: false }]);
  // Ed lists dev2, not prod, where AREF's source is.
  const eds = await list('ed-cli', 'market/dev2');
  assert.deepEqual(eds.keys.filter((key) => key.reference !== null).map((key) => [key.key, key.reference!.state, key.reference!.canOpenSource, key.readable]), [['AREF', 'source_archived', false, false]]);
  // A recipe, read from its secret's row.
  assert.deepEqual((await list('cy-cli', 'billing/prod')).keys.map((key) => [key.key, key.generated]), [['G', { recipe: 'bytes:32:hex' }], ['LINK', null]]);
  assert.deepEqual((await list('cy-cli', 'billing/b1')).keys.map((key) => [key.key, key.parent?.state]), [['G', 'inherited'], ['LINK', 'inherited']]);

  // References: one held in an archived environment says so; Ed is shown only what he lists an end of.
  const [, billed] = await call('cy-cli', 'GET', '/references?path=billing');
  assert.deepEqual((billed.references as { holder: string; state: string; holderArchived: boolean }[]).map(({ holder, state, holderArchived }) => [holder, state, holderArchived]), [
    ['billing/b-ed/AREF', 'source_archived', false],
    ['billing/b2-cy/REF', 'broken', false],
    ['billing/c-old/REFO', 'source_archived', false],
    ['billing/c-personal/REFP', 'broken', false],
    ['billing/c-shelf/REFS', 'source_archived', false],
    ['billing/gone/GONE', 'live', true],
    ['billing/prod/LINK', 'live', false],
    ['billing/stale/DEAD', 'source_archived', false],
  ]);
  assert.deepEqual(((await call('ed-cli', 'GET', '/references?path=market'))[1].references as { holder: string }[]).map(({ holder }) => holder), ['billing/b-ed/AREF', 'market/dev2/AREF']);

  // Missing keys follow a chain as a use does: b4 has one parent too many and inherits nothing, b3 and Cy's config of it, four deep, inherit prod's G.
  const missingAt = async (path: string) => ((await call('cy-cli', 'GET', `/projects/${path}/missing`))[1].missing as { key: string; in: string[] }[]).map(({ key, in: where }) => [key, where.join(' ')]);
  assert.deepEqual((await missingAt('billing/b4')).filter(([key]) => key === 'G' || key === 'LINK'), [['G', 'b-ed b1 b2 b3 prod'], ['LINK', 'b-ed b1 b2 b3 prod']]);
  for (const path of ['billing/b3', 'billing/b3@me']) assert.deepEqual((await missingAt(path)).filter(([key]) => key === 'G' || key === 'LINK'), [], path);

  // C is archived in prod: not missing there, though staging holds it; dev lacks it.
  const [, prodMissing] = await call('bo-cli', 'GET', '/projects/market/prod/missing');
  assert.deepEqual((prodMissing.missing as { key: string }[]).map(({ key }) => key), ['Z']);
  const [, devMissing] = await call('bo-cli', 'GET', '/projects/market/dev/missing');
  assert.deepEqual((devMissing.missing as { key: string; in: string[] }[]).map(({ key, in: where }) => [key, where]), [['AREF', ['dev2']], ['C', ['staging']], ['Y', ['staging']], ['Z', ['staging']]]);
});

test("a version is each key's secret and version alone: what else a peek or a read says of a key, its nature, leaves it as it was", () => {
  const read = [
    { key: 'A', secret: '11111111-1111-4111-8111-111111111111', version: 3 },
    { key: 'B', secret: '22222222-2222-4222-8222-222222222222', version: 1 },
  ];
  // The string a watch compared before peeks named each key's nature: one it holds from then must still match.
  assert.equal(versionOf(read), 'o9-wbe2hJSoJxsC_-Wsfe94I0wr_K46CtIhB5MfBVjw');
  assert.equal(versionOf(read.map((item, i) => ({ ...item, nature: i === 0 ? ('plain' as const) : ('sensitive' as const) }))), versionOf(read));
});

// What 0.14.7's secrets-api, api-routes, credential-scopes and service-sensitive
// suites held of a key and its value that no 0.16 test held yet, as 0.14.7 answered.
const reveal = (label: string, path: string) => call(label, 'POST', '/reveals', { path });
const set = async (label: string, path: string, patch: Record<string, unknown>) => {
  const [status, body] = await call(label, 'PATCH', `/secrets/${path}`, patch);
  assert.equal(status, 200, JSON.stringify(body));
};

test('the longest value round-trips whole, however many bytes it takes: 64 Ki characters, three times that in euro signs', async () => {
  const [ascii, euros] = ['x'.repeat(64 * 1024), '€'.repeat(64 * 1024)];
  await set('bo-cli', 'market/prod', { ASCII: ascii, EUROS: euros });
  const [status, body] = await call('bo-cli', 'POST', '/reveals', { path: 'market/prod', keys: ['ASCII', 'EUROS'] });
  assert.equal(status, 200, JSON.stringify(body).slice(0, 200));
  const values = body.values as Record<string, string>;
  assert.ok(values.ASCII === ascii && values.EUROS === euros, 'a value came back other than written');
  // Both fit after encryption: one byte of ciphertext a byte of text, 192 KiB for the euros.
  const stored = await rowsOf<{ key: string; bytes: number }>(world.owner, sql`SELECT s.key, octet_length(v.ciphertext) AS bytes FROM secret_versions v JOIN secrets s ON s.id = v.secret_id WHERE s.key IN ('ASCII', 'EUROS') ORDER BY s.key`);
  assert.deepEqual(stored.map(({ key, bytes }) => [key, bytes]), [['ASCII', 64 * 1024], ['EUROS', 3 * 64 * 1024]]);
});

test('keys that differ only in case are two secrets, and keys named as Object.prototype holds a property round-trip', async () => {
  await set('bo-cli', 'market/dev', { API_KEY: 'upper', api_key: 'lower', constructor: 'one', toString: 'two' });
  const [, all] = await reveal('ada-cli', 'market/dev');
  const values = all.values as Record<string, string>;
  assert.deepEqual([values.API_KEY, values.api_key, values.constructor, values.toString], ['upper', 'lower', 'one', 'two']);
  await set('bo-cli', 'market/dev', { api_key: 'lower, again' });
  assert.deepEqual((await reveal('ada-cli', 'market/dev/API_KEY'))[1].values, { API_KEY: 'upper' });
  assert.deepEqual((await reveal('ada-cli', 'market/dev/api_key'))[1].values, { api_key: 'lower, again' });
  assert.deepEqual((await list('ada-cli', 'market/dev')).keys.map((key) => key.key).filter((key) => /^(api_key|API_KEY|constructor|toString)$/.test(key)), ['API_KEY', 'api_key', 'constructor', 'toString']);
});

test("a key's age is its current version's: a rename or a move leaves it, a write moves it", async () => {
  await set('bo-cli', 'market/prod', { OLD_KEY: 'v1' });
  const age = async (key: string) => (await list('ada-cli', 'market/prod')).keys.find((listed) => listed.key === key)?.updatedAt;
  const written = await age('OLD_KEY');
  assert.match(String(written), /^\d{4}-\d\d-\d\dT/);
  await new Promise((resolve) => setTimeout(resolve, 5));
  assert.equal((await call('bo-cli', 'PATCH', '/secrets/market/prod/OLD_KEY', { key: 'NEW_KEY' }))[0], 200);
  assert.equal((await call('bo-cli', 'PATCH', '/secrets/market/prod/NEW_KEY', { folder: 'stripe' }))[0], 200);
  const moved = (await list('ada-cli', 'market/prod')).keys.find((listed) => listed.key === 'NEW_KEY')!;
  assert.deepEqual([moved.updatedAt, moved.folder], [written, 'stripe']);

  await new Promise((resolve) => setTimeout(resolve, 5));
  await set('bo-cli', 'market/prod', { NEW_KEY: 'v2' });
  const [, history] = await call('ada-cli', 'GET', '/secrets/market/prod/NEW_KEY/versions');
  const current = (history.versions as { version: number; current: boolean; createdAt: string }[]).find((version) => version.current)!;
  const after = await age('NEW_KEY');
  assert.deepEqual([current.version, after], [2, current.createdAt]);
  assert.ok(after! > written!, `${after} after ${written}`);
});

test('each segment is one level: …/prod/versions is a secret named versions, its history a level further down', async () => {
  await set('bo-cli', 'market/prod', { versions: 'v1' });
  await set('bo-cli', 'market/prod', { versions: 'v2' });
  const [status, history] = await call('ada-cli', 'GET', '/secrets/market/prod/versions/versions');
  assert.equal(status, 200, JSON.stringify(history));
  assert.deepEqual((history.versions as { version: number }[]).map((version) => version.version), [2, 1]);
  assert.equal((await call('bo-cli', 'PATCH', '/secrets/market/prod/versions', { key: 'RENAMED' }))[0], 200);
  const names = (await list('ada-cli', 'market/prod')).keys.map((key) => key.key);
  assert.deepEqual([names.includes('RENAMED'), names.includes('versions')], [true, false]);
  // `/secrets/market/prod/versions` is a secret's address: there is no GET on it.
  const response = await app.request('/api/secrets/market/prod/versions', { headers: { authorization: 'Bearer ada-cli' } });
  assert.deepEqual([response.status, response.headers.get('allow')], [405, 'PATCH']);
});

test("a service account on a token no Owner issued is refused a whole environment holding a sensitive key, by that key's name", async () => {
  // cj maintains market on a token a Developer issued; ci on one an Owner did.
  assert.deepEqual(refused(await reveal('cj-token', 'market/prod/S')), [403, 'forbidden', 'not_owner_issued']);
  const [status, body] = await reveal('cj-token', 'market/prod');
  assert.deepEqual([status, body.error, body.reason], [403, 'forbidden', 'not_owner_issued']);
  assert.match(body.message!, /^market\/prod\/S: a service account reads a sensitive value only on a token or trust binding an Owner of its project issued/);
  // The rest it reads one by one, and ci reads it all, S included.
  assert.deepEqual((await reveal('cj-token', 'market/prod/A'))[1].values, { A: 'a' });
  assert.equal(((await reveal('ci-token', 'market/prod'))[1].values as Record<string, string>).S, 's');
});

test("a token that reads only dev lists the keys its project's other environments have and dev lacks, by name, as the CI gate needs: never their values", async () => {
  // dev is a fork of prod, so it lacks only what staging holds beside it.
  await set('cy-cli', 'market/staging', { STAGING_ONLY: 'staging-only' });
  await write(world, ...rows('credentials', credential('gate-token', ci, { scope: JSON.stringify([{ projectId: ids.market, environmentId: ids.dev, role: 'viewer' }]) })));
  const [status, body] = await call('gate-token', 'GET', '/projects/market/dev/missing');
  assert.equal(status, 200, JSON.stringify(body));
  assert.deepEqual(body.missing, [{ key: 'STAGING_ONLY', in: ['staging'], folder: null }, { key: 'Y', in: ['staging'], folder: null }, { key: 'Z', in: ['staging'], folder: null }]);
  assert.equal(JSON.stringify(body).includes('staging-only'), false);
  assert.deepEqual(refused(await call('gate-token', 'GET', '/projects/market/prod/missing')), NO_ACCESS);
  assert.equal((await reveal('gate-token', 'market/prod'))[0], 403);
});

test("not_owner_issued is decided by the key's own project: through a same-project reference, a cross-project reference, and a fork's inherited value", async () => {
  // staging's RS and billing/prod's SHARED refer to market/prod's sensitive S; dev inherits S, its own reset.
  // A service `billing-svc` has grants on billing alone (zero grant on market).
  const [staging, billed] = [{ id: ids.staging!, projectId: ids.market! }, { id: ids.billed!, projectId: ids.billing! }];
  const billingSvc = 'token:billing-svc';
  const scope = (projectId: string, sensitive?: boolean) => JSON.stringify([{ projectId, environmentId: null, role: 'maintainer', ...(sensitive === undefined ? {} : { sensitive }) }]);
  await write(
    world,
    ...rows('principals', principal(billingSvc)),
    ...rows('secrets', secret(staging, 'RS', { sourceId: ids.s! }), secret(billed, 'SHARED', { sourceId: ids.s! }), value(world, secret(billed, 'OWNED'), 'owned', { sensitive: true })),
    ...rows('grants', grant(billingSvc, 'maintainer', { project: { id: ids.billing! } })),
    // One an Owner of billing issued (zero grant on market), and one a non-Owner of billing issued.
    ...rows('credentials',
      credential('billing-owner-token', billingSvc, { scope: scope(ids.billing!, true) }),
      credential('billing-dev-token', billingSvc, { scope: scope(ids.billing!) })),
  );
  const got = async (label: string, path: string) => {
    const [status, body] = await reveal(label, path);
    return status === 200 ? body.values : [status, body.error, body.reason];
  };
  const NOT_OWNER_ISSUED = [403, 'forbidden', 'not_owner_issued'];
  // In market: cj's token reads neither through staging's reference nor dev's inheritance; ci's, an Owner's, reads both.
  assert.deepEqual(await got('cj-token', 'market/staging/RS'), NOT_OWNER_ISSUED);
  assert.deepEqual(await got('cj-token', 'market/dev/S'), NOT_OWNER_ISSUED);
  assert.deepEqual([await got('ci-token', 'market/staging/RS'), await got('ci-token', 'market/dev/S')], [{ RS: 's' }, { S: 's' }]);
  // In billing: Owner-of-billing-issued token scoped only to billing (zero grant on market) reads both OWNED and SHARED.
  assert.deepEqual(await got('billing-owner-token', 'billing/prod/OWNED'), { OWNED: 'owned' });
  assert.deepEqual(await got('billing-owner-token', 'billing/prod/SHARED'), { SHARED: 's' });
  assert.deepEqual(await got('billing-owner-token', 'billing/prod'), { LINK: 'a', OWNED: 'owned', SHARED: 's' });
  // Non-Owner-of-billing-issued token is refused `not_owner_issued` for billing's sensitive keys including SHARED.
  assert.deepEqual(await got('billing-dev-token', 'billing/prod/SHARED'), NOT_OWNER_ISSUED);
  const [status, body] = await reveal('billing-dev-token', 'billing/prod');
  assert.deepEqual([status, body.reason], [403, 'not_owner_issued']);
  // Human (even instance Owner Cy) still gets `sensitive` on single-key reveal and leaves SHARED out of environment reveal.
  assert.deepEqual(await got('cy-cli', 'billing/prod/SHARED'), [403, 'forbidden', 'sensitive']);
  const [cyStatus, cyEnv] = await reveal('cy-cli', 'billing/prod');
  assert.deepEqual([cyStatus, cyEnv.values, cyEnv.sensitive], [200, { LINK: 'a' }, ['OWNED', 'SHARED']]);
});

test('cross-project sensitive reference creation gate, same-project exemption, proxy use, and later marking sensitive', async () => {
  const [srcOwner, destOwner, devBoth, bothOwner] = [user('src-owner'), user('dest-owner'), user('dev-both'), user('both-owner')];
  const [svc, destSvc] = ['token:ref-svc', 'token:dest-svc'];
  const full = ['secret.read', 'secret.use', 'secret.write', 'secret.archive', 'environment.manage', 'project.manage', 'grant.manage', 'audit.read'];
  const op = ['secret.read', 'secret.use', 'secret.write'];
  const opCols = { normal: op, protected: op };
  const svcScope = JSON.stringify([
    { projectId: ids.market!, environmentId: null, role: 'owner', permissions: opCols, sensitive: true },
    { projectId: ids.billing!, environmentId: null, role: 'owner', permissions: opCols, sensitive: true },
  ]);
  const patScope = JSON.stringify([
    { projectId: ids.market!, environmentId: null, role: 'operator', permissions: opCols },
    { projectId: ids.billing!, environmentId: null, role: 'operator', permissions: opCols },
  ]);
  const destScope = (sensitive?: boolean) => JSON.stringify([{ projectId: ids.billing!, environmentId: null, role: 'operator', permissions: opCols, ...(sensitive === undefined ? {} : { sensitive }) }]);
  await write(
    world,
    ...rows('roles', role(false, 'owner', full, full), role(false, 'operator', op, op)),
    ...rows('principals', principal(srcOwner), principal(destOwner), principal(devBoth), principal(bothOwner), principal(svc), principal(destSvc)),
    ...rows('grants',
      // srcOwner owns source (market) and writes dest (billing).
      grant(srcOwner, 'owner', { project: { id: ids.market! } }), grant(srcOwner, 'operator', { project: { id: ids.billing! } }),
      // destOwner is only operator on source (market) but owns dest (billing).
      grant(destOwner, 'operator', { project: { id: ids.market! } }), grant(destOwner, 'owner', { project: { id: ids.billing! } }),
      // devBoth is operator on both projects (Owner of neither).
      grant(devBoth, 'operator', { project: { id: ids.market! } }), grant(devBoth, 'operator', { project: { id: ids.billing! } }),
      // bothOwner owns both projects.
      grant(bothOwner, 'owner', { project: { id: ids.market! } }), grant(bothOwner, 'owner', { project: { id: ids.billing! } }),
      // svc has owner grants on both projects, but is a service account.
      grant(svc, 'owner', { project: { id: ids.market! } }), grant(svc, 'owner', { project: { id: ids.billing! } }),
      // destSvc only has grants on billing (zero grant on market).
      grant(destSvc, 'operator', { project: { id: ids.billing! } })),
    ...rows('credentials',
      credential('src-owner-cli', srcOwner),
      credential('dest-owner-cli', destOwner),
      credential('dev-both-cli', devBoth),
      credential('both-owner-cli', bothOwner),
      credential('src-owner-pat', srcOwner, { kind: 'personal', scope: patScope }),
      credential('ref-svc-token', svc, { kind: 'service', scope: svcScope }),
      credential('dest-owner-svc', destSvc, { kind: 'service', scope: destScope(true) }),
      credential('dest-dev-svc', destSvc, { kind: 'service', scope: destScope() })),
  );

  // 1. Non-Owner of source project (dest Owner, operator, service account, scoped personal token of source Owner) gets HTTP 403 `forbidden` (`reference_not_owner`).
  for (const label of ['dest-owner-cli', 'dev-both-cli', 'ref-svc-token', 'src-owner-pat']) {
    const [status, body] = await call(label, 'PATCH', '/secrets/billing/prod', { CROSS_S: { ref: 'market/prod/S' } });
    assert.deepEqual([status, body.error, body.reason], [403, 'forbidden', 'reference_not_owner'], label);
    assert.match(body.message!, /a cross-project reference to a sensitive value takes an Owner of its source project/);
  }
  // Audit sentence for `reference_not_owner` renders the human-readable wording.
  const sentence = plainAudit(describeAudit([{
    seq: 1, at: '2026-12-09T00:00:00.000Z', action: 'secret.write', actor: destOwner, project: 'billing', environment: 'prod',
    key: null, version: null, decision: 'deny', reason: 'reference_not_owner', ip: null, metadata: { refused: 'reference_not_owner' },
  } as unknown as AuditEntry]).parts);
  assert.match(sentence, /only an Owner of the source project can reference a sensitive value across projects/);

  // Non-Owner of market (destOwner, who owns billing) cannot bypass the gate by overwriting S as secret, creating a cross-project ref, and restoring v1 (sensitive).
  assert.equal((await call('dest-owner-cli', 'PATCH', '/secrets/market/prod', { S: { value: 'tmp', sensitivity: 'secret' } }))[0], 200);
  assert.equal((await call('dest-owner-cli', 'PATCH', '/secrets/billing/prod', { EXFIL_S: { ref: 'market/prod/S' } }))[0], 200);
  const [restoreStatus, restoreBody] = await call('dest-owner-cli', 'POST', '/secrets/market/prod/S/restore', { version: 1 });
  assert.deepEqual([restoreStatus, restoreBody.error, restoreBody.reason], [403, 'forbidden', 'reference_not_owner']);
  // Clean up EXFIL_S and restore S back to v1 as market Owner so the rest of the test reads v1 ('s').
  assert.equal((await call('src-owner-cli', 'DELETE', '/secrets/billing/prod/EXFIL_S/reference'))[0], 200);
  assert.equal((await call('src-owner-cli', 'POST', '/secrets/market/prod/S/restore', { version: 1 }))[0], 200);

  // 2. Owner of source project (unscoped person session) succeeds in creating cross-project reference to `sensitive` secret.
  const [madeStatus, madeBody] = await call('src-owner-cli', 'PATCH', '/secrets/billing/prod', { CROSS_S: { ref: 'market/prod/S' } });
  assert.equal(madeStatus, 200, JSON.stringify(madeBody));

  // 3. Same-project reference to a `sensitive` secret still succeeds for a non-Owner with secret.read + secret.use + secret.write.
  const [sameStatus, sameBody] = await call('dev-both-cli', 'PATCH', '/secrets/market/staging', { SAME_S: { ref: 'market/prod/S' } });
  assert.equal(sameStatus, 200, JSON.stringify(sameBody));

  // 4 & 5. Service account with Owner-of-dest-issued token (zero grant on source) reads CROSS_S; non-Owner-of-dest-issued token gets `not_owner_issued`.
  assert.deepEqual((await reveal('dest-owner-svc', 'billing/prod/CROSS_S'))[1].values, { CROSS_S: 's' });
  assert.deepEqual(refused(await reveal('dest-dev-svc', 'billing/prod/CROSS_S')), [403, 'forbidden', 'not_owner_issued']);

  // 6. Human (even Owner of both projects) still gets `sensitive` on reveal, while vault proxy `use` works.
  assert.deepEqual(refused(await reveal('both-owner-cli', 'billing/prod/CROSS_S')), [403, 'forbidden', 'sensitive']);
  const used = await app.vault.use({
    token: tokenOf('both-owner-cli').toString('hex'),
    proof: null,
    request: 'req-proxy',
    ip: null,
    project: 'billing',
    environment: 'prod',
    mine: false,
    keys: ['CROSS_S'],
    purpose: 'use',
    upstream: { credential: 'stripe' },
  });
  assert.ok(!('refused' in used), JSON.stringify(used));
  assert.deepEqual(used.values.map((v) => ('refused' in v ? v.refused : [v.key, v.value, v.nature])), [['CROSS_S', 's', 'sensitive']]);

  // 7. Cross-project reference to a regular `secret` created by a non-Owner works; if the source is later marked `sensitive`,
  //    destination humans and non-Owner-of-dest service tokens are refused while Owner-of-dest service accounts keep reading.
  const [regStatus, regBody] = await call('dev-both-cli', 'PATCH', '/secrets/billing/prod', { LATER_SENS: { ref: 'market/prod/A' } });
  assert.equal(regStatus, 200, JSON.stringify(regBody));
  assert.deepEqual((await reveal('both-owner-cli', 'billing/prod/LATER_SENS'))[1].values, { LATER_SENS: 'a' });
  assert.deepEqual((await reveal('dest-dev-svc', 'billing/prod/LATER_SENS'))[1].values, { LATER_SENS: 'a' });
  assert.deepEqual((await reveal('dest-owner-svc', 'billing/prod/LATER_SENS'))[1].values, { LATER_SENS: 'a' });

  const [markStatus, markBody] = await call('dev-both-cli', 'PATCH', '/secrets/market/prod', { A: { sensitivity: 'sensitive' } });
  assert.equal(markStatus, 200, JSON.stringify(markBody));
  for (const kept of [world.memory.reads]) kept.clear();
  assert.deepEqual(refused(await reveal('both-owner-cli', 'billing/prod/LATER_SENS')), [403, 'forbidden', 'sensitive']);
  assert.deepEqual(refused(await reveal('dest-dev-svc', 'billing/prod/LATER_SENS')), [403, 'forbidden', 'not_owner_issued']);
  assert.deepEqual((await reveal('dest-owner-svc', 'billing/prod/LATER_SENS'))[1].values, { LATER_SENS: 'a' });
});

test("a reader of a fork alone, whose parent holds only a sensitive key, is refused the fork whole, parent_unreadable, where 0.14.7 left that key out by name", async () => {
  const market = { id: ids.market! };
  const base = environment(market, 'base');
  const eu = environment(market, 'base-eu', { parentId: base.id });
  await write(
    world,
    ...rows('environments', base, eu),
    ...rows('secrets', value(world, secret(base, 'HIDDEN'), 'hidden', { sensitive: true }), value(world, secret(eu, 'OWN'), 'own-eu')),
    ...rows('grants', grant(ed, 'viewer', { environment: eu })),
  );
  // Ed views base-eu alone. The key they could not have read anyway still stops the read: it is inherited from a parent Ed does not read.
  const [status, body] = await reveal('ed-cli', 'market/base-eu');
  assert.deepEqual([status, body.error, body.reason], [403, 'forbidden', 'parent_unreadable']);
  assert.match(body.message!, /^market\/base-eu\/HIDDEN: /);
  assert.deepEqual((await reveal('ed-cli', 'market/base-eu/OWN'))[1].values, { OWN: 'own-eu' });
  // A reader of the parent too is answered as 0.14.7 answered Ed: the fork's own value, and the sensitive key named.
  const [, read] = await reveal('ada-cli', 'market/base-eu');
  assert.deepEqual([read.values, read.sensitive], [{ OWN: 'own-eu' }, ['HIDDEN']]);
});
