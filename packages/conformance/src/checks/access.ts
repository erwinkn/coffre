import { bearer, jsonRequest } from '../browser.ts';
import type { Deployment } from '../harness.ts';
import { expect, until } from '../report.ts';
import { connectedApp, discovers } from './mcp.ts';
import { expectMatrix, expectNoCanaries, expectRefused, sameJson } from './oracle.ts';
import { admit, BULK, canary, DEV, pollDevice, PROD, PROJECT, signIn, startDevice, valuesIn, type Canaries, type People } from './people.ts';

export async function membersOnly(deployment: Deployment, { stranger }: People): Promise<string> {
  const attempt = await signIn(deployment, stranger.browser, stranger.email);
  expect(!attempt.ok, 'someone never admitted signed in');
  expect(!stranger.browser.hasCookies(), 'the refused sign-in left the browser a cookie');
  expect((await stranger.browser.fetch('/api/me')).status === 401, 'the refused sign-in left a session');

  const nobody = bearer(deployment.origin, 'coffre_cli_conformanceforgedtokenconformanceforged');
  await expectRefused('a made-up token read secrets', nobody.secrets.list(DEV));
  for (const [method, path, body] of [
    ['GET', `/api/secrets/${DEV}`, undefined],
    ['POST', '/api/reveals', { path: DEV }],
    ['PATCH', `/api/secrets/${DEV}`, { API_KEY: 'from nobody' }],
    ['GET', '/api/audit', undefined],
  ] as const) {
    const response = await fetch(`${deployment.origin}${path}`, jsonRequest(method, body, { origin: deployment.origin }));
    expect(response.status === 401, `${method} ${path} answered ${response.status} to no one`);
  }
  return `a stranger's sign-in is ${attempt.ok ? 'let' : attempt.error}; no one and a made-up token get 401`;
}

export async function grantScoping({ reader, service, bulk }: People, canaries: Canaries): Promise<string> {
  const read = await reader.api.secrets.reveal(DEV);
  expect(sameJson(read.values, valuesIn(canaries, DEV)), "a viewer on dev did not get dev's values", read.values);
  await expectMatrix([
    ['a viewer on dev revealed prod', () => reader.api.secrets.reveal(PROD)],
    ['a viewer on dev listed prod', () => reader.api.secrets.list(PROD)],
    ['a viewer wrote a value', () => reader.api.secrets.set(DEV, { API_KEY: 'from the reader' })],
    ['a viewer granted themselves more', () => reader.api.access.set(reader.member, { [PROD]: 'owner' })],
    ['a viewer added a member', () => reader.api.members.add('user:friend@conformance.example')],
    ['a viewer on bulk issued a token for a service on dev', () => bulk.api.tokens.issue(service.member, { expiresInDays: 1 })],
    ['a viewer on bulk gave a service dev', () => bulk.api.access.set(service.member, { [DEV]: 'viewer' })],
    ['a viewer on dev gave a service prod', () => reader.api.access.set(service.member, { [PROD]: 'viewer' })],
  ]);
  const places = (await reader.api.me()).environments.map((place) => `${place.project}/${place.environment}`);
  expect(places.length === 1 && places[0] === DEV, 'a viewer on dev is told of other places', places);

  const served = await service.api.secrets.reveal(DEV);
  expect(sameJson(served.values, valuesIn(canaries, DEV)), "a service viewer on dev did not get dev's values", served.values);
  await expectMatrix([
    ['a service viewer on dev revealed prod', () => service.api.secrets.reveal(PROD)],
    ['a viewer on bulk revealed dev', () => bulk.api.secrets.reveal(DEV)],
  ]);
  return 'a viewer on dev reads dev and nothing else, in a browser or with a token, and changes nothing; nobody gives a service account, or a token for one, beyond what they hold';
}

export async function crossSite({ admin }: People, canaries: Canaries): Promise<string> {
  const foreign: Record<string, string>[] = [
    { origin: 'https://attacker.example', 'sec-fetch-site': 'cross-site' },
    { origin: 'https://attacker.example' },
    { 'sec-fetch-site': 'same-site' },
    {},
  ];
  for (const headers of foreign) {
    for (const [method, path, body] of [
      ['PATCH', `/api/secrets/${DEV}`, { API_KEY: 'from another site' }],
      ['POST', '/api/reveals', { path: DEV }],
      ['PUT', '/api/members/user:mallory@attacker.example', {}],
      ['POST', '/auth/signout', undefined],
    ] as const) {
      const response = await admin.browser.fetch(path, jsonRequest(method, body, headers));
      const text = await response.text();
      expect(response.status === 403, `${method} ${path} with ${JSON.stringify(headers)} answered ${response.status}`, text);
      expectNoCanaries(text, canaries, `${method} ${path} from another site carried a value`);
    }
  }
  const after = await admin.api.secrets.reveal(DEV);
  expect(after.values.API_KEY === canaries[`${DEV}/API_KEY`], 'a value changed from another site', after.values);
  expect(!(await admin.api.members.list()).members.some((entry) => entry.member.includes('mallory')), 'a member was added from another site');
  return 'writes, reveals and sign-out with the cookie, from another site or no page at all: 403';
}

export async function offboarding(deployment: Deployment, { admin, leaver, service }: People, canaries: Canaries) {
  const device = await startDevice(deployment);
  await leaver.api.deviceLogins.decide(device.user_code, true);
  await leaver.cli.secrets.reveal(DEV);
  const app = await connectedApp(deployment, leaver);
  const before = await admin.api.members.get(leaver.member);
  expect(before.live.apps === 1 && before.apps?.length === 1, "the owner's report does not list the app the leaver connected", before.apps);
  const { revoked, report } = await admin.api.members.remove(leaver.member);
  expect(report !== null, "an owner's removal does not answer with the leaver's report");
  expect(revoked.apps === 1 && report.live.apps === 0 && report.apps?.length === 0, 'removal does not say it disconnected their app', { revoked, apps: report.apps });
  expect(!(await discovers(deployment, app)), "a removed member's app still reaches /mcp");
  const exposed = report.exposed.map((entry) => `${entry.project}/${entry.environment}/${entry.key}`).sort();
  expect(sameJson(exposed, Object.keys(valuesIn(canaries, DEV)).map((key) => `${DEV}/${key}`).sort()), 'the offboarding report does not name what they read', report.exposed);

  await until("the refusal of a removed member's browser session", async () => (await leaver.browser.fetch('/api/me')).status === 401, 5);
  await until("the refusal of a removed member's CLI session", () => leaver.cli.secrets.list(DEV).then(() => false, () => true), 5);
  await expectRefused("a removed member's CLI session read secrets", leaver.cli.secrets.list(DEV));
  expect(!(await signIn(deployment, leaver.browser, leaver.email)).ok, 'a removed member signed in again');

  await admin.api.members.remove(service.member);
  await until("the refusal of a removed service's token", () => service.api.secrets.reveal(DEV).then(() => false, () => true), 5);
  await expectRefused("a removed service's token read secrets", service.api.secrets.reveal(DEV));
  await admit(admin, leaver.member, { [DEV]: 'developer' });
  await admit(admin, service.member, { [DEV]: 'viewer' });
  expect((await leaver.browser.fetch('/api/me')).status === 401, 're-admission revived the browser session');
  await expectMatrix([
    ['re-admission revived the CLI session', () => leaver.cli.secrets.reveal(DEV)],
    ['re-admission revived the service token', () => service.api.secrets.reveal(DEV)],
  ]);
  expect(!(await pollDevice(deployment, device.device_code)).ok, 're-admission revived the old device approval');
  expect((await signIn(deployment, leaver.browser, leaver.email)).ok, 'a fresh provider callback could not sign the re-admitted member in');
  await admin.api.members.remove(leaver.member);
  await admin.api.members.remove(service.member);
  return `the report names ${exposed.length} values and their connected app, which removal disconnects; re-admission revives no old session, token or approval; a fresh provider callback works`;
}

export async function instanceRoles(_deployment: Deployment, { admin, reader }: People, canaries: Canaries): Promise<string> {
  const scoped = 'token:conformance-scoped';
  await admin.api.members.add(scoped);
  await expectMatrix([
    ['a grant on every project was given', () => admin.api.access.set(scoped, { '*': 'viewer' })],
    ['a grant on dev in every project was given', () => admin.api.access.set(scoped, { '*/dev': 'viewer' })],
    ['a service account was given an instance role', () => admin.api.members.add(scoped, { role: 'developer' })],
    ['a viewer gave themselves an instance role', () => reader.api.members.add(reader.member, { role: 'owner' })],
  ]);

  await admin.api.members.add(reader.member, { role: 'developer', scope: { environments: { only: ['dev'] } } });
  const later = `${PROJECT}-roles`;
  await admin.api.projects.create(later, { name: 'Made later' });
  for (const environment of ['dev', 'prod']) {
    const path = `${later}/${environment}`;
    await admin.api.environments.create(path, { name: environment });
    canaries[`${path}/API_KEY`] = canary();
    await admin.api.secrets.set(path, valuesIn(canaries, path));
  }
  const read = await reader.api.secrets.reveal(`${later}/dev`);
  expect(read.values.API_KEY === canaries[`${later}/dev/API_KEY`], 'a Developer scoped to dev could not read a dev made later', read.values);
  await reader.api.secrets.set(`${later}/dev`, { API_KEY: canaries[`${later}/dev/API_KEY`]! });
  await expectMatrix([
    ['a Developer scoped to dev read a prod made later', () => reader.api.secrets.reveal(`${later}/prod`)],
    ['a Developer scoped to dev read prod', () => reader.api.secrets.reveal(PROD)],
  ]);

  await admin.api.members.add(reader.member, { role: 'admin', scope: { projects: { only: [PROJECT] }, environments: { only: ['dev'] } } });
  await reader.api.access.set(scoped, { [DEV]: 'viewer' });
  await expectMatrix([
    ['a scoped admin granted outside its scope', () => reader.api.access.set(scoped, { [PROD]: 'viewer' })],
    ['a scoped admin granted on the project around its scope', () => reader.api.access.set(scoped, { [PROJECT]: 'viewer' })],
    ['a scoped admin widened its own role', () => reader.api.members.add(reader.member, { role: 'admin' })],
    ['a scoped admin promoted someone', () => reader.api.members.add(scoped, { role: 'member' })],
    ['a scoped admin made a project', () => reader.api.projects.create(`${PROJECT}-scoped`, { name: 'Scoped' })],
    ['a scoped admin read a value no grant of its gives', () => reader.api.secrets.reveal(PROD)],
  ]);
  await admin.api.members.add(reader.member, { role: 'admin' });
  await expectMatrix([
    ['an admin made itself an owner', () => reader.api.members.add(reader.member, { role: 'owner' })],
    ['an admin demoted the Owner', () => reader.api.members.add(admin.member, { role: 'admin' }), { status: 403, reason: 'not_allowed' }],
    ['an admin removed the Owner', () => reader.api.members.remove(admin.member), { status: 403, reason: 'not_allowed' }],
  ]);

  await admin.api.members.add(reader.member, { role: 'member' });
  await admin.api.members.remove(scoped);
  await admin.api.projects.update(later, { archived: true });
  const me = await reader.api.me();
  expect(me.instanceRole === 'member' && me.environments.length === 1, 'the reader is not back as it was', me);
  return 'a Developer scoped to dev reaches a dev made later and no prod; a scoped admin grants only inside its scope and sets no role; an admin demotes and removes no Owner; no grant is on every project';
}

export async function bulkLimit({ admin, bulk }: People, limit: number): Promise<string> {
  const values: Record<string, string> = {};
  for (let i = 0; i <= limit; i++) values[`BULK_${i}`] = `bulk-${i}`;
  await admin.api.secrets.set(BULK, values);
  const refusal = await expectRefused(`${limit + 1} values were revealed at once`, bulk.api.secrets.reveal(BULK), {
    status: 403, code: 'bulk_limit', reason: 'bulk_limit', message: 'the bulk read was not refused as bulk_limit',
  });
  const one = await bulk.api.secrets.reveal(`${BULK}/BULK_0`);
  expect(one.values.BULK_0 === 'bulk-0', 'a viewer on bulk could not read one of its values', one.values);
  return `${limit + 1} values at once: ${refusal.status} ${refusal.reason ?? refusal.code}; one still opens`;
}
