import { randomBytes } from 'node:crypto';

import type { CoffreClient } from '@coffre/client';

import { bearer, Browser, jsonRequest } from '../browser.ts';
import type { Deployment } from '../harness.ts';
import { expect } from '../report.ts';

export const PROJECT = 'conformance';
export const DEV = `${PROJECT}/dev`;
export const PROD = `${PROJECT}/prod`;
export const BULK = `${PROJECT}/bulk`;
export const SERVICE = 'token:conformance-ci';
export const LIVE = `${PROJECT}/live`;
export const LIVE_SERVICE = 'token:conformance-live';

export type Person = { email: string; member: string; browser: Browser; api: CoffreClient };

export type People = {
  admin: Person;
  reader: Person;
  leaver: Person & { cli: CoffreClient; cliToken: string };
  service: { member: string; token: string; api: CoffreClient };
  stranger: { email: string; browser: Browser };
  bulk: Person;
};

export type Canaries = Record<string, string>;

export function canary(): string {
  return `coffre-canary-${randomBytes(12).toString('hex')}`;
}

export async function signIn(
  deployment: Deployment,
  browser: Browser,
  email: string,
): Promise<{ ok: true } | { ok: false; error: string; location: string }> {
  const leave = await browser.fetch('/auth/signin/github');
  const authorize = new URL(leave.headers.get('location') ?? '', deployment.origin);
  expect(
    leave.status === 302 && authorize.origin === deployment.idp.origin,
    'sign-in did not send the browser to GitHub',
    `${leave.status} ${leave.headers.get('location')}`,
  );
  const form = new URLSearchParams(authorize.searchParams);
  form.set('email', email);
  const approve = await fetch(authorize.origin + authorize.pathname, { method: 'POST', body: form, redirect: 'manual' });
  const callback = approve.headers.get('location') ?? '';
  expect(
    approve.status === 302 && callback.startsWith(`${deployment.origin}/auth/callback/github?`),
    'GitHub did not send the browser back',
    callback,
  );
  const back = await browser.fetch(callback);
  expect(back.status === 302 || back.status === 303, `the callback answered ${back.status}`, await back.text());
  const location = new URL(back.headers.get('location') ?? '/', deployment.origin);
  const error = location.searchParams.get('error');
  return error === null ? { ok: true } : { ok: false, error, location: `${location.pathname}${location.search}` };
}

export async function signInAdmin(deployment: Deployment) {
  const browser = new Browser(deployment.origin);
  const signed = await signIn(deployment, browser, deployment.owner);
  expect(signed.ok, `the bootstrap Owner was refused: ${'error' in signed ? signed.error : ''}`);
  const api = browser.client();
  const me = await api.me();
  expect(me.principal.id === deployment.owner && me.instanceRole === 'owner' && me.runsInstance, 'signed in as someone else, or not as the Owner', me);
  const admin: Person = { email: deployment.owner, member: `user:${deployment.owner}`, browser, api };
  return { detail: `${admin.email}, the bootstrap Owner, through GitHub`, value: admin };
}

export async function setUp(admin: Person) {
  await admin.api.projects.create(PROJECT, { name: 'Conformance' });
  for (const [path, name] of [
    [DEV, 'Development'],
    [PROD, 'Production'],
    [BULK, 'Bulk'],
  ] as const) {
    await admin.api.environments.create(path, { name });
  }
  const canaries: Canaries = {
    [`${DEV}/API_KEY`]: canary(),
    [`${DEV}/DATABASE_URL`]: canary(),
    [`${PROD}/API_KEY`]: canary(),
  };
  for (const path of [DEV, PROD]) await admin.api.secrets.set(path, valuesIn(canaries, path));
  return { detail: `${PROJECT}: dev and prod, ${Object.keys(canaries).length} values, and bulk`, value: canaries };
}

export async function setUpLive(admin: Person, canaries: Canaries) {
  await admin.api.environments.create(LIVE, { name: 'Live' });
  const value = canary();
  await admin.api.secrets.set(LIVE, { CANARY: value });
  canaries[`${LIVE}/CANARY`] = value;
  await admit(admin, LIVE_SERVICE, { [LIVE]: 'viewer', [PROJECT]: 'auditor' });
  const { token } = await admin.api.tokens.issue(LIVE_SERVICE, { label: 'conformance live', expiresInDays: 1 });
  return {
    detail: `${LIVE}/CANARY, and ${LIVE_SERVICE}: viewer there, auditor on ${PROJECT}`,
    value: { token, canary: { project: PROJECT, environment: 'live', key: 'CANARY', value } },
  };
}

export function replaced(canaries: Canaries, path: string, value: string): void {
  const was = canaries[path];
  if (was !== undefined) canaries[`replaced ${Object.keys(canaries).length} ${path}`] = was;
  canaries[path] = value;
}

export function valuesIn(canaries: Canaries, environment: string): Record<string, string> {
  return Object.fromEntries(
    Object.entries(canaries)
      .filter(([path]) => path.startsWith(`${environment}/`))
      .map(([path, value]) => [path.slice(environment.length + 1), value]),
  );
}

type Grants = Record<string, 'viewer' | 'developer' | 'maintainer' | 'auditor'>;

export async function admit(admin: Person, member: string, access: Grants): Promise<void> {
  await admin.api.members.add(member);
  await admin.api.access.set(member, access);
}

export async function personaOn(deployment: Deployment, admin: Person, name: string, access: Grants, refusal?: string): Promise<Person> {
  const email = `${name}@conformance.example`;
  const member = `user:${email}`;
  await admit(admin, member, access);
  const browser = new Browser(deployment.origin);
  const signed = await signIn(deployment, browser, email);
  expect(signed.ok, refusal ?? `${email} was refused: ${'error' in signed ? signed.error : ''}`);
  return { email, member, browser, api: browser.client() };
}

export async function personas(deployment: Deployment, admin: Person) {
  const person = (name: string, access: Record<string, 'viewer' | 'developer'>) => personaOn(deployment, admin, name, access);

  const reader = await person('reader', { [DEV]: 'viewer' });
  const leaver = await person('leaver', { [DEV]: 'developer' });
  const bulk = await person('bulk', { [BULK]: 'viewer' });

  await admit(admin, SERVICE, { [DEV]: 'viewer' });
  const issued = await admin.api.tokens.issue(SERVICE, { label: 'conformance', expiresInDays: 1 });
  const cliToken = await deviceLogin(deployment, leaver.browser);

  const people: People = {
    admin,
    reader,
    leaver: { ...leaver, cli: bearer(deployment.origin, cliToken), cliToken },
    service: { member: SERVICE, token: issued.token, api: bearer(deployment.origin, issued.token) },
    stranger: { email: 'stranger@conformance.example', browser: new Browser(deployment.origin) },
    bulk,
  };
  return {
    detail: 'a reader, a leaver in a browser and the CLI, a bulk reader, a service with a token, and a stranger',
    value: people,
  };
}

export async function startDevice({ origin }: Deployment, label?: string): Promise<{ device_code: string; user_code: string }> {
  const response = await fetch(`${origin}/api/auth/device`, jsonRequest('POST', { client_label: label }));
  expect(response.ok, label === undefined ? 'the device fixture did not start' : `the device login did not start: ${response.status}`, await response.clone().text());
  return response.json();
}

export function pollDevice({ origin }: Deployment, code: string): Promise<Response> {
  return fetch(`${origin}/api/auth/device/token`, jsonRequest('POST', { device_code: code }));
}

export async function deviceLogin(deployment: Deployment, browser: Browser): Promise<string> {
  const device = await startDevice(deployment, 'coffre-conformance');
  await browser.client().deviceLogins.decide(device.user_code, true);
  const polled = await pollDevice(deployment, device.device_code);
  const session = (await polled.json()) as { access_token?: string };
  expect(polled.ok && session.access_token, `the approved device login gave no token: ${polled.status}`, session);
  return session.access_token;
}

export async function pageLoad(person: Person): Promise<string> {
  const paths = ['/api/me', '/api/sessions', '/api/projects', '/api/members', '/api/audit', '/api/identities', '/api/me', '/api/projects'];
  const statuses = await Promise.all(paths.map(async (path) => [path, (await person.browser.fetch(path)).status] as const));
  const failed = statuses.filter(([, status]) => status !== 200);
  expect(failed.length === 0, 'a call of the page load did not answer 200', failed.map(([path, status]) => `${path}: ${status}`).join(', '));
  return `${paths.length} calls at once, each answered`;
}
