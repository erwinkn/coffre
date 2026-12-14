import { Unreachable, isJsonObject } from '@coffre/client';
import { everyRoute } from '@coffre/client/routes';

import { responseObject } from '../boundary.ts';
import { expect, sameKeys, type Checks } from './checks.ts';

export const OPEN_PAGES = ['/login'];
export const CLOSED_PAGES = [
  '/',
  '/account',
  '/audit',
  '/auth/device',
  '/settings',
  '/projects',
  '/users',
  '/service-accounts',
  '/unregistered',
];

export const NOWHERE = { project: 'conformance-nowhere', environment: 'none' };
export const NOBODY = 'token:conformance-nobody';

export async function anonymousChecks(report: Checks, origin: string, send: typeof fetch): Promise<boolean> {
  let instance: string | undefined = origin;
  await report.check('health', {}, () =>
    reachable(origin, send).catch((error: unknown) => {
      if (error instanceof Unreachable) instance = undefined;
      throw error;
    }),
  );
  await report.check('headers', { instance }, () => headers(origin, send));
  await report.check('anonymous api', { instance }, () => anonymousApi(origin, send));
  await report.check('forged cross-site', { instance }, () => forgedCrossSite(origin, send));
  const access = await report.check('sign-in info', { instance }, () => signinInfo(origin, send));
  await report.check('anonymous answers', { instance }, () => anonymousAnswers(origin, send));
  return access === true;
}

export async function reachable(origin: string, send: typeof fetch): Promise<string> {
  const live = await send(`${origin}/livez`).catch((error: unknown) => {
    throw new Unreachable(origin, error);
  });
  expect(live.ok, `/livez answered ${live.status}`);
  const ready = await send(`${origin}/readyz`);
  expect(ready.ok, `/readyz answered ${ready.status}: can it reach its database, and is it migrated?`, await ready.text());
  return '/livez and /readyz';
}

export async function headers(origin: string, send: typeof fetch): Promise<string> {
  const anonymous = await send(`${origin}/api/me`);
  expect(anonymous.status === 401, `/api/me answered ${anonymous.status} to no one`);
  securityHeaders(anonymous, 'a refusal');

  const login = await send(`${origin}/login`);
  expect(login.status === 200, `/login answered ${login.status}`);
  const csp = securityHeaders(login, '/login');
  const html = await login.text();
  const nonce = /'nonce-([^']+)'/.exec(csp)?.[1];
  expect(nonce && html.includes(`nonce="${nonce}"`), "/login's scripts do not carry the policy's nonce");
  const again = securityHeaders(await send(`${origin}/login`), '/login');
  expect(!again.includes(`'nonce-${nonce}'`), 'two pages were served with the same nonce');
  const asset = /\/_coffre\/assets\/[\w.-]+\.js/.exec(html)?.[0];
  expect(asset !== undefined, '/login loads no script from /_coffre/assets/', html.slice(0, 2000));
  const script = await send(`${origin}${asset}`);
  expect(
    script.ok && /javascript/.test(script.headers.get('content-type') ?? ''),
    `${asset} answered ${script.status} ${script.headers.get('content-type')}`,
  );

  const foreign = await send(`${origin}/api/me`, { headers: { origin: 'https://attacker.example' } });
  const allowed = foreign.headers.get('access-control-allow-origin');
  expect(allowed === null, `the API allows another origin to read it: ${allowed}`);
  return `a fresh CSP nonce per page, frames refused, nosniff; no CORS; ${asset} served`;
}

function securityHeaders(response: Response, what: string): string {
  const csp = response.headers.get('content-security-policy') ?? '';
  expect(/script-src 'self' 'nonce-[^']+'/.test(csp), `${what}: no nonce-based script-src`, csp);
  expect(csp.includes("frame-ancestors 'none'"), `${what}: frames not refused`, csp);
  expect(response.headers.get('x-content-type-options') === 'nosniff', `${what}: no nosniff`);
  expect(response.headers.get('x-frame-options') === 'DENY', `${what}: no x-frame-options DENY`);
  expect(response.headers.get('cross-origin-resource-policy') === 'same-origin', `${what}: other sites may embed it`);
  expect(/no-store/.test(response.headers.get('cache-control') ?? ''), `${what}: may be cached`);
  if (response.url.startsWith('https:')) {
    const hsts = response.headers.get('strict-transport-security') ?? '';
    expect(/max-age=\d{7,}/.test(hsts), `${what}: no strict-transport-security for months or more`, hsts);
  }
  return csp;
}

async function anonymousApi(origin: string, send: typeof fetch): Promise<string> {
  const routes = everyRoute(origin);
  for (const { key, method, url } of routes) {
    const response = await send(url, {
      method,
      headers: { 'content-type': 'application/json' },
      ...(method === 'GET' ? {} : { body: '{}' }),
    });
    const text = await response.text();
    expect(response.status === 401, `${key} answered ${response.status} to no one`, text);
    expect(onlyRefusal(text), `${key} refused no one with more than a refusal`, text);
  }
  return `${routes.length} routes, every method: 401, and nothing but the refusal`;
}

async function forgedCrossSite(origin: string, send: typeof fetch): Promise<string> {
  const changes = everyRoute(origin).filter((route) => route.method !== 'GET');
  const forged = {
    cookie: 'coffre_session=conformance-forged; __Host-coffre_session=conformance-forged; CF_Authorization=conformance-forged',
    'cf-access-jwt-assertion': 'conformance-forged',
    origin: 'https://attacker.example',
    'sec-fetch-site': 'cross-site',
    'content-type': 'application/json',
  };
  for (const { key, method, url } of [...changes, { key: 'POST /auth/signout', method: 'POST', url: `${origin}/auth/signout` }]) {
    const response = await send(url, { method, headers: forged, body: '{}', redirect: 'manual' });
    const text = await response.text();
    expect(response.status === 403, `${key} from another site answered ${response.status}`, text);
  }
  return `${changes.length + 1} changes, sign-out included, from another site with a session cookie: 403`;
}

async function signinInfo(origin: string, send: typeof fetch): Promise<string | { detail: string; value: boolean }> {
  const response = await send(`${origin}/api/auth`, { redirect: 'manual' });
  expect(response.ok, `/api/auth answered ${response.status}`);
  const info = await responseObject(response);
  expect(info && sameKeys(info, ['access', 'signin']), '/api/auth says more than how to sign in', info);
  expect((info.signin === null) !== (info.access === null), '/api/auth names neither or both ways in', info);
  if (info.access !== null) {
    expect(isJsonObject(info.access) && sameKeys(info.access, ['assertion']) && info.access.assertion === false, '/api/auth says more of Access than whether it vouched', info);
    return { detail: 'Cloudflare Access, and nothing more', value: true };
  }
  const signin = info.signin;
  expect(isJsonObject(signin) && Array.isArray(signin.providers) && sameKeys(signin, ['note', 'providers', 'title']), '/api/auth says more of its sign-in than a page needs', signin);
  const providers = signin.providers.map((provider: unknown) => {
    expect(provider && typeof provider === 'object' && 'id' in provider && typeof provider.id === 'string', '/api/auth names no provider id', provider);
    expect(sameKeys(provider, ['brand', 'id', 'label']), `/api/auth says more of ${provider.id} than its button`, provider);
    return provider.id;
  });
  return `coffre's sign-in through ${providers.join(', ')}, and nothing more`;
}

async function anonymousAnswers(origin: string, send: typeof fetch): Promise<string> {
  const pages = [...CLOSED_PAGES, `/projects/${NOWHERE.project}`, `/projects/${NOWHERE.project}/${NOWHERE.environment}`];
  for (const path of pages) {
    let at = path;
    for (let hop = 0; at !== '/login'; hop++) {
      const response = await send(`${origin}${at}`, { redirect: 'manual' });
      const text = await response.text();
      const to = new URL(response.headers.get('location') ?? at, origin);
      expect(
        hop < 3 && response.status >= 300 && response.status < 400 && to.origin === origin,
        `${at} answered no one ${response.status}${response.headers.has('location') ? ` to ${to.href}` : ''}, not a redirect on to /login`,
        text.slice(0, 2000),
      );
      expect(text.trim().length < 512, `${at} sent no one a body with its redirect`, text.slice(0, 2000));
      at = to.pathname;
    }
  }
  for (const path of OPEN_PAGES) {
    const response = await send(`${origin}${path}`, { redirect: 'manual' });
    const text = await response.text();
    expect(response.status === 200, `${path} answered ${response.status}`);
    const issued = /coffre_(svc|cli|web)_[A-Za-z0-9_-]{20,}/.exec(text);
    expect(issued === null, `${path} carries a credential coffre issues`, issued?.[0]);
  }
  return `best effort, without a canary: ${pages.length} closed pages send no one to /login with nothing else; /login carries no credential`;
}

function onlyRefusal(text: string): boolean {
  try {
    return sameKeys(JSON.parse(text), ['error', 'message']);
  } catch {
    return false;
  }
}
