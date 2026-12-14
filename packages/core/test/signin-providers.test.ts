import { parseJsonObject, type JsonObject } from '@coffre/client';
import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';

import { DevIdp } from '@coffre/conformance/idp';
import {
  github,
  githubApp,
  GitHubSigninProvider,
  oidc,
  OidcSigninProvider,
  SigninError,
  type OidcProviderConfig,
  type PendingSignin,
  type SigninErrorCode,
  type SigninProvider,
} from '../src/identity/signin/index.ts';

const REDIRECT_URI = 'http://127.0.0.1:3000/auth/callback/dev';
const CREDENTIALS = { clientId: 'coffre-local', clientSecret: 'coffre-local-secret' };

let idp: DevIdp;

before(async () => {
  idp = new DevIdp({ autoApprove: true });
  await idp.start();
});

after(async () => {
  await idp.stop();
});

function oidcConfig(overrides: Partial<OidcProviderConfig> = {}): OidcProviderConfig {
  return {
    ...oidc({ ...CREDENTIALS, id: 'dev', label: 'Dev IdP', issuer: idp.issuer }).config,
    ...overrides,
  };
}

function githubProvider(options: { organization?: string; clientSecret?: string } = {}): SigninProvider {
  return github({
    ...CREDENTIALS,
    ...options,
    id: 'dev-github',
    webUrl: `${idp.origin}/github`,
    apiUrl: `${idp.origin}/github/api`,
  });
}

async function authorize(url: URL): Promise<URL> {
  const response = await fetch(url, { redirect: 'manual' });
  const location = response.headers.get('location');
  assert.ok(location, `expected a redirect from ${url.pathname}, got ${response.status}`);
  return new URL(location);
}

async function deny(url: URL): Promise<URL> {
  const body = new URLSearchParams(url.searchParams);
  body.set('deny', '1');
  const response = await fetch(new URL(url.pathname, url), {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body,
    redirect: 'manual',
  });
  const location = response.headers.get('location');
  assert.ok(location, `expected a redirect, got ${response.status}`);
  return new URL(location);
}

async function signIn(provider: SigninProvider, email: string) {
  const { url, pending } = await provider.start(REDIRECT_URI, { loginHint: email });
  const callback = await authorize(url);
  return provider.finish(callback, REDIRECT_URI, pending);
}

async function refusal(promise: Promise<unknown>, code: SigninErrorCode): Promise<void> {
  await assert.rejects(promise, (error: unknown) => {
    assert.ok(error instanceof SigninError, `expected a SigninError, got ${String(error)}`);
    assert.equal(error.code, code, error.message);
    return true;
  });
}

function editIdToken(edit: (claims: JsonObject) => void): typeof fetch {
  return async (input, init) => {
    const response = await fetch(input, init);
    const url = new URL(input instanceof Request ? input.url : String(input));
    if (url.pathname !== '/oauth/token' || !response.ok) return response;
    const body = (await response.json()) as { id_token: string };
    const [header, payload, signature] = body.id_token.split('.');
    const claims = parseJsonObject(Buffer.from(payload!, 'base64url').toString('utf8'));
    edit(claims);
    body.id_token = [header, Buffer.from(JSON.stringify(claims)).toString('base64url'), signature].join('.');
    return new Response(JSON.stringify(body), { status: 200, headers: response.headers });
  };
}

test('OIDC: a round trip yields the subject and the verified email', async () => {
  const provider = new OidcSigninProvider(oidcConfig());
  const { url, pending } = await provider.start(REDIRECT_URI, { loginHint: 'Dev@Acme.example' });

  assert.equal(url.origin + url.pathname, `${idp.origin}/oauth/authorize`);
  assert.equal(url.searchParams.get('client_id'), 'coffre-local');
  assert.equal(url.searchParams.get('redirect_uri'), REDIRECT_URI);
  assert.equal(url.searchParams.get('scope'), 'openid email profile');
  assert.equal(url.searchParams.get('state'), pending.state);
  assert.equal(url.searchParams.get('nonce'), pending.nonce);
  assert.equal(url.searchParams.get('code_challenge_method'), 'S256');

  const profile = await provider.finish(await authorize(url), REDIRECT_URI, pending);
  assert.deepEqual(profile, {
    subject: idp.subjectFor('dev@acme.example'),
    emails: ['dev@acme.example'],
    name: 'Devon Dev',
  });
});

test('OIDC: the subject follows the account, not the email', async () => {
  const provider = new OidcSigninProvider(oidcConfig());
  idp.setSubject('recycled@acme.example', 'someone-new');
  const profile = await signIn(provider, 'recycled@acme.example');
  assert.equal(profile.subject, 'someone-new');
  assert.deepEqual(profile.emails, ['recycled@acme.example']);
});

test('OIDC: extra authorization parameters are sent', async () => {
  const provider = new OidcSigninProvider(
    oidcConfig({ authorizationParams: { prompt: 'select_account', hd: 'acme.example' } }),
  );
  const { url } = await provider.start(REDIRECT_URI);
  assert.equal(url.searchParams.get('prompt'), 'select_account');
  assert.equal(url.searchParams.get('hd'), 'acme.example');
  assert.equal(url.searchParams.get('login_hint'), null);
});

test('OIDC: a callback for another sign-in is a state mismatch', async () => {
  const provider = new OidcSigninProvider(oidcConfig());
  const first = await provider.start(REDIRECT_URI, { loginHint: 'dev@acme.example' });
  const second = await provider.start(REDIRECT_URI, { loginHint: 'dev@acme.example' });
  const callback = await authorize(first.url);
  await refusal(provider.finish(callback, REDIRECT_URI, second.pending), 'state_mismatch');

  const forged = new URL(callback);
  forged.searchParams.set('state', 'forged');
  await refusal(provider.finish(forged, REDIRECT_URI, first.pending), 'state_mismatch');

  const noIssuer = new URL(callback);
  noIssuer.searchParams.delete('iss');
  await refusal(provider.finish(noIssuer, REDIRECT_URI, first.pending), 'state_mismatch');
});

test('OIDC: pressing Deny is a provider denial', async () => {
  const provider = new OidcSigninProvider(oidcConfig());
  const { url, pending } = await provider.start(REDIRECT_URI);
  const callback = await deny(url);
  assert.equal(callback.searchParams.get('error'), 'access_denied');
  await refusal(provider.finish(callback, REDIRECT_URI, pending), 'provider_denied');
});

test('OIDC: a code is redeemed once, and only with its redirect URI and verifier', async () => {
  const provider = new OidcSigninProvider(oidcConfig());

  const { url, pending } = await provider.start(REDIRECT_URI, { loginHint: 'dev@acme.example' });
  const callback = await authorize(url);
  await provider.finish(callback, REDIRECT_URI, pending);
  await refusal(provider.finish(callback, REDIRECT_URI, pending), 'provider_denied');

  const other = await provider.start(REDIRECT_URI, { loginHint: 'dev@acme.example' });
  await refusal(
    provider.finish(await authorize(other.url), 'http://127.0.0.1:3000/elsewhere', other.pending),
    'provider_denied',
  );

  const third = await provider.start(REDIRECT_URI, { loginHint: 'dev@acme.example' });
  const wrongVerifier: PendingSignin = { ...third.pending, codeVerifier: 'x'.repeat(43) };
  await refusal(provider.finish(await authorize(third.url), REDIRECT_URI, wrongVerifier), 'provider_denied');
});

test('OIDC: a nonce that does not match is not trusted', async () => {
  const provider = new OidcSigninProvider(oidcConfig());
  const { url, pending } = await provider.start(REDIRECT_URI, { loginHint: 'dev@acme.example' });
  await refusal(
    provider.finish(await authorize(url), REDIRECT_URI, { ...pending, nonce: 'another-nonce' }),
    'invalid_response',
  );
});

test('OIDC: an email the provider marks unverified is dropped', async () => {
  const provider = new OidcSigninProvider(oidcConfig(), {
    fetch: editIdToken((claims) => {
      claims.email_verified = false;
    }),
  });
  const profile = await signIn(provider, 'dev@acme.example');
  assert.deepEqual(profile.emails, []);
  assert.equal(profile.subject, idp.subjectFor('dev@acme.example'));
});

test('OIDC: a token without email or boolean verification cannot bind by email', async () => {
  const missing = new OidcSigninProvider(oidcConfig(), {
    fetch: editIdToken((claims) => {
      delete claims.email;
    }),
  });
  assert.deepEqual((await signIn(missing, 'dev@acme.example')).emails, []);

  for (const verification of [undefined, null, 'true', 1]) {
    const silent = new OidcSigninProvider(oidcConfig(), {
      fetch: editIdToken((claims) => {
        claims.email_verified = verification;
        claims.email = '  Dev@Acme.EXAMPLE ';
      }),
    });
    const profile = await signIn(silent, 'dev@acme.example');
    assert.equal(profile.subject, idp.subjectFor('dev@acme.example'));
    assert.deepEqual(profile.emails, [], `email_verified=${String(verification)}`);
  }
});

test('Google: only verified Gmail and Workspace addresses can bind by email', async () => {
  for (const [email, hd, accepted] of [
    ['dev@gmail.com', undefined, true],
    ['dev@acme.example', 'acme.example', true],
    ['dev@recycled.example', undefined, false],
  ] as const) {
    const provider = new OidcSigninProvider(oidcConfig({ brand: 'google' }), {
      fetch: editIdToken((claims) => {
        claims.email = email;
        claims.hd = hd;
      }),
    });
    const profile = await signIn(provider, 'dev@acme.example');
    assert.equal(profile.subject, idp.subjectFor('dev@acme.example'));
    assert.deepEqual(profile.emails, accepted ? [email] : []);
  }
});

test('Microsoft: an email claim cannot admit an account, but its subject can be linked', async () => {
  const provider = new OidcSigninProvider(oidcConfig({ brand: 'microsoft' }), {
    fetch: editIdToken((claims) => {
      delete claims.email_verified;
      claims.xms_edov = true;
      claims.preferred_username = claims.email;
    }),
  });
  const profile = await signIn(provider, 'dev@acme.example');
  assert.equal(profile.subject, idp.subjectFor('dev@acme.example'));
  assert.deepEqual(profile.emails, []);
});

test('OIDC: a hosted domain is checked on the hd claim, not the request', async () => {
  const config = oidcConfig({ hostedDomain: 'acme.example', authorizationParams: { hd: 'acme.example' } });
  await refusal(signIn(new OidcSigninProvider(config), 'dev@acme.example'), 'wrong_domain');

  const other = new OidcSigninProvider(config, {
    fetch: editIdToken((claims) => {
      claims.hd = 'gmail.com';
    }),
  });
  await refusal(signIn(other, 'dev@acme.example'), 'wrong_domain');

  const member = new OidcSigninProvider(config, {
    fetch: editIdToken((claims) => {
      claims.hd = 'acme.example';
    }),
  });
  assert.deepEqual((await signIn(member, 'dev@acme.example')).emails, ['dev@acme.example']);
});

test('OIDC: an ID token for another client is not trusted', async () => {
  const provider = new OidcSigninProvider(oidcConfig(), {
    fetch: editIdToken((claims) => {
      claims.aud = 'someone-else';
    }),
  });
  await refusal(signIn(provider, 'dev@acme.example'), 'invalid_response');
});

test('OIDC: an issuer that cannot be reached is provider_unavailable', async () => {
  const gone = new DevIdp();
  await gone.start();
  const issuer = gone.issuer;
  await gone.stop();

  const provider = oidc({ ...CREDENTIALS, id: 'gone', label: 'Gone', issuer });
  await refusal(provider.start(REDIRECT_URI), 'provider_unavailable');
});

test('GitHub: a round trip yields the numeric id and verified emails, primary first', async () => {
  const provider = githubProvider();
  const { url, pending } = await provider.start(REDIRECT_URI, { loginHint: 'lead@acme.example' });
  assert.equal(url.origin + url.pathname, `${idp.origin}/github/login/oauth/authorize`);
  assert.equal(url.searchParams.get('scope'), 'read:user user:email');
  assert.equal(url.searchParams.get('allow_signup'), 'false');
  assert.equal(url.searchParams.get('login'), 'lead@acme.example');
  assert.equal(pending.nonce, null);

  const profile = await provider.finish(await authorize(url), REDIRECT_URI, pending);
  const account = idp.gitHubUserFor('lead@acme.example');
  assert.deepEqual(profile, {
    subject: String(account.id),
    emails: ['lead@acme.example'],
    name: 'Lea Lead',
  });

  idp.setGitHubUser('multi@acme.example', {
    emails: [
      { email: 'Personal@Example.com' },
      { email: 'multi@acme.example', primary: true },
      { email: 'old@acme.example', verified: false },
    ],
  });
  assert.deepEqual((await signIn(provider, 'multi@acme.example')).emails, [
    'multi@acme.example',
    'personal@example.com',
  ]);
});

test('GitHub: an unverified address on the account is never reported', async () => {
  assert.ok(idp.gitHubUserFor('outsider@acme.example').emails.some((e) => e.email === 'lead@acme.example'));
  const profile = await signIn(githubProvider(), 'outsider@acme.example');
  assert.deepEqual(profile.emails, ['outsider@acme.example']);
});

test('GitHub: an account with no verified email yields none', async () => {
  idp.setGitHubUser('unverified@acme.example', {
    emails: [{ email: 'unverified@acme.example', verified: false }],
  });
  const profile = await signIn(githubProvider(), 'unverified@acme.example');
  assert.deepEqual(profile.emails, []);
  assert.equal(profile.subject, String(idp.gitHubUserFor('unverified@acme.example').id));
});

test('GitHub: the name falls back to the login', async () => {
  const provider = new GitHubSigninProvider(
    github({ ...CREDENTIALS, id: 'dev-github', webUrl: `${idp.origin}/github`, apiUrl: `${idp.origin}/github/api` }).config,
    {
      fetch: async (input, init) => {
        const response = await fetch(input, init);
        if (!(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url).endsWith('/github/api/user')) return response;
        const body = (await response.json()) as JsonObject;
        return Response.json({ ...body, name: null });
      },
    },
  );
  assert.equal((await signIn(provider, 'noname@acme.example')).name, 'noname');
});

test('GitHub: an organization admits its members only, and asks for read:org', async () => {
  const provider = githubProvider({ organization: 'Acme' });
  const { url } = await provider.start(REDIRECT_URI, { loginHint: 'dev@acme.example' });
  assert.equal(url.searchParams.get('scope'), 'read:user user:email read:org');

  assert.deepEqual((await signIn(provider, 'dev@acme.example')).emails, ['dev@acme.example']);

  idp.setGitHubUser('contractor@acme.example', { orgs: ['elsewhere'] });
  await refusal(signIn(provider, 'contractor@acme.example'), 'not_in_organization');
});

test("GitHub App: one app signs people in with its user tokens, and its organization check follows the app's permissions and installations", async () => {
  const app = githubApp(idp.githubApp.options);
  const tokens: JsonObject[] = [];
  const provider = (organization: string) =>
    new GitHubSigninProvider(github({ app, id: 'dev-github', organization }).config, {
      fetch: async (input, init) => {
        const response = await fetch(input, init);
        if (!(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url).endsWith('/login/oauth/access_token')) return response;
        tokens.push((await response.clone().json()) as JsonObject);
        return response;
      },
    });
  const fake = idp.githubApp;
  const permissions = fake.permissions;
  try {
    assert.deepEqual((await signIn(provider('acme'), 'dev@acme.example')).emails, ['dev@acme.example']);
    const answer = tokens[0]!;
    assert.match(typeof answer.access_token === 'string' ? answer.access_token : '', /^ghu_/);
    assert.match(typeof answer.refresh_token === 'string' ? answer.refresh_token : '', /^ghr_/);
    assert.deepEqual([answer.expires_in, answer.refresh_token_expires_in, answer.token_type], [28_800, 15_897_600, 'bearer']);

    idp.setGitHubUser('contractor-app@acme.example', { orgs: ['elsewhere'] });
    await refusal(signIn(provider('acme'), 'contractor-app@acme.example'), 'not_in_organization');

    idp.setGitHubUser('globex@acme.example', { orgs: ['globex'] });
    await assert.rejects(signIn(provider('globex'), 'globex@acme.example'), (error: unknown) =>
      error instanceof SigninError && error.code === 'not_in_organization' && /installed on globex/.test(error.message));

    fake.permissions = { metadata: 'read', emails: 'read' };
    await assert.rejects(signIn(provider('acme'), 'dev@acme.example'), (error: unknown) =>
      error instanceof SigninError && error.code === 'not_in_organization' && /Members organization permission/.test(error.message));

    fake.permissions = { metadata: 'read', members: 'read' };
    await refusal(signIn(provider('acme'), 'dev@acme.example'), 'invalid_response');
  } finally {
    fake.permissions = permissions;
  }
});

test('GitHub: a callback for another sign-in is a state mismatch, even when it reports an error', async () => {
  const provider = githubProvider();
  const first = await provider.start(REDIRECT_URI, { loginHint: 'dev@acme.example' });
  const second = await provider.start(REDIRECT_URI, { loginHint: 'dev@acme.example' });
  const callback = await authorize(first.url);
  await refusal(provider.finish(callback, REDIRECT_URI, second.pending), 'state_mismatch');

  const denied = await deny(second.url);
  await refusal(provider.finish(denied, REDIRECT_URI, first.pending), 'state_mismatch');
});

test('GitHub: pressing Deny is a provider denial', async () => {
  const provider = githubProvider();
  const { url, pending } = await provider.start(REDIRECT_URI);
  const callback = await deny(url);
  assert.equal(callback.searchParams.get('error'), 'access_denied');
  await refusal(provider.finish(callback, REDIRECT_URI, pending), 'provider_denied');
});

test('GitHub: a callback without a code is not trusted', async () => {
  const provider = githubProvider();
  const { pending } = await provider.start(REDIRECT_URI);
  const callback = new URL(REDIRECT_URI);
  callback.searchParams.set('state', pending.state);
  await refusal(provider.finish(callback, REDIRECT_URI, pending), 'invalid_response');
});

test('GitHub: a spent code, a wrong verifier or a wrong secret is refused by GitHub', async () => {
  const provider = githubProvider();
  const { url, pending } = await provider.start(REDIRECT_URI, { loginHint: 'dev@acme.example' });
  const callback = await authorize(url);
  await provider.finish(callback, REDIRECT_URI, pending);
  await refusal(provider.finish(callback, REDIRECT_URI, pending), 'provider_denied');

  const other = await provider.start(REDIRECT_URI, { loginHint: 'dev@acme.example' });
  await refusal(
    provider.finish(await authorize(other.url), REDIRECT_URI, { ...other.pending, codeVerifier: 'x'.repeat(43) }),
    'provider_denied',
  );

  const wrongSecret = githubProvider({ clientSecret: 'not-the-secret' });
  await refusal(signIn(wrongSecret, 'dev@acme.example'), 'provider_denied');
});

test('GitHub: an API that cannot be reached is provider_unavailable', async () => {
  const gone = new DevIdp();
  await gone.start();
  const origin = gone.origin;
  await gone.stop();

  const provider = github({ ...CREDENTIALS, id: 'gone', webUrl: `${origin}/github`, apiUrl: `${origin}/github/api` });
  const { pending } = await provider.start(REDIRECT_URI);
  const callback = new URL(REDIRECT_URI);
  callback.searchParams.set('state', pending.state);
  callback.searchParams.set('code', 'some-code');
  await refusal(provider.finish(callback, REDIRECT_URI, pending), 'provider_unavailable');
});
