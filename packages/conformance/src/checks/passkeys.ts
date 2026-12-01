// Passkeys in a real browser: WebAuthn's two ceremonies, run by coffre's own
// pages against Chrome's virtual authenticator, which verifies its user at
// once. With passkeys optional, an Owner adds one to finish signing in, then
// touches it at the next sign-in; and a member who has none, linking an
// account, is asked to add one first, in the prompt every guarded change
// opens. Passkeys go back off after, for the checks that follow.
import { Browser } from '../browser.ts';
import { Chrome, type Loaded, type VirtualCredential } from '../chrome.ts';
import { using } from '../database.ts';
import type { Deployment } from '../harness.ts';
import { expect } from '../report.ts';
import { chromeOrSkip } from './pages.ts';
import type { Person } from './people.ts';

const MEMBER = 'passkeys@conformance.example';

/** For a page to hydrate before the click; each click then waits for the page it leads to (`until`). */
const SETTLE_MS = 1_000;

/** The page a finished sign-in lands on, loaded. */
const AT_PROJECTS = `location.pathname === '/projects' && document.querySelector('h1')?.textContent.trim() === 'Projects'`;

/** Wait in the page for `found`, then return it; null after ten seconds. */
const UNTIL = `const until = async (found) => {
  for (let i = 0; i < 100; i++) {
    const value = found();
    if (value) return value;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  return null;
};`;

/** Click the button whose text is `label`, once it shows: the ceremony and the navigation after it are the page's. */
const press = (label: string, within = 'body') => `(async () => {
  ${UNTIL}
  const button = await until(() => [...document.querySelectorAll(${JSON.stringify(`${within} button, ${within} a.btn`)})].find((each) => each.textContent.trim() === ${JSON.stringify(label)} && !each.disabled));
  if (button === null) return 'no ${label} button';
  button.click();
  return 'clicked';
})()`;

/**
 * Sign in through the IdP's stand-in GitHub as `email`, at `origin`: where
 * the callback sends the browser, the passkey step or the app.
 */
async function startSignIn(deployment: Deployment, origin: string, browser: Browser, email: string): Promise<string> {
  const leave = await browser.fetch('/auth/signin/github');
  const authorize = new URL(leave.headers.get('location') ?? '', origin);
  expect(leave.status === 302 && authorize.origin === deployment.idp.origin, 'sign-in did not send the browser to GitHub', leave.headers.get('location'));
  const form = new URLSearchParams(authorize.searchParams);
  form.set('email', email);
  const approve = await fetch(authorize.origin + authorize.pathname, { method: 'POST', body: form, redirect: 'manual' });
  const back = await browser.fetch(approve.headers.get('location') ?? '');
  expect(back.status === 302 || back.status === 303, `the callback answered ${back.status}`, await back.text());
  const location = new URL(back.headers.get('location') ?? '/', origin);
  return `${location.pathname}${location.search}`;
}

function clean(loaded: Loaded, what: string): void {
  expect(loaded.errors.length === 0, `${what} reported errors in the browser`, loaded.errors.join('\n'));
}

/** How many passkeys the vault keeps for someone, read beside coffre. */
function passkeyCount(deployment: Deployment, member: string): Promise<number> {
  return using(deployment.database(), async (sql) => {
    const [row] = await sql.query<{ passkeys: number | null }>('SELECT passkeys FROM principals WHERE id = $1', [member]);
    return row?.passkeys ?? 0;
  });
}

export async function passkeysInBrowser(deployment: Deployment, admin: Person, browser: string | null): Promise<string> {
  const executable = chromeOrSkip(browser);
  await admin.api.members.add(`user:${MEMBER}`);
  let chrome: Chrome | null = null;
  try {
    const origin = await deployment.passkeys('optional');
    chrome = await Chrome.open(executable);
    // An Owner, with none yet, adds a passkey to finish signing in.
    const owner = new Browser(origin);
    const step = await startSignIn(deployment, origin, owner, deployment.owner);
    expect(step === '/auth/passkey', `with passkeys optional, the Owner's sign-in went to ${step}, not /auth/passkey`);
    const enrolled = await chrome.load(`${origin}/auth/passkey`, owner.cookies(), SETTLE_MS, press('Add passkey'), { passkeys: [], until: AT_PROJECTS });
    clean(enrolled, '/auth/passkey, adding a passkey,');
    expect(enrolled.answer === 'clicked', `/auth/passkey offers no Add passkey: ${String(enrolled.answer)}`, enrolled.text);
    expect(new URL(enrolled.href).pathname === '/projects', `adding a passkey at /auth/passkey ended at ${enrolled.href}, not /projects`, enrolled.text);
    expect(enrolled.passkeys.length === 1, `the authenticator holds ${enrolled.passkeys.length} passkeys, not the one added`);
    expect((await passkeyCount(deployment, `user:${deployment.owner}`)) === 1, 'the Owner has no passkey after adding one at sign-in');

    // Their next sign-in asks for it, and a touch finishes it.
    const again = new Browser(origin);
    const asked = await startSignIn(deployment, origin, again, deployment.owner);
    expect(asked === '/auth/passkey', `the Owner's second sign-in went to ${asked}, not /auth/passkey`);
    const touched = await chrome.load(`${origin}/auth/passkey`, again.cookies(), SETTLE_MS, press('Use passkey'), {
      passkeys: enrolled.passkeys as VirtualCredential[],
      until: AT_PROJECTS,
    });
    clean(touched, '/auth/passkey, touching a passkey,');
    expect(new URL(touched.href).pathname === '/projects' && touched.heading === 'Projects', `touching the passkey ended at ${touched.href}, not Projects`, touched.text);

    // A member with none, linking an account: asked to add one first, which goes ahead from the prompt, then to the provider.
    const member = new Browser(origin);
    const signed = await startSignIn(deployment, origin, member, MEMBER);
    expect(signed === '/projects' || signed === '/', `with passkeys optional, a member without one was sent to ${signed}`);
    const linking = await chrome.load(`${origin}/account`, member.cookies(), SETTLE_MS, `(async () => {
      ${UNTIL}
      const link = await until(() => [...document.querySelectorAll('.table-actions a.btn')].find((each) => each.textContent.includes('GitHub')));
      if (link === null) return 'no GitHub link';
      link.click();
      const dialog = await until(() => document.querySelector('[role=dialog]'));
      if (dialog === null) return 'no prompt';
      const said = dialog.innerText;
      const add = await until(() => [...dialog.querySelectorAll('button')].find((each) => each.textContent.trim() === 'Add passkey'));
      if (add === null) return 'no Add passkey: ' + said;
      add.click();
      return said;
    })()`, { passkeys: [], until: `location.origin === ${JSON.stringify(deployment.idp.origin)} && document.readyState === 'complete'` });
    clean(linking, '/account, linking an account,');
    expect(typeof linking.answer === 'string' && linking.answer.includes('Add a passkey to continue'), 'linking an account without a passkey did not prompt for one', linking.answer);
    expect(linking.passkeys.length === 1 && (await passkeyCount(deployment, `user:${MEMBER}`)) === 1, 'the prompt added no passkey', linking.text);
    expect(new URL(linking.href).origin === deployment.idp.origin, `with the passkey added, linking did not go on to GitHub: ${linking.href}`, linking.text);

    return `with passkeys optional, at ${origin}, in Chrome's virtual authenticator: the Owner adds a passkey at /auth/passkey to finish signing in, and touches it at the next; a member without one, linking an account, is prompted, adds one there, and goes on to GitHub`;
  } finally {
    // Passkeys go back off whatever happened here, for the checks that follow.
    await chrome?.close().catch(() => {});
    await deployment.passkeys('off');
  }
}
