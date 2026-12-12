import { randomBytes } from 'node:crypto';

import { Browser } from '../browser.ts';
import { Chrome, findChrome } from '../chrome.ts';
import type { Deployment } from '../harness.ts';
import { expect, Skip } from '../report.ts';
import { DEV, type Person, PROJECT, signIn } from './people.ts';

const PAGES: [path: string, heading: string, tab: string | null][] = [
  ['/projects', 'Projects', null],
  [`/projects/${PROJECT}`, PROJECT, 'Environments'],
  [`/projects/${PROJECT}/users`, PROJECT, 'Users'],
  [`/projects/${PROJECT}/service-accounts`, PROJECT, 'Service accounts'],
  [`/projects/${PROJECT}/settings`, PROJECT, 'Settings'],
  ['/audit', 'Audit', null],
];

const WALK_TABS = `(async () => {
  const wait = () => new Promise((resolve) => setTimeout(resolve, 1000));
  const open = (label) => [...document.querySelectorAll('.tabs a')].find((link) => link.textContent.trim() === label)?.click();
  open('Users');
  await wait();
  open('Settings');
  await wait();
  history.back();
  await wait();
  history.back();
  await wait();
  history.forward();
})()`;

const openFromMenu = (menu: string, item: string) => `(async () => {
  const press = { bubbles: true, cancelable: true, pointerType: 'mouse', button: 0 };
  const trigger = document.querySelector(${JSON.stringify(menu)});
  for (const [Kind, type] of [[PointerEvent, 'pointerdown'], [MouseEvent, 'mousedown'], [PointerEvent, 'pointerup'], [MouseEvent, 'mouseup'], [MouseEvent, 'click']]) {
    trigger?.dispatchEvent(new Kind(type, press));
  }
  await new Promise((resolve) => setTimeout(resolve, 300));
  [...document.querySelectorAll('[role=menuitem]')].find((entry) => entry.textContent.includes(${JSON.stringify(item)}))?.click();
})()`;

const SERVICE = 'token:conformance-pages';

const CONSENT_CLIENT = 'Conformance pages client';

async function consentUrl(deployment: Deployment): Promise<string> {
  const redirect = 'http://127.0.0.1:33419/callback';
  const registered = await fetch(`${deployment.origin}/api/oauth/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ client_name: CONSENT_CLIENT, redirect_uris: [redirect] }),
  });
  const { client_id: clientId } = (await registered.json()) as { client_id?: string };
  expect(registered.status === 201 && clientId !== undefined, `registering an MCP client answered ${registered.status}`);
  const request = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirect,
    response_type: 'code',
    code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
    code_challenge_method: 'S256',
    state: 'pages',
    scope: 'read write',
  });
  return `${deployment.origin}/oauth/authorize?${request}`;
}

export function chromeOrSkip(browser: string | null): string {
  const executable = browser ?? findChrome();
  if (executable === null) throw new Skip('no Chrome or Chromium here: --browser <path> names one');
  return executable;
}

export async function pagesInBrowser(deployment: Deployment, admin: Person, browser: string | null): Promise<string> {
  const executable = chromeOrSkip(browser);
  await admin.api.members.add(SERVICE);
  const name = SERVICE.slice('token:'.length);
  const account = `/service-accounts/${name}`;
  const person = `/users/${encodeURIComponent(admin.email)}`;
  const pages = [
    ...PAGES,
    ['/settings', 'Settings', null],
    [person, admin.email, 'Access'],
    [`${person}/apps`, admin.email, 'Connected apps'],
    [`${person}/activity`, admin.email, 'Activity'],
    ['/service-accounts', 'Service accounts', null],
    [account, `service:${name}`, 'Sign-in'],
    [`${account}/activity`, `service:${name}`, 'Activity'],
    ['/account', 'Account', 'Profile'],
    ['/account/sessions', 'Account', 'Sessions'],
    ['/account/passkeys', 'Account', 'Passkeys'],
    ['/account/apps', 'Account', 'Connected apps'],
    ['/account/appearance', 'Account', 'Appearance'],
  ] as const;
  const mcp = `${deployment.origin}/mcp`;
  const chrome = await Chrome.open(executable);
  try {
    for (const [path, heading, tab] of pages) {
      const then = path === account ? openFromMenu('button[aria-label^="Actions for"]', 'Remove') : undefined;
      const loaded = await chrome.load(new URL(path, deployment.origin).href, admin.browser.cookies(), undefined, then);
      expect(loaded.errors.length === 0, `${path}, signed in, reported errors in the browser`, loaded.errors.join('\n'));
      expect(loaded.heading?.startsWith(heading), `${path}, signed in, shows ${JSON.stringify(loaded.heading)}, not the heading ${JSON.stringify(heading)}`);
      expect(loaded.tab === tab, `${path}, signed in, shows the tab ${JSON.stringify(loaded.tab)}, not ${JSON.stringify(tab)}`);
      if (path.startsWith('/service-accounts')) expect(!/(?<![\w-])token:[A-Za-z0-9]/.test(loaded.text), `${path} shows a service account as token:<name>`, loaded.text);
      if (path === account) {
        const ways = loaded.cards.filter((title) => title === 'Sign in with OIDC' || title === 'Bearer tokens');
        expect(ways.join(' then ') === 'Sign in with OIDC then Bearer tokens', `${path} does not show OIDC, then bearer tokens`, loaded.cards);
        expect(loaded.dialog?.includes('Removing revokes 0 grants, 0 bearer tokens') === true, `${path}: Remove… does not preview what it would revoke`, loaded.dialog);
      }
      if (path === '/settings') expect(loaded.cards.includes('Keys'), '/settings does not show what the keys are checked against', loaded.cards);
      if (path === `${person}/apps`) expect(loaded.cards.includes('Connected apps'), `${path} does not show an owner the person's connected apps`, loaded.cards);
      if (path === '/account/apps') {
        expect(loaded.cards.join(' then ') === 'Connect an app then Connected apps', `${path} does not show Connect an app, then the connected apps`, loaded.cards);
        for (const shown of [mcp, `claude mcp add --transport http coffre ${mcp}`, 'Add custom connector']) {
          expect(loaded.text.includes(shown), `${path} does not show "${shown}"`, loaded.text);
        }
      }
    }
    const project = new URL(`/projects/${PROJECT}`, deployment.origin).href;
    const walked = await chrome.load(project, admin.browser.cookies(), undefined, WALK_TABS);
    expect(walked.errors.length === 0, `${project}'s tabs reported errors in the browser`, walked.errors.join('\n'));
    expect(walked.href === `${project}/users` && walked.tab === 'Users', `Users, Settings, back, back and forward from ${project} ended on ${walked.href}, the tab ${JSON.stringify(walked.tab)}`);
    const access = `${account}/access`;
    await admin.api.access.set(SERVICE, { [DEV]: 'viewer' });
    try {
      const loaded = await chrome.load(new URL(access, deployment.origin).href, admin.browser.cookies());
      expect(loaded.errors.length === 0, `${access} reported errors in the browser`, loaded.errors.join('\n'));
      expect(loaded.tab === 'Access', `${access} shows the tab ${JSON.stringify(loaded.tab)}, not "Access"`);
      expect(loaded.text.includes('Viewer') && loaded.text.includes('Edit access'), `${access}, to an admin, does not show its grant and Edit access`, loaded.text);
      expect(!loaded.text.includes('every project'), `${access} still offers a grant on every project`, loaded.text);
    } finally {
      await admin.api.access.set(SERVICE, { [DEV]: null });
    }
    const consent = await consentUrl(deployment);
    const loaded = await chrome.load(consent, admin.browser.cookies());
    expect(loaded.errors.length === 0, '/oauth/authorize reported errors in the browser', loaded.errors.join('\n'));
    expect(loaded.heading === `Connect ${CONSENT_CLIENT} to coffre?`, `/oauth/authorize shows ${JSON.stringify(loaded.heading)}`);
    for (const shown of ['Unverified', 'localhost', admin.email, 'Read', 'Reveal values', 'Manage access', 'Approve', 'Deny']) {
      expect(loaded.text.includes(shown), `/oauth/authorize does not show "${shown}"`, loaded.text);
    }
  } finally {
    await chrome.close();
  }
  return `${pages.map(([path]) => path).join(', ')}, signed in, in Chrome: each rendered, on its tab, no error from their scripts; a project's tabs by their links, back and forward; a service account shown as service:${name}, OIDC then bearer tokens, its removal previewed; the keys' checks in Settings; its grant on dev, project by project; the account's Connected apps tab, with this instance's MCP URL and Claude Code's command; the MCP consent page, a registered client shown as unverified`;
}

const PASTED = `${PROJECT}/pasted`;

function pem(): string {
  const body = randomBytes(120).toString('base64').match(/.{1,64}/g)!.join('\n');
  return `-----BEGIN PRIVATE KEY-----\n${body}\n-----END PRIVATE KEY-----\n`;
}

const pasteInto = (steps: { open: string; name?: string; field: string; select?: [number, number]; text: string; save: string }) => `(async () => {
  const { open, name, field, select, text, save } = ${JSON.stringify(steps)};
  const wait = (ms = 100) => new Promise((resolve) => setTimeout(resolve, ms));
  // What the page shows once it has it: an edit first reads the value it starts from.
  const shown = async (label) => {
    for (let tries = 0; tries < 50; tries++, await wait()) {
      const found = document.querySelector(\`[aria-label="\${label}"]\`);
      if (found !== null) return found;
    }
    return null;
  };
  const button = (words) => [...document.querySelectorAll('button')].find((each) => each.getAttribute('aria-label') === words || each.textContent.trim() === words);
  button(open)?.click();
  if (name !== undefined) {
    const named = await shown('Name of the new secret');
    if (named === null) return { field: null };
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(named, name);
    named.dispatchEvent(new Event('input', { bubbles: true }));
  }
  const input = await shown(field);
  if (input === null) return { field: null };
  input.focus();
  if (select !== undefined) input.setSelectionRange(...select);
  const clipboard = new DataTransfer();
  clipboard.setData('text/plain', text);
  input.dispatchEvent(new ClipboardEvent('paste', { clipboardData: clipboard, bubbles: true, cancelable: true }));
  await wait(300);
  const focused = document.activeElement;
  const answer = { field: focused.tagName.toLowerCase(), label: focused.getAttribute('aria-label'), caret: [focused.selectionStart, focused.selectionEnd] };
  button(save)?.click();
  return answer;
})()`;

const typeLines = (steps: { name: string; field: string; first: string; second: string; save: string }) => `(async () => {
  const { name, field, first, second, save } = ${JSON.stringify(steps)};
  const wait = (ms = 100) => new Promise((resolve) => setTimeout(resolve, ms));
  const shown = async (label) => {
    for (let tries = 0; tries < 50; tries++, await wait()) {
      const found = document.querySelector(\`[aria-label="\${label}"]\`);
      if (found !== null) return found;
    }
    return null;
  };
  const button = (words) => [...document.querySelectorAll('button')].find((each) => each.getAttribute('aria-label') === words || each.textContent.trim() === words);
  const typed = (node, text) => {
    Object.getOwnPropertyDescriptor(Object.getPrototypeOf(node), 'value').set.call(node, text);
    node.dispatchEvent(new Event('input', { bubbles: true }));
    node.setSelectionRange(text.length, text.length);
  };
  button('Add secret')?.click();
  const named = await shown('Name of the new secret');
  if (named === null) return { field: null };
  typed(named, name);
  const input = await shown(field);
  if (input === null) return { field: null };
  input.focus();
  typed(input, first);
  // Shift+Enter that confirms an input method's composition is not a line break.
  input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', shiftKey: true, isComposing: true, bubbles: true, cancelable: true }));
  await wait(300);
  if (document.activeElement !== input || input.value !== first) return { field: 'composing', value: document.activeElement.value };
  input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', shiftKey: true, bubbles: true, cancelable: true }));
  await wait(300);
  const focused = document.activeElement;
  const answer = { field: focused.tagName.toLowerCase(), label: focused.getAttribute('aria-label'), value: focused.value, caret: [focused.selectionStart, focused.selectionEnd] };
  typed(focused, focused.value + second);
  await wait(100);
  button(save)?.click();
  return answer;
})()`;

export async function pastedValues(deployment: Deployment, admin: Person, browser: string | null): Promise<string> {
  const executable = chromeOrSkip(browser);
  await admin.api.environments.create(PASTED, { name: 'Pasted' });
  const before = `coffre-paste-${randomBytes(12).toString('hex')}`;
  await admin.api.secrets.set(PASTED, { EDITED_KEY: before });
  const page = new URL(`/projects/${PASTED}`, deployment.origin).href;
  const added = pem();
  const edit = pem();
  const shape = (value: string | undefined) => (value === undefined ? 'nothing' : `${value.length} characters, ${value.split('\n').length} lines`);
  const chrome = await Chrome.open(executable);
  try {
    const caret = added.length;
    const adding = await chrome.load(page, admin.browser.cookies(), undefined, pasteInto({ open: 'Add secret', name: 'PASTED_KEY', field: 'Value for PASTED_KEY', text: added, save: 'Save PASTED_KEY now' }));
    expect(adding.errors.length === 0, `${page} reported errors in the browser`, adding.errors.join('\n'));
    expect(
      JSON.stringify(adding.answer) === JSON.stringify({ field: 'textarea', label: 'Value for PASTED_KEY', caret: [caret, caret] }),
      "a PEM key pasted into a new secret's value did not leave a textarea focused, its caret after the paste",
      adding.answer,
    );
    const at = [8, 20] as const;
    const editing = await chrome.load(page, admin.browser.cookies(), undefined, pasteInto({ open: 'Edit EDITED_KEY', field: 'New value for EDITED_KEY', select: [...at], text: edit.replaceAll('\n', '\r\n'), save: 'Save EDITED_KEY now' }));
    expect(editing.errors.length === 0, `${page} reported errors in the browser`, editing.errors.join('\n'));
    const after = at[0] + edit.length;
    expect(
      JSON.stringify(editing.answer) === JSON.stringify({ field: 'textarea', label: 'New value for EDITED_KEY', caret: [after, after] }),
      "a PEM key pasted into an edited value did not leave a textarea focused, its caret after the paste",
      editing.answer,
    );
    const typing = await chrome.load(page, admin.browser.cookies(), undefined, typeLines({ name: 'TYPED_KEY', field: 'Value for TYPED_KEY', first: 'abc', second: 'def', save: 'Save TYPED_KEY now' }));
    expect(typing.errors.length === 0, `${page} reported errors in the browser`, typing.errors.join('\n'));
    expect(
      JSON.stringify(typing.answer) === JSON.stringify({ field: 'textarea', label: 'Value for TYPED_KEY', value: 'abc\n', caret: [4, 4] }),
      "Shift+Enter typed in a new secret's value did not leave a textarea focused holding the line break, its caret after it",
      typing.answer,
    );
  } finally {
    await chrome.close();
  }
  const { values } = await admin.api.secrets.reveal(PASTED);
  expect(values.TYPED_KEY === 'abc\ndef', `the typed secret saved ${shape(values.TYPED_KEY)}, not two lines, abc and def`);
  expect(values.PASTED_KEY === added, `the new secret saved ${shape(values.PASTED_KEY)}, not the ${shape(added)} pasted`);
  const edited = before.slice(0, 8) + edit + before.slice(20);
  expect(values.EDITED_KEY === edited, `the edited secret saved ${shape(values.EDITED_KEY)}, not the ${shape(edited)} of its value with the paste in characters 8 to 20`);
  return `in Chrome, a ${added.split('\n').length - 1}-line PEM key pasted into a new secret's value and into part of an edited one: each field a textarea after, focused, its caret after the paste; the new value saved byte for byte, the edited one with the paste in place and its \r\n as \n; and a value typed with Shift+Enter between two words saved as two lines`;
}

export async function signinErrorOnce(deployment: Deployment, admin: Person, browser: string | null): Promise<string> {
  const executable = chromeOrSkip(browser);
  const email = 'recycled@conformance.example';
  await admin.api.members.add(`user:${email}`);
  const first = await signIn(deployment, new Browser(deployment.origin), email);
  expect(first.ok, `${email} was refused before anything changed: ${'error' in first ? first.error : ''}`);
  deployment.idp.setGitHubUser(email, { id: deployment.idp.gitHubUserFor(email).id + 1_000_000 });
  const visitor = new Browser(deployment.origin);
  const refused = await signIn(deployment, visitor, email);
  expect(!refused.ok && refused.error === 'account_mismatch', 'another GitHub account with a member\'s address was not refused as account_mismatch', refused);
  const back = new URL(refused.location, deployment.origin);
  expect(back.pathname === '/login' && back.search === '?error=account_mismatch', `the refusal is not sent back to /login?error=account_mismatch: ${refused.location}`);

  const said = 'already signs in with a different account';
  const html = await visitor.fetch(refused.location);
  expect(html.status === 200 && (await html.text()).includes(said), `${refused.location}, without scripts, does not say the address ${said}`, html.status);
  const chrome = await Chrome.open(executable);
  let clean: string;
  try {
    const shown = await chrome.load(back.href, visitor.cookies());
    expect(shown.errors.length === 0, `${refused.location} reported errors in the browser`, shown.errors.join('\n'));
    expect(shown.text.includes(said), `${refused.location} does not say the address ${said}`, shown.text);
    const after = new URL(shown.href);
    clean = `${after.pathname}${after.search}`;
    expect(['error', 'with', 'via'].every((name) => !after.searchParams.has(name)), `${refused.location} kept the refusal in its address`, shown.href);
    const reloaded = await chrome.load(shown.href, visitor.cookies());
    expect(!reloaded.text.includes(said), `${clean}, reloaded, still says the address ${said}`, reloaded.text);
    expect(reloaded.heading !== null, `${clean}, reloaded, rendered no heading`);
  } finally {
    await chrome.close();
  }
  return `${refused.location}: said by the server, once: Chrome then shows ${clean}, and a reload shows no error`;
}
