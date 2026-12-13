import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';

import { Chrome, findChrome } from '../src/chrome.ts';

const chrome = findChrome();

test("a page's heading, its cards' titles, its text and address, and what its scripts throw, as Chrome reports them", { skip: chrome === null && 'no Chrome or Chromium here', timeout: 180_000 }, async () => {
  const pages: Record<string, string> = {
    '/fine':
      '<!doctype html><title>t</title><h1> Projects </h1>' +
      '<section><h2 class="card-title"> Sign in with OIDC </h2></section><section><h2 class="card-title">Bearer tokens</h2></section>' +
      '<script>history.replaceState(null, "", location.pathname)</script>',
    '/broken': '<!doctype html><h1>Projects</h1><script>const f = __name(() => {}, "f")</script>',
    '/remove':
      '<!doctype html><h1>Projects</h1><nav class="tabs"><a href="/remove" aria-current="page"> Access </a><a href="/activity">Activity</a></nav>' +
      '<button id="remove">Remove</button>' +
      '<script>remove.onclick = () => document.body.insertAdjacentHTML("beforeend", "<div role=alertdialog>Removing revokes 2 grants</div>")</script>',
    '/favicon.ico': '',
  };
  const server = createServer((request, response) => {
    const page = pages[new URL(request.url ?? '/', 'http://x').pathname];
    response.writeHead(page === undefined ? 404 : 200, { 'content-type': 'text/html' }).end(page ?? '');
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  const browser = await Chrome.open(chrome!);
  try {
    assert.deepEqual(await browser.load(`${origin}/fine?linked=github`, [['session', 's3cret']], 200), {
      heading: 'Projects',
      tab: null,
      cards: ['Sign in with OIDC', 'Bearer tokens'],
      text: 'Projects\nSign in with OIDC\nBearer tokens',
      href: `${origin}/fine`,
      dialog: null,
      answer: null,
      passkeys: [],
      errors: [],
    });
    const removing = await browser.load(`${origin}/remove`, [], 200, '(document.getElementById("remove").click(), { clicked: true })');
    assert.equal(removing.dialog, 'Removing revokes 2 grants', 'the dialog a step opened is read');
    assert.deepEqual(removing.answer, { clicked: true }, 'what the step answered is read');
    assert.equal(removing.tab, 'Access', 'the tab shown is read');
    const [fine, broken] = await Promise.all([
      browser.load(`${origin}/fine`, [], 200),
      browser.load(`${origin}/broken`, [], 200),
    ]);
    assert.deepEqual(fine.errors, []);
    assert.deepEqual(fine.cards, ['Sign in with OIDC', 'Bearer tokens']);
    assert.equal(broken.heading, 'Projects');
    assert.equal(broken.errors.length, 1);
    assert.match(broken.errors[0]!, /^ReferenceError: __name is not defined \(http:\/\/127\.0\.0\.1:\d+\/broken:1\)$/);
  } finally {
    await browser.close();
    server.close();
  }
});
