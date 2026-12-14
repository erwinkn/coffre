import { parseJson } from '@coffre/client';
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { everyRoute } from '@coffre/client/routes';

import type { RouteKey } from '@coffre/client';
import { ENTRIES, type Command } from '../src/commands.ts';
import { commandLine, SESSION_OPTIONS } from '../src/flags.ts';
import { signInError } from '../src/instance.ts';

type Reach = { commands: readonly Command[] } | { browser: string } | { unbuilt: string };

const PARITY: { [K in RouteKey]: Reach } = {
  'GET /me': { commands: ['whoami'] },
  'GET /projects': { commands: ['projects'] },
  'PUT /projects/:project': { commands: ['projects create'] },
  'PATCH /projects/:project': { commands: ['projects rename', 'projects archive', 'projects unarchive', 'move'] },
  'DELETE /projects/:project': { commands: ['projects delete'] },
  'PUT /projects/:project/:environment': { commands: ['environments create', 'fork'] },
  'GET /projects/:project/:environment/missing': { commands: ['missing'] },
  'GET /personal/:project': { commands: ['personal'] },
  'GET /projects/:project/:environment/version': { commands: ['version', 'export'] },
  'PATCH /projects/:project/:environment/dismissals': { commands: ['missing dismiss', 'missing restore', 'remove'] },
  'PATCH /projects/:project/:environment': { commands: ['environments rename', 'environments archive', 'environments unarchive', 'environments protect', 'environments unprotect'] },
  'DELETE /projects/:project/:environment': { commands: ['environments delete'] },
  'GET /secrets/:project/:environment': { commands: ['list'] },
  'PATCH /secrets/:project/:environment': { commands: ['set', 'mark', 'regenerate', 'import'] },
  'DELETE /secrets/:project/:environment/:key/reference': { commands: ['references break'] },
  'PATCH /folders/:folder': { commands: ['folders rename'] },
  'DELETE /folders/:folder': { commands: ['folders remove'] },
  'PATCH /folders/:project/:environment/:folder': { commands: ['folders rename'] },
  'DELETE /folders/:project/:environment/:folder': { commands: ['folders remove'] },
  'GET /references': { commands: ['references', 'access'] },
  'PATCH /secrets/:project/:environment/:key': { commands: ['rename', 'archive', 'unarchive', 'move', 'reset'] },
  'GET /secrets/:project/:environment/:key/versions': { commands: ['history'] },
  'POST /secrets/:project/:environment/:key/restore': { commands: ['rollback'] },
  'POST /secrets/:project/:environment/:key/prune': { commands: ['prune'] },
  'POST /reveals': { commands: ['get', 'run', 'export'] },
  'GET /members': { commands: ['access'] },
  'GET /members/:member': { commands: ['offboard'] },
  'GET /members/:member/access': { commands: ['access'] },
  'PUT /members/:member': { commands: ['admit'] },
  'DELETE /members/:member': { commands: ['offboard'] },
  'GET /members/:member/tokens': { commands: ['tokens'] },
  'POST /members/:member/tokens': { commands: ['tokens issue'] },
  'DELETE /members/:member/tokens/:id': { commands: ['tokens revoke'] },
  'POST /handles': { commands: ['run', 'export'] },
  'DELETE /handles/:id': { commands: ['run'] },
  'GET /members/:member/bindings': { commands: ['trust'] },
  'POST /members/:member/bindings': { commands: ['trust'] },
  'POST /members/:member/bindings/keys': { commands: ['trust'] },
  'DELETE /members/:member/bindings/:id': { commands: ['untrust'] },
  'GET /workloads/lookup': { commands: ['trust'] },
  'GET /members/:member/bindings/:id/enrollments': { commands: ['enroll'] },
  'POST /members/:member/bindings/:id/enrollments': { commands: ['enroll'] },
  'POST /members/:member/bindings/:id/enrollments/:enrollment/promote': { commands: ['enroll'] },
  'POST /members/:member/tokens/:id/approve': { unbuilt: "approving a session a binding holds for a person (PR 3): 501 in every release, so no `coffre approve`" },
  'GET /freezes': { commands: ['freeze'] },
  'POST /freezes': { commands: ['freeze'] },
  'DELETE /freezes/:target': { commands: ['unfreeze'] },
  'GET /workloads/repositories': {
    browser: "the pages' repository picker: `coffre trust` names its repository, which `GET /workloads/lookup` resolves through the same GitHub App",
  },
  'PATCH /access/:member': { commands: ['grant', 'revoke'] },
  'GET /roles': { commands: ['roles', 'roles set', 'roles reset', 'roles remove'] },
  'PUT /roles/:role': { commands: ['roles set'] },
  'DELETE /roles/:role': { commands: ['roles reset', 'roles remove'] },
  'PUT /instance-roles/:role': { commands: ['roles set'] },
  'DELETE /instance-roles/:role': { commands: ['roles reset'] },
  'GET /settings': { commands: ['settings'] },
  'GET /proxy': { browser: 'Instance Owners manage proxy routes in Settings' },
  'PUT /proxy/:name': { browser: 'Instance Owners manage proxy routes in Settings' },
  'DELETE /proxy/:name': { browser: 'Instance Owners manage proxy routes in Settings' },
  'PUT /settings': { commands: ['settings'] },
  'GET /passkeys': { browser: 'passkeys are managed on the account and member pages' },
  'POST /auth/challenge': { browser: 'passkeys are managed on the account and member pages' },
  'POST /auth/confirm': { browser: 'passkeys are managed on the account and member pages' },
  'POST /passkeys': { browser: 'passkeys are managed on the account and member pages' },
  'PATCH /passkeys/:id': { browser: 'passkeys are managed on the account and member pages' },
  'DELETE /passkeys/:id': { browser: 'passkeys are managed on the account and member pages' },
  'DELETE /members/:member/passkeys': { browser: 'passkeys are managed on the account and member pages' },
  'GET /sessions': { commands: ['sessions'] },
  'DELETE /sessions/:id': { commands: ['sessions revoke'] },
  'GET /identities': { commands: ['identities'] },
  'DELETE /identities/:id': { commands: ['identities unlink'] },
  'GET /device-logins/:code': {
    browser: '`coffre login` shows its code, and a browser signed in to coffre approves it: a CLI approving a login would vouch for itself',
  },
  'POST /device-logins/:code': { browser: 'approving `coffre login`, in a browser signed in to coffre, as above' },
  'GET /oauth/authorizations': {
    browser: 'an MCP client opens the consent page in a browser signed in to coffre, which shows what it asks for: a CLI approving an app would vouch for it',
  },
  'POST /oauth/authorizations': { browser: 'approving an MCP client, on that page, as above' },
  'GET /approvals/:id': {
    browser: "an MCP client's change waits for its person on coffre's own page, signed in as them: a terminal deciding it would be the agent's own",
  },
  'POST /approvals/:id': { browser: 'approving or denying that change, on that page, as above' },
  'GET /apps': { commands: ['apps'] },
  'DELETE /apps/:id': { commands: ['apps revoke'] },
  'GET /audit': { commands: ['audit'] },
  'GET /audit/keys': { commands: ['verify keys'] },
};

const main = fileURLToPath(new URL('../src/main.ts', import.meta.url));
const COMMANDS = [...new Set(ENTRIES.map(({ command }) => command))];

type Run = { code: number | null; stdout: string; stderr: string };

async function coffre(args: string[], home?: string): Promise<Run> {
  const own = home ?? mkdtempSync(join(tmpdir(), 'coffre-parity-'));
  const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith('COFFRE_')));
  try {
    const child = spawn(process.execPath, ['--conditions=coffre:source', main, ...args], { env: { ...env, HOME: own, NO_COLOR: '1' }, stdio: ['ignore', 'pipe', 'pipe'] });
    let [stdout, stderr] = ['', ''];
    child.stdout.setEncoding('utf8').on('data', (chunk: string) => (stdout += chunk));
    child.stderr.setEncoding('utf8').on('data', (chunk: string) => (stderr += chunk));
    const [code] = (await once(child, 'close')) as [number | null];
    return { code, stdout, stderr };
  } finally {
    if (home === undefined) rmSync(own, { recursive: true, force: true });
  }
}

async function each<T, R>(items: readonly T[], run: (item: T) => Promise<R>): Promise<R[]> {
  const results: R[] = Array.from({ length: items.length });
  let next = 0;
  await Promise.all(Array.from({ length: 6 }, async () => {
    while (next < items.length) {
      const at = next++;
      results[at] = await run(items[at]!);
    }
  }));
  return results;
}

test('every route of the API is a command of the CLI, or a browser\'s, or never built, with why', () => {
  const routes = everyRoute('https://coffre.test').map(({ key }) => key).sort();
  assert.deepEqual(Object.keys(PARITY).sort(), routes, 'PARITY lists each route once, and only routes');
  for (const [route, reach] of Object.entries(PARITY)) {
    if ('browser' in reach) {
      assert.ok(reach.browser.length > 20, `${route} says why only a browser calls it`);
      continue;
    }
    if ('unbuilt' in reach) {
      assert.ok(reach.unbuilt.length > 20, `${route} says what was never built`);
      continue;
    }
    assert.ok(reach.commands.length > 0, `${route} names a command`);
    for (const command of reach.commands) assert.ok(COMMANDS.includes(command), `${route}: \`coffre ${command}\` is no command of coffre help`);
  }
  const browser = Object.entries(PARITY).filter(([, reach]) => 'browser' in reach).map(([route]) => route);
  assert.deepEqual(browser, ['GET /workloads/repositories', 'GET /proxy', 'PUT /proxy/:name', 'DELETE /proxy/:name',
    'GET /passkeys', 'POST /auth/challenge', 'POST /auth/confirm', 'POST /passkeys', 'PATCH /passkeys/:id', 'DELETE /passkeys/:id', 'DELETE /members/:member/passkeys',
    'GET /device-logins/:code', 'POST /device-logins/:code', 'GET /oauth/authorizations', 'POST /oauth/authorizations', 'GET /approvals/:id', 'POST /approvals/:id']);
});

test("a command's own flag named like a session flag reaches it: grant --service is grant's", () => {
  for (const { command, usage } of ENTRIES) {
    for (const name of Object.keys(SESSION_OPTIONS)) {
      if (!usage.join(' ').includes(`[--${name}]`)) continue;
      const words = command.split(' ');
      assert.deepEqual(commandLine([...words, 'x', `--${name}`]).rest.slice(words.length - 1), ['x', `--${name}`], `coffre ${command} --${name}`);
    }
  }
});

test('every command says how it is used, with --help, -h or help <command>, exit 0, and is run by the CLI', async () => {
  const asks = COMMANDS.flatMap((command) => [[...command.split(' '), '--help'], [...command.split(' '), '-h'], ['help', ...command.split(' ')]]);
  const runs = await each(asks, (args) => coffre(args));
  asks.forEach((args, i) => {
    const run = runs[i]!;
    const command = args.filter((arg) => arg !== 'help' && !arg.startsWith('-')).join(' ');
    assert.equal(run.code, 0, `coffre ${args.join(' ')}: ${run.stderr}`);
    assert.ok(run.stdout.includes(`coffre ${command}`), `coffre ${args.join(' ')} shows its usage:\n${run.stdout}`);
  });
  const trust = await coffre(['trust']);
  assert.equal(trust.code, 0, trust.stderr);
  assert.match(trust.stdout, /^usage: coffre trust <service>/);
});

test('a flag a command does not take is refused in a line and the usage, never a stack trace', async () => {
  const runs = await each(COMMANDS, (command) => coffre([...command.split(' '), '--bogus']));
  COMMANDS.forEach((command, i) => {
    const run = runs[i]!;
    assert.notEqual(run.code, 0, `coffre ${command} --bogus was taken`);
    assert.doesNotMatch(run.stderr, /^\s+at /m, `coffre ${command} --bogus printed a stack trace:\n${run.stderr}`);
  });
  const init = runs[COMMANDS.indexOf('init')]!;
  assert.equal(init.code, 2);
  assert.match(init.stderr, /^coffre: unknown option '--bogus'\nusage:\n {4}coffre init --workers/);
});

test('coffre help names service accounts as people do, service:<name>, and offers OIDC before bearer tokens', async () => {
  const { stdout } = await coffre(['help']);
  assert.doesNotMatch(stdout, /(?<![\w-])token:[A-Za-z0-9]/);
  const section = stdout.slice(stdout.indexOf('  Service accounts, for CI and other machines'));
  assert.ok(section.indexOf('coffre trust') < section.indexOf('coffre tokens issue'), 'OIDC first, then bearer tokens');
  assert.match(stdout, /coffre admit <principal> \[--service\](.*\n){4}.*a service account,\n.*service:<name> or --service/);
  const trust = await coffre(['trust']);
  assert.match(trust.stdout, /A service account, service:<name>, signs in by OIDC this way/);
});

test('enroll covers the enrollment routes and session approval remains unbuilt', async () => {
  assert.match((await coffre(['help', 'enroll'])).stdout, /coffre enroll <service>.*--promote <code-id>/);
  const unbuilt = Object.entries(PARITY).filter(([, reach]) => 'unbuilt' in reach).map(([route]) => route);
  assert.deepEqual(unbuilt, ['POST /members/:member/tokens/:id/approve']);
});

test('--version prints the version; help and --help the commands', async () => {
  const { version } = parseJson(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string };
  for (const flag of ['--version', '-v']) assert.deepEqual(await coffre([flag]), { code: 0, stdout: `${version}\n`, stderr: '' });
  for (const args of [[], ['--help'], ['help']]) {
    const run = await coffre(args);
    assert.equal(run.code, 0);
    assert.match(run.stdout, /^coffre - secrets, with an audit log\n/);
  }
  const named = await coffre(['help', 'tokens']);
  assert.match(named.stdout, /^usage:\n {4}coffre tokens \[--json\].*\n {4}coffre tokens issue --label/);
  assert.match(named.stdout, /\n {4}coffre tokens <service>.*\n {4}coffre tokens issue <service>/);
  const none = await coffre(['nope']);
  assert.equal(none.code, 1);
  assert.match(none.stderr, /^coffre: no command nope\n/);
});

test('a saved session the instance does not know is said plainly, with the login that mends it', async (t) => {
  const server = createServer((_, response) => response.writeHead(401, { 'content-type': 'application/json' }).end('{"error":"unauthenticated","message":"that credential is unknown, expired or revoked"}'));
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  const home = mkdtempSync(join(tmpdir(), 'coffre-parity-'));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  mkdirSync(join(home, '.coffre'), { mode: 0o700 });
  const session = { mode: 'signin', token: 'coffre_cli_saved', expiresAt: '2099-01-01T00:00:00Z', obtainedAt: '2026-10-01T00:00:00Z' };
  writeFileSync(join(home, '.coffre', 'credentials.json'), JSON.stringify({ version: 2, current: origin, instances: { [origin]: session } }));
  chmodSync(join(home, '.coffre', 'credentials.json'), 0o600);
  const run = await coffre(['whoami'], home);
  assert.equal(run.code, 1);
  assert.equal(run.stderr, `coffre: ${signInError(`${origin} does not know the session saved here: it was signed out, or the instance was reset since. Sign in again: \`coffre login ${origin}\``)}\n`);
});
