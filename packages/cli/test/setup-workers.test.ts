import { parseJson } from '@coffre/client';
import test, { after, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { postgresClient } from '@coffre/db/connect';

import { editWorker, readWorker } from '../src/deployment.ts';
import { templateDir } from '../src/init.ts';
import { asSuperuser, CLUSTER, connects, database, emptyCluster, needsCluster, OTHER_CLUSTER, SMALL_CLUSTER } from './cluster.ts';
import { fakeCloudflare, fakeGh, fakeGitHub, fakeOpener, fakeVite, fakeWrangler, realWrangler, submitManifest } from './fakes.ts';
import { answering, ENTER_ALT, inTerminal, ptySkip, screens, type Session, typingUrl, visible } from './pty.ts';

const skip = needsCluster.skip || ptySkip;
const TOKEN = `cf-oauth-${'t'.repeat(40)}`;
const GH = `gho_${'g'.repeat(36)}`;
const ADDRESS = 'secrets.acme.test';

let dir: string;
let cloudflare: Awaited<ReturnType<typeof fakeCloudflare>>;
let github: Awaited<ReturnType<typeof fakeGitHub>>;
let live: ReturnType<typeof createServer>;
let env: NodeJS.ProcessEnv;
let url: string;

before(async () => {
  if (skip) return;
  await emptyCluster();
  if (OTHER_CLUSTER !== undefined) await emptyCluster(OTHER_CLUSTER);
  dir = mkdtempSync(join(tmpdir(), 'coffre-workers-'));
  cloudflare = await fakeCloudflare(TOKEN);
  github = await fakeGitHub();
  live = createServer((request, response) => response.writeHead(request.url === '/livez' ? 200 : 404).end('{"ok":true}'));
  await new Promise<void>((resolve) => live.listen(0, '127.0.0.1', resolve));
  const at = `http://127.0.0.1:${(live.address() as { port: number }).port}`;
  writeFileSync(
    join(dir, 'network.mjs'),
    `const real = globalThis.fetch;
globalThis.fetch = (input, init) => {
  const url = new URL(input instanceof Request ? input.url : String(input));
  return real(url.hostname.endsWith('.acme.test') ? ${JSON.stringify(at)} + url.pathname : input, init);
};\n`,
  );
  const deployment = join(dir, 'deployment');
  cpSync(templateDir('workers'), deployment, { recursive: true, filter: (path) => !path.includes('node_modules') });
  editWorker(deployment, 'app/wrangler.jsonc', [
    { path: ['vars', 'GITHUB_URL'], value: github.github.web },
    { path: ['vars', 'GITHUB_API_URL'], value: github.github.api },
  ]);
  fakeWrangler(deployment, join(dir, 'wrangler'), TOKEN, realWrangler());
  fakeVite(deployment);
  mkdirSync(join(deployment, 'node_modules', '@coffre', 'cli', 'assets'), { recursive: true });
  cpSync(fileURLToPath(new URL('../assets/github-app-logo.png', import.meta.url)), join(deployment, 'node_modules', '@coffre', 'cli', 'assets', 'github-app-logo.png'));
  fakeOpener(join(dir, 'bin'));
  fakeGh(join(dir, 'bin'), '127.0.0.1', GH);
  url = await database('setup_workers', 'owner');
  env = {
    PATH: `${join(dir, 'bin')}:${process.env.PATH}`,
    HOME: dir,
    CLOUDFLARE_API_BASE_URL: cloudflare.url,
    NODE_OPTIONS: `--import=${join(dir, 'network.mjs')}`,
  };
});

after(async () => {
  if (skip) return;
  cloudflare.close();
  github.close();
  live.close();
  rmSync(dir, { recursive: true, force: true });
  await emptyCluster();
  if (OTHER_CLUSTER !== undefined) await emptyCluster(OTHER_CLUSTER);
});

async function firstConnects(): Promise<boolean[]> {
  const configs = cloudflare.state.configs.get('acc-acme')!.filter(({ name }) => name === 'coffre' || name === 'coffre-vault');
  return Promise.all(configs.map(({ origin }) => connects(`postgresql://${origin.user}:${origin.password}@${origin.host}:${origin.port}/${origin.database}`)));
}

function another(name: string): string {
  const where = join(dir, name);
  cpSync(templateDir('workers'), where, { recursive: true, filter: (path) => !path.includes('node_modules') });
  editWorker(where, 'app/wrangler.jsonc', [
    { path: ['vars', 'GITHUB_URL'], value: github.github.web },
    { path: ['vars', 'GITHUB_API_URL'], value: github.github.api },
  ]);
  fakeWrangler(where, join(dir, 'wrangler'), TOKEN, realWrangler());
  fakeVite(where);
  return where;
}

const deployment = () => join(dir, 'deployment');

function setup(play: (terminal: Session) => Promise<void>, where = deployment(), databaseUrl = url, args = ['setup']) {
  return inTerminal(args, env, typingUrl(databaseUrl, play), { columns: 160, rows: 48 }, where);
}

const dryRun = (name: string) => readFileSync(join(dir, 'wrangler', `dry-${name}`), 'utf8');

type Call = { args: string[]; stdin: string; account: string | null };
function calls(): Call[] {
  const path = join(dir, 'wrangler', 'calls.jsonl');
  const all = existsSync(path) ? readFileSync(path, 'utf8').trim().split('\n').map((line) => parseJson(line) as Call) : [];
  rmSync(path, { force: true });
  return all;
}

beforeEach(() => {
  if (!skip) rmSync(join(dir, 'wrangler', 'calls.jsonl'), { force: true });
});

function openedAll(prefix: string): string[] {
  const path = join(dir, 'bin', 'opened');
  return existsSync(path) ? readFileSync(path, 'utf8').split('\n').filter((line) => line.startsWith(prefix)) : [];
}

async function opened(prefix: string, seen = 0): Promise<string> {
  for (let tries = 0; ; tries += 1) {
    const found = openedAll(prefix)[seen];
    if (found !== undefined) return found;
    if (tries === 200) throw new Error(`never opened ${prefix}…`);
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
}

async function answer(terminal: Session, address = ''): Promise<void> {
  await terminal.waitFor('Set Cloudflare up too?');
  terminal.send('\r');
  await terminal.waitFor("coffre's address");
  terminal.send(`${address}\r`);
  await terminal.waitFor('First Owner');
  terminal.send('\r');
}

const canLogIn = () => asSuperuser('postgres', async (client) => [...await client.unsafe("SELECT rolcanlogin FROM pg_roles WHERE rolname = 'coffre_backup_login'")]);

const secrets = new Set<string>();

function assertKept(output: string, wrangler: Call[]): void {
  const { main } = screens(output);
  for (const secret of secrets) {
    assert.ok(!main.includes(secret), `a secret on the main screen: ${secret.slice(0, 6)}…`);
    for (const call of wrangler) assert.ok(!call.args.join(' ').includes(secret), "a secret in wrangler's arguments");
  }
}

const mainText = (output: string) => visible(screens(output).main).replace(/\r\n/g, '\n');
const alternateText = (output: string) => visible(screens(output).alternate).replace(/\r\n/g, '\n');
const keysIn = (output: string) => [...new Set(alternateText(output).match(/[A-Za-z0-9+/]{43}=/g))];

test('a first run: signed in, Hyperdrive, the GitHub App and the files done; the keys shown, then the app deploy fails', { skip }, async () => {
  writeFileSync(join(dir, 'wrangler', 'fail-coffre'), '');
  secrets.add(new URL(url).password).add(TOKEN);
  const { output, code } = await setup(async (terminal) => {
    await terminal.waitFor('Set Cloudflare up too?');
    terminal.send('\r');
    await terminal.waitFor('https://dash.cloudflare.com/oauth2/auth');
    const login = parseJson(readFileSync(join(dir, 'wrangler', 'login'), 'utf8')) as { port: number; state: string };
    terminal.send(`http://localhost:${login.port}/oauth/callback?code=cf-c0de&state=${login.state}\r`);
    await terminal.waitFor('Which Cloudflare account?');
    terminal.send('\r');
    await terminal.waitFor("coffre's address");
    terminal.send('secrets\r');
    await terminal.waitFor('an address such as secrets.example.com');
    terminal.send(`\x15${ADDRESS}\r`);
    await terminal.waitFor('First Owner');
    terminal.send('\r');
    await terminal.waitFor("GitHub: create coffre's app");
    const page = await opened('http://127.0.0.1:');
    await fetch(await submitManifest(await (await fetch(page)).text()));
    await terminal.waitFor('reveal all');
    terminal.send('R');
    await terminal.waitFor('Backup database URL');
    terminal.send('q');
    await terminal.waitFor('Have you saved all four values?');
    assert.deepEqual(await canLogIn(), [{ rolcanlogin: false }]);
    terminal.send('y');
    await terminal.waitFor('Deploy the app');
  });
  const text = mainText(output);
  assert.equal(code, 1, text);
  assert.match(text, /✓ Signed in to Cloudflare as ops@acme\.test, account Acme/);
  assert.match(text, /✓ coffre's address {2}secrets\.acme\.test/);
  assert.match(text, /✓ First Owner {2}ops@acme\.test/);
  assert.match(text, /✓ Created coffre_runtime and coffre_vault_runtime\n\s+coffre_backup_login: made, unable to log in until you have saved the password the screen shows\n/);
  assert.match(text, /✓ coffre_backup_login logs in with the password shown, and reads the log\n[\s\S]*✓ Deployed the vault/);
  assert.match(text, /✓ Hyperdrive configs coffre and coffre-vault, caching off, a connection limit of 20 each\n\s+coffre\s+made, for coffre_runtime\n\s+coffre-vault\s+made, for coffre_vault_runtime\n\s+max_connections 100, 3 reserved, 3 kept for the administrator and migrations: 47 each, capped at 20\n/);
  assert.match(text, /✓ Made coffre's GitHub App, coffre-secrets-acme-test/);
  assert.match(
    text,
    new RegExp(`\\n {2}For its logo, upload node_modules/@coffre/cli/assets/github-app-logo\\.png, under Display information, at\\s${github.github.web}/settings/apps/coffre-secrets-acme-test\\n[\\s\\S]*✓ Made coffre's GitHub App`),
  );
  assert.match(
    text,
    /✓ Filled in app\/wrangler\.jsonc and vault\/wrangler\.jsonc\n\s+app\s+the account, Hyperdrive, GitHub's client ID, the address and its custom domain\n\s+vault\s+the account, Hyperdrive, the first Owner and the vault ID\n/,
  );
  assert.match(text, /✓ Deployed the vault, coffre-vault, with its key/);
  assert.match(text, /✗ Deploy the app\n\s+wrangler could not deploy app\/dist\/server\/wrangler\.json/);
  assert.equal(text.split('\n').filter((line) => line.includes('✗')).at(-1), '  ✗ Deploy the app', 'its failure, said once, and nothing after');
  assert.match(alternateText(output), /Save each one in your password manager now\. Next, setup gives the keys to Cloudflare, which never shows them again/);
  assert.ok(!/(App|Vault) database URL/.test(alternateText(output)), "the runtime logins' URLs live in Hyperdrive");
  assert.match(alternateText(output), /Backup database URL\s+postgresql:\/\/coffre_backup_login:[^\s]+\s+The backup login's: reads every row, the log's included, and writes none\. Goes where coffre backup runs, as a secret\./);
  const backup = /postgresql:\/\/coffre_backup_login:([A-Za-z0-9_-]{32})@[^\s']+/.exec(alternateText(output))!;
  secrets.add(backup[1]!);
  assert.ok(await connects(backup[0]));

  const configs = cloudflare.state.configs.get('acc-acme')!;
  assert.deepEqual(configs.map(({ name, origin, caching, origin_connection_limit }) => [name, origin.user, caching.disabled, origin_connection_limit]), [
    ['coffre', 'coffre_runtime', true, 20],
    ['coffre-vault', 'coffre_vault_runtime', true, 20],
  ]);
  for (const { origin } of configs) {
    secrets.add(origin.password);
    assert.ok(await connects(`postgresql://${origin.user}:${origin.password}@${origin.host}:${origin.port}/${origin.database}`));
  }
  const [appKey, vaultKey] = keysIn(output);
  const vaultId = /vault-\d{4}-\d{2}-\d{2}-[a-z2-7]{6}/.exec(alternateText(output))![0];
  secrets.add(appKey!).add(vaultKey!);
  const wrangler = calls();
  const deploys = wrangler.filter(({ args }) => args[0] === 'deploy');
  assert.deepEqual(deploys.map(({ args }) => args), [
    ['deploy', '-c', 'vault/wrangler.jsonc', '--secrets-file', '/dev/stdin'],
    ['deploy', '-c', 'app/dist/server/wrangler.json', '--secrets-file', '/dev/stdin'],
  ]);
  assert.deepEqual(parseJson(deploys[0]!.stdin), { VAULT_KEY: vaultKey });
  assert.match(dryRun('coffre-vault'), /env\.VAULT_KEY \("\(hidden\)"\)/);
  assert.match(dryRun('coffre-vault'), new RegExp(`env\\.VAULT_HYPERDRIVE \\(${configs[1]!.id}\\)`));
  assert.ok(!dryRun('coffre-vault').includes(vaultKey!));
  const sent = parseJson(deploys[1]!.stdin) as { APP_KEY: string; GITHUB_CLIENT_SECRET: string };
  assert.equal(sent.APP_KEY, appKey);
  secrets.add(sent.GITHUB_CLIENT_SECRET);
  assertKept(output, wrangler);
  assert.ok(!output.includes('cf-c0de'), 'the pasted address');

  const app = readWorker(deployment(), 'app/wrangler.jsonc');
  const vault = readWorker(deployment(), 'vault/wrangler.jsonc');
  assert.deepEqual([app.accountId, app.hyperdrive, app.route, app.vars.PUBLIC_URL], ['acc-acme', configs[0]!.id, ADDRESS, `https://${ADDRESS}`]);
  assert.match(app.vars.GITHUB_CLIENT_ID!, /^Iv23li/);
  assert.deepEqual([vault.accountId, vault.hyperdrive, vault.vars.OWNERS, vault.vars.VAULT_KEY_ID], ['acc-acme', configs[1]!.id, 'ops@acme.test', vaultId]);
  assert.deepEqual(github.state.manifests.map((manifest) => manifest.callback_urls), [[`https://${ADDRESS}/auth/callback/github`]]);
});

test('the run after: the vault keeps its key; the app gets a new one, and a new client secret for the same GitHub App', { skip }, async () => {
  unlinkSync(join(dir, 'wrangler', 'fail-coffre'));
  const [appConfig, vaultConfig] = cloudflare.state.configs.get('acc-acme')!;
  appConfig!.origin_connection_limit = 60;
  const clientSecret = 'f'.repeat(40);
  secrets.add(clientSecret);
  const { output, code } = await setup(async (terminal) => {
    await answer(terminal);
    await terminal.waitFor('Paste the new client secret, hidden as you paste it');
    terminal.send(`${clientSecret}\r`);
    await terminal.waitFor('reveal all');
    terminal.send('R');
    await terminal.waitFor('Signs the app');
    terminal.send('q');
    await terminal.waitFor('Have you saved the value?');
    terminal.send('y');
    await terminal.waitFor('coffre is at');
  });
  const text = mainText(output);
  assert.equal(code, 0, text);
  assert.match(text, /✓ Kept coffre_runtime, coffre_vault_runtime and coffre_backup_login, with their passwords/);
  assert.match(text, /coffre\s+kept, its connections capped at 20\n\s+coffre-vault\s+kept\n/);
  assert.deepEqual([appConfig!.origin_connection_limit, vaultConfig!.origin_connection_limit], [20, 20]);
  assert.match(text, /✓ Took a new client secret for coffre's GitHub App/);
  assert.match(text, /✓ Deployed the vault, coffre-vault\n/);
  assert.match(text, /✓ Deployed the app, coffre, with its key and GitHub's secret/);
  assert.match(text, /✓ coffre answers at https:\/\/secrets\.acme\.test/);
  assert.match(text, /Sign in\s+https:\/\/secrets\.acme\.test, with GitHub, as ops@acme\.test/);
  const alternate = alternateText(output);
  assert.match(alternate, /App key/);
  assert.ok(!alternate.includes('Vault key'), 'the vault has its own');
  assert.match(alternate, /in place of the one an earlier run showed, which never reached Cloudflare/);
  const [appKey] = keysIn(output);
  secrets.add(appKey!);
  const wrangler = calls();
  const deploys = wrangler.filter(({ args }) => args[0] === 'deploy');
  assert.deepEqual(deploys.map(({ args }) => args.length), [3, 5]);
  assert.deepEqual(parseJson(deploys[1]!.stdin), { APP_KEY: appKey, GITHUB_CLIENT_SECRET: clientSecret });
  assert.match(dryRun('coffre'), /env\.APP_KEY \("\(hidden\)"\)[\s\S]*env\.GITHUB_CLIENT_SECRET \("\(hidden\)"\)/);
  assert.match(dryRun('coffre'), /env\.VAULT \(coffre-vault\)/);
  for (const value of [appKey!, clientSecret]) assert.ok(!dryRun('coffre').includes(value));
  assert.equal(cloudflare.state.configs.get('acc-acme')!.length, 2);
  assert.equal(github.state.manifests.length, 1, 'no second app');
  assertKept(output, wrangler);
});

test('a run with everything done: nothing made, nothing shown, both deployed again as they are', { skip }, async () => {
  const before = cloudflare.state.configs.get('acc-acme')!.map(({ origin }) => origin.password);
  const [appConfig, vaultConfig] = cloudflare.state.configs.get('acc-acme')!;
  appConfig!.origin_connection_limit = 5;
  vaultConfig!.origin_connection_limit = 7;
  const { output, code } = await setup((terminal) => answer(terminal));
  const text = mainText(output);
  assert.equal(code, 0, text);
  assert.match(text, /✓ Hyperdrive configs coffre and coffre-vault, caching off, connection limits of 5 and 7\n\s+coffre\s+kept, 5 of 20\n\s+coffre-vault\s+kept, 7 of 20\n\s+max_connections 100/);
  assert.ok(text.replace(/\s+/g, ' ').includes('coffre and coffre-vault are at 5 and 7 connections, below their share of 20. Hyperdrive splits'), text);
  for (const config of [appConfig!, vaultConfig!]) assert.ok(text.includes(`\n  pnpm exec wrangler hyperdrive update ${config.id} --origin-connection-limit=20\n`), text);
  assert.deepEqual([appConfig!.origin_connection_limit, vaultConfig!.origin_connection_limit], [5, 7]);
  appConfig!.origin_connection_limit = vaultConfig!.origin_connection_limit = 20;
  assert.ok(!output.includes(ENTER_ALT), 'no screen: nothing new to save');
  assert.match(text, /✓ Kept coffre's GitHub App, client ID Iv23li/);
  assert.match(text, /✓ app\/ and vault\/wrangler\.jsonc, as they were/);
  assert.match(text, /✓ coffre answers at/);
  const wrangler = calls();
  assert.deepEqual(wrangler.filter(({ args }) => args[0] === 'deploy').map(({ args }) => args), [
    ['deploy', '-c', 'vault/wrangler.jsonc'],
    ['deploy', '-c', 'app/dist/server/wrangler.json'],
  ]);
  assert.deepEqual(cloudflare.state.configs.get('acc-acme')!.map(({ origin }) => origin.password), before);
  assert.ok(!text.includes('deploy on every push\n'), 'no step for it');
  assert.match(text, /Deploys\s+This directory has no GitHub remote\. To deploy on every push, push it to a GitHub repository, with\s+\.github\/workflows\/deploy\.yml/);
  assert.match(text, /CLOUDFLARE_API_TOKEN,\s+CLOUDFLARE_ACCOUNT_ID\s+and\s+DATABASE_OWNER_URL/);
  assertKept(output, wrangler);
});

test('a deployment that is a GitHub repository: a token made on the form, checked, and the three secrets set through gh\'s login', { skip }, async () => {
  execFileSync('git', ['init', '-q', deployment()]);
  execFileSync('git', ['-C', deployment(), 'remote', 'add', 'origin', `${github.github.web}/acme/secrets.git`]);
  github.state.tokens.set(GH, new Set(['acme/secrets']));
  const made = `cf-deploys-${'d'.repeat(32)}`;
  cloudflare.state.scoped.set(made, new Set(['workers_scripts', 'account_settings', 'workers_kv_storage', 'hyperdrive', 'workers_routes:zone-1']));
  secrets.add(made).add(GH);
  const { output, code } = await setup(async (terminal) => {
    await answer(terminal);
    await terminal.waitFor('Paste the Cloudflare token');
    terminal.send(`${made}\r`);
    await terminal.waitFor('coffre is at');
  });
  const text = mainText(output);
  assert.equal(code, 0, text);
  assert.match(text, /Cloudflare refused this login making an API token: wrangler's login may not\./);
  assert.match(text, /https:\/\/dash\.cloudflare\.com\/profile\/api-tokens\?permissionGroupKeys=/);
  assert.match(text, /✓ acme\/secrets deploys on every push to main, signed in to GitHub with gh's login\n\s+CLOUDFLARE_API_TOKEN\s+the token you made, for the account's Workers, and acme\.test's routes\n/);
  assert.match(text, /Deploys\s+Every push to main migrates the database, then deploys both Workers, with\s+\.github\/workflows\/deploy\.yml\./);
  assert.deepEqual(Object.fromEntries(github.state.secrets.get('acme/secrets')!), { CLOUDFLARE_API_TOKEN: made, CLOUDFLARE_ACCOUNT_ID: 'acc-acme', DATABASE_OWNER_URL: new URL(url).href });
  assert.ok(github.state.calls.every(({ token }) => token === GH));
  assertKept(output, calls());
});

test("a Hyperdrive config deleted during a run, its login's password kept: setup stops, and says to run it again", { skip }, async () => {
  const files = ['app', 'vault'].map((component) => readFileSync(join(deployment(), component, 'wrangler.jsonc'), 'utf8'));
  cloudflare.state.vanishing.add('coffre');
  await asSuperuser('postgres', (client) => client.unsafe('DROP ROLE coffre_backup_login'));
  const { output, code } = await setup((terminal) => answer(terminal));
  const text = mainText(output);
  assert.match(text, /✓ Kept coffre_runtime and coffre_vault_runtime, with their passwords\n\s+coffre_backup_login: made, unable to log in until you have saved the password the screen shows\n/);
  assert.ok(!output.includes(ENTER_ALT), 'no screen');
  assert.deepEqual(await canLogIn(), [{ rolcanlogin: false }]);
  assert.equal(code, 1, text);
  assert.match(text, /✗ Point Hyperdrive at the database\n\s+The Hyperdrive config coffre was deleted during this run\. coffre_runtime kept its password/);
  assert.match(text, /run\s+setup\s+again,\s+which\s+gives\s+coffre_runtime\s+a\s+new\s+password\s+and\s+makes\s+the\s+config\s+with\s+it\./);
  assert.deepEqual(cloudflare.state.configs.get('acc-acme')!.map(({ name }) => name), ['coffre-vault']);
  assert.deepEqual(calls().filter(({ args }) => args[0] === 'deploy'), []);
  assert.deepEqual(['app', 'vault'].map((component) => readFileSync(join(deployment(), component, 'wrangler.jsonc'), 'utf8')), files);
});

test("the run after, the vault's config deleted under its update: both configs made again, each with its login's new password", { skip }, async () => {
  const before = readWorker(deployment(), 'vault/wrangler.jsonc').hyperdrive;
  cloudflare.state.vanishing.add('coffre-vault');
  const { output, code } = await setup(
    async (terminal) => {
      await answer(terminal);
      await terminal.waitFor('reveal all');
      terminal.send('R');
      await terminal.waitFor('Backup database URL');
      terminal.send('q');
      await terminal.waitFor('Have you saved the value?');
      terminal.send('y');
    },
    deployment(),
    url,
    ['setup', '--reset-passwords'],
  );
  const text = mainText(output);
  assert.equal(code, 0, text);
  assert.match(text, /✓ Set new passwords for coffre_runtime and coffre_vault_runtime\n\s+coffre_backup_login: as it was until you have saved the password the screen shows\n/);
  assert.match(text, /✓ coffre_backup_login logs in with the password shown/);
  assert.ok(!/(App|Vault) (key|database URL)/.test(alternateText(output)), 'only the backup URL');
  assert.match(alternateText(output), /Backup database URL/);
  const backup = /postgresql:\/\/coffre_backup_login:([A-Za-z0-9_-]{32})@[^\s']+/.exec(alternateText(output))!;
  secrets.add(backup[1]!);
  assert.ok(await connects(backup[0]), 'the login the run before left unable to log in, with its password now');
  assert.match(text, /The backup database URL shown is only in your password manager now/);
  assert.match(text, /Backups\s+the backup database URL in your backup job's secrets, for coffre backup: docs\/restore\.md\./);
  assert.match(text, /coffre\s+made, for coffre_runtime\n\s+coffre-vault\s+made again: the config coffre-vault was deleted during this run\n/);
  assert.match(text, /✓ coffre answers at/);
  const configs = cloudflare.state.configs.get('acc-acme')!;
  assert.deepEqual(configs.map(({ name, caching }) => [name, caching.disabled]), [
    ['coffre', true],
    ['coffre-vault', true],
  ]);
  for (const { origin } of configs) secrets.add(origin.password);
  assert.deepEqual(await firstConnects(), [true, true]);
  const app = readWorker(deployment(), 'app/wrangler.jsonc');
  const vault = readWorker(deployment(), 'vault/wrangler.jsonc');
  assert.deepEqual([app.hyperdrive, vault.hyperdrive], configs.map(({ id }) => id));
  assert.notEqual(vault.hyperdrive, before);
  assert.match(dryRun('coffre-vault'), new RegExp(`env\\.VAULT_HYPERDRIVE \\(${configs[1]!.id}\\)`));
  assertKept(output, calls());
});

test("a second deployment on the same account: it takes names of its own, and the first's Workers and Hyperdrive configs stay as they were, byte for byte", { skip: skip || (OTHER_CLUSTER === undefined && 'needs a second cluster') }, async () => {
  const first = () =>
    JSON.stringify({
      configs: cloudflare.state.configs.get('acc-acme')!.filter(({ name }) => name === 'coffre' || name === 'coffre-vault'),
      workers: ['coffre', 'coffre-vault'].map((name) => {
        const { secrets: names, bindings } = cloudflare.state.scripts.get(`acc-acme/${name}`)!;
        return [name, [...names], bindings];
      }),
      files: ['app', 'vault'].map((component) => readFileSync(join(deployment(), component, 'wrangler.jsonc'), 'utf8')),
    });
  const before = first();
  assert.deepEqual(await firstConnects(), [true, true]);
  await asSuperuser('postgres', (client) => client.unsafe('CREATE DATABASE setup_workers_two'), OTHER_CLUSTER);
  const second = another('second');
  const pages = openedAll('http://127.0.0.1:').length;
  const { output, code } = await setup(
    async (terminal) => {
      await terminal.waitFor('Set Cloudflare up too?');
      terminal.send('\r');
      await terminal.waitFor('Which Cloudflare account?');
      terminal.send('\r');
      await terminal.waitFor("coffre's address");
      terminal.send('coffre-try.acme.test\r');
      await terminal.waitFor("This deployment's name");
      terminal.send('\x15coffre\r');
      await terminal.waitFor("another deployment's too");
      terminal.send('\x15coffre-try\r');
      await terminal.waitFor('First Owner');
      terminal.send('\r');
      await terminal.waitFor("GitHub: create coffre's app");
      await fetch(await submitManifest(await (await fetch(await opened('http://127.0.0.1:', pages))).text()));
      await terminal.waitFor('reveal all');
      terminal.send('q');
      await terminal.waitFor('Have you saved all four values?');
      terminal.send('y');
      await terminal.waitFor('coffre is at', 60_000);
    },
    second,
    `${OTHER_CLUSTER}/setup_workers_two`,
  );
  const text = mainText(output);
  assert.equal(code, 0, text);
  assert.match(
    text,
    /On this account, the Worker coffre, the Hyperdrive config coffre, the Worker coffre-vault and the Hyperdrive config coffre-vault\s+are\s+another\s+deployment's\.\s+Setup leaves them as they are\./,
  );
  assert.match(text, /✓ This deployment's name {2}coffre-try/);
  assert.match(text, /✓ Hyperdrive configs coffre-try and coffre-try-vault, caching off/);
  assert.match(text, /✓ Deployed the app, coffre-try, with its key and GitHub's secret/);
  assert.match(text, /✓ coffre answers at https:\/\/coffre-try\.acme\.test/);

  assert.equal(first(), before, "the first deployment's Workers, Hyperdrive configs and files");
  assert.deepEqual(await firstConnects(), [true, true], "the first deployment's logins");
  const configs = cloudflare.state.configs.get('acc-acme')!.filter(({ name }) => name.startsWith('coffre-try'));
  assert.deepEqual(configs.map(({ name, origin }) => [name, origin.database]), [
    ['coffre-try', 'setup_workers_two'],
    ['coffre-try-vault', 'setup_workers_two'],
  ]);
  const app = readWorker(second, 'app/wrangler.jsonc');
  const vault = readWorker(second, 'vault/wrangler.jsonc');
  assert.deepEqual([app.name, app.hyperdrive, vault.name, vault.hyperdrive], ['coffre-try', configs[0]!.id, 'coffre-try-vault', configs[1]!.id]);
  assert.match(readFileSync(join(second, 'app', 'wrangler.jsonc'), 'utf8'), /"services": \[\{ "binding": "VAULT", "service": "coffre-try-vault" \}\]/);
  assert.deepEqual(cloudflare.state.scripts.get('acc-acme/coffre-try')!.bindings, [
    { type: 'hyperdrive', name: 'HYPERDRIVE', id: configs[0]!.id },
    ...Object.entries(app.vars).map(([name, value]) => ({ type: 'plain_text', name, text: value })),
    { type: 'service', name: 'VAULT', service: 'coffre-try-vault' },
  ]);
  assert.match(dryRun('coffre-try'), /env\.VAULT \(coffre-try-vault\)/);
  calls();
});

test("a deployment on another's database server: setup stops before giving their shared login a new password", { skip }, async () => {
  const before = cloudflare.state.configs.get('acc-acme')!.length;
  const third = another('third');
  await asSuperuser('postgres', (client) => client.unsafe('CREATE DATABASE setup_workers_three'));
  const { output, code } = await setup(
    (terminal) =>
      answering(
        terminal,
        { 'Set Cloudflare up too?': '\r', 'Which Cloudflare account?': '\r', "coffre's address": 'coffre-three.acme.test\r', "This deployment's name": '\r', 'First Owner': '\r' },
        ['is also the login of'],
      ),
    third,
    `${CLUSTER}/setup_workers_three`,
  );
  const text = mainText(output);
  assert.equal(code, 1, text);
  assert.match(text, /✗ coffre_runtime is also the login of the Hyperdrive config coffre, another deployment's, on this database server/);
  assert.deepEqual(await firstConnects(), [true, true], "the first deployment's logins keep their passwords");
  assert.equal(cloudflare.state.configs.get('acc-acme')!.length, before);
  assert.deepEqual(calls().filter(({ args }) => args[0] === 'deploy'), []);
});

test("--reset-passwords on a database too small for both Hyperdrive configs: setup stops before Cloudflare's questions, and the running instance's logins keep their passwords", { skip: skip || (SMALL_CLUSTER === undefined && 'needs the small cluster') }, async () => {
  await emptyCluster(SMALL_CLUSTER);
  await asSuperuser('postgres', async (client) => {
    await client.unsafe('CREATE DATABASE setup_workers_small');
    await client.unsafe("CREATE ROLE coffre_runtime LOGIN PASSWORD 'running-app'");
    await client.unsafe("CREATE ROLE coffre_vault_runtime LOGIN PASSWORD 'running-vault'");
  }, SMALL_CLUSTER);
  const verifiers = () =>
    asSuperuser('postgres', async (client) => [...await client.unsafe("SELECT rolname, rolpassword FROM pg_authid WHERE rolname LIKE 'coffre_%' ORDER BY rolname")], SMALL_CLUSTER);
  const held = await verifiers();
  const configs = JSON.stringify(cloudflare.state.configs.get('acc-acme'));
  const requests = cloudflare.state.requests.length;
  const small = another('small');
  try {
    const { output, code } = await setup(
      (terminal) =>
        answering(
          terminal,
          { 'Set Cloudflare up too?': '\r', 'Which Cloudflare account?': '\r', "coffre's address": 'coffre-small.acme.test\r', "This deployment's name": '\r', 'First Owner': '\r' },
          ['raise max_connections'],
        ),
      small,
      `${SMALL_CLUSTER}/setup_workers_small`,
      ['setup', '--reset-passwords'],
    );
    const text = mainText(output);
    assert.equal(code, 1, text);
    assert.match(text, /✗ Check 127\.0\.0\.1\/setup_workers_small has room for Hyperdrive\n\s+the database's max_connections is 15, 3 of them reserved; Hyperdrive takes at least 5/);
    assert.doesNotMatch(text, /Set Cloudflare up too\?|Make the three logins|✓ (Set new passwords|Created|Migrated|The database is up to date)/, 'nothing asked, and no step after it ran');
    assert.equal(cloudflare.state.requests.length, requests, 'nothing asked of Cloudflare');
    assert.deepEqual(await verifiers(), held, 'no new password the Hyperdrive configs lack');
    assert.equal(JSON.stringify(cloudflare.state.configs.get('acc-acme')), configs, 'no Hyperdrive config made or changed');
    assert.deepEqual(calls().filter(({ args }) => args[0] === 'deploy'), []);
  } finally {
    await emptyCluster(SMALL_CLUSTER);
  }
});

test('a Worker without its key over a database in use: setup stops before changing anything', { skip }, async () => {
  const client = postgresClient(url, { max: 1 });
  try {
    await client.unsafe(`INSERT INTO log_pending (kept, body, mac) VALUES (true, '{"action":"key.check"}', decode(repeat('00', 36), 'hex'))`);
  } finally {
    await client.end();
  }
  cloudflare.state.scripts.get('acc-acme/coffre-vault')!.secrets.delete('VAULT_KEY');
  const files = ['app', 'vault'].map((component) => readFileSync(join(deployment(), component, 'wrangler.jsonc'), 'utf8'));
  const { output, code } = await setup((terminal) => answering(terminal, { 'Set Cloudflare up too?': '\r', "coffre's address": '\r', 'First Owner': '\r' }, ['already holds data']));
  const text = mainText(output);
  assert.equal(code, 1, text);
  assert.match(text, /✗ The vault Worker coffre-vault has no VAULT_KEY, but the database already holds data/);
  assert.ok(!output.includes(ENTER_ALT));
  assert.deepEqual(calls().filter(({ args }) => args[0] === 'deploy'), []);
  assert.deepEqual(['app', 'vault'].map((component) => readFileSync(join(deployment(), component, 'wrangler.jsonc'), 'utf8')), files);
});
