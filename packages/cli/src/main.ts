#!/usr/bin/env node
import { parseJson } from '@coffre/client';
import { parseArgs } from 'node:util';
import { spawn } from 'node:child_process';
import { appendFileSync, chmodSync, lstatSync, mkdirSync, readFileSync, realpathSync, renameSync, rmSync, statSync, writeFileSync, existsSync } from 'node:fs';
import { homedir, hostname } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { init, KINDS, UNRELEASED, type Kind } from './init.ts';
import { keys } from './keys.ts';
import { hiddenLine, style } from './tty.ts';
import { githubEnvironment, githubMasks, runsCode } from './github-env.ts';
import { bindingFrom, describeBindings, describeEvents, describeKeys, describePlan, keySetFrom, reaches, scopeFrom, serviceMember, TRUST_OPTIONS, TRUST_USAGE } from './trust.ts';
import { exchange, ExchangeFailed, idToken, keyBound, proofOf } from './workload.ts';
import { commandLine, readSession, talksToInstance } from './flags.ts';
import { requestLine, stderr, timed, took } from './timings.ts';
import { readSecret } from './secret.ts';
import { generatedLines, generatedPatch, recipeFlag, regeneratedPatch } from './generate.ts';
import { help, lookup, usage, type Command } from './commands.ts';
import { clash, environmentPaths, keyNamed, keyPatterns, listOf } from './environments.ts';
import { listen, type Tunnel } from './tunnels.ts';
import { workload, type Workload } from '@coffre/client/workload';
import { enroll } from './enroll.ts';
import { freeze, unfreeze } from './freeze.ts';
import * as manage from './manage.ts';
import { serve } from './serve.ts';
import { CheckFailed, memberOf, parse, UsageError } from './manage.ts';
import { cliVersion } from './version.ts';
import { interval, replaceFile, watch } from './watch.ts';
import { KEYS_USAGE, INSTANCE_USAGE, pickCheck, verifyInstance, verifyKeys, VERIFY_USAGE } from './verify/index.ts';
import { BACKUP_USAGE, RESTORE_USAGE, VERIFY_BACKUP_USAGE, LOG_GONE } from './backup-help.ts';
import {
  choose,
  credentialHeaders,
  emptyPins,
  emptyStore,
  instanceOrigin,
  isJsonContentType,
  localFor,
  loginMode,
  parseMode,
  parsePins,
  parseStore,
  REPO_FILE,
  resolveTarget,
  signInError,
  accessAnswered,
  accessRefusal,
  browsersOnly,
  savedAccess,
  within,
  withPin,
  withoutPins,
  withSession,
  withoutSession,
  type AuthMode,
  type Credential,
  type Local,
  type Pins,
  type Session,
  type Store,
  type Target,
} from './instance.ts';
import {
  ageInDays,
  byFolder,
  CoffreError,
  createClient,
  olderThan,
  planImport,
  apiMember,
  serviceName,
  shownMember,
  unreachable,
  Unreachable,
  type CoffreClient,
} from '@coffre/client';
import { credentialScopeInWords, ROLE_ID } from '@coffre/core/access';
import { formatDotenv, formatShellExports, parseDotenv } from '@coffre/core/dotenv';
import { regenerateWrite, type GeneratedWrite } from '@coffre/core/recipe';

const CREDENTIALS_PATH = join(homedir(), '.coffre', 'credentials.json');
const PINS_PATH = join(homedir(), '.coffre', 'directories.json');

process.stdout.on('error', (error: NodeJS.ErrnoException) => {
  if (error.code === 'EPIPE') process.exit(0);
  throw error;
});

function readStore(): Store {
  return existsSync(CREDENTIALS_PATH) ? parseStore(readFileSync(CREDENTIALS_PATH, 'utf8')) : emptyStore();
}

function writeStore(store: Store): void {
  writePrivate(CREDENTIALS_PATH, 'credentials', store);
}

function readPins(): Pins {
  try {
    for (const path of [dirname(PINS_PATH), PINS_PATH]) {
      const found = lstatSync(path, { throwIfNoEntry: false });
      if (found === undefined) return emptyPins();
      if (found.isSymbolicLink()) throw new Error('it is reached through a symbolic link');
    }
    return parsePins(readFileSync(PINS_PATH, 'utf8'));
  } catch (error) {
    fail(`cannot read the pinned directories in ${PINS_PATH}: ${(error as Error).message}. Name the instance with --url, or move the file away`);
  }
}

function writePins(pins: Pins): void {
  writePrivate(PINS_PATH, 'pinned directories', pins);
}

function writePrivate(path: string, what: string, value: unknown): void {
  const directory = dirname(path);
  try {
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    if (lstatSync(directory).isSymbolicLink() || (existsSync(path) && lstatSync(path).isSymbolicLink())) {
      throw new Error(`a symbolic link is not a ${what} path`);
    }
    chmodSync(directory, 0o700);
    if ((statSync(directory).mode & 0o777) !== 0o700) throw new Error('directory permissions must be 0700');
    const temporary = join(directory, `.write-${crypto.randomUUID()}`);
    try {
      writeFileSync(temporary, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
      chmodSync(temporary, 0o600);
      if ((statSync(temporary).mode & 0o777) !== 0o600) throw new Error('file permissions must be 0600');
      renameSync(temporary, path);
    } finally {
      rmSync(temporary, { force: true });
    }
  } catch (error) {
    fail(`cannot secure ${what} at ${path}: ${error instanceof Error ? error.message : String(error)}`);
  }
}

function here(then: string): string {
  try {
    return realpathSync(process.cwd());
  } catch (error) {
    fail(`cannot tell which directory this is: ${(error as Error).message}. ${then}`);
  }
}

function realHome(): string {
  return attempt(() => realpathSync(homedir()));
}

function localHere(): Local | null {
  if (sessionFlags.url !== undefined) return null;
  return attempt(() => localFor(readPins(), here('Name the instance with --url'), realHome(), readRepoFile));
}

function readRepoFile(path: string): string | null {
  try {
    const entry = lstatSync(path);
    if (!entry.isFile()) throw new Error(`it is ${entry.isSymbolicLink() ? 'a symbolic link' : 'not a file'}, and a ${REPO_FILE} is a file of the repository's own`);
    return readFileSync(path, 'utf8');
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'ENOENT' || code === 'ENOTDIR') return null;
    throw new Error(`cannot use ${path}: ${(error as Error).message}`);
  }
}

function because(local: Local): string {
  return local.by === 'pin' ? `pinned at ${shown(local.directory)}` : `named by ${shown(join(local.directory, REPO_FILE))}`;
}

function shown(directory: string): string {
  const home = realHome();
  return home !== '/' && within(directory, home) ? `~${directory.slice(home.length)}` : directory;
}

function fail(message: string): never {
  process.stderr.write(`coffre: ${message}\n`);
  process.exit(1);
}

function attempt<T>(step: () => T): T {
  try {
    return step();
  } catch (error) {
    fail(error instanceof Error ? error.message : String(error));
  }
}

function target(): Target {
  return attempt(() => resolveTarget(sessionFlags, readStore(), localHere()));
}

function fetching(instance?: string, serving?: () => boolean, places?: () => readonly string[]): typeof fetch {
  const sent = sessionFlags.verbose ? timed(fetch, stderr, instance) : fetch;
  let warned = false;
  return async (input, init) => {
    const asked = init?.redirect ?? (input instanceof Request ? input.redirect : 'follow');
    const response = await sent(input, { ...init, redirect: 'manual' });
    const url = new URL(input instanceof Request ? input.url : input);
    const relayed = url.pathname.startsWith('/use/') && url.pathname !== '/use/' &&
      !places?.().some((place) => url.pathname === `/use/${place.split('/').map(encodeURIComponent).join('/')}`);
    const own = instance === undefined || (url.origin === instance && !relayed);
    if (own && (await accessAnswered(response))) {
      if (serving === undefined) fail(browsersOnly(url.origin));
      if (!serving()) throw new Error(browsersOnly(url.origin));
      if (!warned) stderr(browsersOnly(url.origin));
      warned = true;
    }
    if (asked === 'error' && response.status >= 300 && response.status < 400) throw new TypeError(`fetch failed: ${url.href} redirects, and redirect is "error"`);
    return response;
  };
}

function http(input: string | Request, init?: RequestInit): Promise<Response> {
  return fetching()(input, init);
}

let exchanged: Promise<{ credential: string; idTokens: string[] }> | null = null;

function workloadCredential(origin: string, workload: Extract<Credential, { kind: 'workload' }>): Promise<{ credential: string; idTokens: string[] }> {
  exchanged ??= signIn(origin, workload.service)
    .then(({ issued, idTokens }) => ({ credential: issued.token, idTokens }))
    .catch((error: unknown) => fail(error instanceof Error ? error.message : String(error)));
  return exchanged;
}

const UNAVAILABLE_RETRY_MS = [2000, 5000];

const MAX_RETRY_AFTER_MS = 15_000;

function unavailableWait(attempt: number, retryAfter: string | null): number | undefined {
  const wait = UNAVAILABLE_RETRY_MS[attempt];
  if (wait === undefined) return undefined;
  const said = Number(retryAfter);
  if (Number.isFinite(said) && said * 1000 > MAX_RETRY_AFTER_MS) return undefined;
  const asked = retryAfter !== null && Number.isFinite(said) && said > 0 ? Math.min(said * 1000, MAX_RETRY_AFTER_MS / 1.5) : 0;
  const jittered = wait * (0.5 + Math.random());
  return Math.round(asked === 0 ? jittered : Math.min(MAX_RETRY_AFTER_MS, Math.max(jittered, asked * (1 + Math.random() / 2))));
}

function momentary(status: number, body: { error?: unknown; reason?: unknown } | null): boolean {
  if (status !== 503) return false;
  if (body?.error === 'rotating') return true;
  return body?.error === 'unavailable' && (body.reason === undefined || body.reason === 'busy' || body.reason === 'issuer_unavailable');
}

const NETWORK_ERRORS = new Set(['ECONNRESET', 'ECONNREFUSED', 'EPIPE', 'ETIMEDOUT', 'ENETUNREACH', 'EHOSTUNREACH', 'ENOTFOUND', 'EAI_AGAIN', 'UND_ERR_SOCKET', 'UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_HEADERS_TIMEOUT', 'UND_ERR_BODY_TIMEOUT']);

function dropped(error: unknown): boolean {
  if (!(error instanceof TypeError && error.message === 'fetch failed' && error.cause instanceof Error)) return false;
  const code = (error.cause as NodeJS.ErrnoException).code;
  return code !== undefined && NETWORK_ERRORS.has(code);
}

async function signIn(origin: string, service: string, given?: string): Promise<{ issued: { token: string; expiresAt: string }; idTokens: string[] }> {
  const idTokens: string[] = [];
  for (let attempt = 0; ; attempt++) {
    const token = await idToken(given, process.env, origin, fetching(origin));
    idTokens.push(token);
    try {
      return { issued: await exchange(origin, service, token, http), idTokens };
    } catch (error) {
      const unanswered = error instanceof ExchangeFailed && momentary(error.status, error.body);
      if (!unanswered && !dropped(error)) throw error;
      const wait = unavailableWait(attempt, unanswered ? error.retryAfter : null);
      if (wait === undefined) throw error;
      if (sessionFlags.verbose) stderr(`${unanswered ? 'the instance could not answer POST /api/auth/oidc' : 'POST /api/auth/oidc got no answer'}: asking again in ${took(wait)}`);
      await sleep(wait);
    }
  }
}

async function workloadSecrets(): Promise<[string, string][]> {
  if (exchanged === null) return [];
  const { credential, idTokens } = await exchanged;
  return [...[...new Set(idTokens)].map((token): [string, string] => ['', token]), ['', credential]];
}

async function headersFor(to: Target): Promise<Record<string, string>> {
  if (to.credential.kind === 'workload') {
    return credentialHeaders(to.credential, (await workloadCredential(to.origin, to.credential)).credential);
  }
  return credentialHeaders(to.credential);
}

type Hint = (status: number, reason: string | null) => string | null;

function client(to: Target = target(), hint?: Hint, handled: readonly number[] = [], ask: Ask = once): CoffreClient {
  return createClient({
    url: to.origin,
    headers: () => headersFor(to).catch((error: unknown) => fail(error instanceof Error ? error.message : String(error))),
    transport: (request) => send(request, to, hint, handled, ask),
  });
}

type Ask = (request: Request) => Promise<Response>;

function once(request: Request): Promise<Response> {
  return http(request, { redirect: 'manual' });
}

const POLICY_RETRY_MS = 300;

async function retryingPolicyChange(request: Request): Promise<Response> {
  const again = request.clone();
  const response = await once(request);
  if (response.status !== 409) return response;
  const body = (await response.clone().json().catch(() => null)) as { reason?: unknown } | null;
  if (body?.reason !== 'policy_changed') return response;
  if (sessionFlags.verbose) stderr(`the access policy changed while ${requestLine(request.method, new URL(request.url))} was answered: asking again in ${took(POLICY_RETRY_MS)}`);
  await sleep(POLICY_RETRY_MS);
  return once(again);
}

async function reading(request: Request): Promise<Response> {
  for (let attempt = 0; ; attempt++) {
    const again = request.clone();
    const line = requestLine(request.method, new URL(request.url));
    let response: Response;
    try {
      response = await retryingPolicyChange(request);
    } catch (error) {
      const wait = unavailableWait(attempt, null);
      if (wait === undefined || !dropped(error)) throw error;
      if (sessionFlags.verbose) stderr(`${line} got no answer: asking again in ${took(wait)}`);
      await sleep(wait);
      request = again;
      continue;
    }
    const wait = unavailableWait(attempt, response.headers.get('retry-after'));
    if (wait === undefined || response.status !== 503 || !momentary(response.status, await response.clone().json().catch(() => null))) return response;
    if (sessionFlags.verbose) stderr(`the instance could not answer ${line}: asking again in ${took(wait)}`);
    await sleep(wait);
    request = again;
  }
}

function reader(handled: readonly number[] = []): CoffreClient {
  return client(target(), undefined, handled, reading);
}

function enduringClient(to: Target): CoffreClient {
  return createClient({
    url: to.origin,
    headers: () => headersFor(to),
    transport: (request) => retryingPolicyChange(request).catch((error: unknown) => {
      throw new Error(unreachable(to.origin, error));
    }),
  });
}

async function send(request: Request, to: Target, hint?: Hint, handled: readonly number[] = [], ask: Ask = once): Promise<Response> {
  let response: Response;
  try {
    response = await ask(request);
  } catch (error) {
    fail(unreachable(to.origin, error));
  }

  if (response.status >= 300 && response.status < 400) {
    fail(`${to.origin} redirected to ${response.headers.get('location') ?? 'elsewhere'}; is that the right address?`);
  }
  if (response.status === 401) fail(refused(to));
  if (response.status === 403) {
    const body = await response.clone().json().catch(() => null);
    if (body?.reason === 'fresh_check_required' || body?.reason === 'add_passkey') {
      fail(`This change needs a passkey check. Make it in the web app: ${to.origin}`);
    }
  }
  if (handled.includes(response.status)) return response;
  const json = isJsonContentType(response.headers.get('content-type'));
  if (!response.ok) {
    const body = json ? ((await response.json().catch(() => ({}))) as { error?: unknown; message?: unknown; reason?: unknown }) : {};
    const detail = typeof body.message === 'string' && body.message.length > 0 ? body.message : null;
    const next = detail === null ? null : (hint?.(response.status, typeof body.reason === 'string' ? body.reason : null) ?? null);
    if (next !== null) fail(`${detail}: ${next}`);
    if (response.status === 403) fail(`forbidden: ${detail ?? 'you do not have a grant for that environment'}`);
    if (response.status === 404) fail(detail === null ? 'not found' : `not found: ${detail}`);
    const status = `request failed with status ${response.status}`;
    if (detail !== null) fail(`${status}: ${detail}`);
    if (typeof body.error === 'string' && body.error.length > 0) fail(`${status}: ${body.error}`);
    fail(status);
  }
  if (!json) fail('request returned a non-JSON response');
  return response;
}

function refused(to: Target): string {
  const relogin = `\`coffre login ${to.origin}\``;
  switch (to.by) {
    case 'service':
      return `${to.origin} refused the credential this run's ID token bought: is its binding still there?`;
    case 'run':
      return `${to.origin} does not know the credential this run's ID token bought: it lasts five minutes. Sign in again, \`coffre login ${to.origin} --service <name>\``;
    case 'token':
      return `${to.origin} does not know this bearer token: it is unknown, expired or revoked`;
    case 'person':
      return signInError(`${to.origin} does not know the session saved here: it was signed out, or the instance was reset since. Sign in again: ${relogin}`);
  }
}

function oneUrl(given: string | undefined, command: string): string | undefined {
  if (given !== undefined && sessionFlags.url !== undefined) {
    throw new Error(`name the instance once: coffre ${command} <url>, or coffre --url <url> ${command}`);
  }
  return given ?? sessionFlags.url;
}

function named(type: string, id: string): string {
  return type === 'service' ? `service:${id} (service account)` : `${id} (user)`;
}

function parsePath(raw: string): { project: string; environment: string; key?: string } {
  const parts = raw.split('/');
  if (parts.length < 2 || parts.length > 3 || parts.some((part) => part.length === 0)) {
    fail(`expected project/environment[/KEY], got: ${raw}`);
  }
  return { project: parts[0], environment: parts[1], key: parts[2] };
}

type Me = Awaited<ReturnType<CoffreClient['me']>>;

function printMe(me: Me): void {
  if (me.environments.length === 0) {
    process.stdout.write('  no environments granted yet\n');
  }
  for (const entry of me.environments) {
    process.stdout.write(
      `  ${`${entry.project}/${entry.environment}`.padEnd(24)} ${entry.permissions.join(', ')}\n`,
    );
  }
}

async function login(args: string[]): Promise<void> {
  const { values, positionals } = parseArgs({
    args,
    options: {
      'no-browser': { type: 'boolean', default: false },
      token: { type: 'boolean', default: false },
      'access-client-id': { type: 'string' },
      service: { type: 'string' },
      'id-token': { type: 'boolean', default: false },
    },
    allowPositionals: true,
  });
  if (positionals.length > 1) fail(`too many arguments: ${positionals.slice(1).join(' ')}`);
  if (values['access-client-id'] !== undefined) fail(browsersOnly());
  const machine = (['token', 'service'] as const).filter((name) => values[name] !== undefined && values[name] !== false);
  if (machine.length > 1) fail(`${machine.map((name) => `--${name}`).join(' and ')} are two ways to sign in: give one`);
  if (values['id-token'] && values.service === undefined) fail('--id-token goes with --service <name>: the ID token signs a CI run in as that service');
  if (machine.length > 0 && values['no-browser']) fail('--no-browser is for a person\'s sign-in, in a browser');
  if (machine.length > 0 && sessionFlags.authMode !== undefined) fail(`--auth-mode is for a person's sign-in: --${machine[0]} says which`);
  if (values.service?.trim() === '') fail('--service is empty: an unset variable, perhaps');

  if (attempt(() => parseMode(sessionFlags.authMode)) === 'cloudflare') fail(browsersOnly());
  const directory = here('A login pins the directory it runs in: run it from one that exists');

  const given = attempt(() => oneUrl(positionals[0], 'login'));
  const local = given === undefined ? localHere() : null;
  const requested = given ?? local?.origin ?? readStore().current;
  if (!requested) fail('usage: coffre login <url>, for example `coffre login https://coffre.example.com`');
  const origin = attempt(() => instanceOrigin(requested));
  if (local?.by === 'file') {
    const file = shown(join(local.directory, REPO_FILE));
    const handed = values.token ? '--token' : values['id-token'] ? `--service ${values.service} --id-token` : null;
    if (handed !== null) fail(`${file} names ${origin}, and a secret goes only where you name it: \`coffre login ${origin} ${handed}\``);
    process.stderr.write(`Signing in to ${origin}, which ${file} names\n`);
  }
  const store = readStore();
  const kept = store.instances[origin];
  const refused = savedAccess(store, origin);
  if (refused !== null) fail(refused);
  if (machine.length > 0 && kept !== undefined && kept.kind === undefined) {
    fail(`signed in to ${origin} as ${kept.principal?.id ?? 'a person'}: \`coffre logout ${origin}\` first, or sign the run in from a home of its own`);
  }
  if ((await askMode(origin)) === 'cloudflare') fail(browsersOnly(origin));
  if (values.token) await tokenLogin(origin);
  else if (values.service !== undefined) await runLogin(origin, serviceMember(values.service.trim()), values['id-token']);
  else if (!(await keepSession(origin, kept))) await deviceLogin(origin, values['no-browser']);
  pinTo(directory, origin);
}

async function keepSession(origin: string, kept: Session | undefined): Promise<boolean> {
  if (kept === undefined || kept.kind !== undefined || kept.mode !== 'signin' || !kept.token) return false;
  if (kept.expiresAt && Date.parse(kept.expiresAt) <= Date.now()) return false;
  const token = kept.token;
  let me: Me;
  try {
    me = await createClient({
      url: origin,
      headers: () => ({ authorization: `Bearer ${token}` }),
      transport: (request) =>
        http(request, { redirect: 'manual' }).catch((error: unknown) => {
          throw new Unreachable(origin, error);
        }),
    }).me();
    if (typeof me?.principal?.id !== 'string') throw new Error('GET /api/me did not answer as coffre does');
  } catch (error) {
    if (error instanceof CoffreError && error.status === 401) return false;
    const why = (error as Error).message;
    fail(`could not check the session saved for ${origin}, which is kept: ${why}. Retry, or \`coffre logout ${origin}\` first for a new one`);
  }
  writeStore(withSession(readStore(), origin, kept));
  const ends = kept.expiresAt ? `, until ${kept.expiresAt.slice(0, 10)}` : '';
  process.stdout.write(`Signed in to ${origin} as ${me.principal.id} already${ends}: \`coffre logout\` first for a new session\n`);
  printMe(me);
  return true;
}

function pinTo(directory: string, origin: string): void {
  if (within(realHome(), directory)) return;
  const pins = readPins();
  const local = (() => {
    try {
      return localFor(pins, directory, realHome(), readRepoFile);
    } catch {
      return null;
    }
  })();
  if (local?.origin === origin) {
    process.stdout.write(local.by === 'pin' ? `${shown(local.directory)} is pinned to it already\n` : `${shown(join(local.directory, REPO_FILE))} names it already\n`);
    return;
  }
  writePins(withPin(pins, directory, origin));
  process.stdout.write(`Pinned ${shown(directory)} to it: coffre uses ${origin} there and in every directory below\n`);
}

function expiresIn(seconds: number): string {
  if (seconds < 60) return `${seconds} second${seconds === 1 ? '' : 's'}`;
  const minutes = Math.round(seconds / 60);
  return `${minutes} minute${minutes === 1 ? '' : 's'}`;
}

async function deviceLogin(origin: string, noBrowser: boolean): Promise<void> {
  let started: Response;
  try {
    started = await http(`${origin}/api/auth/device`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ client_label: `coffre CLI on ${hostname()}` }),
    });
  } catch (error) {
    fail(unreachable(origin, error));
  }
  if (started.status === 429) fail('too many sign-in attempts from this address; wait a minute and retry');
  if (!started.ok || !isJsonContentType(started.headers.get('content-type'))) {
    fail(`${origin} did not start a sign-in (status ${started.status})`);
  }
  const device = (await started.json()) as {
    device_code: string;
    user_code: string;
    verification_uri: string;
    verification_uri_complete: string;
    expires_in: number;
    interval: number;
  };

  process.stderr.write(
    `\nTo sign in, open\n\n    ${device.verification_uri_complete}\n\n` +
      `and check that it shows the code  ${device.user_code}\n\n`,
  );
  if (!noBrowser && process.stderr.isTTY) openBrowser(device.verification_uri_complete);
  process.stderr.write(`Waiting for you to approve it; the code expires in ${expiresIn(device.expires_in)}…\n`);

  const session = await pollDevice(origin, device.device_code, device.interval, device.expires_in);
  const me = await client({
    origin,
    by: 'person',
    credential: { kind: 'token', token: session.access_token },
  }).me();

  writeStore(
    withSession(readStore(), origin, {
      mode: 'signin',
      token: session.access_token,
      principal: me.principal,
      expiresAt: session.expires_at,
      obtainedAt: new Date().toISOString(),
    }),
  );
  process.stdout.write(`Signed in to ${origin} as ${me.principal.id}\n`);
  printMe(me);
}

async function askMode(origin: string): Promise<AuthMode> {
  let response: Response;
  try {
    response = await http(`${origin}/api/auth`, { redirect: 'manual', headers: { accept: 'application/json' } });
  } catch (error) {
    fail(unreachable(origin, error));
  }
  const body = isJsonContentType(response.headers.get('content-type'))
    ? await response.json().catch(() => undefined)
    : undefined;
  return attempt(() => loginMode(origin, response.status, body));
}

type DeviceToken = {
  access_token: string;
  expires_at: string | null;
  principal: { type: string; id: string };
};

async function pollDevice(
  origin: string,
  deviceCode: string,
  interval: number,
  expiresIn: number,
): Promise<DeviceToken> {
  const deadline = Date.now() + expiresIn * 1000;
  let wait = Math.max(interval, 1) * 1000;
  while (Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, wait));
    let response: Response;
    try {
      response = await http(`${origin}/api/auth/device/token`, {
        method: 'POST',
        redirect: 'manual',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ device_code: deviceCode }),
      });
    } catch {
      continue;
    }
    if (response.ok) return (await response.json()) as DeviceToken;
    const { error } = (await response.json().catch(() => ({}))) as { error?: string };
    if (response.status === 429 || error === 'slow_down') {
      wait += 5000;
      continue;
    }
    if (error === 'authorization_pending') continue;
    if (error === 'access_denied') fail('the sign-in was declined in the browser');
    if (error === 'expired_token') fail(signInError('the code expired before it was approved; run `coffre login` again'));
    fail(`sign-in failed: ${error ?? `status ${response.status}`}`);
  }
  fail(signInError('the code expired before it was approved; run `coffre login` again'));
}

function openBrowser(url: string): void {
  const [command, ...args] =
    process.platform === 'darwin'
      ? ['open', url]
      : process.platform === 'win32'
        ? ['cmd', '/c', 'start', '""', url]
        : ['xdg-open', url];
  const child = spawn(command, args, { stdio: 'ignore', detached: true });
  child.on('error', () => {});
  child.unref();
}

async function saveRun(to: Target, session: Omit<Session, 'principal' | 'obtainedAt'>): Promise<void> {
  const me = await client(to, undefined, [], reading).me();
  writeStore(withSession(readStore(), to.origin, { ...session, principal: me.principal, obtainedAt: new Date().toISOString() }));
  process.stdout.write(`Signed in to ${to.origin} as ${me.principal.id}\n`);
  printMe(me);
}

function refusalBefore(origin?: string): string | null {
  try {
    const store = readStore();
    return origin === undefined ? accessRefusal(sessionFlags, store, localHere()) : savedAccess(store, origin);
  } catch {
    return null;
  }
}

async function tokenLogin(origin: string): Promise<void> {
  const token = await readSecret({ label: 'Bearer token', hint: 'coffre_svc_… or coffre_pat_…, from `coffre tokens issue` or the service\'s page. Hidden as you type.' }).catch((error: unknown) =>
    fail((error as Error).message),
  );
  await saveRun({ origin, by: 'token', credential: { kind: 'token', token } }, { mode: 'signin', kind: 'token', token, expiresAt: null });
}

async function runLogin(origin: string, service: string, ask: boolean): Promise<void> {
  const given = ask
    ? await readSecret({ label: 'ID token', hint: `The run's ID token, for the audience ${origin}. Hidden as you type.` }).catch((error: unknown) => fail((error as Error).message))
    : undefined;
  const { issued } = await signIn(origin, service, given).catch((error: unknown) => fail(error instanceof Error ? error.message : String(error)));
  await saveRun(
    { origin, by: 'run', credential: { kind: 'token', token: issued.token } },
    { mode: 'signin', kind: 'run', token: issued.token, expiresAt: issued.expiresAt },
  );
}

async function logout(args: string[]): Promise<void> {
  parse(args, {}, ['<url>'], 1);
  const store = readStore();
  const requested = attempt(() => oneUrl(args[0], 'logout')) ?? localHere()?.origin ?? store.current;
  if (!requested) fail('not signed in anywhere');
  const origin = attempt(() => instanceOrigin(requested));
  const session = store.instances[origin];
  const { pins, unpinned } = withoutPins(readPins(), origin);
  const unpin = () => {
    if (unpinned.length === 0) return;
    writePins(pins);
    process.stdout.write(`  Unpinned ${unpinned.map(shown).join(', ')}\n`);
  };
  if (session === undefined && unpinned.length > 0) {
    process.stdout.write(`Not signed in to ${origin}\n`);
    return unpin();
  }
  if (session === undefined) fail(`not signed in to ${origin}`);

  if (session.kind === undefined && session.mode === 'signin' && session.token) {
    let response: Response;
    try {
      response = await http(`${origin}/api/auth/logout`, {
        method: 'POST',
        redirect: 'manual',
        headers: { authorization: `Bearer ${session.token}`, 'content-type': 'application/json' },
      });
    } catch (error) {
      fail(`${unreachable(`${origin} to end the session`, error)}; nothing was changed`);
    }
    if (!response.ok && response.status !== 401) {
      fail(`${origin} refused to end the session (status ${response.status}); nothing was changed`);
    }
  }

  writeStore(withoutSession(store, origin));
  process.stdout.write(`Signed out of ${origin}\n`);
  unpin();
  if (session.kind === 'token') process.stdout.write('  The bearer token is forgotten here, and works elsewhere until it is revoked.\n');
}

async function whoami(args: string[]): Promise<void> {
  const { values } = parse(args, { json: { type: 'boolean', default: false } }, []);
  const to = target();
  const me = await client(to).me();
  if (values.json) {
    process.stdout.write(`${JSON.stringify({ origin: to.origin, ...me }, null, 2)}\n`);
    return;
  }
  const store = readStore();
  const session = store.instances[to.origin];
  const choice = attempt(() => choose(sessionFlags, store, localHere()));
  const why = choice.by === 'default' ? ' (the default)' : choice.by === 'url' ? '' : ` (${because(choice)})`;
  const via = {
    person: 'coffre sign-in',
    token: 'a bearer token, from coffre login --token',
    run: "the run's ID token, from coffre login --service",
    service: "the run's ID token, as --service",
  }[to.by];
  process.stdout.write(`${named(me.principal.type, me.principal.id)} on ${to.origin}${why}, via ${via}\n`);
  if (me.personalToken) {
    const { label, expiresAt, scope } = me.personalToken;
    process.stdout.write(`  personal token "${label}", ends ${expiresAt.slice(0, 16).replace('T', ' ')} UTC, reaching ${credentialScopeInWords(scope)}\n`);
  }
  if (to.by === 'person' && session?.expiresAt) {
    const days = Math.round((Date.parse(session.expiresAt) - Date.now()) / 86_400_000);
    process.stdout.write(`  session ends ${session.expiresAt.slice(0, 10)} (in ${days} day${days === 1 ? '' : 's'})\n`);
  }
  if (me.registered) {
    const mcp = me.features.mcp === null ? 'off' : `on, at ${me.features.mcp}`;
    process.stdout.write(`  MCP clients: ${mcp}\n  CI sign-in by ID token: ${me.features.workloads ? 'on' : 'off'}\n`);
  }
  printMe(me);
}

function use(args: string[]): void {
  parse(args, {}, ['<url>'], 1);
  const store = readStore();
  const local = localHere();
  const file = local?.by === 'file' ? local : null;
  if (args[0] === undefined) {
    const pinned = Object.entries(readPins().directories);
    const origins = [...new Set([...Object.keys(store.instances), ...pinned.map(([, origin]) => origin), ...(file === null ? [] : [file.origin])])];
    if (origins.length === 0) fail(signInError('not signed in anywhere yet: run `coffre login <url>`'));
    const used = local?.origin ?? store.current;
    for (const origin of origins) {
      const session = store.instances[origin];
      const why = [
        ...(origin === store.current ? ['the default'] : []),
        ...pinned.filter(([, to]) => to === origin).map(([directory]) => `pinned at ${shown(directory)}`),
        ...(file?.origin === origin ? [because(file)] : []),
      ];
      const who = session === undefined ? 'not signed in' : (session.principal?.id ?? '');
      process.stdout.write(`${`${origin === used ? '*' : ' '} ${origin.padEnd(36)} ${who.padEnd(24)} ${why.join(', ')}`.trimEnd()}\n`);
    }
    return;
  }
  const origin = attempt(() => instanceOrigin(args[0]));
  if (!(origin in store.instances)) fail(signInError(`not signed in: run \`coffre login ${origin}\``));
  writeStore({ ...store, current: origin });
  process.stdout.write(`Now using ${origin} by default\n`);
  if (local !== null && local.origin !== origin) {
    const named = local.by === 'pin' ? `${shown(local.directory)} is pinned to ${local.origin}` : `${shown(join(local.directory, REPO_FILE))} names ${local.origin}`;
    process.stdout.write(`  but not here: ${named}, and \`coffre login ${origin}\` pins this directory to it\n`);
  }
}

async function get(args: string[]): Promise<void> {
  const [target] = parse(args, {}, ['<project>/<environment>/<KEY>']).positionals as [string];

  const { project, environment, key } = parsePath(target);
  if (!key) fail('usage: coffre get <project>/<environment>/<KEY>');

  const { values } = await reader().secrets.reveal(`${project}/${environment}/${key}`);

  process.stdout.write(process.stdout.isTTY ? `${values[key]}\n` : values[key]!);
}

async function list(args: string[]): Promise<void> {
  const { values, positionals } = parse(args, {
    json: { type: 'boolean', default: false },
    'older-than': { type: 'string' },
    stale: { type: 'boolean', default: false },
  }, ['<project>/<environment>']);
  if (values.stale && values['older-than'] !== undefined) throw new UsageError('--stale or --older-than, not both');
  const olderThanDays = values['older-than'] === undefined ? null : days(values['older-than']);
  const { project, environment } = parsePath(positionals[0]!);
  const result = await client().secrets.list(`${project}/${environment}`);
  if (result.personal?.fallback === true) {
    process.stderr.write(`coffre: you have no personal config of ${project}/${result.personal.of}: these are its own keys; a write to ${project}/${environment} makes one\n`);
  }
  const told: number | null | undefined = result.rotateAfterDays;
  if (values.stale && told === undefined) {
    fail('this instance is older than rotation ages (coffre 0.6), and has no rotateAfterDays: upgrade it, or name an age, --older-than 90d');
  }
  const rotateAfterDays = told ?? null;
  if (values.stale && rotateAfterDays === null) {
    fail('this instance flags no value for rotation (its rotateAfterDays is null): name an age, --older-than 90d');
  }
  const over = values.stale ? rotateAfterDays : olderThanDays;
  const now = Date.now();
  const keys = over === null ? result.keys : result.keys.filter((entry) => olderThan(entry, over, now));
  if (values.json) {
    process.stdout.write(`${JSON.stringify(keys, null, 2)}\n`);
    return;
  }

  for (const [folder, inFolder] of byFolder(keys)) {
    const indent = folder === null ? '' : '  ';
    if (folder !== null) process.stdout.write(`${folder}/\n`);
    for (const entry of inFolder) {
      const age = ageInDays(entry, now);
      const written = age === null ? '-' : age === 0 ? 'today' : `${age} day${age === 1 ? '' : 's'} ago`;
      const recipe = entry.generated == null ? null : entry.generated.recipe;
      const rotate = recipe === null ? 'rotate it' : `\`coffre regenerate ${project}/${environment}/${entry.key}\``;
      const due = rotateAfterDays !== null && olderThan(entry, rotateAfterDays, now) ? `  (unchanged over ${rotateAfterDays} days: ${rotate})` : '';
      const made = recipe === null ? '' : `  (generated, ${recipe})`;
      const archived = entry.archived ? '  (archived)' : '';
      const plain = entry.value != null ? `  plain: ${entry.value}` : entry.sensitivity === 'sensitive' ? '  sensitive' : '';
      const parent = entry.parent ?? null;
      const standing = parent === null
        ? ''
        : parent.state === 'inherited'
          ? `  (from ${parent.from}${parent.reset ? '; its own reset, and kept' : ''})`
          : parent.state === 'removed'
            ? `  (removed here: ${parent.held === false ? `${parent.from} dropped it too` : `not inherited from ${parent.from}`})`
            : `  (overrides ${parent.from}${parent.changed ? `; ${parent.from} changed since` : ''})`;
      const { reference } = entry;
      if (reference !== null) {
        const state = reference.state === 'live' ? `v${reference.version}` : reference.state.replace('_', ' ');
        const maker = reference.createdBy === null ? '-' : shownMember(reference.createdBy).replace(/^user:/, '');
        process.stdout.write(`${indent}${entry.key}\t→ ${reference.source}\t${state}\t${maker}\t${written}${plain}${due}${archived}${standing}\n`);
        continue;
      }
      process.stdout.write(`${indent}${entry.key}\tv${entry.version ?? '-'}\t${entry.updatedBy ?? '-'}\t${written}${made}${plain}${due}${archived}${standing}\n`);
    }
  }
}

function days(text: string): number {
  const match = /^(\d+)d$/.exec(text);
  if (match === null) throw new UsageError(`--older-than takes days, as 90d, not "${text}"`);
  return Number(match[1]);
}

async function set(args: string[]): Promise<void> {
  const { values, positionals } = parse(args, {
    ref: { type: 'string' },
    generate: { type: 'string' },
    'public-key': { type: 'string' },
    plain: { type: 'boolean' },
    secret: { type: 'boolean' },
    sensitive: { type: 'boolean' },
  }, ['<project>/<environment>/<KEY>', '[value]'], 1);
  const [target, given] = positionals as [string, string | undefined];
  if (given !== undefined && values.plain !== true) fail('coffre set asks for the value: paste it, or pipe it in, never as an argument; a value that is no secret may be one, with --plain');

  const { project, environment, key } = parsePath(target);
  if (!key) fail('usage: coffre set <project>/<environment>/<KEY>');
  const levels = (['plain', 'secret', 'sensitive'] as const).filter((level) => values[level] === true);
  if (levels.length > 1) fail(`--plain, --secret or --sensitive: one says who sees the value, not ${levels.map((level) => `--${level}`).join(' and ')}`);
  const sensitivity = levels[0];
  if (values.ref !== undefined && values.generate !== undefined) fail('--ref or --generate: a key reads another secret, or holds a value made here, not both');
  if (values.ref !== undefined && sensitivity !== undefined) fail(`--${sensitivity} says who sees a value: a reference has its source's`);
  if (values.plain === true && values.generate !== undefined) fail('--plain writes a value given here, as it is: not with --generate');
  if (values['public-key'] !== undefined && values.generate === undefined) fail('--public-key goes with --generate and a key pair\'s recipe, as ed25519 or ecdsa:p-256');
  if (values.generate !== undefined) {
    const made = await generatedPatch(key, recipeFlag(values.generate), values['public-key']);
    const patch = sensitivity === undefined ? made : Object.fromEntries(Object.entries(made).map(([name, write]) => [name, { ...write, sensitivity: sensitivity as 'secret' | 'sensitive' }]));
    const result = await client().secrets.set(`${project}/${environment}`, patch);
    process.stdout.write(`${generatedLines(patch, versionsOf(result.keys), 'generated').join('\n')}\n`);
    return;
  }
  if (values.ref !== undefined) {
    const source = parsePath(values.ref);
    if (!source.key) fail(`--ref names a secret, <project>/<environment>/<KEY>, not "${values.ref}"`);
    const made = await client().secrets.set(`${project}/${environment}`, { [key]: { ref: values.ref } });
    const outcome = made.keys[key];
    process.stdout.write(`${key} is a reference to ${'reference' in outcome ? outcome.reference : values.ref}: whoever reads ${project}/${environment} reads it\n`);
    return;
  }

  const value = given ?? await readValue(key);
  const written = sensitivity === undefined ? value : { value, sensitivity };
  const result = await client().secrets.set(`${project}/${environment}`, { [key]: written });
  const outcome = result.keys[key];
  const level = 'sensitivity' in outcome ? outcome.sensitivity : sensitivity;
  const personal = environment.endsWith('@me');
  const kept = sensitivity === undefined ? `, as ${personal ? 'the key it overrides' : 'it was'}; --secret makes it a secret ${personal ? 'your app is given' : 'its readers see'}` : '';
  const said = level === 'plain' ? `, plain: shown to ${personal ? 'you alone' : `whoever lists ${project}/${environment}`}`
    : level === 'sensitive' ? `, sensitive: shown to nobody, Owners included; apps use it through the credential proxy, and services read it${kept}` : '';
  process.stdout.write(`${key} written as version ${'version' in outcome ? outcome.version : '?'}${said}\n`);
}

async function mark(args: string[]): Promise<void> {
  const { positionals } = parse(args, {}, ['<project>/<environment>[/<KEY>]', '<plain|secret|sensitive>']);
  const [target, level] = positionals as [string, string];
  if (level !== 'plain' && level !== 'secret' && level !== 'sensitive') fail(`coffre mark makes keys plain, secret or sensitive, not "${level}"`);
  const { project, environment, key } = parsePath(target);
  const path = `${project}/${environment}`;
  const coffre = client();
  const { keys: listed, loosenable } = await coffre.secrets.list(path);
  const order = ['plain', 'secret', 'sensitive'];
  const marks = (sensitivity: string) => order.indexOf(sensitivity) < order.indexOf(level) || (loosenable === true && level === 'secret' && sensitivity === 'sensitive');
  const own = listed.filter((entry) => !entry.archived && entry.reference === null && entry.version !== null && entry.parent?.state !== 'inherited' && entry.parent?.state !== 'removed');
  if (listed.some((entry) => entry.version !== null && entry.sensitivity === undefined)) fail(`${path}'s instance is older than sensitivity (coffre 0.10): upgrade it first`);
  const marking = key === undefined
    ? own.filter((entry) => marks(entry.sensitivity ?? 'secret')).map((entry) => entry.key)
    : [key];
  const left = key !== undefined ? [] : listed.flatMap((entry) => {
    if (entry.archived || !marks(entry.sensitivity ?? 'secret')) return [];
    if (entry.reference !== null) return entry.reference.state === 'live' ? [`${entry.key}, a reference to ${entry.reference.source}: mark it there`] : [];
    if (entry.parent?.state !== 'inherited') return [];
    return [`${entry.key}, inherited from ${project}/${entry.parent.from}: mark it there, or write ${environment}'s own`];
  });
  if (marking.length === 0) process.stdout.write(`nothing to mark in ${path}: every value of its own is ${level}${loosenable === true && level === 'secret' ? '' : ' or stricter'}\n`);
  else {
    const before = new Map(listed.map((entry) => [entry.key, entry.sensitivity]));
    const result = await coffre.secrets.set(path, Object.fromEntries(marking.map((name) => [name, { sensitivity: level }])));
    for (const name of marking) {
      const outcome = result.keys[name];
      const was = before.get(name);
      const version = outcome !== undefined && 'version' in outcome ? outcome.version : '?';
      process.stdout.write(was === level ? `${name}: already ${level}\n` : `${name}: ${was ?? 'secret'} → ${level}, as version ${version}, its value kept\n`);
    }
  }
  if (left.length > 0) process.stderr.write(`coffre: left as they are: ${left.join('; ')}\n`);
}

async function regenerate(args: string[]): Promise<void> {
  const parsed = parse(args, { recipe: { type: 'string' } }, ['<project>/<environment>/<KEY>']);
  const [target] = parsed.positionals as [string];
  const { project, environment, key } = parsePath(target);
  if (!key) fail('usage: coffre regenerate <project>/<environment>/<KEY> [--recipe <recipe>]');
  const nextRecipe = parsed.values.recipe === undefined ? undefined : recipeFlag(parsed.values.recipe as string, '--recipe');
  const path = `${project}/${environment}`;
  const coffre = client();
  const listed = (await coffre.secrets.list(path)).keys;
  const patch = await regeneratedPatch(path, key, listed, nextRecipe).catch((error: unknown) => fail((error as Error).message));
  const result = await coffre.secrets.set(path, patch);
  process.stdout.write(`${generatedLines(patch, versionsOf(result.keys), 'regenerated').join('\n')}\n`);
}

function versionsOf(keys: Record<string, { version: number } | { archived: true } | { reference: string }>): Record<string, number | null> {
  return Object.fromEntries(Object.entries(keys).map(([key, outcome]) => [key, 'version' in outcome ? outcome.version : null]));
}

async function readValue(key: string): Promise<string> {
  const value = process.stdin.isTTY
    ? await hiddenLine(process.stdin, process.stderr, style(process.stderr), `${key}:`, 'Hidden as you type; for a value of several lines, pipe it in.', true)
    : readFileSync(0, 'utf8').replace(/\r?\n$/, '');
  if (value === '') fail(process.stdin.isTTY ? 'no value given' : 'no value: none came on stdin, and there is no terminal to ask on');
  return value;
}

async function listKeys(paths: readonly string[], list: CoffreClient, patterns: readonly string[] | null): Promise<Map<string, string[]>> {
  const keys = new Map<string, string[]>();
  for (const path of paths) {
    const listed = await list.secrets.list(path).catch((error: unknown) => {
      throw new Error(`${path}: ${error instanceof CoffreError ? error.message : String(error)}. Nothing was read`);
    });
    const live = listed.keys.filter(({ key, archived }) => !archived && (patterns === null || patterns.some((pattern) => keyNamed(pattern, key))));
    const hidden = live.filter(({ version, reference, parent }) => version === null && reference === null && parent?.state === 'inherited');
    if (hidden.length > 0) {
      const which = [...new Set(hidden.map(({ parent }) => parent!.from))].map((from) => `${hidden.filter(({ parent }) => parent!.from === from).map(({ key }) => key).join(', ')} from ${path.split('/')[0]}/${from}`);
      throw new Error(`${path} inherits ${which.join('; ')}, which you cannot read. Nothing was read`);
    }
    const stuck = live.find(({ version, reference }) => version === null && reference !== null && reference.state !== 'live');
    if (stuck !== undefined) {
      throw new Error(`${path}/${stuck.key} is a reference that cannot be read (${stuck.reference!.state.replaceAll('_', ' ')}): \`coffre references ${path}\` says more. Nothing was read`);
    }
    keys.set(path, live.filter(({ version, reference }) => version !== null || reference !== null).map(({ key }) => key));
  }
  const unmatched = (patterns ?? []).filter((pattern) => ![...keys.values()].some((held) => held.some((key) => keyNamed(pattern, key))));
  if (unmatched.length > 0) throw new Error(`${listOf(paths)} hold${paths.length === 1 ? 's' : ''} no key that --keys names as ${listOf(unmatched)}. Nothing was read`);
  const shared = clash([...keys]);
  if (shared !== null) throw new Error(`${shared}: a key comes from one environment only. Nothing was read`);
  return keys;
}

async function readEnvironments(
  paths: readonly string[],
  api: { read: CoffreClient; list: CoffreClient },
  only: Map<string, string[]> | null = null,
): Promise<{ entries: [string, string][]; version: string; sensitive: string[]; useOnly: string[] }> {
  if (only === null && paths.length > 1) await listKeys(paths, api.list, null);
  const useOnly: string[] = [];
  const read: [string, { values: Record<string, string>; version: string | null; sensitive?: string[] }][] = [];
  for (const path of paths) {
    const keys = only?.get(path);
    if (keys === undefined) {
      read.push([path, await api.read.secrets.reveal(path)]);
      continue;
    }
    if (keys.length === 0) continue;
    const answer = await api.read.secrets.reveal(path, keys);
    const wanted = new Set(keys);
    if (Object.keys(answer.values).some((key) => !wanted.has(key))) {
      process.stderr.write(`coffre: ${path} was read whole, as an instance before 0.12 reads it: only the keys --keys names are exported, and the audit log has every one\n`);
    }
    const values = Object.fromEntries(Object.entries(answer.values).filter(([key]) => wanted.has(key)));
    const gone = keys.filter((key) => !Object.hasOwn(values, key) && !(answer.sensitive ?? []).includes(key) && !(answer.useOnly ?? []).includes(key));
    if (gone.length > 0) throw new Error(`${path} no longer holds ${listOf(gone)}, as read just now. No value was used, and the read is in the audit log`);
    useOnly.push(...keys.filter((key) => (answer.useOnly ?? []).includes(key)));
    read.push([path, { ...answer, values }]);
  }
  const shared = clash(read.map(([path, { values }]) => [path, Object.keys(values)]));
  if (shared !== null) throw new Error(`${shared}, as read just now. No value was used, and the reads are in the audit log`);
  const sensitive = read.flatMap(([, answer]) => answer.sensitive ?? []).sort();
  return { entries: read.flatMap(([, { values }]) => Object.entries(values)), version: read.map(([, answer]) => answer.version).join(' '), sensitive, useOnly: useOnly.sort() };
}

function sayLeftOut(sensitive: readonly string[], useOnly: readonly string[] = []): void {
  if (sensitive.length > 0) process.stderr.write(`coffre: left out, sensitive, which nobody is handed: ${sensitive.join(', ')} (the credential proxy uses them, and a service account reads them)\n`);
  if (useOnly.length > 0) process.stderr.write(`coffre: left out, which this workload only uses through coffre: ${useOnly.join(', ')} (its binding's reads do not list them)\n`);
}

function readOrEnd(paths: readonly string[], only: Map<string, string[]> | null = null): Promise<[string, string][]> {
  const api = { read: reader(), list: reader([403, 404]) };
  return readEnvironments(paths, api, only).then(
    (read) => {
      sayLeftOut(read.sensitive, read.useOnly);
      return read.entries;
    },
    (error: unknown) => fail(error instanceof Error ? error.message : String(error)),
  );
}

type Placeholders = { env: Record<string, string>; left: string[]; credentials: string[]; given: string[]; expiresAt: string; tunnels: Tunnel[]; handle: string; handleId: string; made: [string, string[]][]; revoke: () => Promise<void> };

type Plan = { env: Record<string, string>; credentials: Record<string, string>; tunnels?: Record<string, Tunnel>; left: string[]; generate?: Record<string, { recipe: string; replaces: string; sensitivity?: 'secret' }> };

async function placeholders(paths: readonly string[], to: Target = target()): Promise<Placeholders | null> {
  if (!(await proxied(to))) return null;
  const at = (path: string, headers: Record<string, string>) =>
    retryingPolicyChange(new Request(`${to.origin}/use${path}`, { headers })).catch((error: unknown) => fail(unreachable(to.origin, error)));
  const label = `coffre run on ${hostname()}: ${paths.join(' ')}`;
  const handle = await client(to, undefined, [], retryingPolicyChange).handles.create({ label: label.length <= 120 ? label : `${label.slice(0, 119)}…`, paths: [...paths] });
  const planOf = async (path: string): Promise<Plan> => {
    const response = await at(`/${path}`, { authorization: `Bearer ${handle.token}` });
    const body = (await response.json().catch(() => ({}))) as { message?: string };
    if (!response.ok) fail(`${path}: ${body.message ?? `the credential proxy answered ${response.status}`}`);
    return body as Plan;
  };
  const plans: [string, Plan][] = [];
  const made: [string, string[]][] = [];
  for (const path of paths) {
    let plan = await planOf(path);
    for (let attempt = 1; Object.keys(plan.generate ?? {}).length > 0; attempt++) {
      if (attempt > 3) fail(`${path}: its keys kept changing while coffre made your own; run again`);
      const mine = `${path.replace(/@me$/, '')}@me`;
      const writes = await Promise.all(Object.entries(plan.generate!).map(async ([key, { recipe, replaces, sensitivity }]) => {
        const write = await regenerateWrite(key, { recipe }, () => replaces);
        if (sensitivity !== undefined) for (const entry of Object.values(write)) entry.sensitivity = sensitivity;
        return write;
      }));
      const patch = Object.assign(Object.create(null) as GeneratedWrite, ...writes);
      const wrote = await client(to, undefined, [409]).secrets.set(mine, { ...patch }).then(() => true, (error: unknown) => {
        if (error instanceof CoffreError && error.status === 409 && error.reason === 'stale') return false;
        if (error instanceof CoffreError) fail(`${mine}: ${error.message}`);
        throw error;
      });
      if (wrote) made.push([mine, Object.keys(patch).sort()]);
      plan = await planOf(path);
    }
    plans.push([path, plan]);
  }
  const tunnelsOf = (plan: (typeof plans)[number][1]) => Object.values(plan.tunnels ?? {});
  const shared = clash(plans.map(([path, plan]) => [path, [...Object.keys(plan.env), ...tunnelsOf(plan).map((tunnel) => tunnel.key), ...plan.left]]));
  if (shared !== null) fail(`${shared}: a key comes from one environment only`);
  const credentials = Object.fromEntries(plans.flatMap(([, plan]) => Object.entries(plan.credentials)));
  const env: Record<string, string> = Object.fromEntries(plans.flatMap(([, plan]) => Object.entries(plan.env)));
  return {
    env: { ...env, COFFRE_CREDENTIALS: JSON.stringify(credentials), COFFRE_HANDLE: handle.token },
    left: plans.flatMap(([, plan]) => plan.left).sort(),
    credentials: Object.keys(credentials).sort(),
    given: Object.keys(env).filter((key) => !env[key]!.includes(handle.token)).sort(),
    expiresAt: handle.expiresAt,
    tunnels: plans.flatMap(([, plan]) => tunnelsOf(plan)),
    handle: handle.token,
    handleId: handle.id,
    made,
    revoke: () =>
      createClient({ url: to.origin, headers: () => headersFor(to), transport: (request) => fetch(request, { redirect: 'manual' }) }).handles.revoke(handle.id).then(
        () => undefined,
        (error: unknown) => {
          if (!(error instanceof CoffreError && error.status === 404 && error.reason === 'unknown_credential')) throw error;
        },
      ),
  };
}

async function proxied(to: Target): Promise<boolean> {
  const person = to.by === 'person' || (to.credential.kind === 'token' && to.credential.token.startsWith('coffre_pat_'));
  if (!person) return false;
  const proxy = await http(`${to.origin}/use`, { headers: await headersFor(to), redirect: 'manual' }).catch((error: unknown) => fail(unreachable(to.origin, error)));
  if (proxy.status === 404 || !isJsonContentType(proxy.headers.get('content-type'))) return false;
  if (!proxy.ok) fail(`${to.origin}'s credential proxy answered ${proxy.status}`);
  return true;
}

function handleLeft(placed: Placeholders, to: Target): string {
  const pat = to.credential.kind === 'token' && to.credential.token.startsWith('coffre_pat_');
  const ending = pat ? `end it under Personal tokens on ${to.origin}/account/sessions` : `\`coffre --url ${to.origin} tokens revoke ${placed.handleId} --apply\` ends it`;
  return `while your ${pat ? 'personal token' : 'session'} stands, until ${new Date(placed.expiresAt).toISOString()} at the latest; ${ending}`;
}

function sayPlaceholders(placed: Placeholders, paths: readonly string[], to: Target, by: 'run' | 'export'): void {
  const lines = [
    `coffre: placeholders for ${listOf(paths)}: ${placed.credentials.length === 0 ? 'no credential the proxy covers' : `${placed.credentials.join(', ')} through ${to.origin}/use`}; ` +
      (by === 'run' ? `the handle ends with the command, by ${new Date(placed.expiresAt).toISOString()} at the latest` : `the handle ${placed.handleId} outlives this command: it works ${handleLeft(placed, to)}`),
    ...placed.made.map(([mine, keys]) => `coffre: made your own ${keys.join(', ')} in ${mine}, each by its recipe: your next runs use them`),
    ...(placed.given.length === 0 ? [] : [`coffre: values as they are, which you may read: ${placed.given.join(', ')}`]),
    ...(placed.tunnels.length === 0 ? [] : [`coffre: ${placed.tunnels.map((tunnel) => tunnel.key).join(', ')} through a tunnel to its database, on 127.0.0.1`]),
    ...(placed.left.length === 0 ? [] : [`coffre: left out, neither proxied nor yours to read: ${placed.left.join(', ')}`]),
  ];
  process.stderr.write(`${lines.join('\n')}\n`);
}

async function run(args: string[]): Promise<void> {
  const separator = args.indexOf('--');
  if (separator === -1 || separator === args.length - 1) {
    fail('usage: coffre run [--keep-existing] <project>/<environment> [<project>/<environment> ...] -- <command> [args...]');
  }

  const { values: flags, positionals } = parseArgs({
    args: args.slice(0, separator),
    options: { 'keep-existing': { type: 'boolean', default: false }, proof: { type: 'string' } },
    allowPositionals: true,
    strict: true,
  });
  const command = args.slice(separator + 1);

  const to = target();
  if (flags.proof !== undefined && to.credential.kind !== 'workload') fail('--proof is how a service proves itself: coffre --service <name> run --proof …');
  let bound: Awaited<ReturnType<typeof keyBound>> | null = null;
  if (to.credential.kind === 'workload') {
    const proof = await proofOf(flags.proof, process.env);
    bound = await keyBound(to.origin, to.credential.service, proof, positionals, (line) => process.stderr.write(`${line}\n`), (places) => fetching(to.origin, undefined, places)).catch(
      (error: unknown) => fail(error instanceof Error ? error.message : String(error)),
    );
  }
  const paths = bound?.places ?? environmentPaths(positionals);
  const placed = bound === null ? await placeholders(paths) : null;
  if (placed !== null) sayPlaceholders(placed, paths, to, 'run');
  const values = bound?.env ?? placed?.env ?? Object.fromEntries(await readOrEnd(paths));
  for (const tunnel of placed?.tunnels ?? []) {
    const { url } = await listen(tunnel, placed!.handle).catch((error: unknown) => fail((error as Error).message));
    Object.defineProperty(values, tunnel.key, { value: url, enumerable: true, writable: true, configurable: true });
  }
  const kept = flags['keep-existing'] ? Object.keys(values).filter((key) => Object.hasOwn(process.env, key)) : [];
  for (const key of kept) delete values[key];
  if (kept.length > 0) {
    process.stderr.write(`coffre: kept the value already set in your environment for ${kept.sort().join(', ')}, not coffre's\n`);
  }

  const child = spawn(command[0], command.slice(1), {
    env: { ...process.env, ...values },
    stdio: 'inherit',
  });

  const passOn = (signal: NodeJS.Signals) => () => void child.kill(signal);
  const handlers = { SIGINT: () => undefined, SIGTERM: passOn('SIGTERM'), SIGHUP: passOn('SIGHUP') } as const;
  for (const [signal, handler] of Object.entries(handlers)) process.on(signal, handler);
  const ended = (then: () => void) => {
    for (const [name, handler] of Object.entries(handlers)) process.off(name, handler);
    const ending = placed?.revoke() ?? bound?.close();
    const revoked = ending === undefined ? Promise.resolve(true) : Promise.race([ending.then(() => true, () => false), new Promise<boolean>((resolve) => setTimeout(resolve, 3000, false).unref())]);
    void revoked.then((done) => {
      if (!done && placed !== null && Date.parse(placed.expiresAt) > Date.now()) {
        process.stderr.write(`coffre: the handle ${placed.handleId} of this run could not be confirmed ended: it may work ${handleLeft(placed, to)}\n`);
      }
      then();
    });
  };
  child.on('error', (error) => ended(() => fail(`failed to run ${command[0]}: ${error.message}`)));
  child.on('exit', (code, signal) =>
    ended(() => {
      if (signal) process.kill(process.pid, signal);
      process.exit(code ?? 0);
    }),
  );
}

async function exportEnv(args: string[]): Promise<void> {
  const { values, positionals } = parseArgs({
    args,
    options: {
      format: { type: 'string', default: 'dotenv' },
      'output-file': { type: 'string' },
      watch: { type: 'boolean', default: false },
      interval: { type: 'string' },
      'on-change': { type: 'string' },
      keys: { type: 'string', multiple: true },
    },
    allowPositionals: true,
  });
  const usage = 'usage: coffre export <project>/<environment> [<project>/<environment> ...] [--keys <KEY | PREFIX_*>...] [--format dotenv|json|shell|github] [--output-file <file> [--watch [--interval 60s] [--on-change <command>]]]';
  const format = values.format;
  if (format !== 'dotenv' && format !== 'json' && format !== 'shell' && format !== 'github') fail(usage);
  const paths = environmentPaths(positionals);
  const patterns = values.keys === undefined ? null : keyPatterns(values.keys.join(' '));
  const file = values['output-file'];
  const githubEnv = process.env.GITHUB_ENV;
  if (format === 'github' && !githubEnv) fail('--format github requires GITHUB_ENV (run it in a GitHub Actions step)');
  if (format === 'github' && file !== undefined) fail('--format github appends to GITHUB_ENV, and writes no other file');
  if (format === 'github' && patterns === null) {
    fail(`--format github exports to every later step of the job only the keys the workflow names: --keys "DATABASE_URL STRIPE_*". To hand every key to one process, \`coffre run ${paths.join(' ')} -- <command>\``);
  }
  const hijacks = (keys: readonly string[]) => {
    const key = format === 'github' ? keys.find(runsCode) : undefined;
    if (key !== undefined) fail(`${key} cannot be set through GITHUB_ENV: a later step's shell, loader or runtime would take code to run from it. Nothing was read`);
  };
  hijacks(patterns?.filter((pattern) => !pattern.endsWith('*')) ?? []);
  if (values.watch && file === undefined) fail('--watch keeps a file current: name it, --output-file <file>');
  if (values.watch && patterns !== null) fail('--watch keeps every key of its environments current: leave --keys out');
  if (!values.watch && (values.interval !== undefined || values['on-change'] !== undefined)) fail('--interval and --on-change are for --watch');
  const text = (entries: [string, string][]) =>
    format === 'json' ? `${JSON.stringify(Object.fromEntries(entries), null, 2)}\n` : format === 'shell' ? formatShellExports(entries) : formatDotenv(entries);
  const byKey = (entries: [string, string][]) => entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));

  if (values.watch) {
    const intervalMs = attempt(() => interval(values.interval ?? '60s'));
    const to = target();
    if (to.by === 'run' || to.credential.kind === 'workload') fail("--watch outlives a CI run's credential, which lasts five minutes: watch with a session or a bearer token");
    if (await proxied(to)) fail("--watch keeps a file of values current, and a person's gets placeholders, which change only with the deployment: export again then");
    const api = enduringClient(to);
    process.stderr.write(`coffre: keeping ${file} current with ${listOf(paths)}; each read is in the audit log under your name, and asking whether to read is not\n`);
    let said = '';
    await watch({
      version: async () => (await Promise.all(paths.map((path) => api.environments.version(path)))).map((answer) => answer.version).join(' '),
      read: async () => {
        const { entries, version, sensitive } = await readEnvironments(paths, { read: api, list: api });
        if (sensitive.join(' ') !== said) sayLeftOut(sensitive);
        said = sensitive.join(' ');
        return { text: text(byKey(entries)), version };
      },
      file: file!,
      intervalMs,
      onChange: values['on-change'] ?? null,
      say: (line) => process.stderr.write(`coffre: ${line}\n`),
    }).catch((error: unknown) => fail(error instanceof Error ? error.message : String(error)));
  }

  if (patterns !== null && format !== 'github' && (await proxied(target()))) {
    fail("--keys picks values, and a person's export here gets placeholders, which the credential proxy plans for whole environments: leave --keys out");
  }
  const only = patterns === null ? null : await listKeys(paths, reader([403, 404]), patterns).catch((error: unknown) => fail(error instanceof Error ? error.message : String(error)));
  hijacks(only === null ? [] : [...only.values()].flat());
  const placed = format === 'github' ? null : await placeholders(paths);
  if (placed !== null) sayPlaceholders(placed, paths, target(), 'export');
  if (placed !== null && placed.tunnels.length > 0) {
    process.stderr.write(`coffre: left out of the export: ${placed.tunnels.map((tunnel) => tunnel.key).join(', ')}, whose tunnel lives only as long as \`coffre run\`\n`);
  }
  const entries = byKey(placed === null ? await readOrEnd(paths, only) : Object.entries(placed.env));
  if (format === 'github') {
    process.stdout.write(githubMasks([...(await workloadSecrets()), ...entries]));
    attempt(() => appendFileSync(githubEnv!, githubEnvironment(entries), { encoding: 'utf8', mode: 0o600 }));
  } else if (file !== undefined) attempt(() => replaceFile(file, text(entries)));
  else process.stdout.write(attempt(() => text(entries)));
  if (process.stderr.isTTY && placed === null) {
    const count = entries.length;
    process.stderr.write(
      `coffre: read ${count} secret${count === 1 ? '' : 's'} from ${listOf(paths)}${file === undefined ? '' : ` into ${file}`}; each read is in the audit log under your name\n`,
    );
  }
}

async function history(args: string[]): Promise<void> {
  const { values, positionals } = parse(args, { json: { type: 'boolean', default: false } }, ['<project>/<environment>/<KEY>']);
  const { project, environment, key } = parsePath(positionals[0]!);
  if (!key) throw new UsageError('name a secret: <project>/<environment>/<KEY>');

  const result = await client().secrets.history(`${project}/${environment}/${key}`);
  if (values.json) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    return;
  }

  for (const version of result.versions) {
    process.stdout.write(
      `v${String(version.version).padEnd(4)} ${version.createdAt.slice(0, 19).replace('T', ' ')}  ${version.createdBy.padEnd(24)}${version.current ? ' (current)' : ''}${version.recipe == null ? '' : `  (generated, ${version.recipe})`}\n`,
    );
  }
}

async function rollback(args: string[]): Promise<void> {
  const [target, version] = parse(args, {}, ['<project>/<environment>/<KEY>', '<version>']).positionals as [string, string];

  const { project, environment, key } = parsePath(target);
  if (!key) fail('usage: coffre rollback <project>/<environment>/<KEY> <version>');

  const wanted = Number(version);
  if (!Number.isInteger(wanted) || wanted < 1) fail(`"${version}" is not a version number`);
  await client().secrets.restore(`${project}/${environment}/${key}`, wanted);

  process.stdout.write(`${key} rolled back to version ${version}\n`);
}

async function prune(args: string[]): Promise<void> {
  const parsed = parse(args, { before: { type: 'string' } }, ['<project>/<environment>/<KEY>']);
  const [target] = parsed.positionals as [string];
  const { project, environment, key } = parsePath(target);
  const before = parsed.values.before as string | undefined;
  if (!key || before === undefined) fail('usage: coffre prune <project>/<environment>/<KEY> --before <version>');

  if (!/^[1-9]\d*$/.test(before)) fail(`"${before}" is not a version number`);
  const minVersion = Number(before);
  if (!Number.isSafeInteger(minVersion) || minVersion < 1 || minVersion > 2 ** 31 - 1) fail(`"${before}" is not a version number`);

  const result = await client().secrets.prune(`${project}/${environment}/${key}`, minVersion);
  process.stdout.write(`${result.key}: versions below v${result.minVersion} pruned (active: v${result.minVersion}..v${result.currentVersion})\n`);
}

async function importEnv(args: string[]): Promise<void> {
  const { values, positionals } = parseArgs({
    args,
    options: { file: { type: 'string' }, apply: { type: 'boolean', default: false } },
    allowPositionals: true,
  });

  const target = positionals[0];
  if (!target) fail('usage: coffre import <project>/<environment> [--file .env] [--apply]');

  const { project, environment } = parsePath(target);
  const content = values.file ? readFileSync(values.file, 'utf8') : readFileSync(0, 'utf8');
  const parsed = parseDotenv(content);

  for (const problem of parsed.problems) {
    process.stderr.write(`  line ${problem.line}: ${problem.reason}${problem.key === undefined ? '' : ` (${problem.key})`}\n`);
  }
  if (parsed.entries.length === 0) return;

  const coffre = client();
  const path = `${project}/${environment}`;
  const { plan, changes } = await planImport(coffre, path, parsed.entries);
  if (values.apply && Object.keys(changes).length > 0) await coffre.secrets.set(path, changes);

  for (const entry of plan) {
    process.stdout.write(`${entry.action.padEnd(10)} ${entry.key}\n`);
  }

  if (!values.apply) {
    const pending = Object.keys(changes).length;
    process.stdout.write(
      `\n${pending} change${pending === 1 ? '' : 's'} pending. Re-run with --apply to write.\n`,
    );
  }
}

async function whoHasAccess(args: string[]): Promise<void> {
  const { values, positionals } = parse(args, { json: { type: 'boolean', default: false }, service: { type: 'boolean', default: false } }, ['<project>[/<environment>] | <member>'], 1);
  const asked = positionals[0];
  if (asked !== undefined && (values.service || /[@:]/.test(asked))) return memberAccess(memberOf(asked, values.service), values.json);
  const result = await client().members.list(positionals[0]);
  if (values.json) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    return;
  }

  for (const member of result.members) {
    const role = member.instanceRole === 'member' ? '' : `  ${manage.roleInWords(member)}`;
    const tampered = member.tampered ? '  [record failed its integrity check: remove to start over]' : '';
    process.stdout.write(`${named(member.principalType, member.principalId)}${role}${tampered}\n`);
    for (const g of member.grants) {
      const place = g.environment === null ? g.project : `${g.project}/${g.environment}`;
      const until = g.expiresAt === null ? '' : ` until ${g.expiresAt.slice(0, 10)}`;
      process.stdout.write(`  ${place.padEnd(24)} ${g.role}${until}\n`);
    }
  }
  if (positionals[0] === undefined) return;
  const into = (await client().references.list(positionals[0])).references
    .filter((reference) => reference.source.startsWith(`${positionals[0]}/`) && reference.readers !== null);
  if (into.length === 0) return;
  process.stdout.write(`\nAlso readable through references\n`);
  for (const reference of into) {
    process.stdout.write(`  ${reference.source} through ${reference.holder}${reference.createdBy === null ? '' : `, made by ${shownMember(reference.createdBy).replace(/^user:/, '')}`}\n`);
    for (const reader of reference.readers!) process.stdout.write(`    ${shownMember(reader).replace(/^user:/, '')}\n`);
  }
}

async function memberAccess(member: string, json: boolean): Promise<void> {
  const access = await client().members.access(member);
  if (json) return void process.stdout.write(`${JSON.stringify(access, null, 2)}\n`);
  const tampered = access.status === 'tampered' ? '  [record failed its integrity check: remove to start over]' : access.status === 'removed' ? '  [removed]' : '';
  process.stdout.write(`${named(access.principalType, access.principalId)}  ${manage.roleInWords(access)}${tampered}\n`);
  for (const g of access.grants) {
    const place = g.environment === null ? g.project : `${g.project}/${g.environment}`;
    process.stdout.write(`  ${place.padEnd(24)} ${g.role}${g.expiresAt === null ? '' : ` until ${g.expiresAt.slice(0, 10)}`}\n`);
  }
}

async function grantAccess(args: string[]): Promise<void> {
  const { values, positionals } = parse(
    args,
    {
      role: { type: 'string' },
      env: { type: 'string' },
      service: { type: 'boolean', default: false },
      expires: { type: 'string' },
    },
    ['<project>', '<principal>'],
  );

  const [project, principalId] = positionals as [string, string];
  if (!values.role) throw new UsageError('name the role: --role <role>');
  manage.onAProject(project);

  const role = values.role;
  if (!ROLE_ID.test(role)) fail(`no role "${role}": \`coffre roles\` lists them`);
  const scope = values.env ? `${project}/${values.env}` : project;
  const who = memberOf(principalId, values.service);
  const admit = `coffre admit ${shownMember(who).replace(/^user:/, '')}`;
  const hint: Hint = (status, reason) => (status === 404 && reason === 'not_a_member' ? `admit them first, \`${admit}\`` : null);
  await client(target(), hint).access.set(who, {
    [scope]: values.expires ? { role, until: values.expires } : role,
  });

  process.stdout.write(`granted ${values.role} on ${scope} to ${shownMember(who).replace(/^user:/, '')}\n`);
}

function plural(count: number, word: string): string {
  return `${count} ${word}${count === 1 ? '' : 's'}`;
}

function waysIn(
  principalType: 'user' | 'service',
  counts: { grants: number; sessions: number; tokens: number; identities: number; apps: number },
): string {
  return principalType === 'user'
    ? [
        plural(counts.grants, 'grant'),
        plural(counts.sessions, 'session'),
        ...(counts.tokens > 0 ? [plural(counts.tokens, 'personal token')] : []),
        plural(counts.identities, 'linked account'),
        plural(counts.apps, 'connected app'),
      ].join(', ')
    : [plural(counts.grants, 'grant'), plural(counts.tokens, 'token')].join(', ');
}

async function enrollCommand(args: string[]): Promise<void> {
  let session: Workload | undefined;
  try {
    await enroll(async () => {
      const to = target();
      if (to.credential.kind !== 'workload') return client(to);
      const proof = await proofOf(undefined, process.env);
      try {
        session = await workload({ url: to.origin, service: to.credential.service, proof, fetch: fetching(to.origin) });
      } catch (error) {
        if (error instanceof CoffreError && error.status === 401 && error.reason === 'no_match') return client(to);
        throw error;
      }
      return session.client;
    }, args);
  } finally {
    await session?.close().catch(() => {
      process.stderr.write('coffre: could not confirm logout of the CI workload session\n');
    });
  }
}

async function trust(args: string[]): Promise<void> {
  const { values, positionals } = parseArgs({
    args,
    options: TRUST_OPTIONS,
    allowPositionals: true,
  });
  const [service] = positionals;
  if (positionals.length === 0 && Object.values(values).every((value) => value === undefined || value === false)) {
    process.stdout.write(`${TRUST_USAGE}\n`);
    return;
  }
  if (!service) throw new UsageError('name the service: coffre trust <service> …');
  if (positionals.length > 1) throw new UsageError(`too many arguments: ${positionals.slice(1).join(' ')}`);
  const member = serviceMember(service);
  const coffre = client();
  const { scope: scopeFlags, label, replace, apply, 'jwks-file': jwksFile, 'replace-keys': replaceKeys, ...flags } = values;
  if (Object.keys(flags).length === 0 && jwksFile === undefined && replaceKeys === undefined) {
    process.stdout.write(describeBindings(member, (await coffre.bindings.list(member)).bindings));
    return;
  }
  const jwks = (() => {
    if (jwksFile === undefined) return undefined;
    try {
      return keySetFrom(readFileSync(jwksFile, 'utf8'), jwksFile);
    } catch (error) {
      return fail((error as NodeJS.ErrnoException).code === undefined ? (error as Error).message : `could not read ${jwksFile}: ${(error as Error).message}`);
    }
  })();
  if (replaceKeys === true) {
    const { issuer, ...others } = flags;
    if (issuer === undefined || jwks === undefined) throw new UsageError('--replace-keys takes --issuer <iss> and --jwks-file <path>: whose bindings get which keys');
    const extra = [...Object.keys(others), ...(scopeFlags === undefined ? [] : ['scope']), ...(label === undefined ? [] : ['label']), ...(replace === undefined ? [] : ['replace'])];
    if (extra.length > 0) throw new UsageError(`--replace-keys changes only the keys of the bindings on --issuer, not --${extra.join(', --')}`);
    const plan = await coffre.bindings.previewKeys(member, { issuer, jwks });
    if (!apply) {
      process.stdout.write(`${describeKeys(member, plan, null)}Run it again with --apply to save it.\n`);
      return;
    }
    const saved = await coffre.bindings.replaceKeys(member, { issuer, jwks });
    process.stdout.write(describeKeys(member, plan, saved));
    return;
  }
  const lookup = client(target(), undefined, [400, 404]);
  const binding = await bindingFrom(flags, (input) => lookup.bindings.lookup(input), { service: member, uploaded: jwks !== undefined }).catch((error: unknown) =>
    fail(error instanceof Error ? error.message : String(error)),
  );
  const scope = (() => {
    try {
      return scopeFrom(scopeFlags);
    } catch (error) {
      throw new UsageError((error as Error).message);
    }
  })();
  const input = { ...binding, ...(scope === undefined ? {} : { scope }), ...(jwks === undefined ? {} : { jwks }), label: label ?? null, replaces: replace ?? [] } as Parameters<CoffreClient['bindings']['preview']>[1];
  const plan = await coffre.bindings.preview(member, input);
  const events = describeEvents(plan);
  if (!apply) {
    process.stdout.write(describePlan(member, plan, null));
    if (events !== null) process.stdout.write(`${events}\n`);
    process.stdout.write('Run it again with --apply to save it.\n');
    return;
  }
  const saved = await coffre.bindings.create(member, input);
  process.stdout.write(describePlan(member, plan, saved.binding));
  if (events !== null) process.stdout.write(`${events}\n`);
}

async function offboardManaged(coffre: CoffreClient, member: string, apply: boolean): Promise<void> {
  const access = await coffre.members.access(member);
  const shown = shownMember(member);
  if (!access.managed) fail(`you do not manage ${shown}: it holds something you do not, or the instance keeps it to admins`);
  if (!apply) {
    process.stdout.write(`${shown} is active; removing it would revoke ${access.grants.length} grant${access.grants.length === 1 ? '' : 's'}, and every token and trust binding\nNothing changed. Re-run with --apply to remove it.\n`);
    return;
  }
  const removed = await coffre.members.remove(member);
  process.stdout.write(`removed ${shown}: revoked ${waysIn('service', removed.revoked)}\n`);
}

async function offboard(args: string[]): Promise<void> {
  const { values, positionals } = parseArgs({
    args,
    options: {
      service: { type: 'boolean', default: false },
      apply: { type: 'boolean', default: false },
    },
    allowPositionals: true,
  });

  const principalId = positionals[0];
  if (!principalId) fail('usage: coffre offboard <principal> [--service] [--apply]');
  const member = memberOf(principalId, values.service);
  const shown = shownMember(member).replace(/^user:/, '');
  const coffre = client();

  const found = await coffre.members.get(member).catch((error: unknown) => {
    if (error instanceof CoffreError && error.status === 403 && member.startsWith('token:')) return null;
    throw error;
  });
  if (found === null) return offboardManaged(coffre, member, values.apply);
  let report = found;
  const they = report.principalType === 'user' ? 'they' : 'it';

  if (report.status === 'active' && values.apply) {
    const removed = await coffre.members.remove(member);
    process.stdout.write(`removed ${shown}: revoked ${waysIn(report.principalType, removed.revoked)}\n`);
    report = removed.report ?? report;
  } else if (report.status === 'active') {
    process.stdout.write(
      `${shown} is active; removing would revoke ${waysIn(report.principalType, report.live)}\n`,
    );
  } else {
    const by = report.removedBy === null ? '' : ` by ${report.removedBy}`;
    const at = report.removedAt === null ? '' : ` on ${report.removedAt.slice(0, 16).replace('T', ' ')}`;
    process.stdout.write(`${shown} was removed${by}${at}\n`);
  }

  const rotated = report.rotated > 0 ? `, ${report.rotated} already rotated` : '';
  const when = report.status === 'active' ? ` once ${they} ${they === 'they' ? 'leave' : 'is retired'}` : '';
  process.stdout.write(
    `\nValues ${they} saw that nobody has changed since, to rotate${when} (${report.exposed.length}${rotated})\n`,
  );
  if (report.exposed.length === 0) process.stdout.write('  none\n');
  const names = report.exposed.map((entry) => `${entry.project}/${entry.environment}/${entry.key}`);
  const width = Math.max(0, ...names.map((name) => name.length));
  report.exposed.forEach((entry, index) => {
    process.stdout.write(
      `  ${names[index]!.padEnd(width)}  v${String(entry.version).padEnd(4)} ${entry.how} ${entry.at.slice(0, 10)}\n`,
    );
  });

  if (report.apps !== null && report.apps.length > 0) {
    process.stdout.write(`\nConnected apps, which removing them disconnects (${report.apps.length})\n`);
    const width = Math.max(...report.apps.map((app) => app.name.length));
    for (const app of report.apps) {
      const used = app.lastUsedAt === null ? 'never used' : `last used ${app.lastUsedAt.slice(0, 10)}`;
      process.stdout.write(`  ${app.name.padEnd(width)}  ${app.host ?? 'no website'}, may ${app.scopes.join(', ')}, ${used}\n`);
    }
  }

  const rest = (listed: number, total: number | null | undefined) => (total == null || total <= listed ? '' : `  …and ${total - listed} more\n`);
  const personalTokens = report.personalTokens ?? [];
  if (personalTokens.length > 0) {
    process.stdout.write(`\nPersonal tokens, which act as them and removing them revokes (${report.totals?.personalTokens ?? personalTokens.length})\n`);
    for (const token of personalTokens) {
      const used = token.lastUsedAt === null ? 'never used' : `last used ${token.lastUsedAt.slice(0, 10)}`;
      process.stdout.write(`  "${token.label ?? ''}" ${token.hint}, reaching ${reaches(token.scope)}, ${used}, expires ${token.expiresAt.slice(0, 16).replace('T', ' ')} UTC\n`);
    }
    process.stdout.write(rest(personalTokens.length, report.totals?.personalTokens));
  }

  if (report.issuedTokens !== null && report.issuedTokens.length > 0) {
    process.stdout.write(`\nBearer tokens ${they} issued to service accounts, which still work\n`);
    for (const token of report.issuedTokens) {
      const label = token.label === null ? '' : ` "${token.label}"`;
      process.stdout.write(
        `  service:${serviceName(token.service)}${label} ${token.hint}, reaching ${reaches(token.scope)}, expires ${token.expiresAt.slice(0, 10)}\n`,
      );
    }
    process.stdout.write(rest(report.issuedTokens.length, report.totals?.issuedTokens));
  }

  if (report.references !== null && report.references.length > 0) {
    process.stdout.write(`\nReferences ${they} made: each belongs to the environment that holds it, so removing ${they === 'they' ? 'them' : 'it'} ends none. Review them; \`coffre references break\` ends one\n`);
    for (const reference of report.references) {
      const state = reference.state === 'live' ? '' : `  (${reference.state.replace('_', ' ')})`;
      process.stdout.write(`  ${reference.holder} → ${reference.source}, ${reference.createdAt.slice(0, 10)}${state}\n`);
    }
    process.stdout.write(rest(report.references.length, report.totals?.references));
  }

  const unlisted = [
    ...(report.apps === null ? ['connected apps'] : []),
    ...(report.personalTokens === null ? ['personal tokens'] : []),
    ...(report.issuedTokens === null ? [`bearer tokens ${they} issued`] : []),
    ...(report.references === null ? [`references ${they} made`] : []),
  ];
  if (unlisted.length > 0) process.stdout.write(`\nThis instance does not list ${unlisted.join(', ')}.\n`);

  if (report.status === 'active' && !values.apply) {
    process.stdout.write(`\nNothing changed. Re-run with --apply to remove ${shown}.\n`);
  }
}

async function audit(args: string[]): Promise<void> {
  const { values, positionals } = parseArgs({
    args,
    options: {
      limit: { type: 'string', default: '20' },
      actor: { type: 'string' },
      denied: { type: 'boolean', default: false },
      detail: { type: 'boolean', default: false },
      json: { type: 'boolean', default: false },
    },
    allowPositionals: true,
  });

  const limit = Number(values.limit);
  if (!Number.isInteger(limit) || limit < 1) fail(`--limit takes a positive number, not "${values.limit}"`);
  if (positionals.length > 1) fail('usage: coffre audit [<project>[/<environment>[/<KEY>]]] [--limit N] [--actor <id>] [--denied] [--detail] [--json]');
  const result = await client().audit.list({
    path: positionals[0],
    limit,
    actor: values.actor === undefined ? undefined : apiMember(values.actor),
    decision: values.denied ? 'deny' : undefined,
    detail: values.detail ? '1' : undefined,
  });
  if (values.json) {
    process.stdout.write(`${JSON.stringify(result.entries, null, 2)}\n`);
    return;
  }

  for (const entry of result.entries.reverse()) {
    const read = entry.secrets == null ? '' : ` (${entry.secrets.length} secrets)`;
    const place = ([entry.project, entry.environment, entry.key].filter((part) => part !== null).join('/') || '-') + read;
    const actor = `${entry.actorType === 'service' ? `service:${entry.actorId}` : entry.actorId}${entry.token == null ? '' : ` via "${entry.token.label}"`}`;
    process.stdout.write(`${entry.occurredAt}  ${entry.decision.padEnd(5)}  ${actor.padEnd(28)}  ${entry.action.padEnd(16)}  ${place}\n`);
  }
}

async function verify(args: string[]): Promise<void> {
  const [named, ...more] = args;
  if (named === '--help' || named === '-h') {
    process.stdout.write(`${VERIFY_USAGE}\n`);
    return;
  }
  const check = named ?? (await pickCheck());
  switch (check) {
    case 'instance':
      return verifyInstance(more, readStore(), sessionFlags, localHere(), fetching);
    case 'keys': {
      const to = target();
      return verifyKeys(more, client(to), to.origin);
    }
    case 'log':
      return fail(LOG_GONE);
    case 'backup':
      return (await import('./restore.ts')).verifyBackup(more);
    default:
      process.stderr.write(`coffre: no check named ${check}\n${VERIFY_USAGE}\n`);
      process.exit(2);
  }
}

function initProject(args: string[]): void {
  const { values, positionals } = parseArgs({
    args,
    options: { workers: { type: 'boolean' }, node: { type: 'boolean' } },
    allowPositionals: true,
  });
  const kinds = KINDS.filter((kind) => values[kind]);
  if (kinds.length !== 1 || positionals.length > 1) fail('usage: coffre init --workers|--node [<dir>]');
  const kind: Kind = kinds[0];
  const unreleased = UNRELEASED[kind];
  if (unreleased !== undefined) fail(unreleased);
  const dir = resolve(positionals[0] ?? '.');
  const { version } = parseJson(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string };
  const files = attempt(() => init(kind, dir, version));
  for (const file of files) process.stdout.write(`  ${file}\n`);
  const at = dir === process.cwd() ? null : (positionals[0] ?? null);
  process.stdout.write(
    `\nA ${kind === 'workers' ? 'Cloudflare Workers' : 'Node'} deployment of coffre ${version}` +
      `${at === null ? ' here' : ` in ${at}`}. Next:\n\n` +
      `${at === null ? '' : `  cd ${/\s/.test(at) ? `'${at}'` : at}\n`}  pnpm install\n\n` +
      'Then README.md takes it from there.\n',
  );
}

const line = attempt(() => commandLine(process.argv.slice(2)));
const { command, rest } = line;
const sessionFlags = attempt(() => readSession(line.session));

const connect = () => client();
const making = () => client(target(), undefined, [409]);

const COMMANDS: Record<Command, (args: string[]) => void | Promise<void>> = {
  init: initProject,
  keys,
  setup: async (args) => (await import('./setup.ts')).setup(args),
  update: async (args) => (await import('./update.ts')).update(args),
  migrate: async (args) => (await import('./migrate.ts')).migrate(args),
  backup: async (args) => (await import('./backup.ts')).backup(args),
  restore: async (args) => (await import('./restore.ts')).restore(args),
  login,
  logout,
  whoami,
  use,
  sessions: (args) => manage.sessions(connect, args),
  'sessions revoke': (args) => manage.sessionsRevoke(connect, args),
  apps: (args) => manage.apps(connect, args),
  'apps revoke': (args) => manage.appsRevoke(connect, args),
  identities: (args) => manage.identities(connect, args),
  'identities unlink': (args) => manage.identitiesUnlink(connect, args),
  list,
  get,
  set,
  mark,
  regenerate,
  run,
  export: exportEnv,
  version: (args) => manage.version(connect, args),
  history,
  rollback,
  prune,
  import: importEnv,
  rename: (args) => manage.renameSecret(connect, args),
  archive: (args) => manage.archiveSecret(connect, args, true),
  unarchive: (args) => manage.archiveSecret(connect, args, false),
  reset: (args) => manage.resetSecret(connect, args),
  remove: (args) => manage.removeSecret(connect, args),
  move: (args) => manage.move(connect, args),
  folders: (args) => manage.folders(connect, args),
  'folders rename': (args) => manage.foldersRename(connect, args),
  'folders remove': (args) => manage.foldersRemove(connect, args),
  missing: (args) => manage.missing(() => client(target(), undefined, [], reading), args),
  'missing dismiss': (args) => manage.missingDismiss(connect, args, true),
  'missing restore': (args) => manage.missingDismiss(connect, args, false),
  projects: (args) => manage.projects(connect, args),
  'projects create': (args) => manage.projectsCreate(making, args),
  'projects rename': (args) => manage.projectsRename(connect, args),
  'projects archive': (args) => manage.projectsArchive(connect, args, true),
  'projects unarchive': (args) => manage.projectsArchive(connect, args, false),
  'projects delete': (args) => manage.placeDelete(connect, args, false),
  'environments create': (args) => manage.environmentsCreate(making, args),
  references: (args) => manage.references(connect, args),
  'references break': (args) => manage.referencesBreak(connect, args),
  fork: (args) => manage.fork(making, args),
  personal: (args) => manage.personal(connect, args),
  'environments rename': (args) => manage.environmentsRename(connect, args),
  'environments archive': (args) => manage.environmentsArchive(connect, args, true),
  'environments unarchive': (args) => manage.environmentsArchive(connect, args, false),
  'environments delete': (args) => manage.placeDelete(connect, args, true),
  'environments protect': (args) => manage.environmentsProtect(connect, args, true),
  'environments unprotect': (args) => manage.environmentsProtect(connect, args, false),
  roles: (args) => manage.roles(connect, args),
  'roles set': (args) => manage.rolesSet(connect, args),
  'roles reset': (args) => manage.rolesReset(connect, args),
  'roles remove': (args) => manage.rolesRemove(connect, args),
  access: whoHasAccess,
  admit: (args) => manage.admit(connect, args),
  grant: grantAccess,
  revoke: (args) => manage.revoke(connect, args),
  offboard,
  settings: (args) => manage.settings(connect, args),
  tokens: (args) => manage.tokens(connect, args),
  'tokens issue': (args) => manage.tokensIssue(connect, args),
  'tokens revoke': (args) => manage.tokensRevoke(connect, args),
  trust,
  enroll: enrollCommand,
  untrust: (args) => manage.untrust(connect, args),
  freeze: (args) => freeze(connect, args),
  unfreeze: (args) => unfreeze(connect, args),
  serve: (args) =>
    serve(args, sessionFlags.url, fetching, (origin) => {
      const refusal = refusalBefore(origin);
      if (refusal !== null) fail(refusal);
    }),
  audit,
  verify,
  'verify instance': (args) => verify(['instance', ...args]),
  'verify keys': (args) => verify(['keys', ...args]),
  'verify log': (args) => verify(['log', ...args]),
  'verify backup': (args) => verify(['backup', ...args]),
};

const HELP: Partial<Record<Command, string>> = {
  trust: TRUST_USAGE,
  verify: VERIFY_USAGE,
  'verify instance': INSTANCE_USAGE,
  'verify keys': KEYS_USAGE,
  'verify backup': VERIFY_BACKUP_USAGE,
  backup: BACKUP_USAGE,
  restore: RESTORE_USAGE,
};

function helpText(words: string): string {
  const own = HELP[words as Command];
  return own === undefined ? help(words) : `${own}\n`;
}

function parseError(error: unknown): string | null {
  const code = (error as { code?: unknown } | null)?.code;
  if (error instanceof UsageError) return error.message;
  if (typeof code !== 'string' || !code.startsWith('ERR_PARSE_ARGS')) return null;
  const message = (error as Error).message.split(/\.(\s|$)/)[0]!;
  return message.charAt(0).toLowerCase() + message.slice(1);
}

if (command === '--version' || command === '-v') {
  process.stdout.write(`${cliVersion()}\n`);
  process.exit(0);
}
if (command === undefined || command === '--help' || command === '-h' || command === 'help') {
  const about = command === 'help' && rest.length > 0 ? lookup(rest) : null;
  if (command === 'help' && rest.length > 0 && about === null) {
    process.stderr.write(`coffre: no command ${rest.join(' ')}\n${usage()}`);
    process.exit(2);
  }
  process.stdout.write(about === null ? usage() : helpText('group' in about ? about.group : about.command));
  process.exit(0);
}

const found = lookup([command, ...rest]);
if (found === null) {
  process.stderr.write(`coffre: no command ${command}\n\n${usage()}`);
  process.exit(1);
}
const words = 'group' in found ? found.group : found.command;
const args = 'group' in found ? rest : found.args;
const end = args.indexOf('--');
if ((end === -1 ? args : args.slice(0, end)).some((arg) => arg === '--help' || arg === '-h')) {
  process.stdout.write(helpText(words));
  process.exit(0);
}
if ('group' in found) {
  process.stderr.write(`coffre: ${command} needs a command after it\n${helpText(words)}`);
  process.exit(2);
}
if (talksToInstance(command) && command !== 'serve') {
  const refusal = refusalBefore();
  if (refusal !== null) fail(refusal);
}
try {
  await COMMANDS[found.command](found.args);
} catch (error) {
  if (error instanceof CheckFailed) {
    process.stderr.write(`coffre: ${error.message}\n`);
    process.exitCode = 1;
  } else {
    const misuse = parseError(error);
    if (misuse === null) fail(error instanceof Error ? error.message : String(error));
    process.stderr.write(`coffre: ${misuse}\n${helpText(words)}`);
    process.exit(2);
  }
}
