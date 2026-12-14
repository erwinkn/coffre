#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { appendFileSync, chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { homedir, hostname } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

import {
  isJsonObject, type JsonObject, ageInDays, apiMember, CoffreError, createClient, olderThan, planImport, serviceName, shownMember, unreachable, Unreachable, type CoffreClient,
} from '@coffre/client';
import { workload, type Workload } from '@coffre/client/workload';
import { credentialScopeInWords, ROLE_ID } from '@coffre/core/access';
import { formatDotenv, formatShellExports, parseDotenv } from '@coffre/core/dotenv';
import { regenerateWrite, type GeneratedWrite } from '@coffre/core/recipe';

import { BACKUP_USAGE, LOG_GONE, RESTORE_USAGE, VERIFY_BACKUP_USAGE } from './backup-help.ts';
import { errorCode, messageOf, responseObject } from './boundary.ts';
import { openBrowser } from './browser.ts';
import type { Command } from './commands.ts';
import { enroll } from './enroll.ts';
import { ENVIRONMENT, SECRET, pathParts, clash, environmentPaths, keyNamed, keyPatterns, listOf } from './environments.ts';
import { commandLine, flag, json, many, optionalFlag, parse, readSession, text, UsageError } from './flags.ts';
import { freeze, unfreeze } from './freeze.ts';
import { generatedLines, generatedPatch, recipeFlag, regeneratedPatch } from './generate.ts';
import { githubEnvironment, githubMasks, runsCode } from './github-env.ts';
import { init, KINDS, UNRELEASED } from './init.ts';
import {
  accessAnswered, accessRefusal, browsersOnly, choose, credentialHeaders, emptyPins, emptyStore, instanceOrigin, isJsonContentType, localFor, loginMode,
  parseMode, parsePins, parseStore, REPO_FILE, resolveTarget, savedAccess, signInError, within, withPin, withoutPins, withSession, withoutSession,
  type AuthMode, type Credential, type Local, type Pins, type Session, type Store, type Target,
} from './instance.ts';
import { keys } from './keys.ts';
import * as manage from './manage.ts';
import { memberOf, plural, shownUser } from './manage.ts';
import { command, dispatch, type RegisteredCommand } from './registry.ts';
import { readSecret } from './secret.ts';
import { serve } from './serve.ts';
import { requestLine, stderr, timed, took } from './timings.ts';
import { bindingFrom, describeBindings, describeEvents, describeKeys, describePlan, keySetFrom, reaches, scopeFrom, serviceMember, TRUST_OPTIONS, TRUST_USAGE } from './trust.ts';
import { hiddenLine, style } from './tty.ts';
import { listen, type Tunnel } from './tunnels.ts';
import { INSTANCE_USAGE, KEYS_USAGE, pickCheck, VERIFY_USAGE, verifyInstance, verifyKeys } from './verify/index.ts';
import { cliVersion } from './version.ts';
import { interval, replaceFile, watch } from './watch.ts';
import { exchange, ExchangeFailed, idToken, keyBound, proofOf } from './workload.ts';

const CREDENTIALS_PATH = join(homedir(), '.coffre', 'credentials.json');
const PINS_PATH = join(homedir(), '.coffre', 'directories.json');

process.stdout.on('error', (error: NodeJS.ErrnoException) => {
  if (error.code === 'EPIPE') process.exit(0);
  throw error;
});

const readStore = (): Store => (existsSync(CREDENTIALS_PATH) ? parseStore(readFileSync(CREDENTIALS_PATH, 'utf8')) : emptyStore());
const writeStore = (store: Store) => writePrivate(CREDENTIALS_PATH, 'credentials', store);
const writePins = (pins: Pins) => writePrivate(PINS_PATH, 'pinned directories', pins);

function readPins(): Pins {
  try {
    for (const path of [dirname(PINS_PATH), PINS_PATH]) {
      const found = lstatSync(path, { throwIfNoEntry: false });
      if (found === undefined) return emptyPins();
      if (found.isSymbolicLink()) throw new Error('it is reached through a symbolic link');
    }
    return parsePins(readFileSync(PINS_PATH, 'utf8'));
  } catch (error) {
    fail(`cannot read the pinned directories in ${PINS_PATH}: ${messageOf(error)}. Name the instance with --url, or move the file away`);
  }
}

function writePrivate(path: string, what: string, value: unknown): void {
  const directory = dirname(path);
  try {
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    if (lstatSync(directory).isSymbolicLink() || (existsSync(path) && lstatSync(path).isSymbolicLink())) throw new Error(`a symbolic link is not a ${what} path`);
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
    fail(`cannot secure ${what} at ${path}: ${messageOf(error)}`);
  }
}

function fail(message: string): never {
  process.stderr.write(`coffre: ${message}\n`);
  process.exit(1);
}

const stop = (error: unknown): never => fail(messageOf(error));

function attempt<T>(step: () => T): T {
  try {
    return step();
  } catch (error) {
    fail(messageOf(error));
  }
}

const here = (then: string): string => {
  try {
    return realpathSync(process.cwd());
  } catch (error) {
    fail(`cannot tell which directory this is: ${messageOf(error)}. ${then}`);
  }
};

const realHome = (): string => attempt(() => realpathSync(homedir()));
const shown = (directory: string): string => {
  const home = realHome();
  return home !== '/' && within(directory, home) ? `~${directory.slice(home.length)}` : directory;
};
const because = (local: Local): string => (local.by === 'pin' ? `pinned at ${shown(local.directory)}` : `named by ${shown(join(local.directory, REPO_FILE))}`);

function readRepoFile(path: string): string | null {
  try {
    const entry = lstatSync(path);
    if (!entry.isFile()) throw new Error(`it is ${entry.isSymbolicLink() ? 'a symbolic link' : 'not a file'}, and a ${REPO_FILE} is a file of the repository's own`);
    return readFileSync(path, 'utf8');
  } catch (error) {
    const code = errorCode(error);
    if (code === 'ENOENT' || code === 'ENOTDIR') return null;
    throw new Error(`cannot use ${path}: ${messageOf(error)}`);
  }
}

const localHere = (): Local | null =>
  sessionFlags.url !== undefined ? null : attempt(() => localFor(readPins(), here('Name the instance with --url'), realHome(), readRepoFile));

const target = (): Target => attempt(() => resolveTarget(sessionFlags, readStore(), localHere()));

function fetching(instance?: string, serving?: () => boolean, places?: () => readonly string[]): typeof fetch {
  const sent = sessionFlags.verbose ? timed(fetch, stderr, instance) : fetch;
  let warned = false;
  return async (input, init) => {
    const asked = init?.redirect ?? (input instanceof Request ? input.redirect : 'follow');
    const response = await sent(input, { ...init, redirect: 'manual' });
    const url = new URL(input instanceof Request ? input.url : input);
    const relayed = url.pathname.startsWith('/use/') && url.pathname !== '/use/' &&
      !places?.().some((place) => url.pathname === `/use/${place.split('/').map(encodeURIComponent).join('/')}`);
    if ((instance === undefined || (url.origin === instance && !relayed)) && (await accessAnswered(response))) {
      if (serving === undefined) fail(browsersOnly(url.origin));
      if (!serving()) throw new Error(browsersOnly(url.origin));
      if (!warned) stderr(browsersOnly(url.origin));
      warned = true;
    }
    if (asked === 'error' && response.status >= 300 && response.status < 400) throw new TypeError(`fetch failed: ${url.href} redirects, and redirect is "error"`);
    return response;
  };
}

const http = (input: string | Request, init?: RequestInit): Promise<Response> => fetching()(input, init);

const UNAVAILABLE_RETRY_MS = [2000, 5000];
const MAX_RETRY_AFTER_MS = 15_000;
const POLICY_RETRY_MS = 300;
const NETWORK_ERRORS = new Set(['ECONNRESET', 'ECONNREFUSED', 'EPIPE', 'ETIMEDOUT', 'ENETUNREACH', 'EHOSTUNREACH', 'ENOTFOUND', 'EAI_AGAIN', 'UND_ERR_SOCKET', 'UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_HEADERS_TIMEOUT', 'UND_ERR_BODY_TIMEOUT']);

function unavailableWait(attemptIndex: number, retryAfter: string | null): number | undefined {
  const wait = UNAVAILABLE_RETRY_MS[attemptIndex];
  if (wait === undefined) return undefined;
  const said = Number(retryAfter);
  if (Number.isFinite(said) && said * 1000 > MAX_RETRY_AFTER_MS) return undefined;
  const asked = retryAfter !== null && Number.isFinite(said) && said > 0 ? Math.min(said * 1000, MAX_RETRY_AFTER_MS / 1.5) : 0;
  const jittered = wait * (0.5 + Math.random());
  return Math.round(asked === 0 ? jittered : Math.min(MAX_RETRY_AFTER_MS, Math.max(jittered, asked * (1 + Math.random() / 2))));
}

function momentary(status: number, body: { error?: unknown; reason?: unknown } | null): boolean {
  if (status !== 503) return false;
  return body?.error === 'rotating' || (body?.error === 'unavailable' && (body.reason === undefined || body.reason === 'busy' || body.reason === 'issuer_unavailable'));
}

function dropped(error: unknown): boolean {
  if (!(error instanceof TypeError && error.message === 'fetch failed' && error.cause instanceof Error)) return false;
  const code = errorCode(error.cause);
  return code !== undefined && NETWORK_ERRORS.has(code);
}

async function retryTransient<T>(
  label: string,
  step: () => Promise<T>,
  retryable: (outcome: { ok: true; value: T } | { ok: false; error: unknown }) => Promise<{ unanswered: boolean; retryAfter: string | null } | null>,
): Promise<T> {
  for (let count = 0; ; count++) {
    let outcome: { ok: true; value: T } | { ok: false; error: unknown };
    try {
      outcome = { ok: true, value: await step() };
    } catch (error) {
      outcome = { ok: false, error };
    }
    const retry = await retryable(outcome);
    if (retry === null) {
      if (outcome.ok) return outcome.value;
      throw outcome.error;
    }
    const wait = unavailableWait(count, retry.retryAfter);
    if (wait === undefined) {
      if (outcome.ok) return outcome.value;
      throw outcome.error;
    }
    if (sessionFlags.verbose) stderr(`${retry.unanswered ? `the instance could not answer ${label}` : `${label} got no answer`}: asking again in ${took(wait)}`);
    await sleep(wait);
  }
}

let exchanged: Promise<{ credential: string; idTokens: string[] }> | null = null;

function workloadCredential(origin: string, workloadCred: Extract<Credential, { kind: 'workload' }>): Promise<{ credential: string; idTokens: string[] }> {
  exchanged ??= signIn(origin, workloadCred.service)
    .then(({ issued, idTokens }) => ({ credential: issued.token, idTokens }))
    .catch(stop);
  return exchanged;
}

async function signIn(origin: string, service: string, given?: string): Promise<{ issued: { token: string; expiresAt: string }; idTokens: string[] }> {
  const idTokens: string[] = [];
  const issued = await retryTransient(
    'POST /api/auth/oidc',
    async () => {
      const token = await idToken(given, process.env, origin, fetching(origin));
      idTokens.push(token);
      return exchange(origin, service, token, http);
    },
    async (outcome) => {
      if (outcome.ok) return null;
      const { error } = outcome;
      if (error instanceof ExchangeFailed && momentary(error.status, error.body)) return { unanswered: true, retryAfter: error.retryAfter };
      return dropped(error) ? { unanswered: false, retryAfter: null } : null;
    },
  );
  return { issued, idTokens };
}

async function workloadSecrets(): Promise<[string, string][]> {
  if (exchanged === null) return [];
  const { credential, idTokens } = await exchanged;
  return [...[...new Set(idTokens)].map((token): [string, string] => ['', token]), ['', credential]];
}

async function headersFor(to: Target): Promise<Record<string, string>> {
  return to.credential.kind === 'workload'
    ? credentialHeaders(to.credential, (await workloadCredential(to.origin, to.credential)).credential)
    : credentialHeaders(to.credential);
}

type Hint = (status: number, reason: string | null) => string | null;
type Ask = (request: Request) => Promise<Response>;

const once: Ask = (request) => http(request, { redirect: 'manual' });

async function retryingPolicyChange(request: Request): Promise<Response> {
  const again = request.clone();
  const response = await once(request);
  if (response.status !== 409) return response;
  const body = await responseObject(response.clone());
  if (body?.reason !== 'policy_changed') return response;
  if (sessionFlags.verbose) stderr(`the access policy changed while ${requestLine(request.method, new URL(request.url))} was answered: asking again in ${took(POLICY_RETRY_MS)}`);
  await sleep(POLICY_RETRY_MS);
  return once(again);
}

function reading(request: Request): Promise<Response> {
  const line = requestLine(request.method, new URL(request.url));
  let next = request;
  return retryTransient(
    line,
    () => {
      const sending = next;
      next = sending.clone();
      return retryingPolicyChange(sending);
    },
    async (outcome) => {
      if (!outcome.ok) return dropped(outcome.error) ? { unanswered: false, retryAfter: null } : null;
      const response = outcome.value;
      if (response.status !== 503 || !momentary(response.status, await responseObject(response.clone()))) return null;
      return { unanswered: true, retryAfter: response.headers.get('retry-after') };
    },
  );
}

function client(to: Target = target(), hint?: Hint, handled: readonly number[] = [], ask: Ask = once): CoffreClient {
  return createClient({
    url: to.origin,
    headers: () => headersFor(to).catch(stop),
    transport: (request) => send(request, to, hint, handled, ask),
  });
}

const reader = (handled: readonly number[] = []): CoffreClient => client(target(), undefined, handled, reading);

const enduringClient = (to: Target): CoffreClient =>
  createClient({
    url: to.origin,
    headers: () => headersFor(to),
    transport: (request) => retryingPolicyChange(request).catch((error: unknown) => {
      throw new Error(unreachable(to.origin, error));
    }),
  });

async function send(request: Request, to: Target, hint?: Hint, handled: readonly number[] = [], ask: Ask = once): Promise<Response> {
  let response: Response;
  try {
    response = await ask(request);
  } catch (error) {
    fail(unreachable(to.origin, error));
  }
  if (response.status >= 300 && response.status < 400) fail(`${to.origin} redirected to ${response.headers.get('location') ?? 'elsewhere'}; is that the right address?`);
  if (response.status === 401) fail(refused(to));
  if (response.status === 403) {
    const body = await responseObject(response.clone());
    if (body?.reason === 'fresh_check_required' || body?.reason === 'add_passkey') fail(`This change needs a passkey check. Make it in the web app: ${to.origin}`);
  }
  if (handled.includes(response.status)) return response;
  const isJson = isJsonContentType(response.headers.get('content-type'));
  if (!response.ok) {
    const body = isJson ? (await responseObject(response) ?? {}) : {};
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
  if (!isJson) fail('request returned a non-JSON response');
  return response;
}

function refused(to: Target): string {
  switch (to.by) {
    case 'service': return `${to.origin} refused the credential this run's ID token bought: is its binding still there?`;
    case 'run': return `${to.origin} does not know the credential this run's ID token bought: it lasts five minutes. Sign in again, \`coffre login ${to.origin} --service <name>\``;
    case 'token': return `${to.origin} does not know this bearer token: it is unknown, expired or revoked`;
    case 'person': return signInError(`${to.origin} does not know the session saved here: it was signed out, or the instance was reset since. Sign in again: \`coffre login ${to.origin}\``);
  }
}

function oneUrl(given: string | undefined, command: string): string | undefined {
  if (given !== undefined && sessionFlags.url !== undefined) throw new Error(`name the instance once: coffre ${command} <url>, or coffre --url <url> ${command}`);
  return given ?? sessionFlags.url;
}

const named = (type: string, id: string): string => (type === 'service' ? `service:${id} (service account)` : `${id} (user)`);

function parsePath(raw: string) {
  const parts = pathParts(raw);
  if (!parts?.environment) fail(`expected project/environment[/KEY], got: ${raw}`);
  const { project, environment, key } = parts;
  return { project, environment, key, path: `${project}/${environment}` };
}

function secretKey(raw: string, usage?: string) {
  const parts = parsePath(raw);
  if (parts.key) return { ...parts, key: parts.key };
  if (usage === undefined) throw new UsageError(`name a secret: ${SECRET}`);
  fail(`usage: coffre ${usage}`);
}

type Me = Awaited<ReturnType<CoffreClient['me']>>;

function printMe(me: Me): void {
  if (me.environments.length === 0) process.stdout.write('  no environments granted yet\n');
  for (const entry of me.environments) process.stdout.write(`  ${`${entry.project}/${entry.environment}`.padEnd(24)} ${entry.permissions.join(', ')}\n`);
}

function refusalBefore(origin?: string): string | null {
  try {
    const store = readStore();
    return origin === undefined ? accessRefusal(sessionFlags, store, localHere()) : savedAccess(store, origin);
  } catch {
    return null;
  }
}

async function askMode(origin: string): Promise<AuthMode> {
  let response: Response;
  try {
    response = await http(`${origin}/api/auth`, { redirect: 'manual', headers: { accept: 'application/json' } });
  } catch (error) {
    fail(unreachable(origin, error));
  }
  const body = isJsonContentType(response.headers.get('content-type')) ? await response.json().catch(() => undefined) : undefined;
  return attempt(() => loginMode(origin, response.status, body));
}

async function keepSession(origin: string, kept: Session | undefined): Promise<boolean> {
  if (kept === undefined || kept.kind !== undefined || kept.mode !== 'signin' || !kept.token) return false;
  if (kept.expiresAt && Date.parse(kept.expiresAt) <= Date.now()) return false;
  let me: Me;
  try {
    me = await createClient({
      url: origin,
      headers: () => ({ authorization: `Bearer ${kept.token}` }),
      transport: (request) => http(request, { redirect: 'manual' }).catch((error: unknown) => {
        throw new Unreachable(origin, error);
      }),
    }).me();
    if (typeof me?.principal?.id !== 'string') throw new Error('GET /api/me did not answer as coffre does');
  } catch (error) {
    if (error instanceof CoffreError && error.status === 401) return false;
    fail(`could not check the session saved for ${origin}, which is kept: ${messageOf(error)}. Retry, or \`coffre logout ${origin}\` first for a new one`);
  }
  writeStore(withSession(readStore(), origin, kept));
  process.stdout.write(`Signed in to ${origin} as ${me.principal.id} already${kept.expiresAt ? `, until ${kept.expiresAt.slice(0, 10)}` : ''}: \`coffre logout\` first for a new session\n`);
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

type DeviceToken = { access_token: string; expires_at: string | null };

async function pollDevice(origin: string, deviceCode: string, intervalSeconds: number, expiresInSeconds: number): Promise<DeviceToken> {
  const deadline = Date.now() + expiresInSeconds * 1000;
  let wait = Math.max(intervalSeconds, 1) * 1000;
  while (Date.now() < deadline) {
    await sleep(wait);
    let response: Response;
    try {
      response = await http(`${origin}/api/auth/device/token`, {
        method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ device_code: deviceCode }),
      });
    } catch {
      continue;
    }
    if (response.ok) {
      const { access_token, expires_at = null } = await responseObject(response) ?? {};
      if (typeof access_token !== 'string' || (expires_at !== null && typeof expires_at !== 'string')) fail('sign-in failed: invalid device token');
      return { access_token, expires_at };
    }
    const { error } = await responseObject(response) ?? {};
    if (response.status === 429 || error === 'slow_down') {
      wait += 5000;
      continue;
    }
    if (error === 'authorization_pending') continue;
    if (error === 'access_denied') fail('the sign-in was declined in the browser');
    if (error === 'expired_token') fail(signInError('the code expired before it was approved; run `coffre login` again'));
    fail(`sign-in failed: ${typeof error === 'string' ? error : `status ${response.status}`}`);
  }
  fail(signInError('the code expired before it was approved; run `coffre login` again'));
}

async function deviceLogin(origin: string, noBrowser: boolean): Promise<void> {
  let started: Response;
  try {
    started = await http(`${origin}/api/auth/device`, {
      method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ client_label: `coffre CLI on ${hostname()}` }),
    });
  } catch (error) {
    fail(unreachable(origin, error));
  }
  if (started.status === 429) fail('too many sign-in attempts from this address; wait a minute and retry');
  if (!started.ok || !isJsonContentType(started.headers.get('content-type'))) fail(`${origin} did not start a sign-in (status ${started.status})`);
  const device = await responseObject(started);
  if (!device || typeof device.verification_uri_complete !== 'string' || typeof device.device_code !== 'string' ||
      typeof device.user_code !== 'string' || typeof device.expires_in !== 'number' || typeof device.interval !== 'number') {
    fail(`${origin} did not start a sign-in (status ${started.status})`);
  }
  process.stderr.write(`\nTo sign in, open\n\n    ${device.verification_uri_complete}\n\nand check that it shows the code  ${device.user_code}\n\n`);
  if (!noBrowser && process.stderr.isTTY) openBrowser(device.verification_uri_complete);
  const lasts = device.expires_in < 60 ? plural(device.expires_in, 'second') : plural(Math.round(device.expires_in / 60), 'minute');
  process.stderr.write(`Waiting for you to approve it; the code expires in ${lasts}…\n`);
  const session = await pollDevice(origin, device.device_code, device.interval, device.expires_in);
  await saveSession({ origin, by: 'person', credential: { kind: 'token', token: session.access_token } }, { mode: 'signin', token: session.access_token, expiresAt: session.expires_at }, once);
}

async function saveSession(to: Target, session: Omit<Session, 'principal' | 'obtainedAt'>, ask: Ask = reading): Promise<void> {
  const me = await client(to, undefined, [], ask).me();
  writeStore(withSession(readStore(), to.origin, { ...session, principal: me.principal, obtainedAt: new Date().toISOString() }));
  process.stdout.write(`Signed in to ${to.origin} as ${me.principal.id}\n`);
  printMe(me);
}

const login = command({ flags: { 'no-browser': flag, token: flag, 'access-client-id': text, service: text, 'id-token': flag }, args: undefined, async run(values, positionals) {
  if (positionals.length > 1) fail(`too many arguments: ${positionals.slice(1).join(' ')}`);
  if (values['access-client-id'] !== undefined) fail(browsersOnly());
  const machine = (['token', 'service'] as const).filter((name) => values[name] !== undefined && values[name] !== false);
  if (machine.length > 1) fail(`${machine.map((name) => `--${name}`).join(' and ')} are two ways to sign in: give one`);
  if (values['id-token'] && values.service === undefined) fail('--id-token goes with --service <name>: the ID token signs a CI run in as that service');
  if (machine.length > 0 && values['no-browser']) fail("--no-browser is for a person's sign-in, in a browser");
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
  const denied = savedAccess(store, origin);
  if (denied !== null) fail(denied);
  if (machine.length > 0 && kept !== undefined && kept.kind === undefined) {
    fail(`signed in to ${origin} as ${kept.principal?.id ?? 'a person'}: \`coffre logout ${origin}\` first, or sign the run in from a home of its own`);
  }
  if ((await askMode(origin)) === 'cloudflare') fail(browsersOnly(origin));
  if (values.token) {
    const token = await readSecret({ label: 'Bearer token', hint: "coffre_svc_… or coffre_pat_…, from `coffre tokens issue` or the service's page. Hidden as you type." }).catch(stop);
    await saveSession({ origin, by: 'token', credential: { kind: 'token', token } }, { mode: 'signin', kind: 'token', token, expiresAt: null });
  } else if (values.service !== undefined) {
    const id = values['id-token']
      ? await readSecret({ label: 'ID token', hint: `The run's ID token, for the audience ${origin}. Hidden as you type.` }).catch(stop)
      : undefined;
    const { issued } = await signIn(origin, serviceMember(values.service.trim()), id).catch(stop);
    await saveSession({ origin, by: 'run', credential: { kind: 'token', token: issued.token } }, { mode: 'signin', kind: 'run', token: issued.token, expiresAt: issued.expiresAt });
  } else if (!(await keepSession(origin, kept))) {
    await deviceLogin(origin, values['no-browser']);
  }
  pinTo(directory, origin);
} });

const logout = command({ flags: {}, args: { min: 0, names: ['<url>'] }, async run(_values, [given]) {
  const store = readStore();
  const requested = attempt(() => oneUrl(given, 'logout')) ?? localHere()?.origin ?? store.current;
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
      response = await http(`${origin}/api/auth/logout`, { method: 'POST', redirect: 'manual', headers: { authorization: `Bearer ${session.token}`, 'content-type': 'application/json' } });
    } catch (error) {
      fail(`${unreachable(`${origin} to end the session`, error)}; nothing was changed`);
    }
    if (!response.ok && response.status !== 401) fail(`${origin} refused to end the session (status ${response.status}); nothing was changed`);
  }
  writeStore(withoutSession(store, origin));
  process.stdout.write(`Signed out of ${origin}\n`);
  unpin();
  if (session.kind === 'token') process.stdout.write('  The bearer token is forgotten here, and works elsewhere until it is revoked.\n');
} });

const whoami = command({ flags: json, args: [], async run(values, _args, _connect, io) {
  const to = target();
  const me = await client(to).me();
  if (values.json) return io.asJson({ origin: to.origin, ...me });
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
    const daysLeft = Math.round((Date.parse(session.expiresAt) - Date.now()) / 86_400_000);
    process.stdout.write(`  session ends ${session.expiresAt.slice(0, 10)} (in ${plural(daysLeft, 'day')})\n`);
  }
  if (me.registered) {
    process.stdout.write(`  MCP clients: ${me.features.mcp === null ? 'off' : `on, at ${me.features.mcp}`}\n  CI sign-in by ID token: ${me.features.workloads ? 'on' : 'off'}\n`);
  }
  printMe(me);
} });

const use = command({ flags: {}, args: { min: 0, names: ['<url>'] }, run(_values, [given]) {
  const store = readStore();
  const local = localHere();
  const file = local?.by === 'file' ? local : null;
  if (given === undefined) {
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
      process.stdout.write(`${`${origin === used ? '*' : ' '} ${origin.padEnd(36)} ${(session === undefined ? 'not signed in' : (session.principal?.id ?? '')).padEnd(24)} ${why.join(', ')}`.trimEnd()}\n`);
    }
    return;
  }
  const origin = attempt(() => instanceOrigin(given));
  if (!(origin in store.instances)) fail(signInError(`not signed in: run \`coffre login ${origin}\``));
  writeStore({ ...store, current: origin });
  process.stdout.write(`Now using ${origin} by default\n`);
  if (local !== null && local.origin !== origin) {
    const where = local.by === 'pin' ? `${shown(local.directory)} is pinned to ${local.origin}` : `${shown(join(local.directory, REPO_FILE))} names ${local.origin}`;
    process.stdout.write(`  but not here: ${where}, and \`coffre login ${origin}\` pins this directory to it\n`);
  }
} });

const get = command({ flags: {}, args: [SECRET], auth: 'read', async run(_values, [raw], connect) {
  const { key } = secretKey(raw, `get ${SECRET}`);
  const { values } = await connect().secrets.reveal(raw);
  const value = values[key];
  if (value === undefined) fail(`${raw} has no readable value`);
  process.stdout.write(process.stdout.isTTY ? `${value}\n` : value);
} });

const list = command({ flags: { json: flag, 'older-than': text, stale: flag }, args: [ENVIRONMENT], async run(values, [raw], connect, io) {
  if (values.stale && values['older-than'] !== undefined) throw new UsageError('--stale or --older-than, not both');
  const older = values['older-than'];
  const olderThanDays = older === undefined ? null : (() => {
    const match = /^(\d+)d$/.exec(older);
    if (match === null) throw new UsageError(`--older-than takes days, as 90d, not "${values['older-than']}"`);
    return Number(match[1]);
  })();
  const { project, environment, path } = parsePath(raw);
  const result = await connect().secrets.list(path);
  if (result.personal?.fallback === true) {
    io.err.write(`coffre: you have no personal config of ${project}/${result.personal.of}: these are its own keys; a write to ${project}/${environment} makes one\n`);
  }
  const told: number | null | undefined = result.rotateAfterDays;
  if (values.stale && told === undefined) fail('this instance is older than rotation ages (coffre 0.6), and has no rotateAfterDays: upgrade it, or name an age, --older-than 90d');
  const rotateAfterDays = told ?? null;
  if (values.stale && rotateAfterDays === null) fail('this instance flags no value for rotation (its rotateAfterDays is null): name an age, --older-than 90d');
  const over = values.stale ? rotateAfterDays : olderThanDays;
  const now = Date.now();
  const listed = over === null ? result.keys : result.keys.filter((entry) => olderThan(entry, over, now));
  io.grouped(listed, (entry, indent) => {
    const age = ageInDays(entry, now);
    const written = age === null ? '-' : age === 0 ? 'today' : `${plural(age, 'day')} ago`;
    const recipe = entry.generated == null ? null : entry.generated.recipe;
    const rotate = recipe === null ? 'rotate it' : `\`coffre regenerate ${project}/${environment}/${entry.key}\``;
    const due = rotateAfterDays !== null && olderThan(entry, rotateAfterDays, now) ? `  (unchanged over ${rotateAfterDays} days: ${rotate})` : '';
    const plain = entry.value != null ? `  plain: ${entry.value}` : entry.sensitivity === 'sensitive' ? '  sensitive' : '';
    const parent = entry.parent ?? null;
    const standing = parent === null ? ''
      : parent.state === 'inherited' ? `  (from ${parent.from}${parent.reset ? '; its own reset, and kept' : ''})`
      : parent.state === 'removed' ? `  (removed here: ${parent.held === false ? `${parent.from} dropped it too` : `not inherited from ${parent.from}`})`
      : `  (overrides ${parent.from}${parent.changed ? `; ${parent.from} changed since` : ''})`;
    const tail = `${plain}${due}${entry.archived ? '  (archived)' : ''}${standing}`;
    if (entry.reference !== null) {
      const state = entry.reference.state === 'live' ? `v${entry.reference.version}` : entry.reference.state.replace('_', ' ');
      const maker = entry.reference.createdBy === null ? '-' : shownUser(entry.reference.createdBy);
      io.line(`${indent}${entry.key}\t→ ${entry.reference.source}\t${state}\t${maker}\t${written}${tail}`);
    } else {
      io.line(`${indent}${entry.key}\tv${entry.version ?? '-'}\t${entry.updatedBy ?? '-'}\t${written}${recipe === null ? '' : `  (generated, ${recipe})`}${tail}`);
    }
  });
} });

const versionsOf = (items: Record<string, { version: number } | { archived: true } | { reference: string }>): Record<string, number | null> =>
  Object.fromEntries(Object.entries(items).map(([key, outcome]) => [key, 'version' in outcome ? outcome.version : null]));

async function readValue(key: string): Promise<string> {
  const value = process.stdin.isTTY
    ? await hiddenLine(process.stdin, process.stderr, style(process.stderr), `${key}:`, 'Hidden as you type; for a value of several lines, pipe it in.', true)
    : readFileSync(0, 'utf8').replace(/\r?\n$/, '');
  if (value === '') fail(process.stdin.isTTY ? 'no value given' : 'no value: none came on stdin, and there is no terminal to ask on');
  return value;
}

const set = command({ flags: { ref: text, generate: text, 'public-key': text, plain: optionalFlag, secret: optionalFlag, sensitive: optionalFlag }, args: { min: 1, names: [SECRET, '[value]'] }, async run(values, [raw, given], connect, io) {
  if (given !== undefined && values.plain !== true) fail('coffre set asks for the value: paste it, or pipe it in, never as an argument; a value that is no secret may be one, with --plain');
  const { environment, path, key } = secretKey(raw, `set ${SECRET}`);
  const levels = (['plain', 'secret', 'sensitive'] as const).filter((level) => values[level] === true);
  if (levels.length > 1) fail(`--plain, --secret or --sensitive: one says who sees the value, not ${levels.map((level) => `--${level}`).join(' and ')}`);
  const sensitivity = levels[0];
  if (values.ref !== undefined && values.generate !== undefined) fail('--ref or --generate: a key reads another secret, or holds a value made here, not both');
  if (values.ref !== undefined && sensitivity !== undefined) fail(`--${sensitivity} says who sees a value: a reference has its source's`);
  if (values['public-key'] !== undefined && values.generate === undefined) fail("--public-key goes with --generate and a key pair's recipe, as ed25519 or ecdsa:p-256");
  if (values.generate !== undefined) {
    if (sensitivity === 'plain') fail('--plain writes a value given here, as it is: not with --generate');
    const made = await generatedPatch(key, recipeFlag(values.generate), values['public-key']);
    const patch = sensitivity === undefined ? made : Object.fromEntries(Object.entries(made).map(([name, write]) => [name, { ...write, sensitivity }]));
    const result = await connect().secrets.set(path, patch);
    io.line(`${generatedLines(patch, versionsOf(result.keys), 'generated').join('\n')}`);
    return;
  }
  if (values.ref !== undefined) {
    if (!parsePath(values.ref).key) fail(`--ref names a secret, <project>/<environment>/<KEY>, not "${values.ref}"`);
    const made = await connect().secrets.set(path, { [key]: { ref: values.ref } });
    const outcome = made.keys[key];
    io.line(`${key} is a reference to ${outcome !== undefined && 'reference' in outcome ? outcome.reference : values.ref}: whoever reads ${path} reads it`);
    return;
  }
  const value = given ?? await readValue(key);
  const result = await connect().secrets.set(path, { [key]: sensitivity === undefined ? value : { value, sensitivity } });
  const outcome = result.keys[key];
  const level = outcome !== undefined && 'sensitivity' in outcome ? outcome.sensitivity : sensitivity;
  const personal = environment.endsWith('@me');
  const kept = sensitivity === undefined ? `, as ${personal ? 'the key it overrides' : 'it was'}; --secret makes it a secret ${personal ? 'your app is given' : 'its readers see'}` : '';
  const said = level === 'plain' ? `, plain: shown to ${personal ? 'you alone' : `whoever lists ${path}`}`
    : level === 'sensitive' ? `, sensitive: shown to nobody, Owners included; apps use it through the credential proxy, and services read it${kept}` : '';
  io.line(`${key} written as version ${outcome !== undefined && 'version' in outcome ? outcome.version : '?'}${said}`);
} });

const mark = command({ flags: {}, args: ['<project>/<environment>[/<KEY>]', '<plain|secret|sensitive>'], async run(_values, [raw, level], connect, io) {
  if (level !== 'plain' && level !== 'secret' && level !== 'sensitive') fail(`coffre mark makes keys plain, secret or sensitive, not "${level}"`);
  const { project, environment, key, path } = parsePath(raw);
  const coffre = connect();
  const { keys: listed, loosenable } = await coffre.secrets.list(path);
  const order = ['plain', 'secret', 'sensitive'];
  const marks = (sensitivity: string) => order.indexOf(sensitivity) < order.indexOf(level) || (loosenable === true && level === 'secret' && sensitivity === 'sensitive');
  if (listed.some((entry) => entry.version !== null && entry.sensitivity === undefined)) fail(`${path}'s instance is older than sensitivity (coffre 0.10): upgrade it first`);
  const own = listed.filter((entry) => !entry.archived && entry.reference === null && entry.version !== null && entry.parent?.state !== 'inherited' && entry.parent?.state !== 'removed');
  const marking = key === undefined ? own.filter((entry) => marks(entry.sensitivity ?? 'secret')).map((entry) => entry.key) : [key];
  const left = key !== undefined ? [] : listed.flatMap((entry) => {
    if (entry.archived || !marks(entry.sensitivity ?? 'secret')) return [];
    if (entry.reference !== null) return entry.reference.state === 'live' ? [`${entry.key}, a reference to ${entry.reference.source}: mark it there`] : [];
    return entry.parent?.state === 'inherited' ? [`${entry.key}, inherited from ${project}/${entry.parent.from}: mark it there, or write ${environment}'s own`] : [];
  });
  if (marking.length === 0) io.line(`nothing to mark in ${path}: every value of its own is ${level}${loosenable === true && level === 'secret' ? '' : ' or stricter'}`);
  else {
    const before = new Map(listed.map((entry) => [entry.key, entry.sensitivity]));
    const result = await coffre.secrets.set(path, Object.fromEntries(marking.map((name) => [name, { sensitivity: level }])));
    for (const name of marking) {
      const outcome = result.keys[name];
      const was = before.get(name);
      io.out.write(was === level ? `${name}: already ${level}\n` : `${name}: ${was ?? 'secret'} → ${level}, as version ${outcome !== undefined && 'version' in outcome ? outcome.version : '?'}, its value kept\n`);
    }
  }
  if (left.length > 0) io.err.write(`coffre: left as they are: ${left.join('; ')}\n`);
} });

const regenerate = command({ flags: { recipe: text }, args: [SECRET], async run(values, [raw], connect, io) {
  const { path, key } = secretKey(raw, `regenerate ${SECRET} [--recipe <recipe>]`);
  const nextRecipe = values.recipe === undefined ? undefined : recipeFlag(values.recipe, '--recipe');
  const coffre = connect();
  const patch = await regeneratedPatch(path, key, (await coffre.secrets.list(path)).keys, nextRecipe).catch(stop);
  const result = await coffre.secrets.set(path, patch);
  io.line(`${generatedLines(patch, versionsOf(result.keys), 'regenerated').join('\n')}`);
} });

async function listKeys(paths: readonly string[], api: CoffreClient, patterns: readonly string[] | null): Promise<Map<string, string[]>> {
  const result = new Map<string, string[]>();
  for (const path of paths) {
    const listed = await api.secrets.list(path).catch((error: unknown) => {
      throw new Error(`${path}: ${error instanceof CoffreError ? error.message : String(error)}. Nothing was read`);
    });
    const live = listed.keys.filter(({ key, archived }) => !archived && (patterns === null || patterns.some((pattern) => keyNamed(pattern, key))));
    const hidden = live.filter(({ version, reference, parent }) => version === null && reference === null && parent?.state === 'inherited');
    if (hidden.length > 0) {
      const which = [...new Set(hidden.map(({ parent }) => parent?.from))].map((from) => `${hidden.filter(({ parent }) => parent?.from === from).map(({ key }) => key).join(', ')} from ${path.split('/')[0]}/${from}`);
      throw new Error(`${path} inherits ${which.join('; ')}, which you cannot read. Nothing was read`);
    }
    const stuck = live.find(({ version, reference }) => version === null && reference !== null && reference.state !== 'live');
    if (stuck?.reference) throw new Error(`${path}/${stuck.key} is a reference that cannot be read (${stuck.reference.state.replaceAll('_', ' ')}): \`coffre references ${path}\` says more. Nothing was read`);
    result.set(path, live.filter(({ version, reference }) => version !== null || reference !== null).map(({ key }) => key));
  }
  const unmatched = (patterns ?? []).filter((pattern) => ![...result.values()].some((held) => held.some((key) => keyNamed(pattern, key))));
  if (unmatched.length > 0) throw new Error(`${listOf(paths)} hold${paths.length === 1 ? 's' : ''} no key that --keys names as ${listOf(unmatched)}. Nothing was read`);
  const shared = clash([...result]);
  if (shared !== null) throw new Error(`${shared}: a key comes from one environment only. Nothing was read`);
  return result;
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
    const names = only?.get(path);
    if (names === undefined) {
      read.push([path, await api.read.secrets.reveal(path)]);
      continue;
    }
    if (names.length === 0) continue;
    const answer = await api.read.secrets.reveal(path, names);
    const wanted = new Set(names);
    if (Object.keys(answer.values).some((key) => !wanted.has(key))) {
      process.stderr.write(`coffre: ${path} was read whole, as an instance before 0.12 reads it: only the keys --keys names are exported, and the audit log has every one\n`);
    }
    const values = Object.fromEntries(Object.entries(answer.values).filter(([key]) => wanted.has(key)));
    const gone = names.filter((key) => !Object.hasOwn(values, key) && !(answer.sensitive ?? []).includes(key) && !(answer.useOnly ?? []).includes(key));
    if (gone.length > 0) throw new Error(`${path} no longer holds ${listOf(gone)}, as read just now. No value was used, and the read is in the audit log`);
    useOnly.push(...names.filter((key) => (answer.useOnly ?? []).includes(key)));
    read.push([path, { ...answer, values }]);
  }
  const shared = clash(read.map(([path, { values }]) => [path, Object.keys(values)]));
  if (shared !== null) throw new Error(`${shared}, as read just now. No value was used, and the reads are in the audit log`);
  return {
    entries: read.flatMap(([, { values }]) => Object.entries(values)),
    version: read.map(([, answer]) => answer.version).join(' '),
    sensitive: read.flatMap(([, answer]) => answer.sensitive ?? []).sort(),
    useOnly: useOnly.sort(),
  };
}

function sayLeftOut(sensitive: readonly string[], useOnly: readonly string[] = []): void {
  if (sensitive.length > 0) process.stderr.write(`coffre: left out, sensitive, which nobody is handed: ${sensitive.join(', ')} (the credential proxy uses them, and a service account reads them)\n`);
  if (useOnly.length > 0) process.stderr.write(`coffre: left out, which this workload only uses through coffre: ${useOnly.join(', ')} (its binding's reads do not list them)\n`);
}

function readOrEnd(paths: readonly string[], only: Map<string, string[]> | null = null): Promise<[string, string][]> {
  return readEnvironments(paths, { read: reader(), list: reader([403, 404]) }, only).then(
    (read) => {
      sayLeftOut(read.sensitive, read.useOnly);
      return read.entries;
    },
    (error: unknown) => fail(messageOf(error)),
  );
}

type Placeholders = { env: Record<string, string>; left: string[]; credentials: string[]; given: string[]; expiresAt: string; tunnels: Tunnel[]; handle: string; handleId: string; made: [string, string[]][]; revoke: () => Promise<void> };
type Plan = { env: Record<string, string>; credentials: Record<string, string>; tunnels?: Record<string, Tunnel>; left: string[]; generate?: Record<string, { recipe: string; replaces: string; sensitivity?: 'secret' }> };

function isPlan(value: JsonObject | null): value is Plan {
  const strings = (item: JsonObject[string]) => isJsonObject(item) && Object.values(item).every((v) => typeof v === 'string');
  return value !== null && strings(value.env) && strings(value.credentials) && Array.isArray(value.left) && value.left.every((key) => typeof key === 'string')
    && (value.tunnels === undefined || (isJsonObject(value.tunnels) && Object.values(value.tunnels).every((t) => isJsonObject(t) && typeof t.key === 'string' && typeof t.url === 'string')))
    && (value.generate === undefined || (isJsonObject(value.generate) && Object.values(value.generate).every((g) =>
      isJsonObject(g) && typeof g.recipe === 'string' && typeof g.replaces === 'string' && (g.sensitivity === undefined || g.sensitivity === 'secret'))));
}

async function proxied(to: Target): Promise<boolean> {
  if (!(to.by === 'person' || (to.credential.kind === 'token' && to.credential.token.startsWith('coffre_pat_')))) return false;
  const proxy = await http(`${to.origin}/use`, { headers: await headersFor(to), redirect: 'manual' }).catch((error: unknown) => fail(unreachable(to.origin, error)));
  if (proxy.status === 404 || !isJsonContentType(proxy.headers.get('content-type'))) return false;
  if (!proxy.ok) fail(`${to.origin}'s credential proxy answered ${proxy.status}`);
  return true;
}

async function placeholders(paths: readonly string[], to: Target = target()): Promise<Placeholders | null> {
  if (!(await proxied(to))) return null;
  const label = `coffre run on ${hostname()}: ${paths.join(' ')}`;
  const handle = await client(to, undefined, [], retryingPolicyChange).handles.create({ label: label.length <= 120 ? label : `${label.slice(0, 119)}…`, paths: [...paths] });
  const planOf = async (path: string): Promise<Plan> => {
    const response = await retryingPolicyChange(new Request(`${to.origin}/use/${path}`, { headers: { authorization: `Bearer ${handle.token}` } })).catch((error: unknown) => fail(unreachable(to.origin, error)));
    const body = await responseObject(response);
    if (!response.ok) fail(`${path}: ${typeof body?.message === 'string' ? body.message : `the credential proxy answered ${response.status}`}`);
    if (!isPlan(body)) fail(`${path}: the credential proxy returned an invalid plan`);
    return body;
  };
  const plans: [string, Plan][] = [];
  const made: [string, string[]][] = [];
  for (const path of paths) {
    let plan = await planOf(path);
    for (let tries = 1; Object.keys(plan.generate ?? {}).length > 0; tries++) {
      if (tries > 3) fail(`${path}: its keys kept changing while coffre made your own; run again`);
      const mine = `${path.replace(/@me$/, '')}@me`;
      const writes = await Promise.all(Object.entries(plan.generate ?? {}).map(async ([key, { recipe, replaces, sensitivity }]) => {
        const write = await regenerateWrite(key, { recipe }, () => replaces);
        if (sensitivity !== undefined) for (const entry of Object.values(write)) entry.sensitivity = sensitivity;
        return write;
      }));
      const patch: GeneratedWrite = Object.fromEntries(writes.flatMap((write) => Object.entries(write)));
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
  const tunnelsOf = (plan: Plan) => Object.values(plan.tunnels ?? {});
  const shared = clash(plans.map(([path, plan]) => [path, [...Object.keys(plan.env), ...tunnelsOf(plan).map((tunnel) => tunnel.key), ...plan.left]]));
  if (shared !== null) fail(`${shared}: a key comes from one environment only`);
  const credentials = Object.fromEntries(plans.flatMap(([, plan]) => Object.entries(plan.credentials)));
  const env: Record<string, string> = Object.fromEntries(plans.flatMap(([, plan]) => Object.entries(plan.env)));
  return {
    env: { ...env, COFFRE_CREDENTIALS: JSON.stringify(credentials), COFFRE_HANDLE: handle.token },
    left: plans.flatMap(([, plan]) => plan.left).sort(),
    credentials: Object.keys(credentials).sort(),
    given: Object.entries(env).flatMap(([key, value]) => value.includes(handle.token) ? [] : [key]).sort(),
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

function handleLeft(placed: Placeholders, to: Target): string {
  const pat = to.credential.kind === 'token' && to.credential.token.startsWith('coffre_pat_');
  const ending = pat ? `end it under Personal tokens on ${to.origin}/account/sessions` : `\`coffre --url ${to.origin} tokens revoke ${placed.handleId} --apply\` ends it`;
  return `while your ${pat ? 'personal token' : 'session'} stands, until ${new Date(placed.expiresAt).toISOString()} at the latest; ${ending}`;
}

function sayPlaceholders(placed: Placeholders, paths: readonly string[], to: Target, by: 'run' | 'export'): void {
  const lines = [
    `coffre: placeholders for ${listOf(paths)}: ${placed.credentials.length === 0 ? 'no credential the proxy covers' : `${placed.credentials.join(', ')} through ${to.origin}/use`}; ` +
      (by === 'run' ? `the handle ends with the command, by ${new Date(placed.expiresAt).toISOString()} at the latest` : `the handle ${placed.handleId} outlives this command: it works ${handleLeft(placed, to)}`),
    ...placed.made.map(([mine, names]) => `coffre: made your own ${names.join(', ')} in ${mine}, each by its recipe: your next runs use them`),
    ...(placed.given.length === 0 ? [] : [`coffre: values as they are, which you may read: ${placed.given.join(', ')}`]),
    ...(placed.tunnels.length === 0 ? [] : [`coffre: ${placed.tunnels.map((tunnel) => tunnel.key).join(', ')} through a tunnel to its database, on 127.0.0.1`]),
    ...(placed.left.length === 0 ? [] : [`coffre: left out, neither proxied nor yours to read: ${placed.left.join(', ')}`]),
  ];
  process.stderr.write(`${lines.join('\n')}\n`);
}

async function materializeEnvironments(options: {
  mode: 'run' | 'export';
  to: Target;
  positionals: string[];
  proof?: string;
  only?: Map<string, string[]> | null;
  allowProxy: boolean;
}): Promise<{ entries: [string, string][]; placed: Placeholders | null; bound: Awaited<ReturnType<typeof keyBound>> | null; paths: string[] }> {
  const { mode, to, positionals, proof, only = null, allowProxy } = options;
  let bound: Awaited<ReturnType<typeof keyBound>> | null = null;
  if (mode === 'run' && to.credential.kind === 'workload') {
    const loaded = await proofOf(proof, process.env);
    bound = await keyBound(to.origin, to.credential.service, loaded, positionals, (line) => process.stderr.write(`${line}\n`), (places) => fetching(to.origin, undefined, places)).catch(
      (error: unknown) => fail(messageOf(error)),
    );
  }
  const paths = bound?.places ?? environmentPaths(positionals);
  const placed = allowProxy && bound === null ? await placeholders(paths, to) : null;
  if (placed !== null) {
    sayPlaceholders(placed, paths, to, mode);
    if (mode === 'export' && placed.tunnels.length > 0) {
      process.stderr.write(`coffre: left out of the export: ${placed.tunnels.map((tunnel) => tunnel.key).join(', ')}, whose tunnel lives only as long as \`coffre run\`\n`);
    }
  }
  const entries = bound !== null ? Object.entries(bound.env)
    : placed !== null ? Object.entries(placed.env)
    : await readOrEnd(paths, only);
  if (mode === 'run' && placed !== null) {
    for (const tunnel of placed.tunnels) {
      const { url } = await listen(tunnel, placed.handle).catch(stop);
      entries.push([tunnel.key, url]);
    }
  }
  return { entries, placed, bound, paths };
}

async function run(args: string[]): Promise<void> {
  const separator = args.indexOf('--');
  const executable = args[separator + 1];
  if (separator === -1 || executable === undefined) fail('usage: coffre run [--keep-existing] <project>/<environment> [<project>/<environment> ...] -- <command> [args...]');
  const { values: flags, positionals } = parse(args.slice(0, separator), { 'keep-existing': flag, proof: text }, undefined);
  const to = target();
  if (flags.proof !== undefined && to.credential.kind !== 'workload') fail('--proof is how a service proves itself: coffre --service <name> run --proof …');
  const { entries, placed, bound } = await materializeEnvironments({
    mode: 'run',
    to,
    positionals,
    ...(flags.proof === undefined ? {} : { proof: flags.proof }),
    allowProxy: true,
  });
  const values = Object.fromEntries(entries);
  const kept = flags['keep-existing'] ? Object.keys(values).filter((key) => Object.hasOwn(process.env, key)) : [];
  for (const key of kept) delete values[key];
  if (kept.length > 0) process.stderr.write(`coffre: kept the value already set in your environment for ${kept.sort().join(', ')}, not coffre's\n`);
  const child = spawn(executable, args.slice(separator + 2), { env: { ...process.env, ...values }, stdio: 'inherit' });
  const passOn = (signal: NodeJS.Signals) => () => void child.kill(signal);
  const handlers = { SIGINT: () => undefined, SIGTERM: passOn('SIGTERM'), SIGHUP: passOn('SIGHUP') } as const;
  for (const [signal, handler] of Object.entries(handlers)) process.on(signal, handler);
  const ended = (then: () => void) => {
    for (const [name, handler] of Object.entries(handlers)) process.off(name, handler);
    const ending = placed?.revoke() ?? bound?.close();
    const revoked = ending === undefined ? Promise.resolve(true) : Promise.race([ending.then(() => true, () => false), new Promise<boolean>((resolvePromise) => setTimeout(resolvePromise, 3000, false).unref())]);
    void revoked.then((done) => {
      if (!done && placed !== null && Date.parse(placed.expiresAt) > Date.now()) {
        process.stderr.write(`coffre: the handle ${placed.handleId} of this run could not be confirmed ended: it may work ${handleLeft(placed, to)}\n`);
      }
      then();
    });
  };
  child.on('error', (error) => ended(() => fail(`failed to run ${executable}: ${error.message}`)));
  child.on('exit', (code, signal) => ended(() => {
    if (signal) process.kill(process.pid, signal);
    process.exit(code ?? 0);
  }));
}

const exportEnv = command({ flags: { format: { type: 'string', default: 'dotenv' }, 'output-file': text, watch: flag, interval: text, 'on-change': text, keys: many }, args: undefined, async run(values, positionals) {
  const format = values.format;
  if (format !== 'dotenv' && format !== 'json' && format !== 'shell' && format !== 'github') {
    fail('usage: coffre export <project>/<environment> [<project>/<environment> ...] [--keys <KEY | PREFIX_*>...] [--format dotenv|json|shell|github] [--output-file <file> [--watch [--interval 60s] [--on-change <command>]]]');
  }
  const paths = environmentPaths(positionals);
  const patterns = values.keys === undefined ? null : keyPatterns(values.keys.join(' '));
  const file = values['output-file'];
  const githubEnv = process.env.GITHUB_ENV;
  if (format === 'github' && !githubEnv) fail('--format github requires GITHUB_ENV (run it in a GitHub Actions step)');
  if (format === 'github' && file !== undefined) fail('--format github appends to GITHUB_ENV, and writes no other file');
  if (format === 'github' && patterns === null) {
    fail(`--format github exports to every later step of the job only the keys the workflow names: --keys "DATABASE_URL STRIPE_*". To hand every key to one process, \`coffre run ${paths.join(' ')} -- <command>\``);
  }
  const hijacks = (names: readonly string[]) => {
    const key = format === 'github' ? names.find(runsCode) : undefined;
    if (key !== undefined) fail(`${key} cannot be set through GITHUB_ENV: a later step's shell, loader or runtime would take code to run from it. Nothing was read`);
  };
  hijacks(patterns?.filter((pattern) => !pattern.endsWith('*')) ?? []);
  if (values.watch && file === undefined) fail('--watch keeps a file current: name it, --output-file <file>');
  if (values.watch && patterns !== null) fail('--watch keeps every key of its environments current: leave --keys out');
  if (!values.watch && (values.interval !== undefined || values['on-change'] !== undefined)) fail('--interval and --on-change are for --watch');
  const formatEntries = (entries: [string, string][]) =>
    format === 'json' ? `${JSON.stringify(Object.fromEntries(entries), null, 2)}\n` : format === 'shell' ? formatShellExports(entries) : formatDotenv(entries);
  const byKey = (entries: [string, string][]) => entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));

  if (values.watch && file !== undefined) {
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
        return { text: formatEntries(byKey(entries)), version };
      },
      file,
      intervalMs,
      onChange: values['on-change'] ?? null,
      say: (line) => process.stderr.write(`coffre: ${line}\n`),
    }).catch(stop);
  }

  const to = target();
  if (patterns !== null && format !== 'github' && (await proxied(to))) {
    fail("--keys picks values, and a person's export here gets placeholders, which the credential proxy plans for whole environments: leave --keys out");
  }
  const only = patterns === null ? null : await listKeys(paths, reader([403, 404]), patterns).catch(stop);
  hijacks(only === null ? [] : [...only.values()].flat());
  const { entries: rawEntries, placed } = await materializeEnvironments({ mode: 'export', to, positionals, only, allowProxy: format !== 'github' });
  const entries = byKey(rawEntries);
  if (format === 'github' && githubEnv) {
    process.stdout.write(githubMasks([...(await workloadSecrets()), ...entries]));
    attempt(() => appendFileSync(githubEnv, githubEnvironment(entries), { encoding: 'utf8', mode: 0o600 }));
  } else if (file !== undefined) attempt(() => replaceFile(file, formatEntries(entries)));
  else process.stdout.write(attempt(() => formatEntries(entries)));
  if (process.stderr.isTTY && placed === null) {
    process.stderr.write(`coffre: read ${plural(entries.length, 'secret')} from ${listOf(paths)}${file === undefined ? '' : ` into ${file}`}; each read is in the audit log under your name\n`);
  }
} });

const history = command({ flags: json, args: [SECRET], async run(_values, [raw], connect, io) {
  secretKey(raw);
  const result = await connect().secrets.history(raw);
  io.show(result, ({ versions }) => {
    for (const version of versions) io.line(`v${String(version.version).padEnd(4)} ${version.createdAt.slice(0, 19).replace('T', ' ')}  ${version.createdBy.padEnd(24)}${version.current ? ' (current)' : ''}${version.recipe == null ? '' : `  (generated, ${version.recipe})`}`);
  });
} });

const rollback = command({ flags: {}, args: [SECRET, '<version>'], async run(_values, [raw, version], connect, io) {
  const { key } = secretKey(raw, `rollback ${SECRET} <version>`);
  const wanted = Number(version);
  if (!Number.isInteger(wanted) || wanted < 1) fail(`"${version}" is not a version number`);
  await connect().secrets.restore(raw, wanted);
  io.line(`${key} rolled back to version ${version}`);
} });

const prune = command({ flags: { before: text }, args: [SECRET], async run(values, [raw], connect, io) {
  const { before } = values;
  secretKey(raw, `prune ${SECRET} --before <version>`);
  if (before === undefined) fail('usage: coffre prune <project>/<environment>/<KEY> --before <version>');
  const minVersion = /^[1-9]\d*$/.test(before) ? Number(before) : NaN;
  if (!Number.isSafeInteger(minVersion) || minVersion < 1 || minVersion > 2 ** 31 - 1) fail(`"${before}" is not a version number`);
  const result = await connect().secrets.prune(raw, minVersion);
  io.line(`${result.key}: versions below v${result.minVersion} pruned (active: v${result.minVersion}..v${result.currentVersion})`);
} });

const importEnv = command({ flags: { file: text, apply: flag }, args: undefined, async run(values, [raw], connect, io) {
  if (!raw) fail('usage: coffre import <project>/<environment> [--file .env] [--apply]');
  const { path } = parsePath(raw);
  const parsed = parseDotenv(values.file ? readFileSync(values.file, 'utf8') : readFileSync(0, 'utf8'));
  for (const problem of parsed.problems) io.err.write(`  line ${problem.line}: ${problem.reason}${problem.key === undefined ? '' : ` (${problem.key})`}\n`);
  if (parsed.entries.length === 0) return;
  const coffre = connect();
  const { plan, changes } = await planImport(coffre, path, parsed.entries);
  const pending = Object.keys(changes).length;
  const lines = plan.map((entry) => `${entry.action.padEnd(10)} ${entry.key}\n`).join('');
  await io.review(async () => {
    if (pending > 0) await coffre.secrets.set(path, changes);
  }, () => `${lines}\n${plural(pending, 'change')} pending. Re-run with --apply to write.\n`, () => lines);
} });

function printGrants(line: (text: string) => void, grants: Awaited<ReturnType<CoffreClient['members']['access']>>['grants']): void {
  for (const g of grants) {
    line(`  ${(g.environment === null ? g.project : `${g.project}/${g.environment}`).padEnd(24)} ${g.role}${g.expiresAt === null ? '' : ` until ${g.expiresAt.slice(0, 10)}`}`);
  }
}

const whoHasAccess = command({ flags: { json: flag, service: flag }, args: { min: 0, names: ['<project>[/<environment>] | <member>'] }, async run(values, [asked], connect, io) {
  if (asked !== undefined && (values.service || /[@:]/.test(asked))) {
    const access = await connect().members.access(memberOf(asked, values.service));
    if (values.json) return io.asJson(access);
    const badge = access.status === 'tampered' ? '  [record failed its integrity check: remove to start over]' : access.status === 'removed' ? '  [removed]' : '';
    io.line(`${named(access.principalType, access.principalId)}  ${manage.roleInWords(access)}${badge}`);
    printGrants(io.line, access.grants);
    return;
  }
  const result = await connect().members.list(asked);
  if (values.json) return io.asJson(result);
  for (const member of result.members) {
    const role = member.instanceRole === 'member' ? '' : `  ${manage.roleInWords(member)}`;
    io.line(`${named(member.principalType, member.principalId)}${role}${member.tampered ? '  [record failed its integrity check: remove to start over]' : ''}`);
    printGrants(io.line, member.grants);
  }
  if (asked === undefined) return;
  const into = (await connect().references.list(asked)).references.filter((reference) => reference.source.startsWith(`${asked}/`) && reference.readers !== null);
  if (into.length === 0) return;
  io.line('\nAlso readable through references');
  for (const reference of into) {
    io.line(`  ${reference.source} through ${reference.holder}${reference.createdBy === null ? '' : `, made by ${shownUser(reference.createdBy)}`}`);
    for (const each of reference.readers ?? []) io.line(`    ${shownUser(each)}`);
  }
} });

const grantAccess = command({ flags: { role: text, env: text, service: flag, expires: text }, args: ['<project>', '<principal>'], async run(values, [project, principalId]) {
  if (!values.role) throw new UsageError('name the role: --role <role>');
  const { scope, who } = manage.grantTarget(project, principalId, values.service, values.env || undefined);
  if (!ROLE_ID.test(values.role)) fail(`no role "${values.role}": \`coffre roles\` lists them`);
  const hint: Hint = (status, reason) => (status === 404 && reason === 'not_a_member' ? `admit them first, \`coffre admit ${shownUser(who)}\`` : null);
  await client(target(), hint).access.set(who, { [scope]: values.expires ? { role: values.role, until: values.expires } : values.role });
  process.stdout.write(`granted ${values.role} on ${scope} to ${shownUser(who)}\n`);
} });

const waysIn = (principalType: 'user' | 'service', counts: { grants: number; sessions: number; tokens: number; identities: number; apps: number }): string =>
  (principalType === 'user'
    ? [plural(counts.grants, 'grant'), plural(counts.sessions, 'session'), ...(counts.tokens > 0 ? [plural(counts.tokens, 'personal token')] : []), plural(counts.identities, 'linked account'), plural(counts.apps, 'connected app')]
    : [plural(counts.grants, 'grant'), plural(counts.tokens, 'token')]
  ).join(', ');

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
    await session?.close().catch(() => process.stderr.write('coffre: could not confirm logout of the CI workload session\n'));
  }
}

const trust = command({ flags: TRUST_OPTIONS, args: undefined, help: TRUST_USAGE, async run(values, positionals, connect, io) {
  const [service] = positionals;
  if (positionals.length === 0 && Object.values(values).every((value) => value === undefined || value === false)) return io.line(`${TRUST_USAGE}`);
  if (!service) throw new UsageError('name the service: coffre trust <service> …');
  if (positionals.length > 1) throw new UsageError(`too many arguments: ${positionals.slice(1).join(' ')}`);
  const member = serviceMember(service);
  const coffre = connect();
  const { scope: scopeFlags, label, replace, apply: _apply, 'jwks-file': jwksFile, 'replace-keys': replaceKeys, ...flags } = values;
  if (Object.keys(flags).length === 0 && jwksFile === undefined && replaceKeys === undefined) {
    return io.out.write(describeBindings(member, (await coffre.bindings.list(member)).bindings));
  }
  const jwks = jwksFile === undefined ? undefined : (() => {
    try {
      return keySetFrom(readFileSync(jwksFile, 'utf8'), jwksFile);
    } catch (error) {
      return fail(errorCode(error) === undefined ? messageOf(error) : `could not read ${jwksFile}: ${messageOf(error)}`);
    }
  })();
  if (replaceKeys === true) {
    const { issuer, ...others } = flags;
    if (issuer === undefined || jwks === undefined) throw new UsageError('--replace-keys takes --issuer <iss> and --jwks-file <path>: whose bindings get which keys');
    const extra = [...Object.keys(others), ...(scopeFlags === undefined ? [] : ['scope']), ...(label === undefined ? [] : ['label']), ...(replace === undefined ? [] : ['replace'])];
    if (extra.length > 0) throw new UsageError(`--replace-keys changes only the keys of the bindings on --issuer, not --${extra.join(', --')}`);
    const input = { issuer, jwks };
    const plan = await coffre.bindings.previewKeys(member, input);
    return io.savePlan(() => coffre.bindings.replaceKeys(member, input), (saved) => describeKeys(member, plan, saved));
  }
  const lookupClient = client(target(), undefined, [400, 404]);
  const binding = await bindingFrom(flags, (input) => lookupClient.bindings.lookup(input), { service: member, uploaded: jwks !== undefined }).catch(stop);
  const scope = scopeFrom(scopeFlags);
  const input = { ...binding, ...(scope === undefined ? {} : { scope }), ...(jwks === undefined ? {} : { jwks }), label: label ?? null, replaces: replace ?? [] };
  const plan = await coffre.bindings.preview(member, input);
  const events = describeEvents(plan);
  const describe = (saved: { id: string } | null) => describePlan(member, plan, saved) + (events === null ? '' : `${events}\n`);
  await io.savePlan(() => coffre.bindings.create(member, input), (saved) => describe(saved?.binding ?? null));
} });

function printSection<T>(heading: string, items: readonly T[] | null | undefined, line: (item: T) => string, total?: number | null): void {
  if (!items || items.length === 0) return;
  process.stdout.write(`\n${heading}\n`);
  for (const item of items) process.stdout.write(`  ${line(item)}\n`);
  if (total != null && total > items.length) process.stdout.write(`  …and ${total - items.length} more\n`);
}

const offboard = command({ flags: { service: flag, apply: flag }, args: undefined, async run(values, [principalId], connect, io) {
  if (!principalId) fail('usage: coffre offboard <principal> [--service] [--apply]');
  const member = memberOf(principalId, values.service);
  const display = shownUser(member);
  const coffre = connect();
  const found = await coffre.members.get(member).catch((error: unknown) => {
    if (error instanceof CoffreError && error.status === 403 && member.startsWith('token:')) return null;
    throw error;
  });
  if (found === null) {
    const access = await coffre.members.access(member);
    if (!access.managed) fail(`you do not manage ${shownMember(member)}: it holds something you do not, or the instance keeps it to admins`);
    return io.review(() => coffre.members.remove(member),
      () => `${shownMember(member)} is active; removing it would revoke ${plural(access.grants.length, 'grant')}, and every token and trust binding\nNothing changed. Re-run with --apply to remove it.\n`,
      (removed) => `removed ${shownMember(member)}: revoked ${waysIn('service', removed.revoked)}\n`);
  }
  let report = found;
  const they = report.principalType === 'user' ? 'they' : 'it';
  if (report.status === 'active' && values.apply) {
    const removed = await coffre.members.remove(member);
    io.line(`removed ${display}: revoked ${waysIn(report.principalType, removed.revoked)}`);
    report = removed.report ?? report;
  } else if (report.status === 'active') {
    io.line(`${display} is active; removing would revoke ${waysIn(report.principalType, report.live)}`);
  } else {
    io.line(`${display} was removed${report.removedBy === null ? '' : ` by ${report.removedBy}`}${report.removedAt === null ? '' : ` on ${report.removedAt.slice(0, 16).replace('T', ' ')}`}`);
  }
  const rotated = report.rotated > 0 ? `, ${report.rotated} already rotated` : '';
  const when = report.status === 'active' ? ` once ${they} ${they === 'they' ? 'leave' : 'is retired'}` : '';
  io.line(`\nValues ${they} saw that nobody has changed since, to rotate${when} (${report.exposed.length}${rotated})`);
  if (report.exposed.length === 0) io.line('  none');
  const exposed = report.exposed.map((entry) => ({ entry, name: `${entry.project}/${entry.environment}/${entry.key}` }));
  const width = Math.max(0, ...exposed.map(({ name }) => name.length));
  exposed.forEach(({ entry, name }) => io.line(`  ${name.padEnd(width)}  v${String(entry.version).padEnd(4)} ${entry.how} ${entry.at.slice(0, 10)}`));

  const usedAt = (iso: string | null) => (iso === null ? 'never used' : `last used ${iso.slice(0, 10)}`);
  const appWidth = report.apps ? Math.max(0, ...report.apps.map((app) => app.name.length)) : 0;
  printSection(`Connected apps, which removing them disconnects (${report.apps?.length ?? 0})`, report.apps, (app) =>
    `${app.name.padEnd(appWidth)}  ${app.host ?? 'no website'}, may ${app.scopes.join(', ')}, ${usedAt(app.lastUsedAt)}`);
  printSection(`Personal tokens, which act as them and removing them revokes (${report.totals?.personalTokens ?? report.personalTokens?.length ?? 0})`, report.personalTokens, (token) =>
    `"${token.label ?? ''}" ${token.hint}, reaching ${reaches(token.scope)}, ${usedAt(token.lastUsedAt)}, expires ${token.expiresAt.slice(0, 16).replace('T', ' ')} UTC`, report.totals?.personalTokens);
  printSection(`Bearer tokens ${they} issued to service accounts, which still work`, report.issuedTokens, (token) =>
    `service:${serviceName(token.service)}${token.label === null ? '' : ` "${token.label}"`} ${token.hint}, reaching ${reaches(token.scope)}, expires ${token.expiresAt.slice(0, 10)}`, report.totals?.issuedTokens);
  printSection(`References ${they} made: each belongs to the environment that holds it, so removing ${they === 'they' ? 'them' : 'it'} ends none. Review them; \`coffre references break\` ends one`, report.references, (reference) =>
    `${reference.holder} → ${reference.source}, ${reference.createdAt.slice(0, 10)}${reference.state === 'live' ? '' : `  (${reference.state.replace('_', ' ')})`}`, report.totals?.references);

  const unlisted = [
    ...(report.apps === null ? ['connected apps'] : []),
    ...(report.personalTokens === null ? ['personal tokens'] : []),
    ...(report.issuedTokens === null ? [`bearer tokens ${they} issued`] : []),
    ...(report.references === null ? [`references ${they} made`] : []),
  ];
  if (unlisted.length > 0) io.line(`\nThis instance does not list ${unlisted.join(', ')}.`);
  if (report.status === 'active' && !values.apply) io.line(`\nNothing changed. Re-run with --apply to remove ${display}.`);
} });

const audit = command({ flags: { limit: { type: 'string', default: '20' }, actor: text, denied: flag, detail: flag, json: flag }, args: undefined, async run(values, positionals, connect, io) {
  const limit = Number(values.limit);
  if (!Number.isInteger(limit) || limit < 1) fail(`--limit takes a positive number, not "${values.limit}"`);
  if (positionals.length > 1) fail('usage: coffre audit [<project>[/<environment>[/<KEY>]]] [--limit N] [--actor <id>] [--denied] [--detail] [--json]');
  const firstPos = positionals[0];
  const result = await connect().audit.list({
    ...(firstPos === undefined ? {} : { path: firstPos }),
    limit,
    ...(values.actor === undefined ? {} : { actor: apiMember(values.actor) }),
    ...(values.denied ? { decision: 'deny' as const } : {}),
    ...(values.detail ? { detail: '1' as const } : {}),
  });
  io.show(result.entries, (entries) => {
    for (const entry of entries.reverse()) {
      const place = ([entry.project, entry.environment, entry.key].filter((part) => part !== null).join('/') || '-') + (entry.secrets == null ? '' : ` (${entry.secrets.length} secrets)`);
      const actor = `${entry.actorType === 'service' ? `service:${entry.actorId}` : entry.actorId}${entry.token == null ? '' : ` via "${entry.token.label}"`}`;
      io.line(`${entry.occurredAt}  ${entry.decision.padEnd(5)}  ${actor.padEnd(28)}  ${entry.action.padEnd(16)}  ${place}`);
    }
  });
} });

const initProject = command({ flags: { workers: optionalFlag, node: optionalFlag }, args: undefined, run(values, positionals) {
  const kinds = KINDS.filter((kind) => values[kind]);
  const [kind] = kinds;
  if (!kind || kinds.length !== 1 || positionals.length > 1) fail('usage: coffre init --workers|--node [<dir>]');
  if (UNRELEASED[kind] !== undefined) fail(UNRELEASED[kind]);
  const dir = resolve(positionals[0] ?? '.');
  const version = cliVersion();
  for (const file of attempt(() => init(kind, dir, version))) process.stdout.write(`  ${file}\n`);
  const at = dir === process.cwd() ? null : (positionals[0] ?? null);
  process.stdout.write(`\nA ${kind === 'workers' ? 'Cloudflare Workers' : 'Node'} deployment of coffre ${version}${at === null ? ' here' : ` in ${at}`}. Next:\n\n${at === null ? '' : `  cd ${/\s/.test(at) ? `'${at}'` : at}\n`}  pnpm install\n\nThen README.md takes it from there.\n`);
} });

const line = attempt(() => commandLine(process.argv.slice(2)));
const sessionFlags = attempt(() => readSession(line.session));

const making = () => client(target(), undefined, [409]);
const verifyHandlers = {
  instance: (args: string[]) => verifyInstance(args, readStore(), sessionFlags, localHere(), fetching),
  keys: (args: string[]) => {
    const to = target();
    return verifyKeys(args, client(to), to.origin);
  },
  log: () => fail(LOG_GONE),
  backup: async (args: string[]) => (await import('./restore.ts')).verifyBackup(args),
};

const REGISTRY: Record<Command, RegisteredCommand> = {
  init: initProject,
  keys: { run: keys },
  setup: { run: async (args) => (await import('./setup.ts')).setup(args) },
  update: { run: async (args) => (await import('./update.ts')).update(args) },
  migrate: { run: async (args) => (await import('./migrate.ts')).migrate(args) },
  backup: { run: async (args) => (await import('./backup.ts')).backup(args), help: BACKUP_USAGE },
  restore: { run: async (args) => (await import('./restore.ts')).restore(args), help: RESTORE_USAGE },
  login,
  logout,
  whoami,
  use,
  sessions: manage.sessions,
  'sessions revoke': manage.sessionsRevoke,
  apps: manage.apps,
  'apps revoke': manage.appsRevoke,
  identities: manage.identities,
  'identities unlink': manage.identitiesUnlink,
  list,
  get,
  set,
  mark,
  regenerate,
  run: { run },
  export: exportEnv,
  version: manage.version,
  history,
  rollback,
  prune,
  import: importEnv,
  rename: manage.renameSecret,
  archive: manage.archiveSecret(true),
  unarchive: manage.archiveSecret(false),
  reset: manage.resetSecret,
  remove: manage.removeSecret,
  move: manage.move,
  folders: manage.folders,
  'folders rename': manage.foldersRename,
  'folders remove': manage.foldersRemove,
  missing: manage.missing,
  'missing dismiss': manage.missingDismiss(true),
  'missing restore': manage.missingDismiss(false),
  projects: manage.projects,
  'projects create': manage.projectsCreate,
  'projects rename': manage.projectsRename,
  'projects archive': manage.projectsArchive(true),
  'projects unarchive': manage.projectsArchive(false),
  'projects delete': manage.placeDelete(false),
  'environments create': manage.environmentsCreate,
  references: manage.references,
  'references break': manage.referencesBreak,
  fork: manage.fork,
  personal: manage.personal,
  'environments rename': manage.environmentsRename,
  'environments archive': manage.environmentsArchive(true),
  'environments unarchive': manage.environmentsArchive(false),
  'environments delete': manage.placeDelete(true),
  'environments protect': manage.environmentsProtect(true),
  'environments unprotect': manage.environmentsProtect(false),
  roles: manage.roles,
  'roles set': manage.rolesSet,
  'roles reset': manage.rolesReset,
  'roles remove': manage.rolesRemove,
  access: whoHasAccess,
  admit: manage.admit,
  grant: grantAccess,
  revoke: manage.revoke,
  offboard,
  settings: manage.settings,
  tokens: manage.tokens,
  'tokens issue': manage.tokensIssue,
  'tokens revoke': manage.tokensRevoke,
  trust,
  enroll: { run: enrollCommand },
  untrust: manage.untrust,
  freeze,
  unfreeze,
  serve: {
    run: (args) => serve(args, sessionFlags.url, fetching, (origin) => {
      const denied = refusalBefore(origin);
      if (denied !== null) fail(denied);
    }),
  },
  audit,
  verify: {
    help: VERIFY_USAGE,
    run: async (args) => {
      const [named, ...more] = args;
      if (named === '--help' || named === '-h') return void process.stdout.write(`${VERIFY_USAGE}\n`);
      const check = named ?? (await pickCheck());
      if (check === 'instance' || check === 'keys' || check === 'log' || check === 'backup') return verifyHandlers[check](more);
      process.stderr.write(`coffre: no check named ${check}\n${VERIFY_USAGE}\n`);
      process.exit(2);
    },
  },
  'verify instance': { run: verifyHandlers.instance, help: INSTANCE_USAGE },
  'verify keys': { run: verifyHandlers.keys, help: KEYS_USAGE },
  'verify log': { run: verifyHandlers.log },
  'verify backup': { run: verifyHandlers.backup, help: VERIFY_BACKUP_USAGE },
};

await dispatch(REGISTRY, line, { version: cliVersion, refusalBefore, fail, auth: { default: client, create: making, read: reader } });
