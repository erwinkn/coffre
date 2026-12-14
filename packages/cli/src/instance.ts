import { dirname, isAbsolute, join, relative, sep } from 'node:path';

import { apiMember, decodeJson, isJsonObject, type JsonValue } from '@coffre/client';

import { messageOf, responseObject } from './boundary.ts';

export const SIGN_IN_HINT = 'agents: run the command in the background and provide the link it prints to the user';

export function signInError(message: string): string {
  return `${message}\n${SIGN_IN_HINT}`;
}

export function browsersOnly(origin?: string): string {
  const where = origin === undefined ? 'Behind Cloudflare Access,' : `${origin} is behind Cloudflare Access, where`;
  return `${where} coffre 0.16.0 signs people in through the browser only; the CLI and machines come back in 0.16.x`;
}

export async function accessAnswered(response: Response): Promise<boolean> {
  if (response.status >= 300 && response.status < 400) {
    let host: string;
    try {
      host = new URL(response.headers.get('location') ?? '', 'http://relative.invalid').hostname;
    } catch {
      return false;
    }
    return host === 'cloudflareaccess.com' || host.endsWith('.cloudflareaccess.com');
  }
  if (response.status !== 401 || !isJsonContentType(response.headers.get('content-type'))) return false;
  const body = await responseObject(response.clone());
  return body?.reason === 'browsers_only';
}

function behindAccess(session: Session | undefined): boolean {
  return session !== undefined && (session.mode === 'cloudflare' || session.kind === 'access');
}

export function accessRefusal(flags: SessionFlags, store: Store, local: Local | null): string | null {
  if (flags.authMode === 'cloudflare') return browsersOnly();
  let origin: string;
  try {
    origin = choose(flags, store, local).origin;
  } catch {
    return null;
  }
  return savedAccess(store, origin);
}

export function savedAccess(store: Store, origin: string): string | null {
  return behindAccess(store.instances[origin]) ? browsersOnly(origin) : null;
}

export type AuthMode = 'signin' | 'cloudflare';

export type SessionKind = 'token' | 'access' | 'run';

export type Session = {
  mode: AuthMode;
  kind?: SessionKind;
  token?: string;
  principal?: { type: string; id: string };
  expiresAt?: string | null;
  obtainedAt?: string;
};

export type Store = {
  version: 2;
  current: string | null;
  instances: Record<string, Session>;
};

export type Credential =
  | { kind: 'token'; token: string }
  | { kind: 'workload'; service: string };

export type Target = { origin: string; by: 'person' | 'token' | 'run' | 'service'; credential: Credential };

export type SessionFlags = {
  url?: string | undefined;
  service?: string | undefined;
  authMode?: string | undefined;
  verbose?: boolean | undefined;
};

export type Pins = { version: 1; directories: Record<string, string> };

export type Pin = { directory: string; origin: string };

export type Local = { origin: string; by: 'pin' | 'file'; directory: string };

export type Choice = { origin: string; by: 'url' } | { origin: string; by: 'default' } | Local;

export const REPO_FILE = 'coffre.json';

const MODES: readonly AuthMode[] = ['signin', 'cloudflare'];
const KINDS: readonly SessionKind[] = ['token', 'access', 'run'];

export function emptyStore(): Store {
  return { version: 2, current: null, instances: {} };
}

function isSession(value: JsonValue | undefined): value is Session {
  return isJsonObject(value) && MODES.some((mode) => mode === value.mode) && (value.kind === undefined || KINDS.some((kind) => kind === value.kind))
    && (value.token === undefined || typeof value.token === 'string') && (value.obtainedAt === undefined || typeof value.obtainedAt === 'string')
    && (value.expiresAt == null || typeof value.expiresAt === 'string')
    && (value.principal === undefined || (isJsonObject(value.principal) && typeof value.principal.type === 'string' && typeof value.principal.id === 'string'));
}

export function parseStore(text: string): Store {
  const parsed = decodeJson(text);
  const candidate = parsed.ok ? parsed.value : null;
  if (!isJsonObject(candidate) || candidate.version !== 2 || !isJsonObject(candidate.instances)) return emptyStore();
  const instances: Record<string, Session> = {};
  for (const [origin, session] of Object.entries(candidate.instances)) {
    if (isSession(session)) instances[origin] = session;
  }
  const current =
    typeof candidate.current === 'string' && candidate.current in instances
      ? candidate.current
      : null;
  return { version: 2, current, instances };
}

export function emptyPins(): Pins {
  return { version: 1, directories: {} };
}

export function parsePins(text: string): Pins {
  const candidate = parseFile(text);
  if (!isJsonObject(candidate) || candidate.version !== 1 || !isJsonObject(candidate.directories)) {
    throw new Error('this CLI does not know its shape: a later coffre wrote it, perhaps');
  }
  const directories: Record<string, string> = {};
  for (const [directory, origin] of Object.entries(candidate.directories)) {
    if (!isAbsolute(directory) || typeof origin !== 'string') throw new Error(`it pins ${JSON.stringify(directory)} to ${JSON.stringify(origin)}`);
    directories[directory] = instanceOrigin(origin);
  }
  return { version: 1, directories };
}

export function within(directory: string, ancestor: string): boolean {
  const path = relative(ancestor, directory);
  return path === '' || (path !== '..' && !path.startsWith(`..${sep}`) && !isAbsolute(path));
}

export function pinFor(pins: Pins, directory: string): Pin | null {
  let found: Pin | null = null;
  for (const [pinned, origin] of Object.entries(pins.directories)) {
    if (within(directory, pinned) && (found === null || pinned.length > found.directory.length)) found = { directory: pinned, origin };
  }
  return found;
}

export function withPin(pins: Pins, directory: string, origin: string): Pins {
  return { version: 1, directories: { ...pins.directories, [directory]: origin } };
}

export function withoutPins(pins: Pins, origin: string): { pins: Pins; unpinned: string[] } {
  const kept = Object.entries(pins.directories).filter(([, pinned]) => pinned !== origin);
  const unpinned = Object.entries(pins.directories).filter(([, pinned]) => pinned === origin).map(([directory]) => directory);
  return { pins: { version: 1, directories: Object.fromEntries(kept) }, unpinned };
}

function parseFile(text: string): JsonValue {
  const parsed = decodeJson(text);
  if (!parsed.ok) throw new Error('it is not JSON');
  return parsed.value;
}

export function parseRepoFile(text: string): string {
  const raw = parseFile(text);
  if (!isJsonObject(raw)) throw new Error('expected { "url": "https://…" }');
  const others = Object.keys(raw).filter((key) => key !== 'url');
  if (others.length > 0) throw new Error(`it holds only "url", never a credential or anything else: not ${others.map((key) => JSON.stringify(key)).join(', ')}`);
  const { url } = raw;
  if (typeof url !== 'string') throw new Error('expected { "url": "https://…" }');
  const origin = instanceOrigin(url);
  if (origin !== url) throw new Error(`"url" is an origin, written as one: ${JSON.stringify(origin)}, not ${JSON.stringify(url)}`);
  return origin;
}

export function localFor(pins: Pins, directory: string, home: string, read: (path: string) => string | null): Local | null {
  const pin = pinFor(pins, directory);
  for (let at = directory; !within(home, at) && !(pin !== null && within(pin.directory, at)); at = dirname(at)) {
    const path = join(at, REPO_FILE);
    const text = read(path);
    if (text !== null) {
      try {
        return { origin: parseRepoFile(text), by: 'file', directory: at };
      } catch (error) {
        throw new Error(`cannot use ${path}: ${messageOf(error)}`);
      }
    }
    if (dirname(at) === at) break;
  }
  return pin === null ? null : { ...pin, by: 'pin' };
}

export function choose(flags: SessionFlags, store: Store, local: Local | null): Choice {
  if (flags.url !== undefined) return { origin: instanceOrigin(flags.url), by: 'url' };
  if (local !== null) return { ...local, origin: instanceOrigin(local.origin) };
  if (store.current !== null) return { origin: instanceOrigin(store.current), by: 'default' };
  throw new Error(signInError('not signed in anywhere yet: run `coffre login <url>`'));
}

export function parseMode(raw: string | undefined): AuthMode | undefined {
  if (raw === undefined) return undefined;
  const mode = MODES.find((name) => name === raw);
  if (mode === undefined) {
    throw new Error(`--auth-mode must be one of ${MODES.join(', ')}, not "${raw}"`);
  }
  return mode;
}

function isLoopback(hostname: string): boolean {
  return (
    hostname === 'localhost' ||
    hostname === '[::1]' ||
    /^127(?:\.\d{1,3}){3}$/.test(hostname)
  );
}

export function instanceOrigin(raw: string): string {
  const value = raw.trim();
  const invalid = () =>
    new Error(`"${raw}" is not a coffre address; expected something like https://coffre.example.com`);
  let url: URL;
  try {
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) {
      url = new URL(value);
    } else {
      url = new URL(`https://${value}`);
      if (isLoopback(url.hostname)) url.protocol = 'http:';
    }
  } catch {
    throw invalid();
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') throw invalid();
  if (url.username !== '' || url.password !== '') {
    throw new Error('the coffre address must not contain a user name or password');
  }
  if ((url.pathname !== '/' && url.pathname !== '') || url.search !== '' || url.hash !== '') {
    throw new Error(`the coffre address must be an origin, like ${url.origin}, without a path`);
  }
  if (url.protocol === 'http:' && !isLoopback(url.hostname)) {
    throw new Error(`refusing to send credentials over plain HTTP; use https://${url.host}`);
  }
  return url.origin;
}

export function isJsonContentType(value: string | null): boolean {
  if (value === null) return false;
  const mediaType = (value.split(';', 1)[0] ?? '').trim().toLowerCase();
  return mediaType === 'application/json' || mediaType.endsWith('+json');
}

export function loginMode(origin: string, status: number, body: unknown): AuthMode {
  if (status >= 300 && status < 400) return 'cloudflare';
  const auth = status === 200 && typeof body === 'object' && body !== null ? body : null;
  if (auth && 'signin' in auth && auth.signin) return 'signin';
  if (auth && 'access' in auth && auth.access) return 'cloudflare';
  if (status === 401 || status === 403) {
    throw new Error(`${origin} turned the CLI away (status ${status}). ${browsersOnly()}`);
  }
  throw new Error(`${origin} does not look like coffre: GET /api/auth answered ${status}`);
}

export function resolveTarget(flags: SessionFlags, store: Store, local: Local | null = null, now: Date = new Date()): Target {
  if (parseMode(flags.authMode) === 'cloudflare') throw new Error(browsersOnly());
  const choice = choose(flags, store, local);
  const { origin } = choice;
  const stored = store.instances[origin];
  if (stored?.mode === 'cloudflare' || stored?.kind === 'access') throw new Error(browsersOnly(origin));

  if (flags.service !== undefined) {
    const named = apiMember(flags.service);
    const service = named.startsWith('token:') ? named : `token:${named}`;
    return { origin, by: 'service', credential: { kind: 'workload', service } };
  }

  const relogin = `run \`coffre login ${origin}\``;
  if (stored === undefined) {
    const named = choice.by === 'file' ? ` (named by ${join(choice.directory, REPO_FILE)})` : '';
    throw new Error(signInError(`not signed in: ${relogin}${named}`));
  }
  const by = stored.kind ?? 'person';
  if (!stored.token) {
    const message = `not signed in: ${relogin}`;
    throw new Error(by === 'person' ? signInError(message) : message);
  }
  if (stored.expiresAt && Date.parse(stored.expiresAt) <= now.getTime()) {
    const ended = `your session on ${origin} ended on ${stored.expiresAt.slice(0, 10)}: ${relogin}`;
    throw new Error(
      by === 'run'
        ? `the credential this run's ID token bought on ${origin} lasted until ${stored.expiresAt.slice(11, 19)}: sign in again, \`coffre login ${origin} --service ${stored.principal?.id ?? '<name>'}\``
        : by === 'person'
          ? signInError(ended)
          : ended,
    );
  }
  return { origin, by, credential: { kind: 'token', token: stored.token } };
}

export function credentialHeaders(credential: Credential, issued?: string): Record<string, string> {
  switch (credential.kind) {
    case 'workload':
      if (!issued) throw new Error('the run was not signed in: no credential was exchanged');
      return { authorization: `Bearer ${issued}` };
    case 'token':
      return { authorization: `Bearer ${credential.token}` };
  }
}

export function withSession(store: Store, origin: string, session: Session): Store {
  return { version: 2, current: origin, instances: { ...store.instances, [origin]: session } };
}

export function withoutSession(store: Store, origin: string): Store {
  const { [origin]: _removed, ...instances } = store.instances;
  const current =
    store.current === origin ? (Object.keys(instances)[0] ?? null) : store.current;
  return { version: 2, current, instances };
}
