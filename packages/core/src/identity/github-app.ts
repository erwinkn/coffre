import type { JsonObject, JsonValue } from '@coffre/client';
export type GitHubAppOptions = {
  appId: string | number;
  privateKey: string;
  clientId?: string;
  clientSecret?: string;
  webUrl?: string;
  apiUrl?: string;
};

export type GitHubRepository = { github: string; repositoryId: string; ownerId: string; private: boolean };

export type GitHubAppRepositories = {
  app: { name: string; installUrl: string };
  installations: string[];
  repositories: GitHubRepository[];
  truncated: boolean;
};

export class GitHubAppUnavailable extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'GitHubAppUnavailable';
  }
}

const PAGE = 100;
export const MAX_LISTING_REQUESTS = 40;
export const TOKEN_MARGIN_MS = 5 * 60 * 1000;
const DEADLINE_MS = 10_000;

type Installation = { id: number; account: string };
type Token = { token: string; expiresAt: number };

export class GitHubApp {
  readonly appId: string;
  readonly webUrl: string;
  readonly apiUrl: string;
  readonly clientId: string | null;
  readonly #clientSecret: string | null;
  readonly #pkcs8: Uint8Array<ArrayBuffer>;
  readonly #fetch: typeof fetch;
  readonly #now: () => number;
  #key: CryptoKey | null = null;
  #app: GitHubAppRepositories['app'] | null = null;
  readonly #tokens = new Map<number, Token>();

  constructor(
    options: { appId: string; apiUrl: string; webUrl?: string; pkcs8: Uint8Array<ArrayBuffer>; client?: { clientId: string; clientSecret: string } },
    io: { fetch?: typeof fetch; now?: () => number } = {},
  ) {
    this.appId = options.appId;
    this.webUrl = options.webUrl ?? 'https://github.com';
    this.apiUrl = options.apiUrl;
    this.clientId = options.client?.clientId ?? null;
    this.#clientSecret = options.client?.clientSecret ?? null;
    this.#pkcs8 = options.pkcs8;
    this.#fetch = io.fetch ?? ((input, init) => fetch(input, init));
    this.#now = io.now ?? Date.now;
  }

  signinClient(): { clientId: string; clientSecret: string } | null {
    return this.clientId === null || this.#clientSecret === null ? null : { clientId: this.clientId, clientSecret: this.#clientSecret };
  }

  async repositories(options: { signal?: AbortSignal } = {}): Promise<GitHubAppRepositories> {
    const failed = new AbortController();
    const signal = options.signal === undefined ? failed.signal : AbortSignal.any([options.signal, failed.signal]);
    const budget: Budget = { left: MAX_LISTING_REQUESTS };
    this.#app ??= await this.#appInfo(budget, signal);
    const { installations, more } = await this.#installations(budget, signal);
    let truncated = more;
    const list = async (installation: Installation, own: Budget): Promise<GitHubRepository[]> => {
      const repositories: GitHubRepository[] = [];
      try {
        for (let page = 1; ; page++) {
          const body = record(await this.#asInstallation(installation.id, `/installation/repositories?per_page=${PAGE}&page=${page}`, { budget: own, signal }));
          const items = Array.isArray(body.repositories) ? body.repositories : [];
          repositories.push(...items.flatMap((item) => repository(item) ?? []));
          const total = typeof body.total_count === 'number' ? body.total_count : 0;
          if (items.length < PAGE || page * PAGE >= total) return repositories;
        }
      } catch (error) {
        if (error !== SPENT) throw error;
        truncated = true;
        return repositories;
      }
    };
    const listed: GitHubRepository[][] = [];
    for (let rest = installations; rest.length > 0; ) {
      const wave: { installation: Installation; own: Budget }[] = [];
      for (const installation of rest) {
        const worst = this.#kept(installation.id) === null ? 2 : 3;
        if (budget.left < worst) break;
        budget.left -= worst;
        wave.push({ installation, own: { left: worst, then: budget } });
      }
      if (wave.length === 0) {
        truncated = true;
        break;
      }
      rest = rest.slice(wave.length);
      const failures: unknown[] = [];
      const pages = await Promise.all(wave.map(({ installation, own }) => list(installation, own).catch((error: unknown) => {
        failures.push(error);
        failed.abort();
        return [];
      })));
      if (failures.length > 0) throw failures[0];
      listed.push(...pages);
      for (const { own } of wave) budget.left += own.left;
    }
    const byId = new Map(listed.flat().map((each) => [each.repositoryId, each]));
    return {
      app: this.#app,
      installations: installations.map(({ account }) => account),
      repositories: [...byId.values()].sort((a, b) => a.github.localeCompare(b.github)),
      truncated,
    };
  }

  async repository(fullName: string, options: { signal?: AbortSignal } = {}): Promise<GitHubRepository | null> {
    const signal = options.signal === undefined ? {} : { signal: options.signal };
    const { id, suspended_at: suspended } = record(await this.#asApp(`/repos/${fullName}/installation`, { missing: true, ...signal }));
    if (typeof id !== 'number' || (suspended !== null && suspended !== undefined)) return null;
    return repository(await this.#asInstallation(id, `/repos/${fullName}`, { missing: true, ...signal }));
  }

  async #appInfo(budget: Budget, signal: AbortSignal | undefined): Promise<GitHubAppRepositories['app']> {
    const app = record(await this.#asApp('/app', { budget, ...(signal === undefined ? {} : { signal }) }));
    if (typeof app.name !== 'string' || typeof app.html_url !== 'string') throw new GitHubAppUnavailable('GitHub answered /app without the app');
    return { name: app.name, installUrl: `${app.html_url}/installations/new` };
  }

  async #installations(budget: Budget, signal: AbortSignal | undefined): Promise<{ installations: Installation[]; more: boolean }> {
    const answer = await this.#asApp(`/app/installations?per_page=${PAGE}`, { budget, ...(signal === undefined ? {} : { signal }) });
    const items = Array.isArray(answer) ? answer : [];
    const installations = items.flatMap((item): Installation[] => {
      const { id, account, suspended_at: suspended } = record(item);
      const login = record(account).login;
      return typeof id === 'number' && typeof login === 'string' && (suspended === null || suspended === undefined) ? [{ id, account: login }] : [];
    });
    return { installations: installations.sort((a, b) => a.account.localeCompare(b.account)), more: items.length >= PAGE };
  }

  async #asApp(path: string, options: Asked = {}): Promise<JsonValue> {
    return this.#call(path, { method: 'GET', token: await this.#jwt(), ...options });
  }

  async #asInstallation(id: number, path: string, options: Asked = {}): Promise<JsonValue> {
    const kept = this.#kept(id);
    const fresh = kept === null;
    const token = kept ?? (await this.#issueToken(id, options));
    const answer = await this.#call(path, { method: 'GET', token, ...options, refused: !fresh });
    if (answer !== REFUSED) return answer;
    return this.#call(path, { method: 'GET', token: await this.#issueToken(id, options), ...options });
  }

  #kept(id: number): string | null {
    const kept = this.#tokens.get(id);
    return kept !== undefined && kept.expiresAt - TOKEN_MARGIN_MS > this.#now() ? kept.token : null;
  }

  async #issueToken(id: number, { budget, signal }: Asked): Promise<string> {
    this.#tokens.delete(id);
    const answer = record(await this.#call(`/app/installations/${id}/access_tokens`, {
      method: 'POST',
      token: await this.#jwt(),
      ...(budget === undefined ? {} : { budget }),
      ...(signal === undefined ? {} : { signal }),
    }));
    const expiresAt = typeof answer.expires_at === 'string' ? Date.parse(answer.expires_at) : NaN;
    if (typeof answer.token !== 'string' || !Number.isFinite(expiresAt)) throw new GitHubAppUnavailable('GitHub issued no installation token');
    this.#tokens.set(id, { token: answer.token, expiresAt });
    return answer.token;
  }

  async #jwt(): Promise<string> {
    const key = this.#key ?? (this.#key = await importKey(this.#pkcs8));
    const now = Math.floor(this.#now() / 1000);
    const input = `${base64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }))}.${base64url(JSON.stringify({ iat: now - 60, exp: now + 540, iss: this.appId }))}`;
    const signature = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, new TextEncoder().encode(input));
    return `${input}.${base64url(new Uint8Array(signature))}`;
  }

  #call(path: string, request: Asked & { method: 'GET' | 'POST'; token: string }): Promise<JsonValue>;
  #call(path: string, request: Asked & { method: 'GET' | 'POST'; token: string; refused: boolean }): Promise<JsonValue | typeof REFUSED>;
  async #call(path: string, request: Asked & { method: 'GET' | 'POST'; token: string; refused?: boolean }): Promise<JsonValue | typeof REFUSED> {
    if (request.budget !== undefined && !spend(request.budget)) throw SPENT;
    let response: Response;
    try {
      response = await this.#fetch(`${this.apiUrl}${path}`, {
        method: request.method,
        redirect: 'manual',
        signal: request.signal === undefined ? AbortSignal.timeout(DEADLINE_MS) : AbortSignal.any([AbortSignal.timeout(DEADLINE_MS), request.signal]),
        headers: {
          accept: 'application/vnd.github+json',
          authorization: `Bearer ${request.token}`,
          'user-agent': 'coffre',
          'x-github-api-version': '2022-11-28',
        },
      });
    } catch (cause) {
      throw new GitHubAppUnavailable(request.signal?.aborted === true ? 'GitHub did not answer in time' : 'GitHub could not be reached', { cause });
    }
    if (response.ok) {
      try {
        return await response.json();
      } catch {
        throw new GitHubAppUnavailable(`GitHub answered ${path.split('?')[0]} with no JSON`);
      }
    }
    await response.body?.cancel();
    if (response.status === 404 && request.missing === true) return null;
    if (response.status === 401 && request.refused === true) return REFUSED;
    if (response.status === 401) throw new GitHubAppUnavailable(`GitHub refused the app (401): check its app ID and private key`);
    throw new GitHubAppUnavailable(`GitHub answered ${path.split('?')[0]} with ${response.status}`);
  }
}

type Asked = { missing?: boolean; budget?: Budget; signal?: AbortSignal };

const REFUSED = Symbol('refused');
type Budget = { left: number; then?: Budget };

function spend(budget: Budget | undefined): boolean {
  for (let at = budget; at !== undefined; at = at.then) {
    if (at.left > 0) {
      at.left--;
      return true;
    }
  }
  return false;
}
const SPENT = new Error('GitHub App listing request budget spent');

export function pkcs8Of(pem: string): Uint8Array<ArrayBuffer> {
  const text = typeof pem === 'string' ? pem.replaceAll('\\n', '\n').trim() : '';
  const match = /^-----BEGIN (RSA )?PRIVATE KEY-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END \1PRIVATE KEY-----$/.exec(text);
  if (match === null) {
    throw new Error('githubApp(…).privateKey must be the app\'s private key, the PEM file GitHub downloads (BEGIN RSA PRIVATE KEY)');
  }
  const der = new Uint8Array(Buffer.from(match[2]!.replace(/\s+/g, ''), 'base64'));
  if (match[1] === undefined) return der;
  const algorithm = [0x02, 0x01, 0x00, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00];
  const octets = [0x04, ...derLength(der.length)];
  const body = algorithm.length + octets.length + der.length;
  const out = new Uint8Array(new ArrayBuffer(1 + derLength(body).length + body));
  out.set([0x30, ...derLength(body), ...algorithm, ...octets]);
  out.set(der, out.length - der.length);
  return out;
}

function derLength(length: number): number[] {
  if (length < 0x80) return [length];
  const bytes: number[] = [];
  for (let rest = length; rest > 0; rest >>= 8) bytes.unshift(rest & 0xff);
  return [0x80 | bytes.length, ...bytes];
}

async function importKey(pkcs8: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  try {
    return await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  } catch {
    throw new GitHubAppUnavailable('the GitHub App\'s private key is not an RSA private key');
  }
}

function base64url(value: string | Uint8Array): string {
  return Buffer.from(value).toString('base64url');
}

function record(value: unknown): JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as JsonObject) : {};
}

function repository(value: unknown): GitHubRepository | null {
  const { id, full_name: name, owner, private: hidden } = record(value);
  const ownerId = record(owner).id;
  if (typeof name !== 'string' || typeof id !== 'number' || !Number.isSafeInteger(id) || typeof ownerId !== 'number' || !Number.isSafeInteger(ownerId)) return null;
  return { github: name, repositoryId: String(id), ownerId: String(ownerId), private: hidden === true };
}
