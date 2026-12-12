import { urlComponent } from '@coffre/client';
import { spawn } from 'node:child_process';
import { get } from 'node:http';
import { join } from 'node:path';

import { localCallback, openBrowser } from './browser.ts';
import type { Step } from './steps.ts';

const WRANGLER_CALLBACK = 'http://localhost:8976/oauth/callback';

export type Run = { code: number | null; stdout: string; stderr: string };

export type Wrangler = (
  args: string[],
  options?: { input?: string; env?: NodeJS.ProcessEnv; onOutput?: (text: string) => void; signal?: AbortSignal },
) => Promise<Run>;

const running = new Set<number>();
let watching = false;

function stopGroup(pid: number): void {
  try {
    process.kill(-pid, 'SIGTERM');
  } catch {
    return;
  }
}

export function stopWranglers(): void {
  for (const pid of running) stopGroup(pid);
  running.clear();
}

function watch(): void {
  if (watching) return;
  watching = true;
  process.once('exit', stopWranglers);
  for (const [signal, code] of [['SIGHUP', 129], ['SIGTERM', 143]] as const) {
    process.once(signal, () => {
      stopWranglers();
      process.exit(code);
    });
  }
}

export function deploymentWrangler(dir: string): Wrangler {
  const bin = join(dir, 'node_modules', '.bin', process.platform === 'win32' ? 'wrangler.cmd' : 'wrangler');
  return (args, { input, env, onOutput, signal } = {}) =>
    new Promise((resolve, reject) => {
      const [command, argv] = input === undefined ? [bin, args] : ['/bin/sh', ['-c', 'cat | "$0" "$@"', bin, ...args]];
      const child = spawn(command, argv, {
        cwd: dir,
        env: { ...process.env, ...env, WRANGLER_SEND_METRICS: 'false', NO_COLOR: '1' },
        stdio: ['pipe', 'pipe', 'pipe'],
        detached: process.platform !== 'win32',
      });
      const pid = child.pid;
      if (pid !== undefined && process.platform !== 'win32') {
        watch();
        running.add(pid);
        const stop = () => (running.delete(pid) ? stopGroup(pid) : undefined);
        if (signal?.aborted) stop();
        else signal?.addEventListener('abort', stop, { once: true });
        child.on('close', () => {
          running.delete(pid);
          signal?.removeEventListener('abort', stop);
        });
      } else if (signal !== undefined) {
        signal.addEventListener('abort', () => child.kill(), { once: true });
      }
      let stdout = '';
      let stderr = '';
      child.stdout.setEncoding('utf8').on('data', (chunk: string) => {
        stdout += chunk;
        onOutput?.(chunk);
      });
      child.stderr.setEncoding('utf8').on('data', (chunk: string) => {
        stderr += chunk;
        onOutput?.(chunk);
      });
      child.on('error', reject);
      child.on('close', (code) => resolve({ code, stdout, stderr }));
      child.stdin.on('error', () => {});
      child.stdin.end(input ?? '');
    });
}

export function said(run: Run): string {
  return (run.stderr.trim() === '' ? run.stdout : run.stderr)
    .replace(/\x1b\[[0-9;]*m/g, '')
    .split('\n')
    .filter((line) => line.trim() !== '' && !line.startsWith('🪵'))
    .slice(-3)
    .map((line) => line.trim())
    .join(' ');
}

export type Link = (label: string, address: string) => void;

export async function cloudflareToken(wrangler: Wrangler, step: Step, link: Link): Promise<string> {
  const read = async () => {
    const run = await wrangler(['auth', 'token', '--json']);
    if (run.code !== 0) return null;
    try {
      return (JSON.parse(run.stdout) as { token?: string }).token ?? null;
    } catch {
      return null;
    }
  };
  const ready = await read();
  if (ready !== null) return ready;
  await login(wrangler, step, link);
  const token = await read();
  if (token === null) throw new Error('signed in to Cloudflare, but wrangler gave no token');
  return token;
}

export function callbackOf(link: string): URL {
  try {
    const redirect = new URL(new URL(link).searchParams.get('redirect_uri') ?? '');
    if (redirect.protocol === 'http:' && (redirect.hostname === 'localhost' || redirect.hostname === '127.0.0.1')) return redirect;
  } catch {
    return new URL(WRANGLER_CALLBACK);
  }
  return new URL(WRANGLER_CALLBACK);
}

async function login(wrangler: Wrangler, step: Step, link: Link): Promise<void> {
  step.note('Cloudflare: approve the sign-in in your browser');
  let callback: URL | null = null;
  let output = '';
  let ended = false;
  let linked!: () => void;
  const linkPrinted = new Promise<void>((resolve) => (linked = resolve));
  const done = new AbortController();
  const stop = new AbortController();
  const login = wrangler(['login', '--browser=false'], {
    signal: stop.signal,
    onOutput: (text) => {
      output += text;
      const address = /Visit this link to authenticate: (\S+)\r?\n/.exec(output)?.[1];
      if (address === undefined || callback !== null) return;
      callback = callbackOf(address);
      linked();
      link('If no browser opened, sign in to Cloudflare at', address);
      openBrowser(address);
    },
  }).finally(() => {
    ended = true;
    linked();
    done.abort();
  });
  try {
    await step.paste(
      'If your browser shows an error at a localhost address, paste that address here:',
      async (text) => {
        await linkPrinted;
        const listening = callback ?? new URL(WRANGLER_CALLBACK);
        const url = localCallback(text, Number(listening.port), listening.pathname, ['code', 'state']);
        if (typeof url === 'string') return url;
        url.host = listening.host;
        return replay(url, () => ended);
      },
      done.signal,
    );
    const run = await login;
    if (run.code !== 0) throw new Error(`Cloudflare sign-in failed: ${said(run)}`);
  } finally {
    if (!ended) {
      stop.abort();
      await Promise.allSettled([login]);
    }
  }
}

const REPLAY_FOR_MS = 2_000;

async function replay(url: URL, ended: () => boolean): Promise<string | null> {
  for (const start = Date.now(); ; ) {
    try {
      await new Promise((resolve, reject) => get(url, { agent: false }, (response) => response.resume().on('end', resolve)).on('error', reject));
      return null;
    } catch {
      if (ended()) return "wrangler's sign-in has ended, and nothing waits at that address: run setup again";
      if (Date.now() - start >= REPLAY_FOR_MS) return 'wrangler is not answering at that address yet: paste it again in a moment';
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
}

export type Account = { id: string; name: string };
export type Zone = { id: string; name: string; status?: string; name_servers?: string[] };
export type CustomHostname = {
  id: string;
  hostname: string;
  status: string;
  ownership_verification?: { type?: string; name?: string; value?: string };
  ssl?: {
    status?: string;
    validation_records?: { txt_name?: string; txt_value?: string }[];
    validation_errors?: { message?: string }[];
  };
  verification_errors?: string[];
};
export type FallbackOrigin = { origin: string; status?: string };
export type Origin = { host: string; port: number; database: string; user: string; password: string };
export type HyperdriveConfig = {
  id: string;
  name: string;
  origin: { host: string; port?: number; database: string; user: string };
  caching?: { disabled?: boolean };
  origin_connection_limit?: number;
};

export class CloudflareError extends Error {
  readonly status: number;
  readonly codes: number[];
  constructor(message: string, status: number, codes: number[] = []) {
    super(message);
    this.status = status;
    this.codes = codes;
  }
}

export function denied(error: unknown): boolean {
  return error instanceof CloudflareError && (error.status === 401 || error.status === 403) && !error.codes.some((code) => code === 1404 || code === 1405);
}

export type Binding = { type: string; name: string; id?: string; text?: string };

export class CloudflareApi {
  #token: string;
  readonly #base: string;

  constructor(token: string, base = process.env.CLOUDFLARE_API_BASE_URL ?? 'https://api.cloudflare.com/client/v4') {
    this.#token = token;
    this.#base = base.replace(/\/$/, '');
  }

  use(token: string): void {
    this.#token = token;
  }

  async #send<T>(method: string, path: string, body?: unknown): Promise<{ result: T; pages: number }> {
    const response = await fetch(`${this.#base}${path}`, {
      method,
      headers: { authorization: `Bearer ${this.#token}`, 'content-type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const answer = (await response.json().catch(() => ({}))) as {
      success?: boolean;
      result?: T;
      result_info?: { total_pages?: number };
      errors?: { code?: number; message?: string }[];
    };
    if (!response.ok || answer.success === false) {
      const why = (answer.errors ?? []).map((error) => `${error.message ?? 'error'}${error.code === undefined ? '' : ` (${error.code})`}`).join('; ');
      throw new CloudflareError(
        `Cloudflare answered ${response.status} to ${method} ${path.replace(/\?.*$/, '')}${why === '' ? '' : `: ${why}`}`,
        response.status,
        (answer.errors ?? []).flatMap(({ code }) => (code === undefined ? [] : [code])),
      );
    }
    return { result: answer.result as T, pages: answer.result_info?.total_pages ?? 1 };
  }

  async #call<T>(method: string, path: string, body?: unknown): Promise<T> {
    return (await this.#send<T>(method, path, body)).result;
  }

  async #all<T>(path: string): Promise<T[]> {
    const all: T[] = [];
    for (let page = 1; ; page += 1) {
      const { result, pages } = await this.#send<T[]>('GET', `${path}${path.includes('?') ? '&' : '?'}per_page=50&page=${page}`);
      all.push(...result);
      if (page >= pages || result.length === 0) return all;
    }
  }

  accounts(): Promise<Account[]> {
    return this.#all('/accounts');
  }

  zones(account: string): Promise<Zone[]> {
    return this.#all(`/zones?account.id=${account}`);
  }

  async email(): Promise<string | null> {
    try {
      return (await this.#call<{ email?: string }>('GET', '/user')).email ?? null;
    } catch {
      return null;
    }
  }

  hyperdriveConfigs(account: string): Promise<HyperdriveConfig[]> {
    return this.#call('GET', `/accounts/${account}/hyperdrive/configs`);
  }

  async createHyperdrive(account: string, name: string, origin: Origin, limit: number): Promise<string> {
    const made = await this.#call<{ id: string }>('POST', `/accounts/${account}/hyperdrive/configs`, {
      name,
      origin: { scheme: 'postgres', ...origin },
      caching: { disabled: true },
      origin_connection_limit: limit,
    });
    return made.id;
  }

  hyperdriveConfig(account: string, id: string): Promise<HyperdriveConfig | null> {
    return this.#found(`/accounts/${account}/hyperdrive/configs/${id}`);
  }

  async updateHyperdrive(account: string, id: string, name: string, origin: Origin, limit: number): Promise<boolean> {
    try {
      await this.#call('PUT', `/accounts/${account}/hyperdrive/configs/${id}`, {
        name,
        origin: { scheme: 'postgres', ...origin },
        caching: { disabled: true },
        origin_connection_limit: limit,
      });
      return true;
    } catch (error) {
      if (error instanceof CloudflareError && error.status === 404) return false;
      throw error;
    }
  }

  async patchHyperdrive(account: string, id: string, patch: { caching?: { disabled: true }; origin_connection_limit?: number }): Promise<void> {
    await this.#call('PATCH', `/accounts/${account}/hyperdrive/configs/${id}`, patch);
  }

  async #found<T>(path: string): Promise<T | null> {
    try {
      return await this.#call<T>('GET', path);
    } catch (error) {
      if (error instanceof CloudflareError && error.status === 404) return null;
      throw error;
    }
  }

  async secretNames(account: string, script: string): Promise<string[] | null> {
    const listed = await this.#found<{ name: string }[]>(`/accounts/${account}/workers/scripts/${script}/secrets`);
    return listed === null ? null : listed.map(({ name }) => name);
  }

  async bindings(account: string, script: string): Promise<Binding[] | null> {
    const settings = await this.#found<{ bindings?: Binding[] }>(`/accounts/${account}/workers/scripts/${script}/settings`);
    return settings === null ? null : (settings.bindings ?? []);
  }

  async workersSubdomain(account: string): Promise<string | null> {
    return (await this.#found<{ subdomain?: string }>(`/accounts/${account}/workers/subdomain`))?.subdomain ?? null;
  }

  createZone(account: string, name: string): Promise<Zone> {
    return this.#call('POST', '/zones', { account: { id: account }, name, type: 'full' });
  }

  async customHostname(zone: string, hostname: string): Promise<CustomHostname | null> {
    const listed = await this.#call<CustomHostname[]>('GET', `/zones/${zone}/custom_hostnames?hostname=${encodeURIComponent(hostname)}`);
    return listed.find((each) => each.hostname === hostname) ?? null;
  }

  customHostnameById(zone: string, id: string): Promise<CustomHostname> {
    return this.#call('GET', `/zones/${zone}/custom_hostnames/${id}`);
  }

  createCustomHostname(zone: string, hostname: string): Promise<CustomHostname> {
    return this.#call('POST', `/zones/${zone}/custom_hostnames`, { hostname, ssl: { method: 'txt', type: 'dv' } });
  }

  revalidate(zone: string, id: string): Promise<CustomHostname> {
    return this.#call('PATCH', `/zones/${zone}/custom_hostnames/${id}`, { ssl: { method: 'txt', type: 'dv' } });
  }

  async fallbackOrigin(zone: string): Promise<FallbackOrigin | null> {
    let found: Partial<FallbackOrigin> | null;
    try {
      found = await this.#found<Partial<FallbackOrigin> | null>(`/zones/${zone}/custom_hostnames/fallback_origin`);
    } catch (error) {
      if (error instanceof CloudflareError && error.codes.includes(1551)) return null;
      throw error;
    }
    return typeof found?.origin === 'string' && found.origin !== '' ? { origin: found.origin, status: found.status } : null;
  }

  async setFallbackOrigin(zone: string, origin: string): Promise<void> {
    await this.#call('PUT', `/zones/${zone}/custom_hostnames/fallback_origin`, { origin });
  }

  async hasDnsRecord(zone: string, name: string): Promise<boolean> {
    return (await this.#call<unknown[]>('GET', `/zones/${zone}/dns_records?name=${encodeURIComponent(name)}`)).length > 0;
  }

  async createOriginlessRecord(zone: string, name: string, comment: string): Promise<void> {
    await this.#call('POST', `/zones/${zone}/dns_records`, { type: 'AAAA', name, content: '100::', proxied: true, comment });
  }

  permissionGroups(): Promise<{ id: string; name: string }[]> {
    return this.#call('GET', '/user/tokens/permission_groups');
  }

  createToken(name: string, policies: TokenPolicy[]): Promise<{ id: string; value: string }> {
    return this.#call('POST', '/user/tokens', { name, policies });
  }

  tokens(): Promise<{ id: string; name: string }[]> {
    return this.#all('/user/tokens');
  }

  async tokenId(): Promise<string | null> {
    try {
      return (await this.#call<{ id?: string }>('GET', '/user/tokens/verify')).id ?? null;
    } catch {
      return null;
    }
  }

  async deleteToken(id: string): Promise<void> {
    await this.#call('DELETE', `/user/tokens/${id}`);
  }

  async may(path: string): Promise<boolean> {
    try {
      await this.#call('GET', path);
      return true;
    } catch (error) {
      if (denied(error)) return false;
      throw error;
    }
  }
}

export type TokenPolicy = { effect: 'allow'; resources: Record<string, '*'>; permission_groups: { id: string }[] };

export function originOf(url: string): Origin {
  const parsed = new URL(url);
  return {
    host: parsed.hostname,
    port: Number(parsed.port || 5432),
    database: urlComponent(parsed.pathname.slice(1)),
    user: urlComponent(parsed.username),
    password: urlComponent(parsed.password),
  };
}

export async function deployWorker(wrangler: Wrangler, config: string, account: string, secrets: Record<string, string>, token: string | null = null): Promise<void> {
  const some = Object.keys(secrets).length > 0;
  const run = await wrangler(['deploy', '-c', config, ...(some ? ['--secrets-file', '/dev/stdin'] : [])], {
    input: some ? JSON.stringify(secrets) : undefined,
    env: { CLOUDFLARE_ACCOUNT_ID: account, ...(token === null ? {} : { CLOUDFLARE_API_TOKEN: token }) },
  });
  if (run.code !== 0) throw new Error(`wrangler could not deploy ${config}: ${said(run)}`);
}
