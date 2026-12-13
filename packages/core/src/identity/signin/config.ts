import { GitHubApp, pkcs8Of, type GitHubAppOptions } from '../github-app.ts';
import type { WorkloadAlert } from '../workloads.ts';
import { GitHubSigninProvider } from './github.ts';
import { OidcSigninProvider } from './oidc.ts';
import type { SigninBrand, SigninProvider } from './types.ts';

type ProviderBase = {
  id: string;
  label: string;
  brand: SigninBrand;
  clientId: string;
  clientSecret: string;
};

export type OidcProviderConfig = ProviderBase & {
  issuer: string;
  scopes: string[];
  authorizationParams: Record<string, string>;
  hostedDomain: string | null;
};

export type GitHubProviderConfig = ProviderBase & {
  webUrl: string;
  apiUrl: string;
  organization: string | null;
};

export type SigninPage = {
  title: string;
  note: string | null;
};

export type SigninConfig = {
  publicUrl: string;
  providers: SigninProvider[];
  page: SigninPage;
  browserSessionHours: number;
  cliSessionDays: number;
  workloads: WorkloadsConfig | null;
  mcp: McpConfig | null;
};

export type WorkloadsOptions = {
  limits: WorkloadLimits;
  allowLoopbackIssuersForDevelopment?: boolean;
  github?: GitHubApp;
  useOnly?: boolean;
  noReads?: boolean;
  alert?: ((alert: WorkloadAlert) => Promise<void>) | ((alert: WorkloadAlert) => void);
};

export type RateLimiter = { limit(options: { key: string }): Promise<{ success: boolean }> };

export type WorkloadLimits = { perSource: RateLimiter; total: RateLimiter };

export type WorkloadsConfig = {
  allowLoopback: boolean;
  limits: WorkloadLimits;
  github: GitHubApp | null;
  useOnly: boolean;
  noReads: boolean;
  alert: (((alert: WorkloadAlert) => Promise<void>) | ((alert: WorkloadAlert) => void)) | null;
};

export type McpOptions = {
  limits: McpLimits;
  allowLoopbackClientsForDevelopment?: boolean;
};

export type McpLimits = { perSource: RateLimiter; perConnection: RateLimiter; total: RateLimiter };

export type McpConfig = { allowLoopback: boolean; limits: McpLimits };

const PROVIDER_ID = /^[a-z0-9][a-z0-9-]{0,31}$/;
const BRANDS: readonly SigninBrand[] = ['github', 'google', 'microsoft', 'oidc'];

type Credentials = { clientId: string; clientSecret: string };

function checkId(id: string): string {
  if (typeof id !== 'string' || !PROVIDER_ID.test(id)) {
    throw new Error(
      `sign-in provider id "${id}" must be 1-32 lowercase letters, digits or dashes`,
    );
  }
  return id;
}

function credentials(id: string, options: Credentials): Credentials {
  if (!options.clientId || !options.clientSecret) {
    throw new Error(`sign-in provider ${id} needs a client id and a client secret`);
  }
  return { clientId: options.clientId, clientSecret: options.clientSecret };
}

export function oidc(options: OidcOptions): OidcSigninProvider {
  return new OidcSigninProvider(oidcConfig(options));
}

type OidcOptions = Credentials & {
  id: string;
  label: string;
  issuer: string;
  scopes?: string[];
  authorizationParams?: Record<string, string>;
};

function oidcConfig(options: OidcOptions): OidcProviderConfig {
  const id = checkId(options.id);
  return {
    id,
    label: options.label,
    brand: 'oidc',
    ...credentials(id, options),
    issuer: issuerUrl(options.issuer, `sign-in provider ${id}`),
    scopes: options.scopes ?? ['openid', 'email', 'profile'],
    authorizationParams: options.authorizationParams ?? {},
    hostedDomain: null,
  };
}

function platform(options: Credentials & { id?: string; label?: string }, name: 'Google' | 'Microsoft', issuer: string, domain: string | null = null) {
  return oidcConfig({
    id: options.id ?? name.toLowerCase(), label: options.label ?? name, issuer,
    clientId: options.clientId, clientSecret: options.clientSecret,
    authorizationParams: domain ? { hd: domain, prompt: 'select_account' } : { prompt: 'select_account' },
  });
}

export function google(
  options: Credentials & { id?: string; label?: string; domain?: string },
): OidcSigninProvider {
  const domain = options.domain?.trim().toLowerCase() || null;
  return new OidcSigninProvider({
    ...platform(options, 'Google', 'https://accounts.google.com', domain),
    brand: 'google',
    hostedDomain: domain,
  });
}

const TENANT_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function microsoft(
  options: Credentials & { id?: string; label?: string; tenant: string },
): OidcSigninProvider {
  const tenant = options.tenant.trim();
  if (!TENANT_ID.test(tenant)) {
    throw new Error(
      'the Microsoft sign-in tenant must be the directory (tenant) ID, a GUID, not a domain or "common"',
    );
  }
  return new OidcSigninProvider({
    ...platform(options, 'Microsoft', `https://login.microsoftonline.com/${tenant.toLowerCase()}/v2.0`),
    brand: 'microsoft',
  });
}

export function github(
  options: { id?: string; label?: string; organization?: string } & (
    | (Credentials & { webUrl?: string; apiUrl?: string })
    | { app: GitHubApp }
  ),
): GitHubSigninProvider {
  const id = checkId(options.id ?? 'github');
  const how = ((): Credentials & { webUrl?: string; apiUrl?: string } => {
    if (!('app' in options)) return options;
    const client = options.app instanceof GitHubApp ? options.app.signinClient() : null;
    if (client === null) {
      throw new Error(`sign-in provider ${id} signs in with the GitHub App's OAuth client: githubApp({ appId, privateKey, clientId, clientSecret })`);
    }
    return { ...client, webUrl: options.app.webUrl, apiUrl: options.app.apiUrl };
  })();
  return new GitHubSigninProvider({
    id,
    label: options.label ?? 'GitHub',
    brand: 'github',
    ...credentials(id, how),
    webUrl: baseUrl(how.webUrl ?? 'https://github.com', `sign-in provider ${id} web URL`),
    apiUrl: baseUrl(how.apiUrl ?? 'https://api.github.com', `sign-in provider ${id} API URL`),
    organization: options.organization?.trim() || null,
  });
}

export function githubApp(options: GitHubAppOptions): GitHubApp {
  const appId = String(options.appId ?? '').trim();
  if (!/^[1-9][0-9]{0,19}$/.test(appId)) throw new Error('githubApp(…).appId must be the app\'s numeric ID (its settings page, "App ID"), not its client ID');
  const [clientId, clientSecret] = [options.clientId?.trim() || null, options.clientSecret || null];
  if ((clientId === null) !== (clientSecret === null)) {
    throw new Error('githubApp(…) takes its OAuth client whole, clientId and clientSecret, or neither');
  }
  return new GitHubApp({
    appId,
    pkcs8: pkcs8Of(options.privateKey),
    webUrl: baseUrl(options.webUrl ?? 'https://github.com', 'githubApp(…).webUrl'),
    apiUrl: baseUrl(options.apiUrl ?? 'https://api.github.com', 'githubApp(…).apiUrl'),
    ...(clientId === null || clientSecret === null ? {} : { client: { clientId, clientSecret } }),
  });
}

function isLoopback(url: URL): boolean {
  return url.hostname === '127.0.0.1' || url.hostname === 'localhost' || url.hostname === '[::1]';
}

function checkedUrl(value: string, what: string): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${what} must be an absolute URL`);
  }
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLoopback(url))) {
    throw new Error(`${what} must use HTTPS`);
  }
  if (url.username !== '' || url.password !== '' || url.search !== '' || url.hash !== '') {
    throw new Error(`${what} must not carry credentials, a query or a fragment`);
  }
  return url;
}

function issuerUrl(value: string, what: string): string {
  checkedUrl(value, `${what} issuer`);
  return value.endsWith('/') ? value.slice(0, -1) : value;
}

function baseUrl(value: string, what: string): string {
  const url = checkedUrl(value, what);
  return url.href.endsWith('/') ? url.href.slice(0, -1) : url.href;
}

export function publicOrigin(value: string): string {
  const url = checkedUrl(value, 'the public URL');
  if (url.pathname !== '/') {
    throw new Error('the public URL must be an origin, with no path');
  }
  return url.origin;
}

export function defineSignin(options: {
  publicUrl: string;
  providers: SigninProvider[];
  page?: { title?: string; note?: string };
  browserSessionHours?: number;
  cliSessionDays?: number;
  workloads?: WorkloadsOptions;
  mcp?: McpOptions;
}): SigninConfig {
  if (options.providers.length === 0) {
    throw new Error('sign-in needs at least one provider');
  }
  const seen = new Set<string>();
  for (const provider of options.providers) {
    checkProvider(provider);
    if (seen.has(provider.id)) throw new Error(`sign-in provider id "${provider.id}" is used twice`);
    seen.add(provider.id);
  }
  return {
    publicUrl: publicOrigin(options.publicUrl),
    providers: options.providers,
    page: {
      title: options.page?.title ?? 'Sign in to coffre',
      note: options.page?.note ?? null,
    },
    browserSessionHours: lifetime(options.browserSessionHours, 'browserSessionHours', 12, 24 * 7),
    cliSessionDays: lifetime(options.cliSessionDays, 'cliSessionDays', 30, 365),
    workloads: options.workloads === undefined ? null : workloadsConfig(options.workloads, publicOrigin(options.publicUrl)),
    mcp: options.mcp === undefined ? null : mcpConfig(options.mcp, publicOrigin(options.publicUrl)),
  };
}

function mcpConfig(options: McpOptions, publicUrl: string): McpConfig {
  const limiter = (value: unknown) => typeof (value as RateLimiter | undefined)?.limit === 'function';
  if (!limiter(options.limits?.perSource) || !limiter(options.limits?.perConnection) || !limiter(options.limits?.total)) {
    throw new Error(
      'mcp needs its limits, per source, per connection and in total: on Workers, three rate-limiting bindings; on Node, processLimits()',
    );
  }
  const loopback = options.allowLoopbackClientsForDevelopment === true;
  if (loopback && !isLoopback(new URL(publicUrl))) {
    throw new Error(
      `mcp.allowLoopbackClientsForDevelopment is for an instance on loopback, and ${publicUrl} is not one: turn it off`,
    );
  }
  return { allowLoopback: loopback, limits: options.limits };
}

function workloadsConfig(options: WorkloadsOptions, publicUrl: string): WorkloadsConfig {
  const limiter = (value: unknown) => typeof (value as RateLimiter | undefined)?.limit === 'function';
  if (!limiter(options.limits?.perSource) || !limiter(options.limits?.total)) {
    throw new Error(
      'workloads need their limits, per source and in total: on Workers, two rate-limiting bindings; on Node, processLimits()',
    );
  }
  const loopback = options.allowLoopbackIssuersForDevelopment === true;
  if (loopback && !isLoopback(new URL(publicUrl))) {
    throw new Error(
      `workloads.allowLoopbackIssuersForDevelopment is for an instance on loopback, and ${publicUrl} is not one: turn it off`,
    );
  }
  const app = options.github;
  if (app !== undefined && !(app instanceof GitHubApp)) {
    throw new Error('workloads.github is the deployment\'s GitHub App: githubApp({ appId, privateKey })');
  }
  if (app !== undefined && app.apiUrl !== 'https://api.github.com' && !isLoopback(new URL(app.apiUrl))) {
    throw new Error('workloads.github is for github.com: GitHub Enterprise Server is not supported yet; sign in with its app, and leave workloads.github out');
  }
  for (const flag of ['useOnly', 'noReads'] as const) {
    if (options[flag] !== undefined && typeof options[flag] !== 'boolean') throw new Error(`workloads.${flag} is true or false`);
  }
  if (options.alert !== undefined && typeof options.alert !== 'function') throw new Error('workloads.alert is a function, given each alert');
  return {
    allowLoopback: loopback,
    limits: options.limits,
    github: app ?? null,
    useOnly: options.useOnly === true,
    noReads: options.noReads === true,
    alert: options.alert ?? null,
  };
}

function checkProvider(provider: SigninProvider): void {
  checkId(provider?.id);
  if (typeof provider.issuer !== 'string' || provider.issuer.trim() === '') {
    throw new Error(`sign-in provider ${provider.id} needs a stable issuer`);
  }
  if (typeof provider.label !== 'string' || provider.label.trim() === '') {
    throw new Error(`sign-in provider ${provider.id} needs a label`);
  }
  if (!BRANDS.includes(provider.brand)) {
    throw new Error(`sign-in provider ${provider.id}'s brand must be one of ${BRANDS.join(', ')}`);
  }
  if (typeof provider.start !== 'function' || typeof provider.finish !== 'function') {
    throw new Error(`sign-in provider ${provider.id} needs start() and finish()`);
  }
}

export function lifetime(value: number | undefined, name: string, fallback: number, max: number): number {
  if (value === undefined) return fallback;
  if (!Number.isFinite(value) || value <= 0 || value > max) {
    throw new Error(`${name} must be a number above 0 and at most ${max}`);
  }
  return value;
}
