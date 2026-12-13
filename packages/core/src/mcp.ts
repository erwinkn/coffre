import type { JsonObject } from '@coffre/client';
export const MCP_SCOPES = ['read', 'write', 'reveal', 'manage-access'] as const;

export type McpScope = (typeof MCP_SCOPES)[number];

export const MCP_SCOPE_INFO: Record<McpScope, { label: string; description: string }> = {
  read: {
    label: 'Read',
    description: 'Projects, environments, key names, history, access and the audit log. Never a value.',
  },
  write: {
    label: 'Write',
    description: 'Set, generate, rename, archive and restore secrets; create projects and environments. Each change waits for your approval on coffre.',
  },
  reveal: {
    label: 'Reveal values',
    description: 'Secret values, sent to the app.',
  },
  'manage-access': {
    label: 'Manage access',
    description: 'Grants, members, service tokens and trusted workloads. Each change waits for your approval on coffre.',
  },
};

export const CODE_SECONDS = 60;
export const ACCESS_TOKEN_MINUTES = 60;
export const MAX_CONNECTIONS = 20;
export const MAX_CLIENTS = 10_000;
export const APPROVAL_SECONDS = 5 * 60;
export const MAX_PENDING = 5;
export const MAX_ASK_ARGUMENTS = 4096;
export const MCP_SHOWS: readonly string[] = ['show_secret_value'];

const IGNORED_SCOPES = new Set(['offline_access']);

export function isMcpScope(value: string): value is McpScope {
  return (MCP_SCOPES as readonly string[]).includes(value);
}

export function parseScopes(value: string | null | undefined): { scopes: McpScope[]; unknown: string[] } {
  const asked = new Set((value ?? '').split(' ').filter((scope) => scope !== '' && !IGNORED_SCOPES.has(scope)));
  const unknown = [...asked].filter((scope) => !isMcpScope(scope));
  return { scopes: MCP_SCOPES.filter((scope) => scope === 'read' || asked.has(scope)), unknown };
}

export function scopeString(scopes: Iterable<McpScope>): string {
  const held = new Set(scopes);
  return MCP_SCOPES.filter((scope) => held.has(scope)).join(' ');
}

export function grantedScopes(chosen: readonly string[]): McpScope[] {
  const picked = new Set(chosen);
  return MCP_SCOPES.filter((scope) => scope === 'read' || picked.has(scope));
}

export function supersedes(granted: readonly McpScope[], held: readonly McpScope[]): boolean {
  return held.every((scope) => granted.includes(scope)) && granted.some((scope) => !held.includes(scope));
}

export class ClientInvalid extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ClientInvalid';
  }
}

const LOOPBACK_HOSTS = new Set(['127.0.0.1', '[::1]', 'localhost']);

export type RedirectKind = 'https' | 'loopback';

export function redirectKind(value: string): RedirectKind {
  if (/[\0\p{Cs}]/u.test(value)) throw new ClientInvalid('a redirect holds a NUL or half of a surrogate pair');
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new ClientInvalid(`${value} is not a URL`);
  }
  if (url.username !== '' || url.password !== '') throw new ClientInvalid(`${value} carries a user or password`);
  if (url.hash !== '' || value.includes('#')) throw new ClientInvalid(`${value} has a fragment`);
  if (url.protocol === 'https:') return 'https';
  if (url.protocol === 'http:' && LOOPBACK_HOSTS.has(url.hostname)) return 'loopback';
  throw new ClientInvalid(`${value} is neither HTTPS nor HTTP on loopback (127.0.0.1, [::1] or localhost)`);
}

export function redirectMatches(registered: string, requested: string): boolean {
  let a: URL;
  let b: URL;
  try {
    redirectKind(requested);
    a = new URL(registered);
    b = new URL(requested);
  } catch {
    return false;
  }
  if (a.protocol === 'http:' && LOOPBACK_HOSTS.has(a.hostname)) {
    return b.protocol === 'http:' && a.hostname === b.hostname && a.pathname === b.pathname && a.search === b.search;
  }
  return a.href === b.href;
}

export function redirectHost(value: string): string {
  const url = new URL(value);
  return redirectKind(value) === 'loopback' ? 'localhost' : url.host;
}

export type ClientMetadata = {
  clientId: string;
  name: string;
  host: string | null;
  redirectUris: string[];
  registration: 'cimd' | 'dcr';
};

const MAX_REDIRECTS = 10;
const MAX_NAME = 100;
export const MAX_CLIENT_ID = 256;

export const clientIdKept = (value: string): boolean => value.length <= MAX_CLIENT_ID && !/[\0\p{Cs}]/u.test(value);

export function isClientIdUrl(value: string, options: { allowLoopback: boolean }): boolean {
  if (!value.startsWith('https://') && !(options.allowLoopback && value.startsWith('http://'))) return false;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  if (url.href !== value || url.pathname === '/' || url.search !== '' || url.hash !== '') return false;
  if (url.username !== '' || url.password !== '' || /\/\.\.?(\/|$)/.test(url.pathname)) return false;
  return url.protocol === 'https:' || LOOPBACK_HOSTS.has(url.hostname);
}

export function clientFromDocument(clientId: string, document: unknown): ClientMetadata {
  if (typeof document !== 'object' || document === null || Array.isArray(document)) {
    throw new ClientInvalid('the client metadata document is not a JSON object');
  }
  const fields = document as JsonObject;
  if (fields.client_id !== clientId) throw new ClientInvalid('the client metadata document names another client_id than its own URL');
  const method = fields.token_endpoint_auth_method;
  if (method !== undefined && method !== 'none') {
    throw new ClientInvalid(`the client authenticates with ${typeof method === 'string' ? method : JSON.stringify(method)}; coffre takes public clients only, with PKCE`);
  }
  const host = new URL(clientId).host;
  const uris = redirectList(fields.redirect_uris);
  for (const uri of uris) {
    if (redirectKind(uri) === 'https' && new URL(uri).host !== host) {
      throw new ClientInvalid(`${uri} is not on ${host}, where the client's metadata document is`);
    }
  }
  return { clientId, name: clientName(fields.client_name, host), host, redirectUris: uris, registration: 'cimd' };
}

export function registrationRedirects(value: unknown): { kept: string[]; dropped: string[] } {
  if (!Array.isArray(value) || value.length === 0 || value.length > MAX_REDIRECTS || value.some((uri) => typeof uri !== 'string' || uri.length > 400)) {
    throw new ClientInvalid(`redirect_uris must list 1 to ${MAX_REDIRECTS} URLs`);
  }
  const kept: string[] = [];
  const dropped: string[] = [];
  for (const uri of value as string[]) {
    try {
      redirectKind(uri);
      if (!kept.includes(uri)) kept.push(uri);
    } catch {
      dropped.push(uri);
    }
  }
  if (kept.length === 0) throw new ClientInvalid(`none of the redirect_uris is HTTPS or HTTP on loopback: ${dropped.join(', ')}`);
  return { kept, dropped };
}

export function clientName(value: unknown, fallback: string): string {
  const own = typeof value === 'string' ? value.replace(/[\p{Cc}\p{Cf}\p{Cs}]/gu, '').trim() : '';
  return (own === '' ? fallback : own).slice(0, MAX_NAME).replace(/[\uD800-\uDBFF]$/, '').trim();
}

function redirectList(value: unknown): string[] {
  if (!Array.isArray(value) || value.length === 0 || value.length > MAX_REDIRECTS || value.some((uri) => typeof uri !== 'string')) {
    throw new ClientInvalid(`the client metadata document must list 1 to ${MAX_REDIRECTS} redirect_uris`);
  }
  for (const uri of value as string[]) redirectKind(uri);
  return value as string[];
}
