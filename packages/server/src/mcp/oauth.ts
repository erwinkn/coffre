import type { AuthConfig, McpConfig, McpLimits, SigninConfig } from '@coffre/core/identity';
import { ClientInvalid, clientIdKept, MAX_CLIENT_ID, parseScopes, redirectHost, redirectKind, redirectMatches, type ClientMetadata, type McpScope } from '@coffre/core/mcp';

import type { RegisteredClient } from '../db/queries/mcp.ts';
import { resolveClient, wouldFetch, type Fetching } from './clients.ts';

export function mcpOf(auth: AuthConfig): (SigninConfig & { mcp: McpConfig }) | null {
  return auth.mode === 'signin' && auth.signin.mcp !== null ? (auth.signin as SigninConfig & { mcp: McpConfig }) : null;
}

export const resourceOf = (publicUrl: string) => `${publicUrl}/mcp`;

export class OAuthError extends Error {
  readonly error: string;
  readonly status: number;
  constructor(error: string, description: string, status = 400) {
    super(description);
    this.name = 'OAuthError';
    this.error = error;
    this.status = status;
  }
}

export async function admit(limits: McpLimits, sourceIp: string | null): Promise<void> {
  let passed: boolean;
  try {
    const [source, all] = await Promise.all([limits.perSource.limit({ key: `source:${sourceIp ?? 'unknown'}` }), limits.total.limit({ key: 'total' })]);
    passed = source.success && all.success;
  } catch {
    throw new OAuthError('temporarily_unavailable', 'coffre cannot count requests right now: try again shortly', 503);
  }
  if (!passed) throw new OAuthError('slow_down', 'too many requests: try again in a minute', 429);
}

export function isResource(publicUrl: string, value: string): boolean {
  try {
    const url = new URL(value);
    return url.search === '' && url.hash === '' && `${url.origin}${url.pathname.replace(/\/$/, '')}` === resourceOf(publicUrl);
  } catch {
    return false;
  }
}

export type AuthorizationRequest = {
  client_id?: string;
  redirect_uri?: string;
  response_type?: string;
  code_challenge?: string;
  code_challenge_method?: string;
  state?: string;
  scope?: string;
  resource?: string;
};

export type AuthorizationView =
  | { status: 'invalid'; message: string }
  | { status: 'refused'; message: string; redirect: string }
  | {
      status: 'ready';
      client: { id: string; name: string; host: string | null; registration: 'cimd' | 'dcr' };
      redirectHost: string;
      loopbackOnly: boolean;
      scopes: McpScope[];
      connections: McpScope[][];
      days: number;
    };

export type Checked = { status: 'ready'; client: ClientMetadata; redirectUri: string; challenge: string; scopes: McpScope[] };

const S256_CHALLENGE = /^[A-Za-z0-9_-]{43}$/;
const MOST_REDIRECT = 400;

export async function checkAuthorization(
  mcp: SigninConfig & { mcp: McpConfig },
  fetching: Pick<Fetching, 'transport'>,
  request: AuthorizationRequest,
  registered: RegisteredClient | null,
  sourceIp: string | null,
): Promise<{ status: 'invalid'; message: string } | { status: 'refused'; message: string; redirect: string } | Checked> {
  const clientId = request.client_id ?? '';
  const redirectUri = request.redirect_uri ?? '';
  if (clientId === '') return { status: 'invalid', message: 'The app sent no client_id.' };
  if (redirectUri === '') return { status: 'invalid', message: 'The app sent no redirect_uri.' };
  if (!clientIdKept(clientId)) return { status: 'invalid', message: `The client_id is longer than ${MAX_CLIENT_ID} characters, or holds a NUL or half of a surrogate pair.` };
  let client: ClientMetadata;
  try {
    const { allowLoopback, limits } = mcp.mcp;
    if (wouldFetch(clientId, allowLoopback)) await admit(limits, sourceIp);
    client = await resolveClient({ transport: fetching.transport, allowLoopback }, clientId, registered);
  } catch (error) {
    if (error instanceof ClientInvalid) return { status: 'invalid', message: `${error.message.charAt(0).toUpperCase()}${error.message.slice(1)}.` };
    if (error instanceof OAuthError) return { status: 'invalid', message: error.message };
    throw error;
  }
  if (redirectUri.length > MOST_REDIRECT || !client.redirectUris.some((uri) => redirectMatches(uri, redirectUri))) {
    return { status: 'invalid', message: `${redirectUri} is not one of its redirects.` };
  }
  const refuse = (error: string, message: string) => ({
    status: 'refused' as const,
    message,
    redirect: redirectTo(mcp.publicUrl, redirectUri, request.state, { error, error_description: message }),
  });
  if (request.response_type !== 'code') return refuse('unsupported_response_type', 'coffre answers response_type=code only');
  if (request.code_challenge_method !== 'S256' || !S256_CHALLENGE.test(request.code_challenge ?? '')) {
    return refuse('invalid_request', 'coffre requires PKCE with S256');
  }
  if ((request.state ?? '').length > 1024) return refuse('invalid_request', 'the state is longer than 1024 characters');
  if (request.resource !== undefined && !isResource(mcp.publicUrl, request.resource)) {
    return refuse('invalid_target', `coffre issues tokens for ${resourceOf(mcp.publicUrl)} only`);
  }
  const { scopes, unknown } = parseScopes(request.scope);
  if (unknown.length > 0) return refuse('invalid_scope', `unknown scopes: ${unknown.join(', ')}`);
  return { status: 'ready', client, redirectUri, challenge: request.code_challenge!, scopes };
}

export function readyView(mcp: SigninConfig, checked: Checked, connections: McpScope[][]): Extract<AuthorizationView, { status: 'ready' }> {
  const { client, redirectUri, scopes } = checked;
  return {
    status: 'ready',
    client: { id: client.clientId, name: client.name, host: client.host, registration: client.registration },
    redirectHost: redirectHost(redirectUri),
    loopbackOnly: client.redirectUris.every((uri) => redirectKind(uri) === 'loopback'),
    scopes,
    connections,
    days: mcp.cliSessionDays,
  };
}

export function redirectTo(publicUrl: string, redirectUri: string, state: string | undefined, params: Record<string, string>): string {
  const url = new URL(redirectUri);
  for (const [name, value] of Object.entries(params)) url.searchParams.append(name, value);
  if (state !== undefined && state !== '') url.searchParams.append('state', state);
  url.searchParams.append('iss', publicUrl);
  return url.href;
}
