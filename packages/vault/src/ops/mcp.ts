import { parseJson } from '@coffre/core/schemas';
import { createHash, randomUUID } from 'node:crypto';

import { ACCESS_TOKEN_MINUTES, APPROVAL_SECONDS, CODE_SECONDS, isMcpScope, MAX_ASK_ARGUMENTS, MAX_CLIENTS, MAX_CONNECTIONS, MAX_PENDING, MCP_SCOPES, MCP_SHOWS, redirectKind, redirectMatches, scopeString, supersedes, type McpScope } from '@coffre/core/mcp';
import type { Answers, Asked, McpAsk, McpChanges, McpClient, McpDecide, Presented } from '@coffre/core/vault';
import { credentials, mcpApprovals, oauthClients, principals } from '@coffre/db/schema';
import { sql } from 'drizzle-orm';

import { callerParts, ID, mcpCallerFrom, mcpClientOf, refusedTo } from '../caller.ts';
import { amended, part, put, WRITE_MS, type Operation, type Parts, type Seen, type Unsealed, type Write } from '../change.ts';
import type { Fresh, Row } from '../rows.ts';
import type { Deciding } from '../vault.ts';
import { asking, NOWHERE, said } from './asking.ts';
import type { Operations } from './index.ts';
import { HASH, long, presented, text, traced } from './input.ts';
import { onSession } from './services.ts';
import { adopted, by, instancePart, VAULT } from './signin.ts';
import { heldUntil, liveConnection, waiting } from './via.ts';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const CHALLENGE = /^[A-Za-z0-9_-]{43}$/;
const VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/;
const CONNECTION_MINUTES = 365 * 24 * 60;
const MOST_NAME = 100;
const MOST_URI = 400;
const MOST_REDIRECTS = 10;

const redirect = (value: unknown): value is string => {
  if (!long(value, MOST_URI)) return false;
  try {
    redirectKind(value);
    return true;
  } catch {
    return false;
  }
};

const HOST = /^[a-z0-9.-]{1,253}(:[0-9]{1,5})?$/;

const logged = (client: Pick<McpClient, 'id' | 'host' | 'registration'>) =>
  ({ registration: client.registration, client: client.registration === 'dcr' && UUID.test(client.id) ? client.id : null, host: client.host !== null && HOST.test(client.host) ? client.host : null });

const named = (value: unknown): value is string => long(value, MOST_NAME) && value !== '' && value === value.trim() && !/[\p{Cc}\p{Cf}]/u.test(value);

function scopesAsked(value: unknown): McpScope[] | undefined {
  if (!Array.isArray(value) || !value.every((scope) => typeof scope === 'string' && isMcpScope(scope)) || new Set(value).size !== value.length || !value.includes('read')) return undefined;
  return MCP_SCOPES.filter((scope) => value.includes(scope));
}

function clientAsked(value: McpClient | undefined): McpClient | undefined {
  if (typeof value !== 'object' || value === null) return undefined;
  const { id, name, host, registration, redirectUri } = value;
  if (!text(id) || id === '' || !named(name) || !(host === null || (text(host) && host !== '')) || !redirect(redirectUri)) return undefined;
  if (registration === 'dcr' ? !UUID.test(id) || host !== null : registration !== 'cimd') return undefined;
  return { id, name, host, registration, redirectUri };
}

const storedClient = (client: Pick<McpClient, 'id' | 'host' | 'registration' | 'redirectUri'>, scopes: readonly McpScope[]) =>
  JSON.stringify({ id: client.id, host: client.host, registration: client.registration, redirectUri: client.redirectUri, scopes: scopeString(scopes) });

function mcpRow(fields: Pick<Fresh<typeof credentials>, 'id' | 'tokenHash' | 'codeHash' | 'generation' | 'principal' | 'label' | 'createdAt' | 'createdBy' | 'expiresAt' | 'ancestors' | 'client' | 'challenge'>): Fresh<typeof credentials> {
  return {
    kind: 'mcp', tokenHint: null, confirmedAt: null, previousTokenHash: null, identityId: null, scope: null, places: null, lastUsedAt: null, lastUsedIp: null, frozenAt: null, revokedAt: null, revokedBy: null,
    jkt: null, notAfter: null, constraints: null, enrollmentId: null, approvedAt: null, approvedBy: null, run: null, ...fields,
  };
}

const isConnection = (row: Row<typeof credentials>) => row.kind === 'mcp' && row.ancestors === null;

function mcpConnect(input: Presented & McpChanges & { op: 'mcp.connect' }, vault: Deciding): Operation<Parts, Answers['mcp.connect']> {
  const shown = presented(input);
  const client = clientAsked(input.client);
  const scopes = scopesAsked(input.scopes);
  const { code, challenge } = input;
  if (client === undefined || scopes === undefined || !text(code) || !HASH.test(code) || !text(challenge) || !CHALLENGE.test(challenge)) {
    throw new TypeError("a connection names its client (its id, name, host, how it is known and its redirect), the scopes the person granted, `read` among them, its code's SHA-256 and the client's S256 challenge");
  }
  const id = randomUUID();
  const read = {
    ...callerParts(shown.token, NOWHERE),
    theirs: part(credentials, sql`${credentials.principal} = (SELECT c.principal FROM credentials c WHERE c.token_hash = decode(${shown.token.toString('hex')}, 'hex')) AND ${credentials.revokedAt} IS NULL AND ${credentials.client} IS NOT NULL AND ${credentials.ancestors} IS NULL`),
    registered: part(oauthClients, client.registration === 'dcr' ? sql`${oauthClients.id} = ${client.id}::uuid` : sql`false`),
  };
  return {
    read,
    denied: refusedTo('mcp.connect', shown, vault),
    decide(seen: Seen<typeof read>, at: number, unsealed: Unsealed<typeof read>) {
      const caller = asking(seen, shown, vault, at);
      if ('refused' in caller) return caller;
      if (!onSession(caller) || !caller.principal.startsWith('user:')) return { refused: 'no_access' };
      let name = client.name;
      if (client.registration === 'dcr') {
        if (unsealed.registered > 0) return { refused: 'tampered' };
        const [row] = seen.registered;
        const uris = row === undefined || row.revokedAt !== null ? undefined : redirectsOf(row.redirectUris);
        if (uris === undefined) return { refused: 'unknown_client' };
        if (!uris.some((registered) => redirectMatches(registered, client.redirectUri))) return { refused: 'wrong_redirect' };
        name = row!.name;
      }
      if (seen.theirs.filter((row) => row.expiresAt.getTime() > at).length + unsealed.theirs >= MAX_CONNECTIONS) return { refused: 'too_many_connections' };
      const now = new Date(at);
      const expiresAt = new Date(at + CODE_SECONDS * 1000);
      return {
        writes: [put(credentials, mcpRow({
          id, tokenHash: Buffer.from(code, 'hex'), codeHash: Buffer.from(code, 'hex'), generation: caller.credential.generation, principal: caller.principal, label: name, createdAt: now, createdBy: caller.principal,
          expiresAt, ancestors: null, client: storedClient(client, scopes), challenge,
        }))],
        entry: {
          ...by(caller, shown),
          kept: true,
          action: 'mcp.connect',
          objects: [`principal:${caller.principal}`, `credential:${caller.credential.id}`, `credential:${id}`, ...(client.registration === 'dcr' ? [`oauth_client:${client.id}`] : [])],
          detail: { connection: id, ...logged(client), scopes: scopeString(scopes) },
        },
        answer: { connection: id, expiresAt: expiresAt.toISOString() },
      };
    },
  };
}

function redirectsOf(stored: string): string[] | undefined {
  try {
    const uris: unknown = JSON.parse(stored);
    return Array.isArray(uris) && uris.every((uri) => typeof uri === 'string') ? uris : undefined;
  } catch {
    return undefined;
  }
}

function mcpToken(input: Asked<'mcp.token'>): Operation<Parts, Answers['mcp.token']> {
  const from = traced(input);
  const { client, tokens, grant } = input;
  const code = input.grant === 'authorization_code' ? input : undefined;
  const refresh = input.grant === 'refresh_token' ? input : undefined;
  const narrowed = refresh?.scopes === null ? null : scopesAsked(refresh?.scopes);
  const held = code?.code ?? refresh?.refresh;
  if (!text(client) || client === '' || !text(tokens?.access) || !HASH.test(tokens.access) || !text(tokens.refresh) || !HASH.test(tokens.refresh) || !text(held) || !HASH.test(held)
    || new Set([tokens.access, tokens.refresh, held]).size !== 3
    || (code !== undefined && !(text(code.verifier) && VERIFIER.test(code.verifier) && redirect(code.redirectUri) && Number.isInteger(code.minutes) && code.minutes >= 1 && code.minutes <= CONNECTION_MINUTES))
    || (refresh !== undefined && narrowed === undefined) || (code === undefined && refresh === undefined)) {
    throw new TypeError("a client redeems a code, with its PKCE verifier, its redirect and the connection's minutes (365 days at most), or a refresh token, with the scopes it narrows to; for an access token and a refresh token, each by its SHA-256, all three different");
  }
  const proof = code === undefined ? undefined : createHash('sha256').update(code.verifier).digest('base64url');
  const access = randomUUID();
  const hash = sql`decode(${held}, 'hex')`;
  const found = sql`SELECT c.id FROM credentials c WHERE c.token_hash = ${hash} UNION ALL SELECT c.id FROM credentials c WHERE c.previous_token_hash = ${hash}
    UNION ALL SELECT c.id FROM credentials c WHERE c.code_hash = ${hash}`;
  const read = {
    connection: part(credentials, sql`${credentials.id} IN (${found})`),
    member: part(principals, sql`${principals.id} IN (SELECT c.principal FROM credentials c WHERE c.id IN (${found}))`),
    others: part(credentials, code === undefined ? sql`false`
      : sql`${credentials.principal} IN (SELECT c.principal FROM credentials c WHERE c.token_hash = ${hash}) AND ${credentials.revokedAt} IS NULL AND ${credentials.client} IS NOT NULL AND ${credentials.ancestors} IS NULL`),
    instance: instancePart(),
  };
  return {
    read,
    decide(seen: Seen<typeof read>, at: number, unsealed: Unsealed<typeof read>) {
      const before = adopted(seen.instance, unsealed.instance);
      if (before !== undefined) return before;
      if (unsealed.connection + unsealed.member > 0) return { refused: 'tampered' };
      const row = seen.connection.find(isConnection);
      const stored = row && mcpClientOf(row.client);
      if (row === undefined || stored === undefined || row.revokedAt !== null) return { refused: 'unknown_grant' };
      const now = new Date(at);

      if (!row.tokenHash.equals(Buffer.from(held, 'hex'))) {
        if (row.expiresAt.getTime() <= at) return { refused: 'unknown_grant' };
        return {
          writes: [amended(credentials, row, { revokedAt: now, revokedBy: VAULT })],
          entry: {
            kept: true,
            action: 'mcp.disconnect', actor: null, credential: null, request: from.request, ip: from.ip,
            objects: [`credential:${row.id}`, `principal:${row.principal}`],
            detail: { connection: row.id, ...logged(stored), principal: row.principal, reason: grant === 'authorization_code' ? 'code_reused' : 'refresh_reused' },
          },
          answer: { ended: true, connection: row.id },
        };
      }

      if ((row.challenge === null) === (code !== undefined)) return { refused: 'unknown_grant' };
      if (row.expiresAt.getTime() - WRITE_MS <= at) return { refused: 'expired' };
      if (stored.id !== client) return { refused: 'wrong_client' };
      const who = seen.member.find((other) => other.id === row.principal);
      if (who === undefined || who.status !== 'active' || who.generation !== row.generation) return { refused: 'deactivated' };

      let scopes = stored.scopes;
      let ends = row.expiresAt;
      const writes: Write[] = [];
      const superseded: Row<typeof credentials>[] = [];
      if (code !== undefined) {
        if (stored.redirectUri !== code.redirectUri) return { refused: 'wrong_redirect' };
        if (proof !== row.challenge) return { refused: 'wrong_verifier' };
        ends = new Date(at + code.minutes * 60_000);
        writes.push(amended(credentials, row, { tokenHash: Buffer.from(tokens.refresh, 'hex'), challenge: null, expiresAt: ends }));
        for (const other of seen.others) {
          const theirs = mcpClientOf(other.client);
          if (other.id === row.id || !isConnection(other) || other.challenge !== null || other.expiresAt.getTime() <= at || theirs?.id !== stored.id || !supersedes(scopes, theirs.scopes)) continue;
          superseded.push(other);
          writes.push(amended(credentials, other, { revokedAt: now, revokedBy: row.principal }));
        }
      } else {
        if (narrowed !== null && narrowed!.some((scope) => !stored.scopes.includes(scope))) return { refused: 'invalid_scope' };
        scopes = narrowed ?? stored.scopes;
        writes.push(amended(credentials, row, { tokenHash: Buffer.from(tokens.refresh, 'hex'), previousTokenHash: Buffer.from(held, 'hex') }));
      }
      const expiresAt = new Date(Math.min(at + ACCESS_TOKEN_MINUTES * 60_000, ends.getTime()));
      writes.push(put(credentials, mcpRow({
        id: access, tokenHash: Buffer.from(tokens.access, 'hex'), generation: row.generation, principal: row.principal, label: row.label, createdAt: now, createdBy: row.principal,
        codeHash: null, expiresAt, ancestors: JSON.stringify([row.id]), client: JSON.stringify({ ...(parseJson(row.client!) as object), scopes: scopeString(scopes) }), challenge: null,
      })));
      return {
        writes,
        until: row.expiresAt.getTime() - WRITE_MS,
        entry: {
          kept: superseded.length > 0,
          action: 'mcp.token', actor: row.principal, credential: row.id, request: from.request, ip: from.ip,
          objects: [`principal:${row.principal}`, `credential:${row.id}`, `credential:${access}`, ...superseded.map((other) => `credential:${other.id}`)],
          detail: { connection: row.id, ...logged(stored), grant, credential: access, scopes: scopeString(scopes), ...(superseded.length > 0 ? { superseded: superseded.map((other) => other.id) } : {}) },
        },
        answer: { ended: false, principal: row.principal, connection: row.id, credential: access, expiresAt: expiresAt.toISOString(), scopes },
      };
    },
  };
}

function mcpRevoke(input: Asked<'mcp.revoke'>): Operation<Parts, Answers['mcp.revoke']> {
  const from = traced(input);
  const { token, client } = input;
  if (!text(token) || !HASH.test(token) || !(client === null || (text(client) && client !== ''))) {
    throw new TypeError("a client gives back a token by its SHA-256, with its client's id or none");
  }
  const hash = sql`decode(${token}, 'hex')`;
  const read = {
    presented: part(credentials, sql`${credentials.tokenHash} = ${hash}`),
    connection: part(credentials, sql`${credentials.id} = (SELECT (c.ancestors::jsonb ->> 0)::uuid FROM credentials c WHERE c.token_hash = ${hash} AND c.kind = 'mcp' AND c.ancestors ~ '^[[]"${ID}"[]]$')`),
    instance: instancePart(),
  };
  return {
    read,
    decide(seen: Seen<typeof read>, at: number, unsealed: Unsealed<typeof read>) {
      const before = adopted(seen.instance, unsealed.instance);
      if (before !== undefined) return before;
      if (unsealed.presented + unsealed.connection > 0) return { refused: 'tampered' };
      const live = (row: Row<typeof credentials>) => row.kind === 'mcp' && row.revokedAt === null && row.expiresAt.getTime() > at;
      const [shown] = seen.presented;
      const row = shown === undefined || !live(shown) ? undefined
        : shown.ancestors === null ? shown
          : seen.connection.find((above) => isConnection(above) && above.principal === shown.principal);
      const stored = row && mcpClientOf(row.client);
      if (row === undefined || stored === undefined || !live(row) || row.challenge !== null || (client !== null && client !== stored.id)) return { refused: 'unknown_grant' };
      return {
        writes: [amended(credentials, row, { revokedAt: new Date(at), revokedBy: row.principal })],
        entry: {
          kept: true,
          action: 'mcp.disconnect', actor: row.principal, credential: shown!.id, request: from.request, ip: from.ip,
          objects: [`principal:${row.principal}`, `credential:${row.id}`, ...(shown!.id === row.id ? [] : [`credential:${shown!.id}`])],
          detail: { connection: row.id, ...logged(stored), reason: 'revoked' },
        },
        answer: { connection: row.id },
      };
    },
  };
}

function oauthRegister(input: Asked<'oauth.register'>): Operation<Parts, Answers['oauth.register']> {
  const from = traced(input);
  const { name } = input;
  const uris = Array.isArray(input.redirectUris) ? [...input.redirectUris] : undefined;
  if (!named(name) || uris === undefined || uris.length === 0 || uris.length > MOST_REDIRECTS || !uris.every(redirect) || new Set(uris).size !== uris.length) {
    throw new TypeError(`a client registers with a name of ${MOST_NAME} characters at most, and 1 to ${MOST_REDIRECTS} redirects, each HTTPS or HTTP on loopback, each once`);
  }
  const id = randomUUID();
  const read = {
    last: part(oauthClients, sql`${oauthClients.id} = (SELECT o.id FROM oauth_clients o ORDER BY o.id OFFSET ${MAX_CLIENTS - 1} LIMIT 1)`),
    instance: instancePart(),
  };
  return {
    read,
    decide(seen: Seen<typeof read>, at: number, unsealed: Unsealed<typeof read>) {
      const before = adopted(seen.instance, unsealed.instance);
      if (before !== undefined) return before;
      if (seen.last.length + unsealed.last > 0) return { refused: 'full' };
      const now = new Date(at);
      return {
        writes: [put(oauthClients, { id, name, redirectUris: JSON.stringify(uris), createdAt: now, createdIp: from.ip, revokedAt: null })],
        entry: {
          kept: false,
          action: 'oauth.register', actor: null, credential: null, request: from.request, ip: from.ip,
          objects: [`oauth_client:${id}`],
          detail: { client: id, redirects: uris.length },
        },
        answer: { client: id, createdAt: now.toISOString() },
      };
    },
  };
}

const TOOL = /^[a-z][a-z_]{0,63}$/;
const PLACE = /^[a-z0-9][a-z0-9-]{0,62}(\/[a-z0-9][a-z0-9-]{0,62}(\/[A-Za-z_][A-Za-z0-9_]{0,127})?)?$/;
function argumentsAsked(value: unknown): boolean {
  if (!long(value, MAX_ASK_ARGUMENTS)) return false;
  try {
    const parsed: unknown = JSON.parse(value);
    return typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed);
  } catch {
    return false;
  }
}

function mcpAsk(input: Presented & McpAsk, vault: Deciding): Operation<Parts, Answers['mcp.ask']> {
  const shown = presented(input);
  const { tool, place } = input;
  const args = input.arguments;
  if (!text(tool) || !TOOL.test(tool) || !argumentsAsked(args) || !(place === null || (text(place) && PLACE.test(place)))) {
    throw new TypeError("an approval asks for a tool by its name, with its arguments as a JSON object of 4,096 characters at most, and the place it is about or none");
  }
  const digest = createHash('sha256').update(`[${JSON.stringify(tool)},${args}]`).digest();
  const id = randomUUID();
  const hash = sql`decode(${shown.token.toString('hex')}, 'hex')`;
  const read = {
    ...callerParts(shown.token, NOWHERE),
    open: part(mcpApprovals, sql`${mcpApprovals.id} IN (SELECT a.id FROM mcp_approvals a WHERE a.status = 'pending' AND a.connection_id =
      (SELECT (c.ancestors::jsonb ->> 0)::uuid FROM credentials c WHERE c.token_hash = ${hash} AND c.kind = 'mcp' AND c.ancestors ~ '^[[]"${ID}"[]]$')
      ORDER BY a.expires_at DESC LIMIT ${MAX_PENDING})`),
  };
  return {
    read,
    decide(seen: Seen<typeof read>, at: number) {
      const caller = mcpCallerFrom(seen, shown, vault, at);
      if (caller === null) return { refused: 'unauthenticated' };
      const connection = caller.mcp.connection.id;
      const open = seen.open.filter((row) => row.connectionId === connection && row.status === 'pending' && row.expiresAt.getTime() > at);
      if (open.some((row) => row.digest.equals(digest))) return { refused: 'pending' };
      if (open.length >= MAX_PENDING) return { refused: 'full' };
      const expiresAt = new Date(at + APPROVAL_SECONDS * 1000);
      return {
        writes: [put(mcpApprovals, {
          id, connectionId: connection, tool, arguments: args, digest, status: 'pending', outcome: null,
          createdAt: new Date(at), expiresAt, decidedAt: null,
        })],
        entry: said('mcp.ask', caller, shown, [`credential:${connection}`, `mcp_approval:${id}`], { approval: id, connection, tool, names: place === null ? [] : [place], digest: digest.toString('hex') }),
        answer: { approval: id, expiresAt: expiresAt.toISOString() },
      };
    },
  };
}

function mcpDecide(input: Presented & McpDecide, vault: Deciding): Operation<Parts, Answers['mcp.decide']> {
  const shown = presented(input);
  const { approval, approve, digest } = input;
  if (!text(approval) || !UUID.test(approval) || typeof approve !== 'boolean' || !text(digest) || !HASH.test(digest)) {
    throw new TypeError("an approval is decided by its id, approved or not, with the digest the page rendered");
  }
  const action = approve ? 'mcp.approve' : 'mcp.deny';
  const read = {
    ...callerParts(shown.token, NOWHERE),
    approval: part(mcpApprovals, sql`${mcpApprovals.id} = ${approval}::uuid`),
    connection: part(credentials, sql`${credentials.id} = (SELECT a.connection_id FROM mcp_approvals a WHERE a.id = ${approval}::uuid)`),
  };
  return {
    read,
    denied: refusedTo(action, shown, vault, { objects: () => [`mcp_approval:${approval}`] }),
    decide(seen: Seen<typeof read>, at: number) {
      const caller = asking(seen, shown, vault, at);
      if ('refused' in caller) return caller;
      if (!onSession(caller) || caller.credential.kind !== 'browser') return { refused: 'no_access' };
      const [row] = seen.approval;
      const [connection] = seen.connection;
      if (row === undefined || connection === undefined || connection.principal !== caller.principal || !waiting(row, connection.id, digest, at)) return { refused: 'unknown_approval' };
      if (!liveConnection(connection, caller.principal, caller.credential.generation, at)) return { refused: 'disconnected' };
      if (approve && !MCP_SHOWS.includes(row.tool)) return { refused: 'unknown_approval' };
      return {
        writes: [amended(mcpApprovals, row, { status: approve ? 'approved' : 'denied', decidedAt: new Date(at) })],
        until: Math.min(heldUntil(row), heldUntil(connection)),
        entry: said(action, caller, shown, [`credential:${connection.id}`, `mcp_approval:${row.id}`], { approval: row.id, connection: connection.id, tool: row.tool, digest }),
        answer: { approval: row.id },
      };
    },
  };
}

export const mcpOperations: Operations<McpChanges> = {
  'mcp.connect': mcpConnect,
  'mcp.token': mcpToken,
  'mcp.revoke': mcpRevoke,
  'oauth.register': oauthRegister,
  'mcp.ask': mcpAsk,
  'mcp.decide': mcpDecide,
};
