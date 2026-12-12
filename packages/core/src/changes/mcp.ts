import type { McpScope } from '../mcp.ts';

export type McpChanges = McpConnect | McpToken | McpRevoke | OauthRegister | McpAsk | McpDecide;

export type McpAnswers = {
  'mcp.connect': { connection: string; expiresAt: string };
  'mcp.token': { ended: false; principal: string; connection: string; credential: string; expiresAt: string; scopes: McpScope[] } | { ended: true; connection: string };
  'mcp.revoke': { connection: string };
  'oauth.register': { client: string; createdAt: string };
  'mcp.ask': { approval: string; expiresAt: string };
  'mcp.decide': { approval: string };
};

export type McpUnasked = 'mcp.token' | 'mcp.revoke' | 'oauth.register';

export type McpClient = { id: string; name: string; host: string | null; registration: 'cimd' | 'dcr'; redirectUri: string };

export type McpConnect = { op: 'mcp.connect'; client: McpClient; scopes: McpScope[]; code: string; challenge: string };

export type McpToken = { op: 'mcp.token'; client: string; tokens: { access: string; refresh: string } } & (
  | { grant: 'authorization_code'; code: string; verifier: string; redirectUri: string; minutes: number }
  | { grant: 'refresh_token'; refresh: string; scopes: McpScope[] | null }
);

export type McpRevoke = { op: 'mcp.revoke'; token: string; client: string | null };

export type OauthRegister = { op: 'oauth.register'; name: string; redirectUris: string[] };

export type McpAsk = { op: 'mcp.ask'; tool: string; arguments: string; place: string | null };

export type McpDecide = { op: 'mcp.decide'; approval: string; approve: boolean; digest: string };
