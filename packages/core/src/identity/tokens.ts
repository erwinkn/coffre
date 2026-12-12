import { createHash, randomBytes } from 'node:crypto';

export type CredentialKind = 'browser' | 'cli' | 'service' | 'personal' | 'handle' | 'workload';

export type TokenKind = CredentialKind | 'enrollment' | 'mcp' | 'mcp-refresh';

const PREFIX: Record<TokenKind, string> = {
  browser: 'coffre_web_',
  cli: 'coffre_cli_',
  service: 'coffre_svc_',
  personal: 'coffre_pat_',
  handle: 'coffre_use_',
  workload: 'coffre_wl_',
  enrollment: 'coffre_enr_',
  mcp: 'coffre_mcp_',
  'mcp-refresh': 'coffre_mcr_',
};

export const COFFRE_TOKEN = new RegExp(`(?:${Object.values(PREFIX).join('|')})[A-Za-z0-9_-]{43}`);
const TOKEN = new RegExp(`^${COFFRE_TOKEN.source}$`);

export function generateToken(kind: TokenKind): string {
  return PREFIX[kind] + randomBytes(32).toString('base64url');
}

export function isCoffreToken(value: string): boolean {
  return TOKEN.test(value);
}

export function tokenKind(token: string): TokenKind | null {
  if (!TOKEN.test(token)) return null;
  return (Object.keys(PREFIX) as TokenKind[]).find((kind) => token.startsWith(PREFIX[kind])) ?? null;
}

export function hashToken(token: string): Buffer {
  return createHash('sha256').update(token, 'utf8').digest();
}

export function tokenHint(token: string): string {
  const prefix = Object.values(PREFIX).find((candidate) => token.startsWith(candidate)) ?? '';
  return `${prefix}…${token.slice(-4)}`;
}
