import type { AuditEntryView, CoffreClient, CoffreError, JsonObject } from '@coffre/client';

import { jsonRequest } from '../browser.ts';
import type { Loaded } from '../chrome.ts';
import type { Deployment } from '../harness.ts';
import { expect, PUBLISHED_SECONDS, refused, until } from '../report.ts';

export type RefusalMatch = { status?: number | readonly number[]; reason?: string; code?: string; message?: string };

export async function expectRefused(what: string, call: Promise<unknown>, match?: RefusalMatch): Promise<CoffreError> {
  const error = await refused(what, call);
  if (match?.status !== undefined) {
    const allowed = Array.isArray(match.status) ? match.status : [match.status];
    expect(allowed.includes(error.status), match.message ?? `${what}, or was refused with ${error.status}, not ${allowed.join('/')}`, error);
  }
  if (match?.reason !== undefined) expect(error.reason === match.reason, match.message ?? `${what}, or was refused for another reason`, error);
  if (match?.code !== undefined) expect(error.code === match.code, match.message ?? `${what}, or was refused with ${error.code}, not ${match.code}`, error);
  return error;
}

export async function expectMatrix(cases: readonly (readonly [string, () => Promise<object | void>, RefusalMatch?])[]): Promise<void> {
  for (const [what, call, match] of cases) await expectRefused(what, call(), match);
}

function sorted<T>(value: T) {
  if (Array.isArray(value) || value === null || typeof value !== 'object') return value;
  return Object.fromEntries(Object.entries(value).sort(([a], [b]) => (a < b ? -1 : 1)));
}

export function sameJson(a: unknown, b: unknown): boolean {
  return JSON.stringify(sorted(a)) === JSON.stringify(sorted(b));
}

export async function readJson(response: Response): Promise<JsonObject> {
  const text = await response.text();
  try {
    return JSON.parse(text) as JsonObject;
  } catch {
    return { text };
  }
}

export async function awaitAudit(
  api: CoffreClient,
  query: Parameters<CoffreClient['audit']['list']>[0],
  what: string,
  ready: (entries: AuditEntryView[]) => boolean,
): Promise<AuditEntryView[]> {
  let entries: AuditEntryView[] = [];
  await until(what, async () => {
    ({ entries } = await api.audit.list(query));
    return ready(entries);
  }, PUBLISHED_SECONDS).catch(() => undefined);
  return entries;
}

export function expectNoCanaries(text: string, canaries: Readonly<Record<string, string>>, message: string, detail?: unknown): void {
  expect(!Object.values(canaries).some((value) => text.includes(value)), message, detail);
}

export function expectCleanPage(loaded: Loaded, what: string, ignore?: RegExp): void {
  const errors = loaded.errors.filter((error) => ignore === undefined || !ignore.test(error));
  expect(errors.length === 0, `${what} reported errors in the browser`, errors.join('\n'));
}

export const MCP_ENVELOPE = { 'io.modelcontextprotocol/protocolVersion': '2026-07-28', 'io.modelcontextprotocol/clientCapabilities': {} } as const;

export function mcpRequest(deployment: Deployment, headers: Record<string, string>, method = 'server/discover', params: JsonObject = {}): Promise<Response> {
  return fetch(`${deployment.origin}/mcp`, jsonRequest('POST', { jsonrpc: '2.0', id: 1, method, params }, { accept: 'application/json, text/event-stream', ...headers }));
}

export function mcpClient(deployment: Deployment, access: string) {
  return {
    async call(method: string, params: JsonObject = {}, name?: string, capabilities: JsonObject = {}) {
      const response = await mcpRequest(
        deployment,
        { authorization: `Bearer ${access}`, 'mcp-protocol-version': '2026-07-28', 'mcp-method': method, ...(name === undefined ? {} : { 'mcp-name': name }) },
        method,
        { ...params, _meta: { ...MCP_ENVELOPE, 'io.modelcontextprotocol/clientCapabilities': capabilities } },
      );
      return { response, body: await readJson(response) };
    },
  };
}
