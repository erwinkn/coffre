import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';

import type { CoffreError } from '@coffre/client';

import { UNAVAILABLE_RETRY_AFTER } from '../api/errors.ts';
import { WorkloadRefused, type PluginContext, type WorkloadAt, type WorkloadUse } from '../plugins.ts';

export type ProxyReason = 'bound' | 'late' | 'narrowed' | 'no_upstream' | 'rule' | 'unsigned_upload';
export type Place = { project: string; environment: string };
export type User = string | WorkloadUse;
export type Bytes = Uint8Array<ArrayBuffer>;

export const NAME = /^[a-z][a-z0-9-]{0,31}$/;
export const KEY = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
export const ENVIRONMENT = /^[a-z0-9][a-z0-9-]{0,62}$/;
export const TEMPLATE_KEY = /\{([A-Za-z_][A-Za-z0-9_]{0,127})\}/g;
export const PATH_TEMPLATE = /^([A-Za-z0-9._~!$&'()*+,=:@-]*)\{([A-Za-z_][A-Za-z0-9_]{0,127})\}([A-Za-z0-9._~!$&'()*+,=:@-]*)$/;
export const HANDLE = /coffre_use_[A-Za-z0-9_-]{43}/;
export const WHOLE_HANDLE = new RegExp(`^${HANDLE.source}$`);
export const SESSION = /^DPoP\s+(coffre_wl_\S+)$/i;
export const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9a-z-]+$/i;
export const FIELD_NAME = /^(?=.*[A-Za-z0-9])[A-Za-z0-9_.-]{1,128}$/;
export const JSON_TYPE = 'application/json';
export const MAX_BODY_BYTES = 16 * 1024 * 1024;
export const MAX_FIELD_BODY = 64 * 1024;
export const MAX_FIELDS = 256;
export const MAX_DEPTH = 32;
export const MAX_STREAM_BYTES = 5 * 1024 ** 3;
export const HANDLE_LENGTH = 'coffre_use_'.length + 43;
export const MESSAGE_BYTES = 64 * 1024;
export const MAX_MESSAGE_BYTES = 1024 * 1024;
export const MAX_BATCH_ITEMS = 256;
export const MAX_RAW_MESSAGE_BYTES = 12 * 1024 * 1024;
export const RAW_PART_BYTES = 64 * 1024;
export const RAW_LATE_MS = 60_000;
export const RECHECK_DEADLINE_MS = 10_000;
export const WORKLOAD_RECHECK_MS = 15_000;
export const IV_BYTES = 12;
export const TAG_BYTES = 16;
export const MIN_REDACTED = 8;
export const REDACTED = '[redacted by coffre]';
export const EMPTY = new Uint8Array();
export const ENCODER = new TextEncoder();

export const DROPPED = new Set([
  'host', 'connection', 'keep-alive', 'proxy-connection', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade',
  'cookie', 'content-length', 'expect', 'x-coffre-handle', 'forwarded', 'x-real-ip', 'cdn-loop', 'true-client-ip',
]);
export const DROPPED_ANSWER = new Set(['connection', 'keep-alive', 'transfer-encoding', 'upgrade', 'set-cookie', 'content-length', 'content-encoding', 'trailer']);
export const OVERRIDE_HEADERS = new Set(['x-http-method-override', 'x-http-method', 'x-method-override', 'x-dw-http-method-override']);
export const OVERRIDE_KEYS = new Set([...OVERRIDE_HEADERS, '-method', '-httpmethod', '$httpmethod']);

export function base64url(bytes: Uint8Array): string {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('base64url');
}

export const UNSIGNED = base64url(ENCODER.encode('{"alg":"none","typ":"JWT"}'));

export function placeOf(path: string): Place {
  const at = path.indexOf('/');
  return { project: path.slice(0, at), environment: path.slice(at + 1).replace(/@me$/, '') };
}

export const binary = (bytes: Uint8Array): string => Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('latin1');
export const binaryBytes = (text: string): Uint8Array<ArrayBuffer> => new Uint8Array(Buffer.from(text, 'latin1'));
export const hex = (bytes: ArrayBuffer): string => [...new Uint8Array(bytes)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
export const bytesOf = (text: string): string => text.replace(/%([0-9a-f]{2})/gi, (_, byte: string) => String.fromCharCode(parseInt(byte, 16)));
export const sized = (bytes: number): string => (bytes % 1024 ** 2 === 0 ? `${bytes / 1024 ** 2} MiB` : bytes % 1024 === 0 ? `${bytes / 1024} KiB` : `${bytes} bytes`);
export const render = (template: string, values: Record<string, string>): string => template.replace(TEMPLATE_KEY, (_, key: string) => values[key] ?? '');

export const bearer = (request: Request): string | null => /^Bearer\s+(\S+)$/i.exec(request.headers.get('authorization') ?? '')?.[1] ?? null;
export const sessionToken = (request: Request): string | null => SESSION.exec(request.headers.get('authorization') ?? '')?.[1] ?? null;
export const isRaw = (request: Request): boolean => ((request.headers.get('content-type') ?? '').split(';')[0] ?? '').trim().toLowerCase() === 'application/octet-stream';

export const answer = (body: unknown): Response => new Response(JSON.stringify(body), { headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });
export const failure = (status: number, message: string, reason?: ProxyReason): Response => proxyRefusal(status, message, reason);
export const relayed = (error: CoffreError): Response => proxyRefusal(error.status, error.message, error.reason ?? error.code);

export function proxyRefusal(status: number, message: string, reason?: string): Response {
  return new Response(JSON.stringify({ error: 'credential_proxy', message, ...(reason === undefined ? {} : { reason }) }), {
    status,
    headers: {
      'content-type': 'application/json', 'cache-control': 'no-store', 'coffre-proxy': 'refused',
      ...(status === 503 && (reason === 'unavailable' || reason === 'route_changed') ? { 'retry-after': UNAVAILABLE_RETRY_AFTER } : {}),
    },
  });
}

export function climbs(segment: string): boolean {
  const read = bytesOf(segment);
  const head = read.split(';')[0] ?? '';
  return /[/\\\x00-\x1f\x7f\xc0\xc1]/.test(read) || /^\.{1,2}[ \t]*$/.test(head) || (read !== segment && climbs(read));
}

export function parseContentType(request: Request): string | null {
  if (!/^(identity)?$/i.test(request.headers.get('content-encoding') ?? '')) return null;
  const type = request.headers.get('content-type') ?? '';
  const end = type.indexOf(';');
  if (end === -1) return type.trim().toLowerCase();
  const parameter = /;((?:[^";]|"(?:[^"\\]|\\.)*")*)(?=;|$)/y;
  parameter.lastIndex = end;
  while (parameter.lastIndex < type.length) {
    const match = parameter.exec(type);
    if (!match) return null;
    const part = match[1] ?? '';
    if (/^\s*charset\s*(?:=|$)/i.test(part) && !/^\s*charset\s*=\s*(?:utf-8|"utf-8")\s*$/i.test(part)) return null;
  }
  return type.slice(0, end).trim().toLowerCase();
}

const overrideIn = (names: Iterable<string>, overrides: ReadonlySet<string>): string | undefined =>
  [...names].find((name) => overrides.has(name.trim().toLowerCase().replace(/[_.]/g, '-')));

export const takes = (methods: readonly string[] | undefined): string | undefined => (methods === undefined ? undefined : `takes ${methods.join(', ')} alone`);

export function overrideRefused(limit: string | undefined, who: string, headers: Headers, search: string, narrowed = false): Response | null {
  if (limit === undefined) return null;
  const named = overrideIn(headers.keys(), OVERRIDE_HEADERS)
    ?? overrideIn([...search.slice(1).matchAll(/[^&;]+/g)].map(([pair]) => bytesOf((pair.split('=', 1)[0] ?? '').replace(/\+/g, ' '))), OVERRIDE_KEYS);
  if (named === undefined) return null;
  const said = `${who} ${limit}, and this request names a method in \`${named}\`, which an upstream may act on instead of its own`;
  return narrowed ? failure(403, said, 'narrowed') : failure(405, said);
}

export function declaredBody(length: number, digest: string | null): { take(part: Uint8Array): string | null; end(): string | null } {
  let seen = 0;
  const hash = digest === null ? null : createHash('sha256');
  return {
    take: (part) => {
      seen += part.length;
      if (seen > length) return 'the body ran past the length it declared';
      hash?.update(part);
      return null;
    },
    end: () => (seen !== length ? 'the body ended short of the length it declared' : hash !== null && hash.digest('hex') !== digest ? 'the body is not what its Content-Digest says' : null),
  };
}

export async function boundedBody(request: Request, max = MAX_BODY_BYTES): Promise<Bytes | undefined | null> {
  if (Number(request.headers.get('content-length') ?? '0') > max) return null;
  if (request.body === null) return undefined;
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  const pull = async (): Promise<boolean> => {
    const { done, value } = await reader.read();
    if (done) return true;
    size += value.byteLength;
    if (size > max) {
      void Promise.allSettled([reader.cancel()]);
      return false;
    }
    chunks.push(value);
    return pull();
  };
  if (!(await pull())) return null;
  const body = new Uint8Array(size);
  let at = 0;
  for (const chunk of chunks) {
    body.set(chunk, at);
    at += chunk.byteLength;
  }
  return body;
}

export async function workloadOf(request: Request, coffre: PluginContext, at: WorkloadAt): Promise<WorkloadUse | Response | null> {
  try {
    return await coffre.workload(request, at);
  } catch (error) {
    if (error instanceof WorkloadRefused) return error.response;
    throw error;
  }
}

export function nonced(response: Response, caller: WorkloadUse | null): Response {
  if (caller === null || caller.nonce === null) return response;
  const headers = new Headers(response.headers);
  headers.set('dpop-nonce', caller.nonce);
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

export async function answering(caller: WorkloadUse, work: () => Promise<Response>): Promise<Response> {
  try {
    return nonced(await work(), caller);
  } catch (error) {
    if (error instanceof Error && 'status' in error && 'code' in error && typeof error.status === 'number' && typeof error.code === 'string') {
      const reason = 'reason' in error && typeof error.reason === 'string' ? error.reason : undefined;
      return nonced(proxyRefusal(error.status, error.message, reason ?? error.code), caller);
    }
    throw error;
  }
}
