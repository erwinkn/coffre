import type { JsonValue, JsonObject } from '@coffre/client';
import { ApiError, badRequest, toErrorBody, UNAVAILABLE_RETRY_AFTER } from './api/errors.ts';

export function jsonResponse(
  payload: unknown,
  status = 200,
  headers: HeadersInit = {},
): Response {
  return Response.json(payload, {
    status,
    headers: { 'cache-control': 'no-store', ...headers },
  });
}

export function errorResponse(error: unknown, headers: HeadersInit = {}): Response {
  const { status, body } = toErrorBody(error);
  const momentary = status === 503 && ((body.error === 'unavailable' && body.reason === undefined) || body.error === 'adopting') && !new Headers(headers).has('retry-after');
  return jsonResponse(body, status, momentary ? { ...Object.fromEntries(new Headers(headers)), 'retry-after': UNAVAILABLE_RETRY_AFTER } : headers);
}

export function methodNotAllowed(allowed: readonly string[]): Response {
  return errorResponse(
    new ApiError('method_not_allowed', `use ${allowed.join(' or ')}`),
    { allow: allowed.join(', ') },
  );
}

export async function readLimitedText(request: Request, max: number): Promise<string> {
  const bytes = await readLimitedBytes(request, max);
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw badRequest('the body is not UTF-8');
  }
}

export async function readLimitedBytes(request: Request, max: number): Promise<Uint8Array<ArrayBuffer>> {
  const reader = request.body?.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  if (reader !== undefined) {
    for (;;) {
      const { done, value } = await reader.read().catch(() => {
        throw badRequest('the body could not be read');
      });
      if (done) break;
      size += value.byteLength;
      if (size > max) {
        await reader.cancel().catch(() => {});
        throw new ApiError('bad_request', `the body is larger than ${max} bytes`);
      }
      chunks.push(value);
    }
  }
  return Buffer.concat(chunks);
}

const MAX_BODY_NODES = 20000;

function parseJsonBody(text: string): JsonValue {
  let body: JsonValue;
  try {
    body = JSON.parse(text);
  } catch {
    throw badRequest('the body is not JSON');
  }
  let nodes = 1;
  const stack: (JsonValue | undefined)[] = [body];
  while (stack.length > 0) {
    const value = stack.pop();
    if (value === null || typeof value !== 'object') continue;
    if (Array.isArray(value)) {
      nodes += value.length;
      if (nodes > MAX_BODY_NODES) throw badRequest(`the body holds more than ${MAX_BODY_NODES} values`);
      for (const element of value) stack.push(element);
    } else {
      if (Object.prototype.hasOwnProperty.call(value, '__proto__')) throw badRequest('__proto__ cannot be used as a key');
      const keys = Object.keys(value);
      nodes += keys.length;
      if (nodes > MAX_BODY_NODES) throw badRequest(`the body holds more than ${MAX_BODY_NODES} values`);
      for (const key of keys) stack.push((value as JsonObject)[key]);
    }
  }
  return body;
}

export async function readLimitedJson(request: Request, max: number): Promise<JsonValue> {
  return parseJsonBody(await readLimitedText(request, max));
}

export async function readJson<F = never>(request: Request, max: number, fallback?: F): Promise<JsonValue | F> {
  const text = await readLimitedText(request, max);
  if (text.length === 0 && fallback !== undefined) return fallback;
  return parseJsonBody(text);
}
