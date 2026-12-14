import type { Server } from 'node:net';

import { isJsonObject, parseJson, type JsonObject, type JsonValue } from '@coffre/client';

export const messageOf = (error: unknown) => error instanceof Error ? error.message : String(error);

export function errorCode(error: unknown): string | undefined {
  return typeof error === 'object' && error !== null && 'code' in error && typeof error.code === 'string' ? error.code : undefined;
}

export function portOf(server: Server): number {
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('listener has no TCP port');
  return address.port;
}

export async function responseObject(response: Response): Promise<JsonObject | null> {
  const value = await response.text().then(parseJson).catch(() => null);
  return isJsonObject(value) ? value : null;
}

export const isJsonArray = (value: JsonValue | undefined): value is readonly JsonValue[] => Array.isArray(value);
