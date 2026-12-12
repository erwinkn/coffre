import { isUnavailable } from '@coffre/db/dialect';

import { UNAVAILABLE_RETRY_AFTER } from './api/errors.ts';
import { schemaReady } from './app.ts';
import { errorResponse } from './http.ts';
import { pluginSocket, type SocketSession } from './plugins.ts';
import type { CoffreRuntime } from './runtime.ts';

const ADMISSION_MS = 45_000;

export async function admitSocket(
  request: Request,
  runtime: CoffreRuntime,
  sourceIp: string | null,
  { hold, track }: { hold?: (deciding: Promise<unknown>) => void; track?: (work: Promise<unknown>) => void } = {},
): Promise<Response | SocketSession> {
  return inTime(
    (async () =>
      !(await schemaReady(runtime))
        ? new Response("coffre's database lacks this version's migrations", { status: 503 })
        : ((await pluginSocket(request, runtime, sourceIp, track)) ?? new Response('no WebSocket here', { status: 404 })))(),
    hold,
  );
}

export async function inTime(decided: Promise<Response | SocketSession>, hold?: (deciding: Promise<unknown>) => void): Promise<Response | SocketSession> {
  let late: ReturnType<typeof setTimeout> | undefined;
  try {
    hold?.(decided);
    return await Promise.race([decided, new Promise<Response>((resolve) => (late = setTimeout(() => resolve(new Response('coffre took too long to decide', { status: 503, headers: { 'retry-after': UNAVAILABLE_RETRY_AFTER } })), ADMISSION_MS)))]);
  } catch (error) {
    return isUnavailable(error) ? errorResponse(error) : new Response('the plugin failed', { status: 500 });
  } finally {
    clearTimeout(late);
  }
}
