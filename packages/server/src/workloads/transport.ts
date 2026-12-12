import type { JsonValue } from '@coffre/client';
import type { StsTransport } from './aws.ts';

export type WorkloadTransport<Payload = unknown> = {
  json(url: URL, cacheControl?: (value: string | null) => void): Promise<Payload>;
  sts?: StsTransport;
};

export const FETCH_DEADLINE_MS = 5_000;
export const MAX_BODY_BYTES = 64 * 1024;
export const USER_AGENT = 'coffre';

export class FetchRefused extends Error {
  readonly status: number | null;
  readonly transient: boolean;
  constructor(url: URL, why: string, options?: { cause?: unknown; status?: number; transient?: boolean }) {
    super(`${url.href}: ${why}`, options);
    this.name = 'FetchRefused';
    this.status = options?.status ?? null;
    this.transient = options?.transient ?? false;
  }

  static answered(url: URL, status: number): FetchRefused {
    return new FetchRefused(url, `answered ${status}`, { status, transient: status === 408 || status === 429 || (status >= 500 && status <= 599) });
  }

  static unreached(url: URL, cause: unknown, why: 'could not be fetched' | 'could not be read' = 'could not be fetched'): FetchRefused {
    const said = timedOut(cause) ? `timed out after ${FETCH_DEADLINE_MS / 1000} s` : why;
    return new FetchRefused(url, said, { cause, transient: (cause as { code?: unknown } | null)?.code !== 'ENOTPUBLIC' });
  }
}

function timedOut(error: unknown): boolean {
  const name = (error as { name?: unknown } | null)?.name;
  return name === 'TimeoutError' || (name === 'AbortError' && (error as { cause?: { name?: unknown } }).cause?.name === 'TimeoutError');
}

export function fetchTransport(fetchImpl: typeof fetch = fetch): WorkloadTransport {
  return {
    async json(url, cacheControl) {
      let response: Response;
      try {
        response = await fetchImpl(url, {
          redirect: 'manual',
          signal: AbortSignal.timeout(FETCH_DEADLINE_MS),
          headers: { accept: 'application/json', 'user-agent': USER_AGENT },
        });
      } catch (error) {
        throw FetchRefused.unreached(url, error);
      }
      if (response.status !== 200) {
        await Promise.allSettled([response.body?.cancel()]);
        throw FetchRefused.answered(url, response.status);
      }
      try {
        claimsJSON(url, response.headers.get('content-type'));
      } catch (error) {
        await Promise.allSettled([response.body?.cancel()]);
        throw error;
      }
      cacheControl?.(response.headers.get('cache-control'));
      return parsed(url, await capped(url, response.body));
    },
  };
}

export async function capped(url: URL, body: ReadableStream<Uint8Array> | null): Promise<Uint8Array> {
  if (body === null) return new Uint8Array(0);
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_BODY_BYTES) {
        await Promise.allSettled([reader.cancel()]);
        throw new FetchRefused(url, `is larger than ${MAX_BODY_BYTES} bytes`);
      }
      chunks.push(value);
    }
  } catch (error) {
    if (error instanceof FetchRefused) throw error;
    throw FetchRefused.unreached(url, error, 'could not be read');
  }
  return Buffer.concat(chunks);
}

export function claimsJSON(url: URL, contentType: string | null): void {
  if (contentType === null || !/^application\/([a-z.+-]+\+)?json\b/i.test(contentType)) {
    throw new FetchRefused(url, 'is not JSON');
  }
}

export function parsed(url: URL, body: Uint8Array): JsonValue {
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body));
  } catch {
    throw new FetchRefused(url, 'is not valid JSON');
  }
}
