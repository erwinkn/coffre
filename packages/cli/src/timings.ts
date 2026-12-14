import { errorCode } from './boundary.ts';

export type Say = (line: string) => void;

export const stderr: Say = (line) => void process.stderr.write(`coffre: ${line}\n`);

export function timed(fetchImpl: typeof fetch, say: Say, instance?: string): typeof fetch {
  return async (input, init) => {
    const [method, url] = input instanceof Request ? [input.method, input.url] : [init?.method ?? 'GET', String(input)];
    const at = new URL(url);
    const what = instance === undefined || at.origin === instance ? requestLine(method, at) : `${method} ${at.host}`;
    const start = performance.now();
    try {
      const response = await fetchImpl(input, init);
      say(`${what}: ${response.status} in ${took(performance.now() - start)}`);
      return response;
    } catch (error) {
      say(`${what}: failed after ${took(performance.now() - start)} (${failure(error)})`);
      throw error;
    }
  };
}

export function took(ms: number): string {
  return ms < 1000 ? `${Math.round(ms)} ms` : `${(ms / 1000).toFixed(1)} s`;
}

export function requestLine(method: string, url: URL): string {
  const proxied = /^\/use\/[^/]+\/./.exec(url.pathname);
  return `${method} ${proxied === null ? url.pathname : `${proxied[0].slice(0, -1)}…`}`;
}

function failure(error: unknown): string {
  for (let cause = error; typeof cause === 'object' && cause !== null; cause = 'cause' in cause ? cause.cause : undefined) {
    const code = errorCode(cause);
    if (typeof code === 'string' && /^[A-Z][A-Z0-9_]+$/.test(code)) return code;
  }
  return error instanceof Error ? error.name : 'failed';
}
