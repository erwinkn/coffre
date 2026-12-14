import { createClient, type CoffreClient } from '@coffre/client';

export function jsonRequest(method: string, body?: unknown, headers: Record<string, string> = {}): RequestInit {
  return { method, headers: { 'content-type': 'application/json', ...headers }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) };
}

export class Browser {
  readonly origin: string;
  readonly #jar = new Map<string, string>();

  constructor(origin: string) {
    this.origin = origin;
  }

  cookies(): [string, string][] {
    return [...this.#jar];
  }

  hasCookies(): boolean {
    return this.#jar.size > 0;
  }

  async fetch(path: string | Request, init: RequestInit = {}): Promise<Response> {
    const request = typeof path === 'string' ? new Request(new URL(path, this.origin), init) : path;
    const ours = new URL(request.url).origin === this.origin;
    if (ours && this.#jar.size > 0) {
      request.headers.set('cookie', [...this.#jar].map(([name, value]) => `${name}=${value}`).join('; '));
    }
    const response = await fetch(request, { redirect: 'manual' });
    if (ours) {
      for (const cookie of response.headers.getSetCookie()) {
        const [pair = ''] = cookie.split(';');
        const at = pair.indexOf('=');
        const value = pair.slice(at + 1);
        if (value === '' || /max-age=0/i.test(cookie)) this.#jar.delete(pair.slice(0, at));
        else this.#jar.set(pair.slice(0, at), value);
      }
    }
    return response;
  }

  send(method: string, path: string, body?: unknown): Promise<Response> {
    return this.fetch(path, jsonRequest(method, body, { origin: this.origin, 'sec-fetch-site': 'same-origin' }));
  }

  client(): CoffreClient {
    return createClient({
      url: this.origin,
      transport: (request) => {
        request.headers.set('origin', this.origin);
        request.headers.set('sec-fetch-site', 'same-origin');
        return this.fetch(request);
      },
    });
  }
}

export function bearer(origin: string, token: string): CoffreClient {
  return createClient({ url: origin, headers: () => ({ authorization: `Bearer ${token}` }) });
}
