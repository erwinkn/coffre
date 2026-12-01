import { lookup as dnsLookup, type LookupAddress } from 'node:dns';
import { request as httpRequest, type IncomingMessage } from 'node:http';
import { request as httpsRequest } from 'node:https';
import type { LookupFunction } from 'node:net';

import { isPublicAddress } from '@coffre/core/workloads';
import { claimsJSON, FETCH_DEADLINE_MS, FetchRefused, MAX_BODY_BYTES, parsed, USER_AGENT, type WorkloadTransport } from './transport.ts';

/**
 * The transport on Node, where a fetch could reach the server's own network.
 * Its resolver admits only public addresses (`isPublicAddress`), and refuses a
 * name with any other among its answers. It runs when connecting, for every
 * address the connection may use, so a name that resolves elsewhere a
 * moment later gains nothing; TLS still checks the certificate against the
 * name. Plain HTTP reaches only loopback, which the binding's own check
 * allows only for a deployment that says so (`checkFetchUrl` in core).
 */
export function nodeTransport(): WorkloadTransport {
  return {
    json: (url, cacheControl) =>
      new Promise((resolve, reject) => {
        const loopback = url.protocol === 'http:';
        if (loopback && !['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname)) {
          reject(new FetchRefused(url, 'plain HTTP reaches only loopback'));
          return;
        }
        const request = (loopback ? httpRequest : httpsRequest)(
          url,
          {
            method: 'GET',
            agent: false,
            headers: { accept: 'application/json', 'accept-encoding': 'identity', 'user-agent': USER_AGENT },
            signal: AbortSignal.timeout(FETCH_DEADLINE_MS),
            ...(loopback ? {} : { lookup: publicLookup }),
          },
          (response) => {
            if (response.statusCode === 200) cacheControl?.(headerValue(response.headers['cache-control']));
            read(url, response).then(resolve, reject);
          },
        );
        request.on('error', (error) => reject(error instanceof FetchRefused ? error : FetchRefused.unreached(url, error)));
        request.end();
      }),
  };
}

/** `dns.lookup`, refusing a name with any answer that is not public. */
export const publicLookup: LookupFunction = (hostname, options, callback) => {
  dnsLookup(hostname, { ...options, all: true }, (error, addresses: LookupAddress[]) => {
    if (error) {
      callback(error, '', 0);
      return;
    }
    const refused = addresses.find((answer) => !isPublicAddress(answer.address));
    if (refused !== undefined || addresses.length === 0) {
      callback(Object.assign(new Error(`${hostname} resolves to an address that is not public`), { code: 'ENOTPUBLIC' }), '', 0);
      return;
    }
    if (options.all) (callback as unknown as (error: null, addresses: LookupAddress[]) => void)(null, addresses);
    else callback(null, addresses[0]!.address, addresses[0]!.family);
  });
};

/** A header as one string, or null. Node joins a repeated `cache-control` itself; the list is the type's. */
function headerValue(value: string | string[] | undefined): string | null {
  return value === undefined ? null : Array.isArray(value) ? value.join(', ') : value;
}

function read(url: URL, response: IncomingMessage): Promise<unknown> {
  return new Promise((resolve, reject) => {
    if (response.statusCode !== 200) {
      // Closed, not drained: its body would be read past every bound.
      response.destroy();
      reject(FetchRefused.answered(url, response.statusCode ?? 0));
      return;
    }
    const encoding = response.headers['content-encoding'];
    if (encoding !== undefined && encoding !== 'identity') {
      response.destroy();
      reject(new FetchRefused(url, `came ${encoding}-encoded, though asked for none`));
      return;
    }
    try {
      // Before the body: a 200 that is not JSON is a definite answer, whatever its body does next.
      claimsJSON(url, response.headers['content-type'] ?? null);
    } catch (error) {
      response.destroy();
      reject(error);
      return;
    }
    const chunks: Buffer[] = [];
    let size = 0;
    response.on('data', (chunk: Buffer) => {
      size += chunk.byteLength;
      if (size > MAX_BODY_BYTES) {
        response.destroy();
        reject(new FetchRefused(url, `is larger than ${MAX_BODY_BYTES} bytes`));
        return;
      }
      chunks.push(chunk);
    });
    response.on('error', (error) => reject(FetchRefused.unreached(url, error, 'could not be read')));
    response.on('end', () => {
      try {
        resolve(parsed(url, Buffer.concat(chunks)));
      } catch (error) {
        reject(error);
      }
    });
  });
}
