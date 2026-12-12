import type { JsonObject } from '@coffre/client';
import { BindingInvalid, checkFetchUrl } from '@coffre/core/identity';

import { FetchRefused, type WorkloadTransport } from './transport.ts';

export async function discoverKeys(transport: WorkloadTransport, issuer: string, options: { allowLoopback: boolean }): Promise<string> {
  const url = new URL(`${issuer.replace(/\/$/, '')}/.well-known/openid-configuration`);
  let document: unknown;
  try {
    document = await transport.json(url);
  } catch (error) {
    if (error instanceof FetchRefused) throw new DiscoveryFailed(`the issuer's discovery document: ${error.message}`, { cause: error });
    throw error;
  }
  const { issuer: named, jwks_uri: keys } = (typeof document === 'object' && document !== null ? document : {}) as JsonObject;
  if (named !== issuer) {
    throw new DiscoveryFailed(`the issuer's discovery document names ${typeof named === 'string' ? `"${named}"` : 'no issuer'}, not "${issuer}"`);
  }
  if (typeof keys !== 'string') throw new DiscoveryFailed("the issuer's discovery document names no jwks_uri");
  if (keys.length > MOST_URL) throw new DiscoveryFailed(`the issuer's jwks_uri is longer than the ${MOST_URL.toLocaleString('en')} characters a binding keeps`);
  try {
    checkFetchUrl(keys, "the issuer's jwks_uri", { allowLoopback: options.allowLoopback, path: true, query: true });
  } catch (error) {
    if (error instanceof BindingInvalid) throw new DiscoveryFailed(error.message);
    throw error;
  }
  return keys;
}

const MOST_URL = 2048;

export class DiscoveryFailed extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'DiscoveryFailed';
  }
}
