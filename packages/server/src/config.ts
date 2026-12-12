import { publicOrigin, type Auth, type AuthConfig } from '@coffre/core/identity';
import type { Vault } from '@coffre/core/vault';

import { proxyRoutes, isCredentialProxy, type ProxyOptions } from './proxy.ts';
import { checkPlugins, type CoffrePlugin } from './plugins.ts';

export type CoffreConfig = {
  publicUrl: string;
  vault: Vault;
  auth: Auth;
  auditChainKey: string;
  rotateAfterDays?: number | null;
  plugins?: readonly CoffrePlugin[];
  proxy?: ProxyOptions;
};

export type ResolvedConfig = {
  publicUrl: string;
  auth: AuthConfig;
  auditChainKey: Buffer;
  rotateAfterDays: number | null;
  plugins: readonly CoffrePlugin[];
};

const ROTATE_AFTER_DAYS = 365;

export function resolveConfig(config: CoffreConfig): ResolvedConfig {
  const publicUrl = publicOrigin(config.publicUrl);
  const auditChainKey = appKey('auditChainKey', config.auditChainKey);
  if (config.vault === undefined || config.vault === null) throw new Error('vault is required');
  const rotateAfterDays = config.rotateAfterDays === undefined ? ROTATE_AFTER_DAYS : config.rotateAfterDays;
  if (rotateAfterDays !== null && !(Number.isSafeInteger(rotateAfterDays) && rotateAfterDays > 0)) {
    throw new Error(`rotateAfterDays must be a whole number of days, at least 1, or null for no flag; got ${String(rotateAfterDays)}`);
  }
  const plugins = config.plugins ?? [];
  const legacy = Array.isArray(plugins) && plugins.some(isCredentialProxy);
  if (legacy && config.proxy !== undefined) throw new Error('configure proxy or plugins: [credentialProxy(…)], only one');
  return {
    publicUrl,
    auth: config.auth.resolve(publicUrl),
    auditChainKey,
    rotateAfterDays,
    plugins: checkPlugins(!Array.isArray(plugins) ? plugins : legacy ? [...plugins] : [...plugins, proxyRoutes(config.proxy ?? {})]),
  };
}

function appKey(name: string, text: string | undefined): Buffer {
  const key = Buffer.from(typeof text === 'string' ? text : '', 'base64');
  if (key.length !== 32) throw new Error(`${name} must be 32 bytes, base64; got ${key.length} bytes`);
  return key;
}
