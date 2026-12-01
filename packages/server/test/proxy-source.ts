// The same request suites run once with deployment maps and once with a
// snapshot of JSON rows. Bindings and executable rules stay in code.
import { credentialProxy, proxyRoutes, type CredentialProxyOptions, type ProxyOptions, type Limits } from '../src/proxy.ts';

export function testProxy(options: CredentialProxyOptions) {
  if (!process.execArgv.includes('--conditions=coffre:proxy-rows')) return credentialProxy(options);
  const { credentials, tunnels, signers, verifiers, ciphers, ...settings } = options;
  const code: ProxyOptions = { ...settings, credentials: {}, tunnels: {} };
  const rows: unknown[] = [];
  for (const [name, definition] of Object.entries(credentials ?? {})) {
    if ('egress' in definition || typeof definition.limit === 'function' || definition.rules?.some((rule) => rule.body)) {
      code.credentials![name] = definition;
    } else rows.push({ name, kind: 'credential', ...definition });
  }
  for (const [name, tunnel] of Object.entries(tunnels ?? {})) {
    if ('connect' in tunnel) code.tunnels![name] = tunnel;
    else rows.push({ name, kind: 'tunnel', key: tunnel.key, hosts: tunnel.hosts });
  }
  function codeOnly<T extends { limit?: Limits }>(kind: 'signer' | 'verifier' | 'cipher', group: Record<string, T> = {}) {
    const kept: Record<string, T> = {};
    for (const [name, value] of Object.entries(group)) {
      if (typeof value.limit === 'function') kept[name] = value;
      else rows.push({ name, kind, [kind]: value });
    }
    return kept;
  }
  code.signers = codeOnly('signer', signers);
  code.verifiers = codeOnly('verifier', verifiers);
  code.ciphers = codeOnly('cipher', ciphers);
  return proxyRoutes(code, JSON.parse(JSON.stringify(rows)));
}
