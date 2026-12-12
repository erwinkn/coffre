// Local fixture for bench.ts --hot. Only disposable credentials cross the private IPC channel.
// The caller holds the DPoP key and sends its thumbprint. The upstream lives in the fixture.
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { once } from 'node:events';

import { generateToken, github, signin } from '@coffre/core/identity';
import { APP_URL, binding, credential, environment, grant, instance, openConfiguredVault, principal, project, role, rows, secret, session, value, VAULT_URL, write } from '@coffre/vault/testing';

import { processGates } from '../src/gate.ts';
import { credentialProxy } from '../src/plugins/credential-proxy.ts';
import { processLimits } from '../src/workloads/limits.ts';
import { listening, openApp, PUBLIC_URL } from './app-fixture.ts';
import { credentials } from './workers/credentials.ts';
import { startAppWorker } from './workers/start-app.ts';

if (!process.send || !/^coffre_bench_[a-f0-9]{16}$/.test(process.env.COFFRE_TEST_DATABASE ?? '')) throw new Error('run through bench.ts --hot');
const [, , kind, port, jkt] = process.argv;
const done = once(process, 'disconnect');
const key = randomBytes(32).toString('base64');
const app = kind === 'node' ? await openApp({
  auth: signin({ providers: [github({ clientId: 'test', clientSecret: 'test' })], workloads: { limits: processLimits() } }),
  gates: processGates(), plugins: [credentialProxy(credentials)], workloads: {},
}) : null;
const { world } = app ?? await openConfiguredVault({ kek: { id: 'app-workers-test', key }, owners: ['root@acme.example'], workloads: {} });

try {
  const market = project('market');
  const keys = environment(market, 'keys');
  const scope = JSON.stringify([{ projectId: market.id, environmentId: keys.id, role: 'viewer' }]);
  const places = JSON.stringify([{ environmentId: keys.id, personal: false }]);
  const service = 'token:keys';
  const user = 'user:bench';
  const trust = binding(service, { scope, policy: '{}' });
  const bound = binding(service, { scope, policy: '{}', profile: 'cloudflare', issuer: 'urn:coffre:cloudflare', jwksUri: 'urn:coffre:cloudflare' });
  const handle = generateToken('handle');
  const token = generateToken('workload');
  const expiresAt = new Date(Date.now() + 3_600_000);
  const values = {
    BOX_KEY: randomBytes(32).toString('hex'), HKDF_KEY: randomBytes(32).toString('hex'),
    API_KEY: randomBytes(24).toString('hex'), CUSTOM_KEY: randomBytes(24).toString('hex'),
    SIGNING_KEY: generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    P256_KEY: generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  };
  await write(world,
    ...rows('projects', market), ...rows('environments', keys), ...rows('policy', instance()),
    ...rows('roles', role(true, 'member', []), role(false, 'viewer', ['secret.read', 'secret.use'])),
    ...rows('principals', principal(service), principal(user)),
    ...rows('grants', grant(service, 'viewer', { project: market }), grant(user, 'viewer', { project: market })),
    ...rows('bindings', trust, bound),
    ...rows('credentials', credential(handle, user, { kind: 'handle', scope, places, expiresAt }), session(token, trust, { jkt, scope, places, expiresAt, notAfter: expiresAt })),
    ...rows('secrets', ...Object.entries(values).map(([name, text]) => value(world, secret(keys, name), text))),
  );
  const server = app ? await listening(app) : await startAppWorker(key, APP_URL, VAULT_URL, Number(port));
  try {
    const origin = 'origin' in server ? server.origin : `http://${server.address}:${server.port}`;
    if (process.connected) process.send({ origin, publicUrl: PUBLIC_URL, handle, token });
    await done;
  } finally {
    if ('close' in server) await server.close();
    else await server.stop();
  }
} finally {
  if (app) await app.close();
  else await world.close();
}
