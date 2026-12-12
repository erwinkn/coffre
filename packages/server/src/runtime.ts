import { AccessIdentityVerifier, deriveKey } from '@coffre/core/identity';
import type { Vault } from '@coffre/core/vault';
import type { Database } from '@coffre/db';

import type { ResolvedConfig } from './config.ts';
import type { Gates } from './gate.ts';
import type { CoffrePlugin, Routes } from './plugins.ts';
import type { WorkloadTransport } from './workloads/transport.ts';

export type CoffreRuntime = {
  db: Database;
  vault: Vault;
  auth: ResolvedConfig['auth'];
  publicUrl: string;
  rotateAfterDays: ResolvedConfig['rotateAfterDays'];
  schema: { migrated: boolean };
  routes: Routes;
  signinKey: Buffer;
  challengeKey: Buffer;
  access: { verifier: AccessIdentityVerifier; key: Buffer } | null;
  transport: WorkloadTransport;
  gates: Gates | null;
  plugins: readonly CoffrePlugin[];
};

const known = new WeakMap<ResolvedConfig, Pick<CoffreRuntime, 'schema' | 'routes' | 'signinKey' | 'challengeKey' | 'access'>>();

export function createRuntime(config: ResolvedConfig, db: Database, vault: Vault, platform: Pick<CoffreRuntime, 'transport' | 'gates'>): CoffreRuntime {
  let kept = known.get(config);
  if (kept === undefined) {
    const { auth } = config;
    const access = auth.mode === 'cloudflare' ? { verifier: new AccessIdentityVerifier(auth.access, { json: (url) => platform.transport.json(url) }), key: deriveKey(config.auditChainKey, 'access-session/v1') } : null;
    known.set(config, (kept = { schema: { migrated: false }, routes: { rows: new Map(), bindings: new Map(), reading: new Map(), downUntil: -Infinity }, challengeKey: deriveKey(config.auditChainKey, 'passkey-challenge/v1'), signinKey: deriveKey(config.auditChainKey, 'signin-state/v1'), access }));
  }
  return { db, vault, auth: config.auth, publicUrl: config.publicUrl, rotateAfterDays: config.rotateAfterDays, transport: platform.transport, gates: platform.gates, plugins: config.plugins, ...kept };
}
