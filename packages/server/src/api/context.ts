import { shouldExtendFreshness } from '@coffre/core/passkeys';
import type { AuthConfig } from '@coffre/core/identity';
import type { Called, Presented, Vault } from '@coffre/core/vault';
import type { Database } from '@coffre/db';

import type { CoffrePlugin } from '../plugins.ts';
import type { WorkloadTransport } from '../workloads/transport.ts';
import { refusal } from './errors.ts';

export type ApiContext = {
  db: Database;
  browser?: { challengeKey: Buffer; headers: Headers };
  plugins: readonly CoffrePlugin[];
  vault: Vault;
  shown: Presented;
  via?: { connection: string; approval: string; digest: string };
  caller(asked?: { head: true }): Promise<Called>;
  crossSite: boolean;
  auth: AuthConfig;
  rotateAfterDays: number | null;
  transport: WorkloadTransport;
};

export async function callerOf(vault: Vault, shown: Presented & { head?: boolean }, activity = true): Promise<Called> {
  const answer = await vault.caller(shown);
  if ('refused' in answer) throw refusal(answer.refused);
  const keys = answer.passkeys;
  if (activity && answer.credential.kind === 'browser' && keys && keys.policy !== 'off' && shouldExtendFreshness(keys.confirmedAt ? Date.parse(keys.confirmedAt) : null, Date.now())) {
    try {
      const result = await vault.change<'passkey.extend'>({ ...shown, op: 'passkey.extend' });
      if ('answer' in result && result.answer.extended) return { ...answer, passkeys: { ...keys, confirmedAt: result.answer.confirmedAt } };
    } catch {
      return answer;
    }
  }
  return answer;
}
