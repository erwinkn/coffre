import type { PasskeyPolicy } from './passkeys.ts';
import type { PasskeyChanges, PasskeyAnswers } from './changes/passkeys.ts';
export type { PasskeyChanges, PasskeyAnswers } from './changes/passkeys.ts';
import { createHash } from 'node:crypto';

import type { Holdings, Policy, RoleDefinition } from './access.ts';
import type { AccessAnswers, AccessChanges } from './changes/access.ts';
import type { FreezeAnswers, FreezeChanges } from './changes/freezes.ts';
import type { McpAnswers, McpChanges, McpUnasked } from './changes/mcp.ts';
import type { PlacesAnswers, PlacesChanges } from './changes/places.ts';
import type { Nature, SecretsAnswers, SecretsChanges } from './changes/secrets.ts';
import type { SigninAnswers, SigninChanges, Unasked } from './changes/signin.ts';
import type { WorkloadAnswers, WorkloadChanges, WorkloadsUnasked } from './changes/workloads.ts';
import type { BindingPolicy, Constraints } from './identity/index.ts';
import type { McpScope } from './mcp.ts';

export type { CallerKind } from './access.ts';

export { describeAccessFault, type AccessFault, type FaultGrant, type FaultNames } from './access-fault.ts';

export interface Vault {
  use(input: UseInput): Promise<Used | Refused>;
  peek(input: UseInput): Promise<Peeked | Refused>;
  caller(input: Presented & { head?: boolean }): Promise<Called | Refused>;
  change<O extends Change['op']>(input: Asked<O>): Promise<{ answer: Answers[O] } | Refused>;
  weigh<O extends Exclude<Change['op'], Unasked | WorkloadsUnasked | McpUnasked>>(input: Asked<O>): Promise<{ answer: Answers[O] } | Refused>;
  about(): Promise<About>;
}

export type Trace = {
  request: string | null;
  ip: string | null;
};

export type Presented = Trace & {
  token: string;
  proof: string | null;
};

export type Asked<O extends Change['op']> = O extends Change['op'] ? (O extends Unasked | WorkloadsUnasked | McpUnasked ? Trace : Presented & ForConnection) & Extract<Change, { op: O }> : never;

export type ForConnection = {
  via?: { connection: string; approval: string; digest: string };
};

export const MAX_LIVE_VERSIONS = 32;

export type Bound = Trace & {
  bound: string;
};

export type VersionSelector = number | 'live' | { kind: 'exact'; current: boolean; versions: readonly number[] };

export type UseInput = (Presented | Bound) & {
  project: string;
  environment: string;
  mine: boolean;
  keys: string[] | null;
  purpose: Purpose;
  route?: string;
  upstream: Upstream | null;
  fresh?: boolean;
  version?: VersionSelector;
  includeVersions?: number[];
};

export type Upstream = { credential: string; host?: string; egress?: true };

export const PURPOSES = ['reveal', 'run', 'compare', 'expose', 'use'] as const;
export type Purpose = (typeof PURPOSES)[number];

export type UsedValue = { key: string; secret: string; version: number; currentVersion?: number; nature: Nature; value: string } | { key: string; refused: RefusalCode };

export type Used = {
  route?: string;
  routes?: string;
  principal: string;
  credential: string;
  expiresAt: string;
  values: UsedValue[];
  workload: { binding: string; profile: string; policy: BindingPolicy; constraints: Constraints | null } | null;
};

export type Peeked = {
  routes?: string;
  principal: string;
  credential: string;
  personal: boolean;
  items: ({ key: string; secret: string; version: number; nature: Nature; versionId: string; recipe: string | null; own: boolean } | { key: string; refused: RefusalCode })[];
};

export type Called = {
  passkeys: { policy: PasskeyPolicy; enrolled: boolean; confirmedAt: string | null };
  principal: string;
  credential: { id: string; kind: string; expiresAt: string; label: string | null; connection?: string; scopes?: McpScope[] };
  holds: Holdings & { policy: Policy };
  head?: SignedHead | null;
};

export type SignedHead = { size: number; keptSize: number; keptRoot: string; agingSize: number; agingRoot: string; agingFrom: number; signedAt: string };

export type Refused = { refused: RefusalCode };

export type ProxySave = { op: 'proxy.save'; name: string; definition: string | null; routes: string };

export function proxyRoutesDigest(rows: readonly { name: string; digest: string }[]): string {
  const hash = createHash('sha256');
  for (const { name, digest } of [...rows].sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0)) hash.update(`${name} ${digest}\n`);
  return hash.digest('hex');
}

export type Change = PasskeyChanges | ProxySave | SecretsChanges | PlacesChanges | AccessChanges | SigninChanges | WorkloadChanges | FreezeChanges | McpChanges;
export type Answers = PasskeyAnswers & { 'proxy.save': { name: string; savedAt: string } } & SecretsAnswers & PlacesAnswers & AccessAnswers & SigninAnswers & WorkloadAnswers & FreezeAnswers & McpAnswers;

export const LOG_ACTIONS = [
  'passkey.confirm',
  'passkey.extend',
  'passkey.add',
  'passkey.remove',
  'passkey.rename',
  'passkey.reset',
  'proxy.save', 'secret.read', 'secret.write', 'secret.loosen', 'secret.prune', 'secret.rename', 'secret.refile', 'reference.break', 'missing.dismiss',
  'project.create', 'project.update', 'project.archive', 'project.restore', 'project.move', 'project.delete', 'folder.refile',
  'environment.create', 'environment.update', 'environment.archive', 'environment.restore', 'environment.delete',
  'environment.protect', 'environment.unprotect', 'upstream.freeze', 'upstream.thaw',
  'member.add', 'member.restore', 'member.role', 'member.remove', 'access.grant', 'access.revoke', 'policy.change', 'settings.change',
  'sign_in', 'sign_out', 'token.create', 'token.revoke', 'account.link', 'account.unlink', 'device.start', 'device.approve', 'device.deny',
  'enrollment.mint', 'enrollment.promote', 'token.exchange', 'workload.renew', 'token.bind', 'token.unbind', 'workload.freeze', 'workload.unfreeze',
  'mcp.connect', 'mcp.token', 'mcp.disconnect', 'oauth.register', 'mcp.ask', 'mcp.approve', 'mcp.deny',
  'upkeep.expire', 'vault.adopt',
] as const;
export type LogAction = (typeof LOG_ACTIONS)[number];

export type * from './changes/access.ts';
export type * from './changes/freezes.ts';
export type * from './changes/mcp.ts';
export type * from './changes/places.ts';
export type * from './changes/secrets.ts';
export type * from './changes/signin.ts';
export type * from './changes/workloads.ts';

export const REFUSAL_CODES = [
  'unauthenticated',
  'fresh_check_required',
  'add_passkey',
  'touch_required',
  'passkey_needed',
  'touch_failed',
  'last_passkey',
  'no_passkeys',
  'too_many_passkeys',
  'not_registered',
  'already_linked',
  'taken',
  'account_mismatch',
  'denied',
  'none',
  'unknown_identity',
  'unknown_code',
  'unknown_credential',
  'no_access',
  'personal_token',
  'workload_cannot_issue',
  'not_a_person',
  'not_a_member',
  'removed',
  'last_owner',
  'configured_owner',
  'not_allowed',
  'invalid',
  'role_granted',
  'policy_changed',
  'unknown_principal',
  'no_grants',
  'bulk_limit',
  'sensitive',
  'not_owner_issued',
  'use_only',
  'parent_unreadable',
  'unknown_key',
  'no_value',
  'unknown_version',
  'unreadable',
  'archived',
  'is_reference',
  'inherited_key',
  'looser',
  'not_owner',
  'duplicate_key',
  'duplicate_key_below',
  'no_folder',
  'not_inherited',
  'held_here',
  'too_many_dismissals',
  'mcp_no_reveal',
  'broken_chain',
  'exists',
  'referenced',
  'reference_to_itself',
  'reference_to_reference',
  'reference_not_owner',
  'no_reference',
  'stale',
  'inherited',
  'not_archived',
  'no_config',
  'too_much_to_copy',
  'too_many_keys',
  'too_large',
  'parent_archived',
  'too_deep',
  'route_changed',
  'route_limit',
  'unknown_route',
  'expired',
  'full',
  'superseded',
  'unknown_binding',
  'keys_differ',
  'same_keys',
  'too_many_codes',
  'too_many_bindings',
  'no_reads',
  'frozen',
  'narrowed',
  'pending',
  'source',
  'no_match',
  'audience',
  'too_old',
  'not_yet_valid',
  'too_long',
  'malformed',
  'unknown_signer',
  'replayed',
  'unknown_approval',
  'disconnected',
  'invalid_scope',
  'too_many_connections',
  'unknown_client',
  'unknown_grant',
  'deactivated',
  'wrong_client',
  'wrong_redirect',
  'wrong_verifier',
  'tampered',
  'adopting',
] as const;

export type RefusalCode = (typeof REFUSAL_CODES)[number];

const REFUSAL_CODE_SET = new Set<string>(REFUSAL_CODES);

export function isRefusalCode(value: string): value is RefusalCode {
  return REFUSAL_CODE_SET.has(value);
}

export type About = { kek: { provider: string; id: string }; previous: { provider: string; id: string }[]; checks: string[] };

export type AccessChange = 'created' | 'updated' | 'revoked' | 'unchanged';

export function roleRevision(definition: Pick<RoleDefinition, 'name' | 'description' | 'permissions' | 'protected'> | null): string {
  const said = definition === null ? null : [definition.name, definition.description, [...definition.permissions].sort(), [...definition.protected].sort()];
  return createHash('sha256').update(JSON.stringify(said)).digest('hex').slice(0, 16);
}

export const ROLE_REVISION = /^[0-9a-f]{16}$/;
