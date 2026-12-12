import type { PasskeyPolicy } from './passkeys.ts';
import type { PasskeyChanges, PasskeyAnswers } from './changes/passkeys.ts';
export type { PasskeyChanges, PasskeyAnswers } from './changes/passkeys.ts';
import { createHash } from 'node:crypto';

import type { CallerKind, CredentialScope, GrantPlace, Holdings, InstanceRole, Policy, Role, RoleDefinition, Scope, ServiceSetting } from './access.ts';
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

export type UsedValue = { key: string; secret: string; version: number; currentVersion?: number; nature: Nature; value: string } | { key: string; refused: string };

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
  items: ({ key: string; secret: string; version: number; nature: Nature; versionId: string; recipe: string | null; own: boolean } | { key: string; refused: string })[];
};

export type Called = {
  passkeys: { policy: PasskeyPolicy; enrolled: boolean; confirmedAt: string | null };
  principal: string;
  credential: { id: string; kind: string; expiresAt: string; label: string | null; connection?: string; scopes?: McpScope[] };
  holds: Holdings & { policy: Policy };
  head?: SignedHead | null;
};

export type SignedHead = { size: number; keptSize: number; keptRoot: string; agingSize: number; agingRoot: string; agingFrom: number; signedAt: string };

export type Refused = { refused: string };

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

export const ACCESS_ACTIONS = ['member.add', 'member.restore', 'member.owner', 'member.role', 'member.remove', 'access.grant', 'access.revoke'] as const;

export type Refusal = { code: RefusalCode; message: string };

export type RefusalCode =
  | 'removed'
  | 'not_a_member'
  | 'no_grant'
  | 'expired'
  | 'superseded'
  | 'full'
  | 'too_many_codes'
  | 'bulk_limit'
  | 'bad_claim'
  | 'sensitive'
  | 'not_owner_issued'
  | 'use_only'
  | 'deleted'
  | 'ended'
  | 'personal'
  | 'not_allowed'
  | 'last_owner'
  | 'invalid'
  | 'policy_changed'
  | 'access_changed'
  | 'wrong_kek'
  | 'tampered';

export type Outcome<T> = ({ ok: true } & T) | { ok: false; refusal: Refusal };

export type SecretRef = {
  projectId: string;
  environmentId: string;
  secretId: string;
  version: number;
  path: string;
  sensitive?: boolean;
};

export type Wrapped = { wrapped: WrappedKey[]; seqs: number[]; sensitive: boolean[] };

export type WrappedKey = { kekProvider: string; kekId: string; kekVersion: string; bytes: string };

export type About = { kek: { provider: string; id: string }; previous: { provider: string; id: string }[]; checks: string[] };

type Correlation = {
  requestId?: string | null;
  operationId?: string | null;
  credentialId?: string | null;
};

export type Through = { credentialScope?: CredentialScope | null; caller: CallerKind };

export type UnwrapInput = Correlation & Through & {
  principal: string;
  purpose: Purpose;
  accessRevision?: string;
  keepsSensitive?: boolean;
  items: { secretVersionId: string; via?: Via; through?: string }[];
  use?: UseRecord;
};

export const USE_METADATA_LENGTH = 16_384;

export type UseRecord = { projectId: string | null; environmentId: string | null; sourceIp: string | null; metadata: string };

export type Unwrapped = { keys: string[]; accessRevision?: string; used?: true };

export type Via = { reference: string; seq: number };

export type HolderRef = { projectId: string; environmentId: string; secretId: string; path: string };

export type ReferenceInput = Correlation & Through & {
  principal: string;
  items: { id: string; holder: HolderRef; source: { secretId: string } }[];
};

export type EndReferencesInput = Correlation & Through & {
  principal: string;
  reason: 'replaced' | 'broken' | 'abandoned';
  items: Via[];
};

export type WrapInput = Correlation & Through & {
  principal: string;
  items: { secret: SecretRef; key: string }[];
};

export type RewrapInput = Correlation & Through & {
  principal: string;
  items: { secret: SecretRef; secretVersionId: string }[];
};

export type Grant = GrantPlace & {
  role: Role;
  expiresAt: string | null;
  grantedAt: string;
  grantedBy: string;
};

export type Access = {
  principal: string;
  status: 'active' | 'removed' | 'unknown' | 'tampered';
  generation: number;
  role: InstanceRole;
  scope: Scope;
  grants: Grant[];
  since: string | null;
  by: string | null;
  policy?: Policy;
  revision?: string;
};

export function accessRevision(access: Access): string {
  const { revision: _, grants, ...rest } = access;
  const facts = canonical({ ...rest, grants: grants.map(canonical).sort() });
  return createHash('sha256').update(facts).digest('base64url').slice(0, 32);
}

function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (typeof value === 'object' && value !== null) {
    const entries = Object.entries(value).filter(([, item]) => item !== undefined).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${entries.map(([key, item]) => `${JSON.stringify(key)}:${canonical(item)}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

export type GrantChange = GrantPlace & {
  role: Role | null;
  expiresAt: string | null;
};

export type AccessChange = 'created' | 'updated' | 'revoked' | 'unchanged';

export type SetAccessInput = Correlation & Through & {
  actor: string;
  principal: string;
  changes: GrantChange[];
  admit?: boolean;
};

export type AdmitInput = Correlation & Through & {
  actor: string;
  principal: string;
  role?: InstanceRole;
  scope?: Scope;
};

export type Admitted = { created: boolean; role: InstanceRole; scope: Scope; generation: number };

export type RemoveInput = Correlation & Through & {
  actor: string;
  principal: string;
};

export type Settings = {
  serviceAccounts: ServiceSetting;
};

export type SetSettingsInput = Correlation & Through & {
  actor: string;
  settings: Settings;
};

export type PolicyChange =
  | { kind: 'role'; role: Role; definition: RoleDefinition | null }
  | { kind: 'instance-role'; role: InstanceRole; definition: RoleDefinition | null }
  | { kind: 'protect'; projectId: string; environmentIds: string[]; protected: boolean };

export function policyRevision(seq: number | bigint | null, policy: Pick<Policy, 'protectedIn'>): string {
  const places = Object.values(policy.protectedIn).flat()
    .map(({ environmentId, slug }) => `${environmentId}=${slug ?? ''}`)
    .sort();
  return `${seq === null ? 'none' : String(seq)}.${createHash('sha256').update(places.join('\n')).digest('hex').slice(0, 16)}`;
}

export const POLICY_REVISION = /^(none|[1-9][0-9]{0,15})\.[0-9a-f]{16}$/;

export function roleRevision(definition: Pick<RoleDefinition, 'name' | 'description' | 'permissions' | 'protected'> | null): string {
  const said = definition === null ? null : [definition.name, definition.description, [...definition.permissions].sort(), [...definition.protected].sort()];
  return createHash('sha256').update(JSON.stringify(said)).digest('hex').slice(0, 16);
}

export const ROLE_REVISION = /^[0-9a-f]{16}$/;

export type ChangePolicyInput = Correlation & Through & {
  actor: string;
  change: PolicyChange;
  revision?: string;
};
