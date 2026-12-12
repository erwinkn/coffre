import type { Filter, InstanceRole, Role, RoleDefinition, Scope } from '../access.ts';
import type { AccessChange } from '../vault.ts';

export type AccessChanges = MemberPut | MemberRemove | AccessGrant | RoleEdit | SettingsEdit;

export type AccessAnswers = {
  'member.put': Standing & { created: boolean };
  'member.remove': { revoked: number; sessions: number; tokens: number; identities: number; apps: number; runs: boolean };
  'access.grant': { changes: AccessChange[]; created?: boolean };
  'policy.change': { role: RoleDefinition | null };
  'settings.change': { serviceAccounts: Scope };
};

export type Standing = { role: InstanceRole; scope: Scope | null };

export type ScopeInput = { projects: Filter; environments: Filter };

export type MemberPut = { op: 'member.put'; principal: string; role: InstanceRole | null; scope: ScopeInput | null };

export type MemberRemove = { op: 'member.remove'; principal: string };

export type AccessGrant = {
  op: 'access.grant';
  principal: string;
  changes: { project: string; environment: string | null; role: Role | null; expiresAt: string | null; was?: { role: Role; expiresAt: string | null } | null }[];
  admit?: boolean | 'create';
};

export type RoleEdit = { op: 'policy.change'; instance: boolean; role: Role; definition: RoleDefinition | null; revision?: string };

export type SettingsEdit = { op: 'settings.change'; serviceAccounts: ScopeInput };
