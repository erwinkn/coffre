import type {
  ImportAction,
  Me as ApiMe,
  Member,
  OffboardingReport,
  ProjectSummary as ApiProjectSummary,
  RemovedMember,
  SecretKey as ApiSecretKey,
  SecretVersion as ApiSecretVersion,
} from '@coffre/client';
import type { Permission as CorePermission } from '@coffre/core/access';

export type Permission = CorePermission;
export type Me = ApiMe;
export type SecretKey = ApiSecretKey;
export type ProjectSummary = ApiProjectSummary;
export type SecretVersion = ApiSecretVersion;
export type Sensitivity = SecretVersion['sensitivity'];

export type GrantRow = {
  id: string;
  principalType: 'user' | 'service';
  principalId: string;
  role: string;
  roleName: string;
  permissions: Permission[];
  scope: 'project' | 'environment' | 'instance-role';
  environmentSlug: string | null;
  expiresAt: string | null;
};

export type DirectoryPrincipal = Pick<Member, 'principalType' | 'principalId' | 'instanceRole' | 'scope'> &
  Partial<Pick<Member, 'tampered' | 'managed' | 'declared'>> & {
    grants?: { project: string; environment: string | null }[];
  };

export type ImportPlanEntry = { key: string; action: ImportAction; version: number | null };

export type PrincipalReport = OffboardingReport;
export type RemovedPrincipal = RemovedMember;

export type ImportProblem = { line: number; key?: string; reason: string };
