import type { AccessValue } from '@coffre/client';
import { assignableToEnvironment, type Role } from '@coffre/core/access';

import type { GrantRow } from '../shared/models';

export type EnvironmentAccess = { role: Role; expiresAt: string | null };

export type AccessPlan = {
  level: 'none' | 'project' | 'env' | 'custom';
  role: Role | null;
  expiresAt: string | null;
  environments: Record<string, EnvironmentAccess>;
};

export type HeldGrant = Pick<
  GrantRow,
  'id' | 'role' | 'roleName' | 'environmentSlug' | 'expiresAt'
>;

export type AccessChange =
  | { kind: 'create'; role: string; environmentSlug: string | null; expiresAt: string | null }
  | { kind: 'expiry'; grant: HeldGrant; expiresAt: string | null }
  | { kind: 'revoke'; grant: HeldGrant };

export function environmentAccess(plan: AccessPlan, slug: string): EnvironmentAccess | null {
  return Object.hasOwn(plan.environments, slug) ? (plan.environments[slug] ?? null) : null;
}

const NONE: AccessPlan = { level: 'none', role: null, expiresAt: null, environments: {} };

export function planFromGrants(
  grants: readonly HeldGrant[],
  environments: readonly string[],
): AccessPlan {
  if (grants.length === 0) return NONE;

  const [only] = grants;
  if (grants.length === 1 && only !== undefined && only.environmentSlug === null) {
    return { level: 'project', role: only.role, expiresAt: only.expiresAt, environments: {} };
  }

  const perEnvironment: Record<string, EnvironmentAccess> = {};
  for (const grant of grants) {
    const slug = grant.environmentSlug;
    if (slug === null || !environments.includes(slug) || Object.hasOwn(perEnvironment, slug)) {
      return { ...NONE, level: 'custom' };
    }
    perEnvironment[slug] = { role: grant.role, expiresAt: grant.expiresAt };
  }
  return { level: 'env', role: null, expiresAt: null, environments: perEnvironment };
}

export function withLevel(
  plan: AccessPlan,
  level: AccessPlan['level'],
  environments: readonly string[],
  { role = null, assignable = (each) => assignableToEnvironment(each) }: { role?: Role | null; assignable?: (role: Role) => boolean } = {},
): AccessPlan {
  if (
    level === 'env' &&
    plan.level === 'project' &&
    plan.role !== null &&
    assignable(plan.role) &&
    Object.keys(plan.environments).length === 0
  ) {
    const access = { role: plan.role, expiresAt: plan.expiresAt };
    return {
      ...plan,
      level,
      role: null,
      environments: Object.fromEntries(environments.map((slug) => [slug, access])),
    };
  }
  return { ...plan, level, role: level === 'project' ? role : null };
}

export function withEnvironment(
  plan: AccessPlan,
  slug: string,
  access: EnvironmentAccess | null,
): AccessPlan {
  const environments = { ...plan.environments };
  if (access === null) delete environments[slug];
  else environments[slug] = access;
  return { ...plan, environments };
}

function grantsFor(
  plan: AccessPlan,
): { role: string; environmentSlug: string | null; expiresAt: string | null }[] {
  switch (plan.level) {
    case 'none':
    case 'custom':
      return [];
    case 'project':
      return plan.role === null ? [] : [{ role: plan.role, environmentSlug: null, expiresAt: plan.expiresAt }];
    case 'env':
      return Object.entries(plan.environments).map(([environmentSlug, access]) => ({
        environmentSlug,
        ...access,
      }));
  }
}

function sameExpiry(a: string | null, b: string | null): boolean {
  return a === b || (a !== null && b !== null && Date.parse(a) === Date.parse(b));
}

export function accessChanges(grants: readonly HeldGrant[], plan: AccessPlan): AccessChange[] {
  if (plan.level === 'custom') return [];

  const key = (grant: { role: string; environmentSlug: string | null }) =>
    `${grant.role}@${grant.environmentSlug ?? ''}`;
  const wanted = new Map(grantsFor(plan).map((grant) => [key(grant), grant]));
  const held = new Map(grants.map((grant) => [key(grant), grant]));

  const changes: AccessChange[] = [];
  for (const [id, grant] of wanted) {
    if (!held.has(id)) changes.push({ kind: 'create', ...grant });
  }
  for (const [id, grant] of held) {
    const want = wanted.get(id);
    if (want !== undefined && !sameExpiry(grant.expiresAt, want.expiresAt)) {
      changes.push({ kind: 'expiry', grant, expiresAt: want.expiresAt });
    }
  }
  for (const [id, grant] of held) {
    if (!wanted.has(id)) changes.push({ kind: 'revoke', grant });
  }
  return changes;
}

export function accessPatch(project: string, changes: readonly AccessChange[]): Record<string, AccessValue> {
  const place = (environmentSlug: string | null) =>
    environmentSlug === null ? project : `${project}/${environmentSlug}`;
  const holding = (role: string, expiresAt: string | null): AccessValue =>
    expiresAt === null ? role : { role, until: expiresAt };

  const patch: Record<string, AccessValue> = {};
  for (const change of changes) {
    if (change.kind === 'revoke') patch[place(change.grant.environmentSlug)] = null;
  }
  for (const change of changes) {
    if (change.kind === 'expiry') patch[place(change.grant.environmentSlug)] = holding(change.grant.role, change.expiresAt);
    if (change.kind === 'create') patch[place(change.environmentSlug)] = holding(change.role, change.expiresAt);
  }
  return patch;
}

export function expiryFromDate(date: string): string | null {
  return date === '' ? null : new Date(`${date}T23:59:59Z`).toISOString();
}

export function dateFromExpiry(expiresAt: string | null): string {
  return expiresAt === null ? '' : expiresAt.slice(0, 10);
}
