import { PROFILE_SPECS, type BindingPolicy, type ProfileRules, type WorkloadProfile } from './workloads.ts';

export const PROFILE_RULES: Partial<Record<WorkloadProfile, ProfileRules>> = Object.fromEntries(
  Object.values(PROFILE_SPECS).flatMap(({ profile, checkBinding, checkToken }) =>
    checkBinding === undefined ? [] : [[profile, { binding: checkBinding, token: checkToken ?? (() => null) }]]),
);

export function expectedAudiences(profile: WorkloadProfile, policy: BindingPolicy, expected: { publicUrl: string; jkt: string }): string[] {
  if (PROFILE_SPECS[profile]?.keyAudience || policy.keyAudience === true) {
    return [`${expected.publicUrl}#jkt=${expected.jkt}`, `${expected.publicUrl}?jkt=${expected.jkt}`];
  }
  return [policy.audience ?? expected.publicUrl];
}
