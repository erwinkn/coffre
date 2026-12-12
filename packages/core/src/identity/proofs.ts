import { parseJson } from '@coffre/client';
import type { JsonObject } from '@coffre/client';
import { compactVerify, createLocalJWKSet, errors, type JSONWebKeySet } from 'jose';

import { expectedAudiences, PROFILE_RULES } from './profiles.ts';
import { CLOCK_TOLERANCE_SECONDS, decodeWorkloadToken, issuedRefusal, MAX_TOKEN_AGE_SECONDS, WORKLOAD_ALGORITHMS, WorkloadTokenRefused, type DecodedToken } from './workload-token.ts';
import {
  addressWithin, BEARER_PROFILES, claimAt, differingClaims, MAX_TOKEN_MINUTES, OIDC_PROFILES, POLICY_DEFAULTS, POLICY_FIELDS, REPEATING_PROFILES,
  type BindingClaims, type BindingPolicy, type WorkloadProfile,
} from './workloads.ts';

export type ExchangeRefusal = 'no_match' | 'audience' | 'expired' | 'too_old' | 'not_yet_valid' | 'too_long' | 'malformed' | 'unknown_signer';
export type ExchangeRefused = { refused: ExchangeRefusal };

export type ProofBinding = {
  id: string;
  profile: string;
  issuer: string;
  jwksUri: string;
  jwks: string | null;
  claims: string;
  policy: string | null;
  createdAt: Date;
};

export const CARRIED = 'sha256:';

export type VerifiedUnder = { issuer: string; jwksUri: string };

export type ProofFor = { kind: 'run' } | { kind: 'session'; jkt: string };

export function readIdToken(token: string): DecodedToken | ExchangeRefused {
  try {
    return decodeWorkloadToken(token);
  } catch (error) {
    if (error instanceof WorkloadTokenRefused) return { refused: 'malformed' };
    throw error;
  }
}

export function policyOf(binding: Pick<ProofBinding, 'policy'>): BindingPolicy | null | undefined {
  if (binding.policy === null) return null;
  try {
    const policy: unknown = JSON.parse(binding.policy);
    return typeof policy === 'object' && policy !== null && !Array.isArray(policy) ? (policy as BindingPolicy) : undefined;
  } catch {
    return undefined;
  }
}

export function issues(binding: Pick<ProofBinding, 'profile' | 'policy'>, wanted: ProofFor['kind']): boolean {
  const profiles: readonly string[] = wanted === 'run' ? BEARER_PROFILES : OIDC_PROFILES;
  return profiles.includes(binding.profile) && (wanted === 'run' ? binding.policy === null : policyOf(binding) != null);
}

export function soleAudience(aud: unknown): string | null {
  if (typeof aud === 'string') return aud;
  return Array.isArray(aud) && aud.length === 1 && typeof aud[0] === 'string' ? aud[0] : null;
}

export function audiencesOf(binding: Pick<ProofBinding, 'profile' | 'policy'>, publicUrl: string, wanted: ProofFor): string[] {
  const policy = policyOf(binding);
  if (wanted.kind === 'run') return policy === null ? [publicUrl] : [];
  return policy == null ? [] : expectedAudiences(binding.profile as WorkloadProfile, policy, { publicUrl, jkt: wanted.jkt });
}

export function audienceTried<B extends ProofBinding>(aud: unknown, bindings: readonly B[], publicUrl: string, wanted: ProofFor): { audience: string; taking: B[] } {
  const named = soleAudience(aud);
  const audience = named !== null && bindings.some((binding) => audiencesOf(binding, publicUrl, wanted).includes(named)) ? named : publicUrl;
  return { audience, taking: bindings.filter((binding) => audiencesOf(binding, publicUrl, wanted).includes(audience)) };
}

export function timesRefusal(claims: DecodedToken['claims'], now: number, { maxAge = MAX_TOKEN_AGE_SECONDS, maxLifetime = null }: { maxAge?: number | null; maxLifetime?: number | null } = {}): ExchangeRefusal | null {
  const seconds = Math.floor(now / 1000);
  if (typeof claims.nbf === 'number' && claims.nbf > seconds + CLOCK_TOLERANCE_SECONDS) return 'not_yet_valid';
  if (claims.exp <= now / 1000 - CLOCK_TOLERANCE_SECONDS) return 'expired';
  if (issuedRefusal(claims.iat, now / 1000, maxAge ?? Infinity) !== null) return 'too_old';
  if (maxLifetime !== null && claims.exp - claims.iat > maxLifetime) return 'too_long';
  return null;
}

export function oldestMatching<B extends Pick<ProofBinding, 'id' | 'profile' | 'claims' | 'createdAt'>>(bindings: readonly B[], claims: JsonObject): B | null {
  const ordered = [...bindings].sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime() || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return ordered.find((binding) => {
    let expected: unknown;
    try {
      expected = JSON.parse(binding.claims);
    } catch {
      return false;
    }
    return typeof expected === 'object' && expected !== null && !Array.isArray(expected) && differingClaims(binding.profile as WorkloadProfile, expected as BindingClaims, claims).length === 0;
  }) ?? null;
}

export function profileRefusal(binding: Pick<ProofBinding, 'profile' | 'issuer' | 'claims'>, policy: BindingPolicy, claims: JsonObject): 'malformed' | null {
  const rule = PROFILE_RULES[binding.profile as WorkloadProfile];
  if (rule === undefined) return null;
  return rule.token(claims, { issuer: binding.issuer, claims: parseJson(binding.claims) as BindingClaims, policy }) === null ? null : 'malformed';
}

export function tokenLifetime(policy: BindingPolicy): number {
  const minutes = policy.tokenMinutes;
  return (Number.isSafeInteger(minutes) && minutes! >= 1 && minutes! <= MAX_TOKEN_MINUTES ? minutes! : POLICY_DEFAULTS.tokenMinutes) * 60;
}

export function maxAgeOf(binding: Pick<ProofBinding, 'profile' | 'policy'>): number | null {
  if (REPEATING_PROFILES.includes(binding.profile as WorkloadProfile)) return null;
  const policy = policyOf(binding);
  return policy?.repeats === true ? tokenLifetime(policy) : MAX_TOKEN_AGE_SECONDS;
}

export function loosestAge(bindings: readonly Pick<ProofBinding, 'profile' | 'policy'>[]): number | null {
  if (bindings.length === 0) return MAX_TOKEN_AGE_SECONDS;
  let oldest = 0;
  for (const binding of bindings) {
    const age = maxAgeOf(binding);
    if (age === null) return null;
    oldest = Math.max(oldest, age);
  }
  return oldest;
}

export function spends(binding: Pick<ProofBinding, 'profile'>, policy: BindingPolicy | null, wanted: ProofFor['kind']): boolean {
  if (wanted === 'run') return true;
  return policy?.keyAudience !== true && policy?.repeats !== true && !REPEATING_PROFILES.includes(binding.profile as WorkloadProfile);
}

export function hardEnd(binding: Pick<ProofBinding, 'profile'>, policy: BindingPolicy, at: number, exp: number | null): number {
  const fields = POLICY_FIELDS[binding.profile as WorkloadProfile] ?? [];
  const hours = fields.includes('sessionDays') ? 24 * (policy.sessionDays ?? POLICY_DEFAULTS.sessionDays)
    : fields.includes('sessionHours') ? (policy.sessionHours ?? POLICY_DEFAULTS.sessionHours) : null;
  const ends = [hours === null ? null : at + hours * 3_600_000, policy.keyAudience === true || exp === null ? null : exp * 1000].filter((end): end is number => end !== null);
  return Math.min(...(ends.length === 0 ? [at + POLICY_DEFAULTS.sessionHours * 3_600_000] : ends));
}

export function sessionRefusal(policy: BindingPolicy, ip: string | null, { noReads }: { noReads: boolean }): 'no_match' | null {
  if (noReads && policy.reads !== undefined) return 'no_match';
  if (policy.sources !== undefined && (ip === null || !addressWithin(ip, policy.sources))) return 'no_match';
  return null;
}

export type IdTokenMatch<B extends ProofBinding> = { binding: B; policy: BindingPolicy | null; claims: DecodedToken['claims']; spends: Buffer | null };

export function matchIdToken<B extends ProofBinding>(token: DecodedToken, bindings: readonly B[], { under, publicUrl, wanted, now }: { under: VerifiedUnder; publicUrl: string; wanted: ProofFor; now: number }): IdTokenMatch<B> | ExchangeRefused {
  const { claims } = token;
  const candidates = bindings.filter((binding) => issues(binding, wanted.kind) && binding.issuer === under.issuer && binding.jwksUri === under.jwksUri && claims.iss === under.issuer);
  if (candidates.length === 0) return { refused: 'no_match' };
  const { audience, taking } = audienceTried(claims.aud, candidates, publicUrl, wanted);
  const times = timesRefusal(claims, now, { maxAge: loosestAge(taking) });
  if (times !== null) return { refused: times };
  if (soleAudience(claims.aud) !== audience || taking.length === 0) return { refused: 'audience' };
  const binding = oldestMatching(taking, claims);
  if (binding === null) return { refused: 'no_match' };
  const policy = policyOf(binding)!;
  const lifetime = policy?.repeats === true ? tokenLifetime(policy) : under.jwksUri.startsWith(CARRIED) ? MAX_TOKEN_AGE_SECONDS : null;
  const bindingTimes = timesRefusal(claims, now, { maxAge: maxAgeOf(binding), maxLifetime: lifetime });
  if (bindingTimes !== null) return { refused: bindingTimes };
  if (policy !== null && profileRefusal(binding, policy, claims) !== null) return { refused: 'malformed' };
  return { binding, policy, claims, spends: spends(binding, policy, wanted.kind) ? token.signingInputHash : null };
}

export async function signatureRefusal(token: string, jwks: string): Promise<'unknown_signer' | 'malformed' | null> {
  if ('refused' in readIdToken(token)) return 'malformed';
  let keys: JSONWebKeySet;
  try {
    keys = JSON.parse(jwks) as JSONWebKeySet;
  } catch {
    return 'malformed';
  }
  const options = { algorithms: [...WORKLOAD_ALGORITHMS] };
  try {
    await compactVerify(token, createLocalJWKSet(keys), options);
    return null;
  } catch (error) {
    if (error instanceof errors.JWKSNoMatchingKey) return 'unknown_signer';
    if (!(error instanceof errors.JWKSMultipleMatchingKeys)) return 'malformed';
    for await (const key of error) {
      try {
        await compactVerify(token, key, options);
        return null;
      } catch {
      }
    }
    return 'malformed';
  }
}

export const RUN_CLAIMS = [
  'sub', 'jti', 'actor', 'event_name', 'ref', 'base_ref', 'head_ref', 'sha', 'repository', 'repository_id', 'run_id', 'run_attempt',
  'workflow_ref', 'job_workflow_ref', 'job_workflow_sha', 'environment',
  'project_path', 'project_id', 'namespace_id', 'pipeline_id', 'pipeline_source', 'job_id',
  'kubernetes.io.pod.name',
] as const;
export const MAX_RUN_CLAIM = 256;

export function runClaims(claims: JsonObject): Record<string, string | number> {
  const run: Record<string, string | number> = {};
  for (const name of RUN_CLAIMS) {
    const value = claimAt(claims, name);
    if (typeof value === 'string') run[name] = value.slice(0, MAX_RUN_CLAIM);
    else if (typeof value === 'number' && Number.isFinite(value)) run[name] = value;
  }
  return run;
}
