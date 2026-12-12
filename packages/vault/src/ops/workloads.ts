import { parseJson } from '@coffre/core/schemas';
import type { JsonObject } from '@coffre/core/schemas';
import { randomUUID } from 'node:crypto';

import { isCredentialScope, type CredentialScope } from '@coffre/core/access';
import {
  CARRIED, hardEnd, matchAwsAnswer, matchIdToken, MAX_BINDINGS, OIDC_PROFILES, PROFILE_URNS, readIdToken, runClaims, sessionRefusal, signatureRefusal,
  type BindingPolicy, type CallerIdentity, type DecodedToken, type ExchangeRefused,
} from '@coffre/core/identity';
import type { Answers, Asked, Presented, WorkloadRenew } from '@coffre/core/vault';
import { bindings, credentials, enrollmentCodes, environments, policy, principals, projects } from '@coffre/db/schema';
import { sql, type SQL } from 'drizzle-orm';

import { callerFrom, callerParts, ID, live as standing, refusedTo } from '../caller.ts';
import { amended, part, put, rootTimes, WRITE_MS, type Operation, type Parts, type Seen, type Unsealed } from '../change.ts';
import type { Row } from '../rows.ts';
import type { Deciding } from '../vault.ts';
import type { Operations } from './index.ts';
import { HASH, long, presented, text, traced } from './input.ts';

const RUN_MS = 5 * 60_000;
const ENROLLMENT_MS = 90_000;
const SESSION_MS = 60 * 60_000;
const RENEW_MARGIN_MS = WRITE_MS;
const THUMBPRINT = /^[A-Za-z0-9_-]{43}$/;
const NO_PROJECT = sql`(SELECT NULL::uuid WHERE false)`;
const MOST_URL = 2048;

function scopeOf(stored: string | null): string {
  if (stored === null) return '[]';
  try {
    return isCredentialScope(JSON.parse(stored)) ? stored : '[]';
  } catch {
    return '[]';
  }
}

function tokenExchange(input: Asked<'token.exchange'>, vault: Deciding): Operation<Parts, Answers['token.exchange'], Map<string, 'unknown_signer' | 'malformed' | null>> {
  const from = traced(input);
  const { service, token, under, publicUrl, credential } = input;
  if (!text(service) || typeof token !== 'string' || typeof under !== 'object' || under === null || !long(under.issuer, MOST_URL) || !long(under.jwksUri, MOST_URL) || !long(publicUrl, MOST_URL) || !text(credential) || !HASH.test(credential)) {
    throw new TypeError("an exchange names the service, the ID token, the issuer and keys' address it was verified under, the app's public URL, and the new token by its SHA-256");
  }
  const issuer = under.issuer;
  const jwksUri = under.jwksUri;
  const decoded = readIdToken(token);
  const id = randomUUID();
  const read = {
    service: part(principals, sql`${principals.id} = ${service}`),
    bindings: part(bindings, sql`${bindings.id} IN (SELECT b.id FROM bindings b WHERE b.principal = ${service} AND b.issuer = ${issuer} AND b.revoked_at IS NULL
      AND b.generation = (SELECT p.generation FROM principals p WHERE p.id = ${service}) ORDER BY b.created_at, b.id LIMIT ${MAX_BINDINGS + 1})`),
    instance: part(policy, sql`${policy.onlyRow}`),
  };
  type Read = typeof read;
  const carried = (seen: Seen<Read>) => (jwksUri.startsWith(CARRIED) ? seen.bindings.filter((row) => row.jwksUri === jwksUri) : []);
  return {
    read,
    async check(seen: Seen<Read>) {
      const sets = new Set(carried(seen).flatMap((row) => (row.jwks === null ? [] : [row.jwks])));
      return new Map(await Promise.all([...sets].map(async (jwks) => [jwks, await signatureRefusal(token, jwks)] as const)));
    },
    decide(seen: Seen<Read>, at: number, unsealed: Unsealed<Read>, signed: Map<string, 'unknown_signer' | 'malformed' | null>) {
      if (seen.instance.length === 0) return { refused: unsealed.instance > 0 ? 'tampered' : 'adopting' };
      if (unsealed.service + unsealed.bindings > 0) return { refused: 'tampered' };
      if ('refused' in decoded) return decoded;
      const [account] = seen.service;
      if (vault.workloads === null || vault.workloads.useOnly || account === undefined || account.status !== 'active') return { refused: 'no_match' };
      const live = seen.bindings.filter((row) => row.principal === account.id && row.generation === account.generation && row.revokedAt === null);
      if (live.length > MAX_BINDINGS) return { refused: 'no_match' };
      if (jwksUri.startsWith(CARRIED)) {
        for (const row of carried({ ...seen, bindings: live })) {
          const refused = row.jwks === null ? 'malformed' : signed.get(row.jwks);
          if (refused !== null) return { refused: refused ?? 'malformed' };
        }
      }
      const found = matchIdToken(decoded, live, { under: { issuer, jwksUri }, publicUrl, wanted: { kind: 'run' }, now: at });
      if ('refused' in found) return found;
      const { binding } = found;
      const now = new Date(at);
      const expiresAt = new Date(at + RUN_MS);
      const run = runClaims(found.claims);
      const spent = found.spends!;
      return {
        writes: [put(credentials, {
          id, kind: 'service', tokenHash: Buffer.from(credential, 'hex'), tokenHint: null, confirmedAt: null, previousTokenHash: null, codeHash: null, generation: binding.generation, principal: account.id, identityId: null,
          scope: scopeOf(binding.scope), places: null, label: binding.label, createdAt: now, createdBy: `binding:${binding.id}`, expiresAt, lastUsedAt: null, lastUsedIp: null, frozenAt: null, revokedAt: null, revokedBy: null,
          jkt: null, notAfter: null, ancestors: null, constraints: null, enrollmentId: null, approvedAt: null, approvedBy: null, run: JSON.stringify(run), client: null, challenge: null,
        })],
        once: spent,
        used: binding,
        entry: {
          kept: false,
          action: 'token.exchange', actor: account.id, credential: id, request: from.request, ip: from.ip,
          objects: [`principal:${account.id}`, `credential:${id}`, `binding:${binding.id}`],
          detail: { kind: 'service', credential: id, binding: binding.id, generation: binding.generation, issuer: binding.issuer, expiresAt: expiresAt.toISOString(), run, proof: spent.toString('hex') },
        },
        answer: { principal: account.id, credential: id, expiresAt: expiresAt.toISOString(), binding: binding.id },
      };
    },
  };
}

type Proof = { kind: 'oidc'; token: string; under: { issuer: string; jwksUri: string }; decoded: DecodedToken | ExchangeRefused } | { kind: 'aws'; answer: CallerIdentity } | { kind: 'enrollment'; codeHash: string };

function proofOf(input: unknown): Proof | null {
  if (typeof input !== 'object' || input === null || Array.isArray(input)) return null;
  const kinds = Object.keys(input);
  if ('kind' in input && input.kind === 'enrollment' && kinds.length === 2 && 'codeHash' in input && text(input.codeHash) && HASH.test(input.codeHash)) return { kind: 'enrollment', codeHash: input.codeHash };
  if (kinds.length !== 1) return null;
  if (kinds[0] === 'oidc') {
    const { token, under } = (input as { oidc: { token: unknown; under: { issuer: unknown; jwksUri: unknown } | null } }).oidc ?? {};
    if (typeof token !== 'string' || typeof under !== 'object' || under === null || !long(under.issuer, MOST_URL) || !long(under.jwksUri, MOST_URL)) return null;
    return { kind: 'oidc', token, under: { issuer: under.issuer, jwksUri: under.jwksUri }, decoded: readIdToken(token) };
  }
  if (kinds[0] === 'aws') {
    const answer = (input as { aws: Partial<CallerIdentity> | null }).aws;
    if (typeof answer !== 'object' || answer === null || !text(answer.account) || !long(answer.arn, MOST_URL) || !long(answer.userId, MOST_URL)) return null;
    return { kind: 'aws', answer: { account: answer.account, arn: answer.arn, userId: answer.userId } };
  }
  return null;
}

const projectsNamed = (ids: SQL) => sql`ARRAY(SELECT m.found[1]::uuid FROM bindings b, regexp_matches(b.scope, '"projectId":"(${ID})"', 'g') AS m(found) WHERE b.id IN ${ids})`;

function reachedBy(scope: CredentialScope, found: { places: readonly Row<typeof environments>[]; projects: readonly Row<typeof projects>[] }): string[] {
  const reached = new Map<string, string>();
  for (const grant of scope) {
    const project = found.projects.find((row) => row.id === grant.projectId);
    if (project === undefined || !standing(project)) continue;
    for (const environment of found.places) {
      if (environment.projectId !== project.id || environment.owner !== null || !standing(environment) || (grant.environmentId != null && environment.id !== grant.environmentId)) continue;
      reached.set(environment.id, `${project.slug}/${environment.slug}`);
    }
  }
  return [...reached].sort(([, a], [, b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([id]) => id);
}

function workloadSignin(input: Asked<'workload.signin'>, vault: Deciding): Operation<Parts, Answers['workload.signin'], Map<string, 'unknown_signer' | 'malformed' | null>> {
  const from = traced(input);
  const { service, key, publicUrl, credential } = input;
  const proof = proofOf(input.proof);
  if (!text(service) || proof === null || !text(key) || !THUMBPRINT.test(key) || !long(publicUrl, MOST_URL) || !text(credential) || !HASH.test(credential)) {
    throw new TypeError("a workload signs in with the service, one proof (an ID token and verifier, an STS answer, or an enrollment code digest), the thumbprint of its key, the app's public URL, and the session's token by its SHA-256");
  }
  const issuer = proof.kind === 'oidc' ? proof.under.issuer : PROFILE_URNS[proof.kind];
  const profiles: readonly string[] = proof.kind === 'oidc' ? OIDC_PROFILES : [proof.kind];
  const id = randomUUID();
  const hash = proof.kind === 'enrollment' ? sql`decode(${proof.codeHash}, 'hex')` : null;
  const code = sql`(SELECT e.id FROM enrollment_codes e WHERE e.code_hash = ${hash})`;
  const candidates = sql`(SELECT b.id FROM bindings b WHERE b.principal = ${service} AND b.issuer = ${issuer} AND b.revoked_at IS NULL AND b.policy IS NOT NULL
    ${hash === null ? sql`` : sql`AND b.id = (SELECT e.binding_id FROM enrollment_codes e WHERE e.code_hash = ${hash})`} AND b.profile = ANY(${sql.param(profiles)}::text[]) AND b.generation = (SELECT p.generation FROM principals p WHERE p.id = ${service}) ORDER BY b.created_at, b.id LIMIT ${MAX_BINDINGS + 1})`;
  const read = {
    code: part(enrollmentCodes, hash === null ? sql`false` : sql`${enrollmentCodes.codeHash} = ${hash}`),
    roots: rootTimes(hash === null ? sql`false` : sql`${credentials.enrollmentId} = ${code} AND kind = 'workload' AND ancestors IS NULL AND revoked_at IS NULL AND expires_at > statement_timestamp()`),
    service: part(principals, sql`${principals.id} = ${service}`),
    bindings: part(bindings, sql`${bindings.id} IN ${candidates}`),
    instance: part(policy, sql`${policy.onlyRow}`),
    projects: part(projects, sql`${projects.id} = ANY(${projectsNamed(candidates)})`),
    places: part(environments, sql`${environments.projectId} = ANY(${projectsNamed(candidates)})`),
  };
  type Read = typeof read;
  const carried = (seen: Seen<Read>) => (proof.kind === 'oidc' && proof.under.jwksUri.startsWith(CARRIED) ? seen.bindings.filter((row) => row.jwksUri === proof.under.jwksUri) : []);
  return {
    read,
    databaseClock: () => proof.kind === 'enrollment',
    async check(seen: Seen<Read>) {
      if (proof.kind !== 'oidc') return new Map();
      const sets = new Set(carried(seen).flatMap((row) => (row.jwks === null ? [] : [row.jwks])));
      return new Map(await Promise.all([...sets].map(async (jwks) => [jwks, await signatureRefusal(proof.token, jwks)] as const)));
    },
    decide(seen: Seen<Read>, at: number, unsealed: Unsealed<Read>, signed: Map<string, 'unknown_signer' | 'malformed' | null>) {
      if (seen.instance.length === 0) return { refused: unsealed.instance > 0 ? 'tampered' : 'adopting' };
      if (Object.values(unsealed).some((n) => n > 0)) return { refused: 'tampered' };
      if (proof.kind === 'oidc' && 'refused' in proof.decoded) return proof.decoded;
      const [account] = seen.service;
      if (vault.workloads === null || account === undefined || account.status !== 'active') return { refused: 'no_match' };
      const live = seen.bindings.filter((row) => row.principal === account.id && row.generation === account.generation && row.revokedAt === null && row.policy !== null && profiles.includes(row.profile));
      if (live.length > MAX_BINDINGS) return { refused: 'no_match' };
      let found: { binding: Row<typeof bindings>; claims: JsonObject; spends: Buffer | null; token: Buffer | null; exp: number | null };
      const [enrollment] = seen.code;
      if (proof.kind === 'oidc') {
        if (proof.under.jwksUri.startsWith(CARRIED)) {
          for (const row of carried({ ...seen, bindings: live })) {
            const refused = row.jwks === null ? 'malformed' : signed.get(row.jwks);
            if (refused !== null) return { refused: refused ?? 'malformed' };
          }
        }
        const decoded = proof.decoded as DecodedToken;
        const matched = matchIdToken(decoded, live, { under: proof.under, publicUrl, wanted: { kind: 'session', jkt: key }, now: at });
        if ('refused' in matched) return matched;
        found = { binding: matched.binding, claims: matched.claims, spends: matched.spends, token: decoded.signingInputHash, exp: decoded.claims.exp };
      } else if (proof.kind === 'enrollment') {
        const binding = live.find((row) => row.id === enrollment?.bindingId);
        if (!binding || !enrollment) return { refused: 'no_match' };
        found = { binding, claims: {}, spends: null, token: null, exp: null };
      } else {
        const matched = matchAwsAnswer(proof.answer, live);
        if ('refused' in matched) return matched;
        found = { binding: matched.binding, claims: matched.claims, spends: null, token: null, exp: null };
      }
      const { binding } = found;
      const says = parseJson(binding.policy!) as BindingPolicy;
      const refused = sessionRefusal(says, from.ip, { noReads: vault.workloads.noReads });
      if (refused !== null) return { refused };
      const [instance] = seen.instance;
      if (instance!.workloadsFrozenAt !== null || account.frozenAt !== null || binding.frozenAt !== null) return { refused: 'frozen' };
      if (enrollment?.supersededAt != null) return { refused: 'superseded' };
      const notAfter = Math.min(hardEnd(binding, says, at, found.exp), enrollment?.expiresAt.getTime() ?? Infinity);
      if (notAfter <= at) return { refused: 'expired' };
      if (enrollment && seen.roots.filter((root) => root.expiresAt.getTime() > at).length >= 2 * says.replicas!) return { refused: 'full' };
      const expiresAt = new Date(Math.min(at + (enrollment ? ENROLLMENT_MS : SESSION_MS), notAfter));
      if (enrollment && expiresAt.getTime() <= at + WRITE_MS) return { refused: 'expired' };
      const scope = scopeOf(enrollment?.scope ?? binding.scope);
      const places = reachedBy(parseJson(scope) as CredentialScope, seen);
      const run = runClaims(found.claims);
      const now = new Date(at);
      return {
        writes: [put(credentials, {
          id, kind: 'workload', tokenHash: Buffer.from(credential, 'hex'), tokenHint: null, confirmedAt: null, previousTokenHash: null, codeHash: null, generation: binding.generation, principal: account.id, identityId: null,
          scope, places: JSON.stringify(places.map((environmentId) => ({ environmentId, personal: false }))), label: binding.label, createdAt: now, createdBy: `binding:${binding.id}`,
          expiresAt, lastUsedAt: null, lastUsedIp: null, frozenAt: null, revokedAt: null, revokedBy: null,
          jkt: key, notAfter: new Date(notAfter), ancestors: null, constraints: null, enrollmentId: enrollment?.id ?? null, approvedAt: null, approvedBy: null, run: null, client: null, challenge: null,
        })],
        ...(found.spends === null ? {} : { once: found.spends }),
        ...(enrollment && { until: expiresAt.getTime() - WRITE_MS, finishBy: at + WRITE_MS }),
        used: binding,
        entry: {
          kept: false,
          action: 'token.exchange', actor: account.id, credential: id, request: from.request, ip: from.ip,
          objects: [`principal:${account.id}`, `credential:${id}`, `binding:${binding.id}`],
          detail: {
            kind: 'workload', credential: id, binding: binding.id, generation: binding.generation, issuer: binding.issuer, proved: proof.kind, key,
            expiresAt: expiresAt.toISOString(), notAfter: new Date(notAfter).toISOString(), run, proof: found.token?.toString('hex') ?? null, ...(enrollment && { enrollmentId: enrollment.id }),
          },
        },
        answer: { principal: account.id, credential: id, expiresAt: expiresAt.toISOString(), notAfter: new Date(notAfter).toISOString(), places, binding: binding.id, ...(enrollment && { enrollmentId: enrollment.id }) },
      };
    },
  };
}

function workloadRenew(input: Presented & WorkloadRenew, vault: Deciding): Operation<Parts, Answers['workload.renew']> {
  const shown = presented(input);
  const read = {
    ...callerParts(shown.token, NO_PROJECT),
    code: part(enrollmentCodes, sql`${enrollmentCodes.id} = (SELECT c.enrollment_id FROM credentials c WHERE c.token_hash = decode(${input.token}, 'hex'))`),
  };
  return {
    read,
    denied: refusedTo('workload.renew', shown, vault),
    decide(seen: Seen<typeof read>, at: number, unsealed: Unsealed<typeof read>) {
      const caller = callerFrom(seen, shown, vault, at);
      if (caller === null || caller.workload === null) {
        const [session] = seen.credential;
        if (session?.kind === 'workload' && session.enrollmentId !== null && session.revokedAt === null
          && session.jkt !== null && session.jkt === shown.proof && session.expiresAt.getTime() <= at) return { refused: 'expired' };
        return { refused: 'unauthenticated' };
      }
      const { stop, narrowed, binding } = caller.workload;
      if (stop !== null && stop !== 'frozen') return { refused: stop };
      if (narrowed) return { refused: 'narrowed' };
      const session = caller.credential;
      if (session.expiresAt.getTime() <= at + RENEW_MARGIN_MS) return { refused: 'expired' };
      const [code] = seen.code;
      if (session.enrollmentId !== null) {
        if (unsealed.code > 0 || !code || code.id !== session.enrollmentId) return { refused: 'tampered' };
        if (code.supersededAt !== null) return { refused: 'superseded' };
        if (code.expiresAt.getTime() <= at) return { refused: 'expired' };
      }
      const next = Math.min(at + (code ? ENROLLMENT_MS : SESSION_MS), session.notAfter!.getTime(), code?.expiresAt.getTime() ?? Infinity);
      const moved = next > session.expiresAt.getTime();
      const expiresAt = new Date(moved ? next : session.expiresAt.getTime());
      return {
        writes: moved ? [amended(credentials, session, { expiresAt })] : [],
        until: session.expiresAt.getTime() - RENEW_MARGIN_MS,
        entry: {
          kept: false,
          action: 'workload.renew', actor: caller.principal, credential: session.id, request: shown.request, ip: shown.ip,
          objects: [`principal:${caller.principal}`, `credential:${session.id}`, `binding:${binding.id}`],
          detail: { credential: session.id, binding: binding.id, expiresAt: expiresAt.toISOString(), notAfter: session.notAfter!.toISOString(), ...(moved ? {} : { unchanged: true }) },
        },
        answer: { expiresAt: expiresAt.toISOString(), ...(code && { enrollmentId: code.id, binding: binding.id }) },
      };
    },
  };
}

export const workloadOperations: Operations<Asked<'token.exchange' | 'workload.signin' | 'workload.renew'>> = { 'token.exchange': tokenExchange, 'workload.signin': workloadSignin, 'workload.renew': workloadRenew };
