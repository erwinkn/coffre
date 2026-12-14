import { newCredentialId } from '@coffre/core/brands';
import { isCredentialScope, type CredentialScope } from '@coffre/core/access';
import {
  CARRIED, hardEnd, matchAwsAnswer, matchIdToken, MAX_BINDINGS, OIDC_PROFILES, PROFILE_URNS, readIdToken, runClaims, sessionRefusal, signatureRefusal,
  type CallerIdentity, type DecodedToken, type ExchangeRefused,
} from '@coffre/core/identity';
import type { JsonObject } from '@coffre/core/schemas';
import type { Answers, Asked, Presented, WorkloadRenew } from '@coffre/core/vault';
import { bindings, credentials, enrollmentCodes, environments, principals, projects } from '@coffre/db/schema';
import { sql, type SQL } from 'drizzle-orm';

import { callerFrom, callerParts, ID, live as standing, refusedTo } from '../caller.ts';
import { amended, part, rootTimes, WRITE_MS, type Operation, type Parts, type Seen, type Unsealed } from '../change.ts';
import type { Row } from '../rows.ts';
import type { Deciding } from '../vault.ts';
import { adopted, instancePart, issue, NOWHERE } from './asking.ts';
import type { Operations } from './index.ts';
import { isHash, isPlainObject, long, objectProp, parseBindingPolicy, parseJsonSafe, presented, stringProp, text, traced, unsealedAny } from './input.ts';

const RUN_MS = 5 * 60_000;
const ENROLLMENT_MS = 90_000;
const SESSION_MS = 60 * 60_000;
const RENEW_MARGIN_MS = WRITE_MS;
const THUMBPRINT = /^[A-Za-z0-9_-]{43}$/;
const MOST_URL = 2048;

function scopeOf(stored: string | null): { text: string; list: CredentialScope } {
  if (stored === null) return { text: '[]', list: [] };
  const parsed = parseJsonSafe(stored);
  return isCredentialScope(parsed) ? { text: stored, list: parsed } : { text: '[]', list: [] };
}

type Signatures = Map<string, 'unknown_signer' | 'malformed' | null>;

function carriedKeys(jwksUri: string, rows: readonly Row<typeof bindings>[]) {
  return jwksUri.startsWith(CARRIED) ? rows.filter((row) => row.jwksUri === jwksUri) : [];
}

async function signatures(token: string, jwksUri: string, rows: readonly Row<typeof bindings>[]): Promise<Signatures> {
  const sets = new Set(carriedKeys(jwksUri, rows).flatMap((row) => (row.jwks === null ? [] : [row.jwks])));
  return new Map(await Promise.all([...sets].map(async (jwks) => [jwks, await signatureRefusal(token, jwks)] as const)));
}

function signatureFailure(jwksUri: string, live: readonly Row<typeof bindings>[], signed: Signatures) {
  for (const row of carriedKeys(jwksUri, live)) {
    const refused = row.jwks === null ? 'malformed' : signed.get(row.jwks);
    if (refused !== null) return { refused: refused ?? 'malformed' };
  }
  return null;
}

function tokenExchange(input: Asked<'token.exchange'>, vault: Deciding): Operation<Parts, Answers['token.exchange'], Signatures> {
  const from = traced(input);
  const { service, token, under, publicUrl, credential } = input;
  if (!text(service) || typeof token !== 'string' || typeof under !== 'object' || under === null || !long(under.issuer, MOST_URL) || !long(under.jwksUri, MOST_URL) || !long(publicUrl, MOST_URL) || !isHash(credential)) {
    throw new TypeError("an exchange names the service, the ID token, the issuer and keys' address it was verified under, the app's public URL, and the new token by its SHA-256");
  }
  const issuer = under.issuer;
  const jwksUri = under.jwksUri;
  const decoded = readIdToken(token);
  const id = newCredentialId();
  const read = {
    service: part(principals, sql`${principals.id} = ${service}`),
    bindings: part(bindings, sql`${bindings.id} IN (SELECT b.id FROM bindings b WHERE b.principal = ${service} AND b.issuer = ${issuer} AND b.revoked_at IS NULL
      AND b.generation = (SELECT p.generation FROM principals p WHERE p.id = ${service}) ORDER BY b.created_at, b.id LIMIT ${MAX_BINDINGS + 1})`),
    instance: instancePart(),
  };
  type Read = typeof read;
  return {
    read,
    async check(seen: Seen<Read>) {
      return signatures(token, jwksUri, seen.bindings);
    },
    decide(seen: Seen<Read>, at: number, unsealed: Unsealed<Read>, signed: Signatures) {
      const before = adopted(seen.instance, unsealed.instance);
      if (before !== undefined) return before;
      if (unsealed.service + unsealed.bindings > 0) return { refused: 'tampered' };
      if ('refused' in decoded) return decoded;
      const [account] = seen.service;
      if (vault.workloads === null || vault.workloads.useOnly || account === undefined || account.status !== 'active') return { refused: 'no_match' };
      const live = seen.bindings.filter((row) => row.principal === account.id && row.generation === account.generation && row.revokedAt === null);
      if (live.length > MAX_BINDINGS) return { refused: 'no_match' };
      const failure = signatureFailure(jwksUri, live, signed);
      if (failure !== null) return failure;
      const found = matchIdToken(decoded, live, { under: { issuer, jwksUri }, publicUrl, wanted: { kind: 'run' }, now: at });
      if ('refused' in found) return found;
      const { binding, spends } = found;
      if (spends === null) return { refused: 'no_match' };
      const now = new Date(at);
      const expiresAt = new Date(at + RUN_MS);
      const run = runClaims(found.claims);
      return {
        writes: [issue({
          id, kind: 'service', tokenHash: Buffer.from(credential, 'hex'), generation: binding.generation, principal: account.id,
          scope: scopeOf(binding.scope).text, label: binding.label, createdAt: now, createdBy: `binding:${binding.id}`, expiresAt,
          run: JSON.stringify(run),
        })],
        once: spends,
        used: binding,
        entry: {
          kept: false,
          action: 'token.exchange', actor: account.id, credential: id, request: from.request, ip: from.ip,
          objects: [`principal:${account.id}`, `credential:${id}`, `binding:${binding.id}`],
          detail: { kind: 'service', credential: id, binding: binding.id, generation: binding.generation, issuer: binding.issuer, expiresAt: expiresAt.toISOString(), run, proof: spends.toString('hex') },
        },
        answer: { principal: account.id, credential: id, expiresAt: expiresAt.toISOString(), binding: binding.id },
      };
    },
  };
}

type Proof =
  | { kind: 'oidc'; token: string; under: { issuer: string; jwksUri: string }; decoded: DecodedToken | ExchangeRefused }
  | { kind: 'aws'; answer: CallerIdentity }
  | { kind: 'enrollment'; codeHash: string };

function proofOf(input: unknown): Proof | null {
  if (!isPlainObject(input)) return null;
  const kinds = Object.keys(input);
  if ('kind' in input && input.kind === 'enrollment' && kinds.length === 2 && 'codeHash' in input && isHash(input.codeHash)) {
    return { kind: 'enrollment', codeHash: input.codeHash };
  }
  if (kinds.length !== 1) return null;
  if (kinds[0] === 'oidc') {
    const oidc = objectProp(input, 'oidc');
    if (oidc === undefined) return null;
    const token = stringProp(oidc, 'token');
    const under = objectProp(oidc, 'under');
    if (token === undefined || under === undefined) return null;
    const issuer = stringProp(under, 'issuer');
    const jwksUri = stringProp(under, 'jwksUri');
    if (!long(issuer, MOST_URL) || !long(jwksUri, MOST_URL)) return null;
    return { kind: 'oidc', token, under: { issuer, jwksUri }, decoded: readIdToken(token) };
  }
  if (kinds[0] === 'aws') {
    const aws = objectProp(input, 'aws');
    if (aws === undefined) return null;
    const account = stringProp(aws, 'account');
    const arn = stringProp(aws, 'arn');
    const userId = stringProp(aws, 'userId');
    if (!text(account) || !long(arn, MOST_URL) || !long(userId, MOST_URL)) return null;
    return { kind: 'aws', answer: { account, arn, userId } };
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

function workloadSignin(input: Asked<'workload.signin'>, vault: Deciding): Operation<Parts, Answers['workload.signin'], Signatures> {
  const from = traced(input);
  const { service, key, publicUrl, credential } = input;
  const proof = proofOf(input.proof);
  if (!text(service) || proof === null || !text(key) || !THUMBPRINT.test(key) || !long(publicUrl, MOST_URL) || !isHash(credential)) {
    throw new TypeError("a workload signs in with the service, one proof (an ID token and verifier, an STS answer, or an enrollment code digest), the thumbprint of its key, the app's public URL, and the session's token by its SHA-256");
  }
  const issuer = proof.kind === 'oidc' ? proof.under.issuer : PROFILE_URNS[proof.kind];
  const profiles: readonly string[] = proof.kind === 'oidc' ? OIDC_PROFILES : [proof.kind];
  const id = newCredentialId();
  const hash = proof.kind === 'enrollment' ? sql`decode(${proof.codeHash}, 'hex')` : null;
  const code = sql`(SELECT e.id FROM enrollment_codes e WHERE e.code_hash = ${hash})`;
  const candidates = sql`(SELECT b.id FROM bindings b WHERE b.principal = ${service} AND b.issuer = ${issuer} AND b.revoked_at IS NULL AND b.policy IS NOT NULL
    ${hash === null ? sql`` : sql`AND b.id = (SELECT e.binding_id FROM enrollment_codes e WHERE e.code_hash = ${hash})`} AND b.profile = ANY(${sql.param(profiles)}::text[]) AND b.generation = (SELECT p.generation FROM principals p WHERE p.id = ${service}) ORDER BY b.created_at, b.id LIMIT ${MAX_BINDINGS + 1})`;
  const read = {
    code: part(enrollmentCodes, hash === null ? sql`false` : sql`${enrollmentCodes.codeHash} = ${hash}`),
    roots: rootTimes(hash === null ? sql`false` : sql`${credentials.enrollmentId} = ${code} AND kind = 'workload' AND ancestors IS NULL AND revoked_at IS NULL AND expires_at > statement_timestamp()`),
    service: part(principals, sql`${principals.id} = ${service}`),
    bindings: part(bindings, sql`${bindings.id} IN ${candidates}`),
    instance: instancePart(),
    projects: part(projects, sql`${projects.id} = ANY(${projectsNamed(candidates)})`),
    places: part(environments, sql`${environments.projectId} = ANY(${projectsNamed(candidates)})`),
  };
  type Read = typeof read;
  return {
    read,
    async check(seen: Seen<Read>) {
      if (proof.kind !== 'oidc') return new Map();
      return signatures(proof.token, proof.under.jwksUri, seen.bindings);
    },
    decide(seen: Seen<Read>, at: number, unsealed: Unsealed<Read>, signed: Signatures) {
      const before = adopted(seen.instance, unsealed.instance);
      if (before !== undefined) return before;
      if (unsealedAny(unsealed)) return { refused: 'tampered' };
      const [account] = seen.service;
      if (vault.workloads === null || account === undefined || account.status !== 'active') return { refused: 'no_match' };
      const live = seen.bindings.filter((row) => row.principal === account.id && row.generation === account.generation && row.revokedAt === null && row.policy !== null && profiles.includes(row.profile));
      if (live.length > MAX_BINDINGS) return { refused: 'no_match' };
      let found: { binding: Row<typeof bindings>; claims: JsonObject; spends: Buffer | null; token: Buffer | null; exp: number | null };
      const [enrollment] = seen.code;
      if (proof.kind === 'oidc') {
        if ('refused' in proof.decoded) return proof.decoded;
        const failure = signatureFailure(proof.under.jwksUri, live, signed);
        if (failure !== null) return failure;
        const decoded = proof.decoded;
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
      const says = parseBindingPolicy(binding.policy);
      if (says === null) return { refused: 'tampered' };
      const refused = sessionRefusal(says, from.ip, { noReads: vault.workloads.noReads });
      if (refused !== null) return { refused };
      const [instance] = seen.instance;
      if (instance === undefined) return { refused: 'tampered' };
      if (instance.workloadsFrozenAt !== null || account.frozenAt !== null || binding.frozenAt !== null) return { refused: 'frozen' };
      if (enrollment?.supersededAt != null) return { refused: 'superseded' };
      const notAfter = Math.min(hardEnd(binding, says, at, found.exp), enrollment?.expiresAt.getTime() ?? Infinity);
      if (notAfter <= at) return { refused: 'expired' };
      if (enrollment && says.replicas !== undefined && seen.roots.filter((root) => root.expiresAt.getTime() > at).length >= 2 * says.replicas) return { refused: 'full' };
      const expiresAt = new Date(Math.min(at + (enrollment ? ENROLLMENT_MS : SESSION_MS), notAfter));
      if (enrollment && expiresAt.getTime() <= at + WRITE_MS) return { refused: 'expired' };
      const parsedScope = scopeOf(enrollment?.scope ?? binding.scope);
      const places = reachedBy(parsedScope.list, seen);
      const run = runClaims(found.claims);
      const now = new Date(at);
      return {
        writes: [issue({
          id, kind: 'workload', tokenHash: Buffer.from(credential, 'hex'), generation: binding.generation, principal: account.id,
          scope: parsedScope.text, places: JSON.stringify(places.map((environmentId) => ({ environmentId, personal: false }))), label: binding.label, createdAt: now, createdBy: `binding:${binding.id}`,
          expiresAt,
          jkt: key, notAfter: new Date(notAfter), enrollmentId: enrollment?.id ?? null,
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
    ...callerParts(shown.token, NOWHERE),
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
      if (session.notAfter === null) return { refused: 'tampered' };
      if (session.expiresAt.getTime() <= at + RENEW_MARGIN_MS) return { refused: 'expired' };
      const [code] = seen.code;
      if (session.enrollmentId !== null) {
        if (unsealed.code > 0 || !code || code.id !== session.enrollmentId) return { refused: 'tampered' };
        if (code.supersededAt !== null) return { refused: 'superseded' };
        if (code.expiresAt.getTime() <= at) return { refused: 'expired' };
      }
      const next = Math.min(at + (code ? ENROLLMENT_MS : SESSION_MS), session.notAfter.getTime(), code?.expiresAt.getTime() ?? Infinity);
      const moved = next > session.expiresAt.getTime();
      const expiresAt = new Date(moved ? next : session.expiresAt.getTime());
      return {
        writes: moved ? [amended(credentials, session, { expiresAt })] : [],
        until: session.expiresAt.getTime() - RENEW_MARGIN_MS,
        entry: {
          kept: false,
          action: 'workload.renew', actor: caller.principal, credential: session.id, request: shown.request, ip: shown.ip,
          objects: [`principal:${caller.principal}`, `credential:${session.id}`, `binding:${binding.id}`],
          detail: { credential: session.id, binding: binding.id, expiresAt: expiresAt.toISOString(), notAfter: session.notAfter.toISOString(), ...(moved ? {} : { unchanged: true }) },
        },
        answer: { expiresAt: expiresAt.toISOString(), ...(code && { enrollmentId: code.id, binding: binding.id }) },
      };
    },
  };
}

export const workloadOperations: Operations<Asked<'token.exchange' | 'workload.signin' | 'workload.renew'>> = { 'token.exchange': tokenExchange, 'workload.signin': workloadSignin, 'workload.renew': workloadRenew };
