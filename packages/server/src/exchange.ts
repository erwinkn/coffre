import type { JsonObject, JsonValue } from '@coffre/client';
import {
  audiencesOf,
  CARRIED,
  decodeWorkloadToken,
  differingClaims,
  generateToken,
  hashToken,
  loosestAge,
  MAX_BINDINGS,
  OIDC_PROFILES,
  PROFILE_URNS,
  soleAudience,
  tokenKind,
  tokenHint,
  verifyProof,
  WorkloadTokenRefused,
  type BindingClaims,
  type DecodedToken,
  type VerifiedUnder,
  type WorkloadProfile,
  type WorkloadRefusal,
  type WorkloadsConfig,
} from '@coffre/core/identity';
import { isServiceMember, shownMember } from '@coffre/core/schemas';
import type { RefusalCode, WorkloadProof } from '@coffre/core/vault';
import { z } from 'zod';

import { deliverAlert, unknownKeyAlert } from './alerts.ts';
import { ApiError, noteTampered, notFound, refusal, UNAVAILABLE_RETRY_AFTER } from './api/errors.ts';
import { presented } from './auth.ts';
import { issuerBindings, type IssuerBinding } from './db/queries/bindings.ts';
import { environmentPaths } from './db/queries/places.ts';
import { errorResponse, jsonResponse, readLimitedJson } from './http.ts';
import { logged } from '@coffre/db/dialect';
import type { CoffreRuntime } from './runtime.ts';
import { dpopToken, provenSession, SessionRefused, sessionStopped, signedUrl, withNonce } from './sessions.ts';
import { checkAwsRequest, readStsAnswer, stsFetch, StsUnavailable } from './workloads/aws.ts';
import { IssuerUnavailable, verifyWithKeys } from './workloads/keys.ts';

export async function exchangeToken(request: Request, runtime: CoffreRuntime, sourceIp: string | null, track: (work: Promise<unknown>) => void = () => {}, asked: ExchangeAsked = (body) => body): Promise<Response> {
  const workloads = runtime.auth.mode === 'signin' ? runtime.auth.signin.workloads : null;
  if (workloads === null) return errorResponse(notFound('this instance trusts no workloads'));
  if (workloads.useOnly) {
    return jsonResponse({ error: 'gone', reason: 'use_only', message: 'this instance signs services in at /api/auth/workload, with a key (useOnly): it issues no bearer credential' }, 410);
  }
  const refused = await admission(workloads, sourceIp);
  if (refused !== null) return refused;
  if (inFlight >= MAX_IN_FLIGHT) return refuse('busy', 'too many exchanges under way: try again shortly', 429);
  inFlight++;
  try {
    return await exchanged(request, runtime, workloads, sourceIp, track, asked);
  } catch (error) {
    return errorResponse(error);
  } finally {
    inFlight--;
  }
}

export type ExchangeAsked = (body: JsonValue) => JsonValue | { service: unknown; token: unknown };

const EXCHANGE_BODY_BYTES = 16 * 1024;
const exchangeBody = z.object({ service: z.string().max(256), token: z.string().max(8 * 1024) }).strict();

const MAX_IN_FLIGHT = 32;
let inFlight = 0;

const REFUSED_CODE = { 401: 'unauthenticated', 429: 'too_many_requests', 503: 'unavailable' } as const;

export type SignInReason = WorkloadRefusal | 'busy' | 'dpop' | 'issuer_unavailable' | 'no_match';

function refuse(reason: SignInReason | VaultSaid, message: string, status: 401 | 429 | 503 = 401, retryAfter?: string): Response {
  const later = retryAfter ?? (status === 503 ? UNAVAILABLE_RETRY_AFTER : '60');
  return jsonResponse({ error: REFUSED_CODE[status], reason, message }, status, status === 401 ? {} : { 'retry-after': later });
}

async function admission(workloads: WorkloadsConfig, sourceIp: string | null): Promise<Response | null> {
  try {
    const [source, total] = await Promise.all([
      workloads.limits.perSource.limit({ key: `source:${sourceIp ?? 'unknown'}` }),
      workloads.limits.total.limit({ key: 'total' }),
    ]);
    return source.success && total.success ? null : refuse('busy', 'too many exchanges: try again in a minute', 429);
  } catch (error) {
    console.error('workload limiter failed', logged(error));
    return refuse('busy', 'coffre cannot count exchanges right now: try again shortly', 503);
  }
}

const WORDS: Record<string, string> = {
  audience: 'the token is not for this instance: its audience is not one a binding of the service takes',
  expired: 'the token has expired: ask your CI for a fresh one',
  too_old: 'the token was issued outside the time its binding allows',
  too_long: 'the token lives longer than its binding allows',
  not_yet_valid: 'the token is not valid yet',
  malformed: "the token breaks its platform's rules, or its signature does not hold",
  replayed: 'this token was exchanged already: ask your CI for a fresh one',
  unknown_signer: "the token is signed by a key the binding's keys lack: if its issuer rotated them, upload them again",
};
type VaultSaid = RefusalCode | WorkloadRefusal | 'replayed' | 'frozen' | 'unknown_key';
const SAID: Record<string, string> = { unknown_signer: 'unknown_key' };

async function exchanged(request: Request, runtime: CoffreRuntime, workloads: WorkloadsConfig, sourceIp: string | null, track: (work: Promise<unknown>) => void, asked: ExchangeAsked): Promise<Response> {
  const body = exchangeBody.parse(asked(await readLimitedJson(request, EXCHANGE_BODY_BYTES)));
  let decoded: DecodedToken;
  try {
    decoded = decodeWorkloadToken(body.token);
  } catch (error) {
    if (error instanceof WorkloadTokenRefused) {
      if (isServiceMember(body.service)) logRefusal(RUN, error.reason, body.service, sourceIp, {});
      return refuse(error.reason, error.message);
    }
    throw error;
  }
  const service = body.service;
  const issuer = decoded.claims.iss;
  const unbound = () => {
    logRefusal(RUN, 'no_match', service, sourceIp, {});
    return refuse('no_match', `no binding of ${shownMember(service)} trusts tokens from ${issuer}`);
  };
  if (!isServiceMember(service)) return unbound();
  const live = await issuerBindings(runtime.db, service, issuer, MAX_BINDINGS + 1);
  const taking = live.length > MAX_BINDINGS ? [] : live.filter((binding) => binding.bearer);
  const newest = taking.at(-1);
  if (newest === undefined) return unbound();
  const under: VerifiedUnder = { issuer, jwksUri: newest.jwksUri };
  let claims: JsonObject | null = null;
  if (!newest.jwksUri.startsWith(CARRIED)) {
    try {
      claims = await verifyWithKeys(runtime.transport, newest.jwksUri, body.token, { issuer, audience: runtime.publicUrl, now: new Date() });
    } catch (error) {
      if (error instanceof IssuerUnavailable) return refuse('issuer_unavailable', error.message, 503, String(error.retryAfter));
      if (error instanceof WorkloadTokenRefused) {
        logRefusal(RUN, error.reason, service, sourceIp, {});
        return refuse(error.reason, error.message);
      }
      throw error;
    }
  }
  const token = generateToken('service');
  const requestId = crypto.randomUUID();
  const answer = await runtime.vault.change<'token.exchange'>({
    op: 'token.exchange',
    request: requestId,
    ip: sourceIp,
    service,
    token: body.token,
    under,
    publicUrl: runtime.publicUrl,
    credential: hashToken(token).toString('hex'),
  });
  if (!('refused' in answer)) return jsonResponse({ token, expiresAt: answer.answer.expiresAt });
  const reason = answer.refused;
  logRefusal(RUN, reason, service, sourceIp, reason === 'unknown_signer' ? { issuer, kid: shownKid(decoded.header) } : {});
  if (reason === 'unknown_signer') await unknownKeyAlert(workloads, runtime.gates, { service, binding: newest, issuer, kid: shownKid(decoded.header) }, sourceIp, track);
  if (reason === 'no_match') {
    const differ = claims === null ? null : closest(taking.filter((binding) => binding.jwksUri === newest.jwksUri), claims);
    return refuse('no_match', differ === null || differ.length === 0 ? `no binding of ${shownMember(service)} trusts this token` : `no binding of ${shownMember(service)} trusts these claims: ${differ.join(', ')} differ`);
  }
  return vaultRefused(reason, WORDS, 'POST /api/auth/oidc', requestId);
}

function vaultRefused(reason: string, words: Record<string, string>, route: string, requestId: string): Response {
  const said = reason as VaultSaid;
  if (Object.hasOwn(words, reason)) return refuse((SAID[reason] as VaultSaid | undefined) ?? said, words[reason]!);
  const error = refusal(reason);
  noteTampered(error, route, requestId);
  return error instanceof ApiError && error.code === 'vault_refused' ? refuse(said, error.message) : errorResponse(error);
}

const sessionBody = z.object({
  service: z.string().max(256),
  proof: z.record(z.string().max(32), z.unknown()).refine((proof) => Object.keys(proof).length === 1, 'a proof names one kind: { "oidc": "<token>" }'),
}).strict();

const SIGNIN_SKEW_SECONDS = 60;

const SESSION_WORDS: Record<string, string> = {
  ...WORDS,
  superseded: 'another enrollment code was promoted',
  frozen: 'frozen: a manager stopped this service, its binding or every workload, and no session is made until they lift it',
};

export async function signInWorkload(request: Request, runtime: CoffreRuntime, sourceIp: string | null, track: (work: Promise<unknown>) => void = () => {}): Promise<Response> {
  const workloads = runtime.auth.mode === 'signin' ? runtime.auth.signin.workloads : null;
  if (workloads === null) return errorResponse(notFound('this instance trusts no workloads'));
  if (runtime.gates === null) return errorResponse(new ApiError('unavailable', 'this deployment runs no workload gate, so it takes no workload session', 'no_gate'));
  const refused = await admission(workloads, sourceIp);
  if (refused !== null) return refused;
  if (inFlight >= MAX_IN_FLIGHT) return refuse('busy', 'too many exchanges under way: try again shortly', 429);
  inFlight++;
  try {
    return await signedIn(request, runtime, workloads, sourceIp, track);
  } catch (error) {
    return errorResponse(error);
  } finally {
    inFlight--;
  }
}

async function signedIn(request: Request, runtime: CoffreRuntime, workloads: WorkloadsConfig, sourceIp: string | null, track: (work: Promise<unknown>) => void): Promise<Response> {
  const body = sessionBody.parse(await readLimitedJson(request, EXCHANGE_BODY_BYTES));
  const header = request.headers.get('dpop');
  if (header === null) return refuse('dpop', 'a DPoP header, a proof signed by the key the session will be bound to, comes with the sign-in');
  const dpop = await verifyProof(header, { method: request.method, url: signedUrl(request, runtime.publicUrl), skewSeconds: SIGNIN_SKEW_SECONDS });
  if (!dpop.ok) return refuse('dpop', `the DPoP proof does not hold: ${dpop.message}`);
  const key = dpop.jkt;
  const service = body.service.startsWith('token:') ? body.service : `token:${body.service}`;
  const [kind] = Object.keys(body.proof) as [string];
  const given = body.proof[kind];
  const said = (reason: SignInReason, message: string, status?: 401 | 503) => {
    if (isServiceMember(service)) logRefusal(SIGNIN, reason, service, sourceIp, {});
    return refuse(reason, message, status);
  };
  if (kind !== 'oidc' && kind !== 'aws' && kind !== 'enrollment') return said('malformed', 'a proof is oidc, aws or enrollment, by its kind: { "proof": { "oidc": "<token>" } }');
  const unbound = (why = `no workload binding of ${shownMember(service)} takes this proof`) => said('no_match', why);
  if (!isServiceMember(service)) return unbound();

  let proof: WorkloadProof;
  let signer: { binding: IssuerBinding; issuer: string; decoded: DecodedToken } | null = null;
  if (kind === 'enrollment') {
    if (typeof given !== 'string' || tokenKind(given) !== 'enrollment') return said('malformed', 'expected an enrollment code from coffre enroll');
    proof = { kind: 'enrollment', codeHash: hashToken(given).toString('hex') };
  } else if (kind === 'oidc') {
    if (typeof given !== 'string' || given.length > 8 * 1024) return said('malformed', "an oidc proof is the platform's ID token");
    let decoded: DecodedToken;
    try {
      decoded = decodeWorkloadToken(given);
    } catch (error) {
      if (error instanceof WorkloadTokenRefused) return said(error.reason, error.message);
      throw error;
    }
    const issuer = decoded.claims.iss;
    const live = await issuerBindings(runtime.db, service, issuer, MAX_BINDINGS + 1);
    const taking = live.length > MAX_BINDINGS ? [] : live.filter((binding) => binding.policy !== null && OIDC_PROFILES.includes(binding.profile as WorkloadProfile));
    const newest = taking.at(-1);
    if (newest === undefined) return unbound(`no workload binding of ${shownMember(service)} trusts tokens from ${issuer}`);
    if (!newest.jwksUri.startsWith(CARRIED)) {
      const sharing = taking.filter((binding) => binding.jwksUri === newest.jwksUri);
      const wanted = { kind: 'session', jkt: key } as const;
      const named = soleAudience(decoded.claims.aud);
      const audience = named !== null && sharing.some((binding) => audiencesOf(binding, runtime.publicUrl, wanted).includes(named)) ? named : runtime.publicUrl;
      const taken = sharing.filter((binding) => audiencesOf(binding, runtime.publicUrl, wanted).includes(audience));
      try {
        await verifyWithKeys(runtime.transport, newest.jwksUri, given, { issuer, audience, now: new Date(), maxAge: loosestAge(taken) });
      } catch (error) {
        if (error instanceof IssuerUnavailable) return refuse('issuer_unavailable', error.message, 503, String(error.retryAfter));
        if (error instanceof WorkloadTokenRefused) return said(error.reason, error.message);
        throw error;
      }
      if (taken.length === 0) return said('audience', `the token is for ${audience}, which no workload binding of ${shownMember(service)} on ${issuer} takes: a platform that lets its caller choose names the session's key, ${runtime.publicUrl}#jkt=<thumbprint>`);
    }
    proof = { oidc: { token: given, under: { issuer, jwksUri: newest.jwksUri } } };
    signer = { binding: newest, issuer, decoded };
  } else {
    const checked = checkAwsRequest(given, { publicUrl: runtime.publicUrl, jkt: key, now: Date.now() });
    if ('refused' in checked) return said(checked.refused, checked.message);
    const live = await issuerBindings(runtime.db, service, PROFILE_URNS.aws, MAX_BINDINGS + 1);
    if (live.length > MAX_BINDINGS || !live.some((binding) => binding.policy !== null && binding.profile === 'aws')) return unbound(`${shownMember(service)} has no aws binding`);
    let answer: ReturnType<typeof readStsAnswer>;
    try {
      answer = readStsAnswer(await (runtime.transport.sts ?? stsFetch())(checked));
    } catch (error) {
      if (!(error instanceof StsUnavailable)) throw error;
      console.error({ event: 'sts_unavailable', region: checked.region, error: error.message }, 'STS could not check an aws proof');
      return refuse('issuer_unavailable', 'STS could not be asked about the aws proof: try again', 503);
    }
    if ('refused' in answer) return said(answer.refused, answer.message);
    proof = { aws: answer };
  }

  const token = generateToken('workload');
  const requestId = crypto.randomUUID();
  const answer = await runtime.vault.change<'workload.signin'>({
    op: 'workload.signin',
    request: requestId,
    ip: sourceIp,
    service,
    proof,
    key,
    publicUrl: runtime.publicUrl,
    credential: hashToken(token).toString('hex'),
  });
  if ('refused' in answer) {
    const reason = answer.refused;
    logRefusal(SIGNIN, reason, service, sourceIp, reason === 'unknown_signer' && signer !== null ? { issuer: signer.issuer, kid: shownKid(signer.decoded.header) } : {});
    if (reason === 'unknown_signer' && signer !== null) await unknownKeyAlert(workloads, runtime.gates, { service, binding: signer.binding, issuer: signer.issuer, kid: shownKid(signer.decoded.header) }, sourceIp, track);
    if (reason === 'no_match') return unbound();
    if (reason === 'full') return refuse('full', 'all replica slots for this code are occupied', 429, '30');
    if (reason === 'expired' && kind === 'enrollment') return refuse('expired', 'the enrollment code has expired');
    return vaultRefused(reason, SESSION_WORDS, 'POST /api/auth/workload', requestId);
  }
  const made = answer.answer;
  if (made.enrollmentId !== undefined && typeof given === 'string') {
    track(checkContention(runtime, workloads, service, made.binding, made.enrollmentId, requestId, sourceIp));
    track(deliverAlert(workloads, {
      kind: 'enrolled', service, binding: made.binding, session: made.credential, ip: sourceIp,
      text: `${shownMember(service)} enrolled from ${sourceIp ?? 'an unknown address'} with code ${made.enrollmentId} (${tokenHint(given)}) on binding ${made.binding}`,
    }));
  }
  const places = await environmentPaths(runtime.db, made.places);
  const nonce = await gateNonce(runtime, service);
  return jsonResponse({ token, tokenType: 'DPoP', expiresAt: made.expiresAt, notAfter: made.notAfter, places }, 200, nonce === null ? {} : { 'dpop-nonce': nonce });
}

async function checkContention(runtime: CoffreRuntime, workloads: WorkloadsConfig, service: string, binding: string, enrollment: string, request: string | null, ip: string | null): Promise<void> {
  try {
    const checked = await runtime.vault.change<'enrollment.tripwire'>({ op: 'enrollment.tripwire', enrollment, request, ip });
    if ('refused' in checked) throw refusal(checked.refused);
    if (checked.answer.contended) await deliverAlert(workloads, {
      kind: 'contention', service, binding, session: null, ip,
      text: `${shownMember(service)} has excess replicas using enrollment ${enrollment} on binding ${binding}${checked.answer.frozen ? ', now frozen' : ''}`,
    });
  } catch (error) {
    console.error('enrollment contention check failed', { enrollment, request, error: logged(error) });
  }
}

async function gateNonce(runtime: CoffreRuntime, service: string): Promise<string | null> {
  try {
    return await runtime.gates!(service).nonce();
  } catch (error) {
    console.error('the workload gate failed', logged(error));
    return null;
  }
}

export async function renewWorkload(request: Request, runtime: CoffreRuntime, sourceIp: string | null, track: (work: Promise<unknown>) => void = () => {}): Promise<Response> {
  const token = runtime.auth.mode === 'cloudflare' ? null : dpopToken(request);
  if (token === null) return errorResponse(new ApiError('unauthenticated', "this takes a workload's session, Authorization: DPoP coffre_wl_…, with its key's proof"));
  let nonce: string | null = null;
  try {
    const proven = await provenSession(request, runtime, token);
    nonce = proven.nonce;
    const shown = presented(token, sourceIp, proven.proof);
    const renewed = await runtime.vault.change<'workload.renew'>({ ...shown, op: 'workload.renew' });
    if (!('refused' in renewed)) {
      const { expiresAt, enrollmentId, binding } = renewed.answer;
      const workloads = runtime.auth.mode === 'signin' ? runtime.auth.signin.workloads : null;
      if (enrollmentId !== undefined && workloads !== null) track(checkContention(runtime, workloads, proven.principal, binding, enrollmentId, shown.request, sourceIp));
      return jsonResponse({ expiresAt }, 200, { 'dpop-nonce': nonce });
    }
    if (renewed.refused === 'superseded') return withNonce(refuse('superseded', SESSION_WORDS.superseded!), nonce);
    if (renewed.refused === 'expired') return withNonce(refuse('expired', 'this session ends within seconds, or has: sign in again'), nonce);
    const error = refusal(renewed.refused);
    noteTampered(error, 'POST /api/auth/workload/renew', shown.request);
    throw error;
  } catch (error) {
    if (error instanceof SessionRefused) return error.response;
    const response = errorResponse(sessionStopped(error, sourceIp));
    return nonce === null ? response : withNonce(response, nonce);
  }
}

function closest(bindings: readonly IssuerBinding[], claims: JsonObject): string[] | null {
  let best: string[] | null = null;
  for (const binding of bindings) {
    let expected: BindingClaims;
    try {
      expected = JSON.parse(binding.claims) as BindingClaims;
    } catch {
      continue;
    }
    const differ = differingClaims(binding.profile as WorkloadProfile, expected, claims);
    if (best === null || differ.length < best.length) best = differ;
  }
  return best;
}

const refusalsLogged = new Map<string, number>();
const REFUSAL_LOG_MS = 60 * 1000;
const MAX_LOGGED = 1_000;

const RUN = "a CI run's exchange";
const SIGNIN = "a workload's sign-in";

function logRefusal(what: typeof RUN | typeof SIGNIN, reason: string, service: string, sourceIp: string | null, named: { issuer?: string; kid?: string | null }): void {
  const key = `${what} ${reason} ${service}`;
  const now = Date.now();
  if (now - (refusalsLogged.get(key) ?? -Infinity) < REFUSAL_LOG_MS) return;
  refusalsLogged.delete(key);
  refusalsLogged.set(key, now);
  while (refusalsLogged.size > MAX_LOGGED) refusalsLogged.delete(refusalsLogged.keys().next().value!);
  console.error({ event: 'workload_exchange_refused', reason, service, sourceIp, ...named }, `${what} for ${shownMember(service)} was refused: ${reason}`);
}

function shownKid(header: JsonObject): string | null {
  const kid = header.kid;
  return typeof kid === 'string' && /^[A-Za-z0-9._~+/=:-]{1,64}$/.test(kid) ? kid : null;
}
