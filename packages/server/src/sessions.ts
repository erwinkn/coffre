import { canonicalHtu, fetchMethod, importProofKey, requestDigest, sentTarget, thumbprint } from '@coffre/client/dpop';
import { hashToken, parseProof, PROOF_SKEW_SECONDS, tokenKind, type GateAdmission, type GateCount, type ParsedProof, type ProofReason } from '@coffre/core/identity';

import { limitAlert, sendAlert } from './alerts.ts';
import { ApiError } from './api/errors.ts';
import { routedSession, type RoutedSession } from './db/queries/sessions.ts';
import { errorResponse, jsonResponse } from './http.ts';
import { logged } from '@coffre/db/dialect';
import type { CoffreRuntime } from './runtime.ts';

const ENCODER = new TextEncoder();

export function dpopToken(request: Request): string | null {
  const match = /^DPoP\s+(\S+)$/i.exec(request.headers.get('authorization') ?? '');
  return match === null ? null : match[1]!;
}

export function signedUrl(request: Request, publicUrl: string): string {
  const url = new URL(request.url);
  return `${new URL(publicUrl).origin}${url.pathname}${url.search}`;
}

export class SessionRefused extends Error {
  readonly response: Response;
  constructor(response: Response) {
    super('workload session refused');
    this.name = 'SessionRefused';
    this.response = response;
  }
}

const refused = (error: ApiError, headers: HeadersInit = {}) => new SessionRefused(errorResponse(error, headers));

export const unknown = () => refused(new ApiError('unauthenticated', 'that credential is unknown, expired or revoked'));

const proofRefused = (reason: ProofReason | 'dpop' | 'replayed', message: string) => refused(new ApiError('unauthenticated', message, reason), { 'www-authenticate': 'DPoP error="invalid_dpop_proof"' });

const useNonce = (nonce: string) =>
  new SessionRefused(jsonResponse(
    { error: 'unauthenticated', reason: 'use_dpop_nonce', message: "sign the proof with coffre's current nonce, in DPoP-Nonce" },
    401,
    { 'www-authenticate': 'DPoP error="use_dpop_nonce"', 'dpop-nonce': nonce },
  ));

const STOPS: Record<string, (sourceIp: string | null) => ApiError> = {
  pending: () => new ApiError('unauthenticated', 'this session waits for a manager of its service to approve it', 'pending'),
  narrowed: () => new ApiError('forbidden', 'a narrowed session reaches only /use, narrow and logout', 'narrowed'),
  no_reads: () => new ApiError('forbidden', 'this instance lets no binding list reads (noReads): bind the workload again without them', 'no_reads'),
  source: (ip) => new ApiError('unauthenticated', ip === null ? 'coffre cannot tell where this request comes from, and the binding names its sources' : `${ip} is outside the binding's sources`, 'source'),
  frozen: () => new ApiError('forbidden', 'frozen: a manager stopped this use; nothing passes until they lift it', 'frozen'),
};

export function sessionStopped<E>(error: E, sourceIp: string | null): ApiError | E {
  if (!(error instanceof ApiError) || error.reason === undefined || !Object.hasOwn(STOPS, error.reason)) return error;
  return STOPS[error.reason]!(sourceIp);
}

export type ProvenSession = { proof: string; nonce: string };

export async function provenSession(request: Request, runtime: Pick<CoffreRuntime, 'db' | 'auth' | 'publicUrl' | 'gates'>, token: string): Promise<ProvenSession & { principal: string }> {
  const parsed = sessionProof(request, runtime, token);
  const tokenHash = hashToken(token);
  const row = await routedSession(runtime.db, tokenHash);
  if (row === null) throw unknown();
  return { ...(await gated(request, runtime, tokenHash, parsed, row)).proven, principal: row.principal };
}

export function sessionProof(request: Request, runtime: Pick<CoffreRuntime, 'auth' | 'gates'>, token: string): ParsedProof {
  const workloads = runtime.auth.mode === 'signin' ? runtime.auth.signin.workloads : null;
  if (workloads === null || tokenKind(token) !== 'workload') throw unknown();
  if (runtime.gates === null) throw refused(new ApiError('unavailable', 'this deployment runs no workload gate, so it takes no workload session', 'no_gate'));
  const header = request.headers.get('dpop');
  if (header === null) throw proofRefused('dpop', "a DPoP proof, signed by the session's key, comes with every request");
  const parsed = parseProof(header);
  if (!parsed.ok) throw proofRefused(parsed.reason, parsed.message);
  return parsed;
}

async function verifyParsedSessionProof(
  parsed: ParsedProof,
  expect: { method: string; url: string; jkt: string; tokenHash: Buffer; content?: { headers: Headers; body: string } },
): Promise<{ jkt: string; jti: string; nonce: string | null; hdr: readonly string[] | null }> {
  const { jwk, claims, hdr } = parsed;
  const jkt = await thumbprint(jwk);
  if (jkt !== expect.jkt) throw proofRefused('jkt', "the proof is signed by another key than the session's");
  let key: CryptoKey;
  try {
    key = await importProofKey(jwk);
  } catch {
    throw proofRefused('key', "the proof's key is no point on P-256");
  }
  const signature = parsed.signature.buffer instanceof ArrayBuffer
    ? new Uint8Array(parsed.signature.buffer, parsed.signature.byteOffset, parsed.signature.byteLength)
    : Uint8Array.from(parsed.signature);
  const valid = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, signature, ENCODER.encode(parsed.signingInput));
  if (!valid) throw proofRefused('signature', "the proof's signature does not verify");

  if (claims.htm !== fetchMethod(expect.method)) throw proofRefused('htm', 'the proof signs another method');
  let htu: string;
  try {
    htu = canonicalHtu(expect.url);
  } catch {
    throw proofRefused('htu', "the request's URL cannot be signed");
  }
  if (claims.htu !== htu) throw proofRefused('htu', 'the proof signs another URL');
  if (claims.ath === undefined) throw proofRefused('ath', 'the proof signs no token: ath');
  if (claims.ath !== expect.tokenHash.toString('base64url')) throw proofRefused('ath', 'the proof signs another token');
  if ((expect.content === undefined) !== (hdr === null)) {
    throw proofRefused('req', expect.content === undefined ? 'this proof signs no request content' : 'the proof signs no request content: hdr and req');
  }
  if (expect.content !== undefined && hdr !== null) {
    const headers: [string, string][] = [];
    for (const name of hdr) {
      const value = expect.content.headers.get(name);
      if (value === null) throw proofRefused('req', `the proof signs a header the request lacks: ${name}`);
      headers.push([name, value]);
    }
    let digest: string;
    try {
      digest = await requestDigest({ ...sentTarget(expect.url), headers, body: expect.content.body });
    } catch {
      throw proofRefused('req', 'the request cannot be signed: a line break in its path, query or headers');
    }
    if (claims.req !== digest) throw proofRefused('req', 'the proof signs another path as sent, query, header or body');
  }
  const now = Math.floor(Date.now() / 1000);
  if (Math.abs(now - claims.iat) > PROOF_SKEW_SECONDS) {
    throw proofRefused('iat', `the proof was made more than ${PROOF_SKEW_SECONDS} seconds from now`);
  }
  return { jkt, jti: claims.jti, nonce: claims.nonce ?? null, hdr };
}

export async function gated(
  request: Request,
  runtime: Pick<CoffreRuntime, 'publicUrl' | 'gates' | 'auth'>,
  tokenHash: Buffer,
  parsed: ParsedProof,
  row: Pick<RoutedSession, 'id' | 'principal' | 'jkt'>,
  more: { content?: { headers: Headers; body: string }; counts?: readonly GateCount[]; sourceIp?: string | null; track?: (work: Promise<unknown>) => void } = {},
): Promise<{ proven: ProvenSession; hdr: readonly string[] | null }> {
  const verified = await verifyParsedSessionProof(parsed, {
    method: request.method,
    url: signedUrl(request, runtime.publicUrl),
    jkt: row.jkt,
    tokenHash,
    ...(more.content === undefined ? {} : { content: more.content }),
  });

  const gates = runtime.gates;
  if (gates === null) throw refused(new ApiError('unavailable', 'this deployment runs no workload gate, so it takes no workload session', 'no_gate'));
  try {
    const gate = gates(row.principal);
    if (verified.nonce === null) throw useNonce(await gate.nonce());
    const admitted = await gate.admit({ replay: { session: row.id, jti: verified.jti, nonce: verified.nonce }, ...(more.counts === undefined || more.counts.length === 0 ? {} : { counts: more.counts }) });
    if (admitted.ok) return { proven: { proof: verified.jkt, nonce: admitted.nonce }, hdr: verified.hdr };
    switch (admitted.reason) {
      case 'use_dpop_nonce':
        throw useNonce(admitted.nonce);
      case 'replayed':
        throw proofRefused('replayed', 'this proof was used already: each is taken once');
      case 'overloaded':
        throw await countRefused(runtime, { ok: false, reason: 'overloaded' }, { principal: row.principal, session: row.id, sourceIp: more.sourceIp ?? null }, more);
      case 'limit':
        throw await countRefused(runtime, admitted, { principal: row.principal, session: row.id, sourceIp: more.sourceIp ?? null }, more);
    }
  } catch (error) {
    if (error instanceof SessionRefused) throw error;
    console.error('the workload gate failed', logged(error));
    throw refused(new ApiError('unavailable', 'coffre cannot check this proof right now'));
  }
}

async function countRefused(
  runtime: Pick<CoffreRuntime, 'auth'>,
  admitted: { ok: false; reason: 'overloaded' } | Extract<GateAdmission, { reason: 'limit' }>,
  caller: { principal: string; session: string | null; sourceIp: string | null },
  more: { counts?: readonly GateCount[]; track?: (work: Promise<unknown>) => void },
): Promise<SessionRefused> {
  if (admitted.reason === 'overloaded') return refused(new ApiError('too_many_requests', 'this workload sends more requests than its gate takes: try again shortly', 'overloaded'), { 'retry-after': '1' });
  if (more.counts === undefined || more.counts.length === 0) throw new Error(`the workload gate refused a count it was not asked for: ${admitted.key}`);
  if (admitted.first && runtime.auth.mode === 'signin' && runtime.auth.signin.workloads !== null) {
    await sendAlert(runtime.auth.signin.workloads, limitAlert(caller, admitted), more.track ?? (() => {}));
  }
  return refused(new ApiError('too_many_requests', `past this workload's limit for ${admitted.key}`, 'limit'), { 'retry-after': String(Math.ceil(admitted.retryAfterMs / 1000)) });
}

export async function boundGated(
  runtime: Pick<CoffreRuntime, 'gates' | 'auth'>,
  principal: string,
  more: { counts?: readonly GateCount[]; track?: (work: Promise<unknown>) => void },
): Promise<void> {
  if (more.counts === undefined || more.counts.length === 0) return;
  if (runtime.gates === null) throw refused(new ApiError('unavailable', "this deployment runs no workload gate, so it holds no workload to this credential's limit", 'no_gate'));
  try {
    const admitted = await runtime.gates(principal).admit({ counts: more.counts });
    if (admitted.ok) return;
    if (admitted.reason === 'overloaded') throw await countRefused(runtime, { ok: false, reason: 'overloaded' }, { principal, session: null, sourceIp: null }, more);
    if (admitted.reason === 'limit') throw await countRefused(runtime, admitted, { principal, session: null, sourceIp: null }, more);
    throw new Error(`the workload gate asked a call with no proof for one: ${admitted.reason}`);
  } catch (error) {
    if (error instanceof SessionRefused) throw error;
    console.error('the workload gate failed', logged(error));
    throw refused(new ApiError('unavailable', 'coffre cannot count this call right now'));
  }
}

export function withNonce(response: Response, nonce: string): Response {
  const headers = new Headers(response.headers);
  headers.set('dpop-nonce', nonce);
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}
