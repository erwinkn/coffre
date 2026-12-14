import type { JsonObject } from '@coffre/client';
import { createHash } from 'node:crypto';

import type { CallerIdentity } from '@coffre/core/identity';

import { capped, FETCH_DEADLINE_MS, FetchRefused, USER_AGENT } from './transport.ts';

export type AwsRefusal = { refused: 'malformed' | 'signature' | 'audience' | 'too_old'; message: string };
const refusal = (refused: AwsRefusal['refused'], message: string): AwsRefusal => ({ refused, message });

export type AwsProofInput = { url: string; headers: Record<string, string>; body: string };

export const GET_CALLER_IDENTITY = 'Action=GetCallerIdentity&Version=2011-06-15';
export const MAX_SKEW_MS = 5 * 60 * 1000;
const MAX_HEADER_BYTES = 8 * 1024;

const STS_URL = /^https:\/\/sts(?:\.([a-z]{2}(?:-[a-z]+)+-\d))?\.amazonaws\.com\/$/;

const FORWARDED = ['authorization', 'content-length', 'content-type', 'host', 'x-amz-content-sha256', 'x-amz-date', 'x-amz-security-token', 'x-coffre-audience', 'x-coffre-key'] as const;
const MUST_SIGN = ['content-type', 'host', 'x-amz-date', 'x-coffre-audience', 'x-coffre-key'] as const;
const HEADER_VALUE = /^[\x20-\x7e]+$/;

const AUTHORIZATION = /^AWS4-HMAC-SHA256 Credential=([A-Z0-9]{16,128})\/(\d{8})\/([a-z0-9-]{1,32})\/sts\/aws4_request, ?SignedHeaders=([a-z0-9;-]{1,512}), ?Signature=[0-9a-f]{64}$/;
const AMZ_DATE = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/;
const FORM = /^application\/x-www-form-urlencoded(?:; ?charset=utf-8)?$/i;
const BODY_DIGEST = createHash('sha256').update(GET_CALLER_IDENTITY).digest('hex');

export type CheckedAwsRequest = { url: string; region: string; headers: Record<string, string>; body: string };

export function checkAwsRequest(input: unknown, expected: { publicUrl: string; jkt: string; now: number }): CheckedAwsRequest | AwsRefusal {
  const malformed = (why: string) => refusal('malformed', `the aws proof ${why}`);
  if (typeof input !== 'object' || input === null || Array.isArray(input)) return malformed('is { url, headers, body }');
  const { url, headers: given, body, ...rest } = input as JsonObject;
  if (Object.keys(rest).length > 0) return malformed(`holds url, headers and body, not ${Object.keys(rest).join(', ')}`);
  if (typeof url !== 'string' || typeof body !== 'string' || typeof given !== 'object' || given === null || Array.isArray(given)) {
    return malformed('is { url, headers, body }, the first and last strings');
  }
  const host = STS_URL.exec(url);
  if (host === null || url.includes('-gov-')) {
    return malformed('is sent to https://sts.amazonaws.com/ or https://sts.<region>.amazonaws.com/ of the commercial partition, exactly');
  }
  const region = host[1] ?? 'us-east-1';
  if (body !== GET_CALLER_IDENTITY) return malformed(`signs a POST of ${GET_CALLER_IDENTITY}, exactly`);

  const headers: Record<string, string> = {};
  for (const [name, value] of Object.entries(given)) {
    const lower = name.toLowerCase();
    if (!(FORWARDED as readonly string[]).includes(lower)) return malformed(`has a header coffre does not forward: ${JSON.stringify(name.slice(0, 64))}`);
    if (Object.hasOwn(headers, lower)) return malformed(`names ${lower} twice`);
    if (typeof value !== 'string' || value.length > MAX_HEADER_BYTES || !HEADER_VALUE.test(value)) {
      return malformed(`has a ${lower} that is no header value`);
    }
    headers[lower] = value;
  }
  const authorization = AUTHORIZATION.exec(headers.authorization ?? '');
  if (authorization === null) return malformed('has no authorization of SigV4 for sts: AWS4-HMAC-SHA256 Credential=…/<date>/<region>/sts/aws4_request, SignedHeaders=…, Signature=…');
  const [, , scopeDate, scopeRegion, signedList] = authorization;
  if (scopeDate === undefined || scopeRegion === undefined || signedList === undefined) return malformed('has an incomplete SigV4 authorization header');
  if (scopeRegion !== region) return malformed(`is signed for ${scopeRegion}, and sent to ${region}'s host`);
  const signed = signedList.split(';');
  const sorted = [...new Set(signed)].sort();
  if (signed.length !== sorted.length || signed.some((name, i) => name !== sorted[i])) return malformed('lists its SignedHeaders twice or out of order');
  const unsigned = MUST_SIGN.filter((name) => !signed.includes(name));
  if (unsigned.length > 0) {
    return refusal('signature', `the aws proof's signature does not cover ${unsigned.join(', ')}: the SDK signs the audience and the key`);
  }
  for (const name of signed) {
    if (!(FORWARDED as readonly string[]).includes(name) || name === 'authorization') return malformed(`signs a header coffre does not forward: ${name}`);
    if (name !== 'host' && headers[name] === undefined) return malformed(`signs ${name}, and does not send it`);
  }
  for (const name of Object.keys(headers)) {
    if (name !== 'authorization' && !signed.includes(name)) return malformed(`sends ${name} unsigned: coffre forwards only what is signed`);
  }
  const sentHost = url.slice('https://'.length, -1);
  if (headers.host !== undefined && headers.host !== sentHost) return malformed(`says host ${headers.host}, and is sent to ${sentHost}`);
  delete headers.host;
  if (headers['content-length'] !== undefined && headers['content-length'] !== String(GET_CALLER_IDENTITY.length)) {
    return malformed(`says content-length ${headers['content-length']}, and its body is ${GET_CALLER_IDENTITY.length} bytes`);
  }
  delete headers['content-length'];
  if (!FORM.test(headers['content-type']!)) return malformed('has a content-type other than application/x-www-form-urlencoded');
  if (headers['x-amz-content-sha256'] !== undefined && headers['x-amz-content-sha256'] !== BODY_DIGEST) return malformed("has an x-amz-content-sha256 other than its body's");

  if (headers['x-coffre-audience'] !== expected.publicUrl) {
    return refusal('audience', `the aws proof is for ${JSON.stringify(headers['x-coffre-audience'])}, not ${expected.publicUrl}`);
  }
  if (headers['x-coffre-key'] !== expected.jkt) return refusal('audience', "the aws proof names another key than the DPoP proof's");
  const date = AMZ_DATE.exec(headers['x-amz-date']!);
  if (date === null) return malformed('has an x-amz-date that is not <yyyymmdd>T<hhmmss>Z');
  if (!headers['x-amz-date']!.startsWith(scopeDate)) return malformed("has an x-amz-date of another day than its credential's scope");
  const [, y, mo, d, h, mi, s] = date.map(Number) as [number, number, number, number, number, number, number];
  const at = Date.UTC(y, mo - 1, d, h, mi, s);
  if (expected.now - at > MAX_SKEW_MS) return refusal('too_old', `the aws proof was signed more than ${MAX_SKEW_MS / 60_000} minutes ago`);
  if (at - expected.now > MAX_SKEW_MS) return refusal('too_old', 'the aws proof says it was signed in the future');
  return { url, region, headers, body };
}

export type StsTransport = (request: CheckedAwsRequest) => Promise<{ status: number; body: string }>;

export class StsUnavailable extends Error {
  constructor(why: string, options?: { cause?: unknown }) {
    super(`STS ${why}`, options);
    this.name = 'StsUnavailable';
  }
}

export function stsFetch(fetchImpl: typeof fetch = (input, init) => fetch(input, init)): StsTransport {
  return async (request) => {
    let response: Response;
    try {
      response = await fetchImpl(request.url, {
        method: 'POST',
        redirect: 'manual',
        signal: AbortSignal.timeout(FETCH_DEADLINE_MS),
        headers: { ...request.headers, accept: 'text/xml', 'user-agent': USER_AGENT },
        body: request.body,
      });
    } catch (error) {
      throw new StsUnavailable('could not be reached', { cause: error });
    }
    let body: Uint8Array;
    try {
      body = await capped(new URL(request.url), response.body);
    } catch (error) {
      throw new StsUnavailable(error instanceof FetchRefused ? 'answered more than a proof\'s answer, or what could not be read' : 'answered what could not be read', { cause: error });
    }
    return { status: response.status, body: Buffer.from(body).toString('utf8') };
  };
}

function element(xml: string, name: string, { text }: { text: boolean } = { text: true }): string | null {
  const [open, close] = [`<${name}>`, `</${name}>`];
  const start = xml.indexOf(open);
  const end = xml.indexOf(close);
  if (start < 0 || end < start || xml.indexOf(open, start + 1) >= 0 || xml.indexOf(close, end + 1) >= 0) return null;
  const inner = xml.slice(start + open.length, end);
  return text && /[<&]/.test(inner) ? null : inner;
}

const THROTTLED = new Set(['Throttling', 'ThrottlingException', 'RequestLimitExceeded', 'TooManyRequestsException']);

export function readStsAnswer(answer: { status: number; body: string }): CallerIdentity | AwsRefusal {
  if (answer.status === 200) {
    const result = element(answer.body, 'GetCallerIdentityResult', { text: false });
    const [arn, userId, account] = result === null ? [] : [element(result, 'Arn'), element(result, 'UserId'), element(result, 'Account')];
    if (arn == null || userId == null || account == null) throw new StsUnavailable('answered 200 without one GetCallerIdentityResult');
    return { account: account.trim(), arn: arn.trim(), userId: userId.trim() };
  }
  const code = element(answer.body, 'Code');
  if (answer.status === 429 || (code !== null && THROTTLED.has(code))) throw new StsUnavailable(`is throttling (${answer.status}${code === null ? '' : `: ${code}`})`);
  if (answer.status >= 400 && answer.status < 500) {
    const named = code !== null && /^[A-Za-z.]{1,64}$/.test(code) ? `: ${code}` : '';
    return refusal('signature', `STS refused the aws proof (${answer.status}${named})`);
  }
  throw new StsUnavailable(`answered ${answer.status}`);
}
