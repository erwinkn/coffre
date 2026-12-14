import { parseJson, type JsonObject, type JsonValue } from '@coffre/client';
import assert from 'node:assert/strict';
import { constants, createHash, createHmac, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { createServer } from 'node:http';
import test, { after, before } from 'node:test';
import * as hegel from '@hegeldev/hegel';
import * as gs from '@hegeldev/hegel/generators';
import { errors as jose } from 'jose';

import {
  AccessIdentityVerifier,
  decodeWorkloadToken,
  keySummaries,
  KeysInvalid,
  toPrincipal,
  uploadedKeys,
  verifyWorkloadToken,
  WorkloadTokenRefused,
  type WorkloadRefusal,
} from '@coffre/core/identity';
import { checkBinding, claimAt, differingClaims, type WorkloadProfile } from '@coffre/core/workloads';
import { propertySettings } from './properties.ts';

const MAX_TOKEN = 8192;
const TOLERANCE = 30;
const MAX_AGE = 3600;
const MAX_KEYS = 32;

const rsa = (modulusLength = 2048) => generateKeyPairSync('rsa', { modulusLength });
const ec = (namedCurve = 'P-256') => generateKeyPairSync('ec', { namedCurve });
const POOL = { rsaA: rsa(), rsaB: rsa(), rsaX: rsa(), ecA: ec(), ecB: ec(), ecX: ec(), weak: rsa(1024), p384: ec('P-384') };
type KeyName = keyof typeof POOL;
type Jwk = JsonObject & Pick<JsonWebKey, 'kty' | 'n' | 'e' | 'x' | 'y' | 'crv'> & { kid?: string };
const HONEST = ['rsaA', 'rsaB', 'ecA', 'ecB'] as const satisfies readonly KeyName[];
const publicJwk = (name: KeyName) => POOL[name].publicKey.export({ format: 'jwk' }) as Jwk;
const algOf = (name: KeyName) => (POOL[name].publicKey.asymmetricKeyType === 'rsa' ? 'RS256' : 'ES256');
const kidOf = (name: KeyName) => `kid-${name}`;

const ISSUER = 'https://kube.acme.internal/clusters/prod';
const AUDIENCE = 'https://secrets.acme.example';
const part = (text: string) => Buffer.from(text, 'utf8').toString('base64url');

const BASE64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

function base64url(text: string): Buffer | null {
  if (text.length % 4 === 1 || [...text].some((char) => !BASE64URL.includes(char))) return null;
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const char of text) {
    value = (value << 6) | BASE64URL.indexOf(char);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >> bits) & 0xff);
    }
  }
  return Buffer.from(bytes);
}

const isObject = (value: unknown): value is JsonObject => typeof value === 'object' && value !== null && !Array.isArray(value);
const finite = (value: unknown): value is number => typeof value === 'number' && Number.isFinite(value);
const nonempty = (value: unknown): value is string => typeof value === 'string' && value !== '';
const text = (value: unknown): value is string => nonempty(value) && !/[\0\p{Cs}]/u.test(value);

type Defect = { what: string; reasons: readonly WorkloadRefusal[] | null };
type Verdict = { accept: true; claims: JsonObject } | { accept: false; defects: Defect[] } | { accept: 'either'; why: string };

function mayVerify(jwk: Jwk, alg: string, kid: string | undefined): boolean {
  if (jwk.kty !== (alg === 'RS256' ? 'RSA' : 'EC')) return false;
  if (kid !== undefined && jwk.kid !== kid) return false;
  if (jwk.alg !== undefined && jwk.alg !== alg) return false;
  if (jwk.use !== undefined && jwk.use !== 'sig') return false;
  if (Array.isArray(jwk.key_ops) && !jwk.key_ops.includes('verify')) return false;
  return alg !== 'ES256' || jwk.crv === 'P-256';
}

function signs(jwk: Jwk, alg: string, input: string, signature: Buffer): boolean {
  try {
    const key = createPublicKey({ key: jwk, format: 'jwk' });
    return verify('sha256', Buffer.from(input, 'ascii'), alg === 'ES256' ? { key, dsaEncoding: 'ieee-p1363' } : key, signature);
  } catch {
    return false;
  }
}

const weakRsa = (jwk: Jwk) => jwk.kty === 'RSA' && Buffer.from(jwk.n!, 'base64url').length * 8 < 2048;

function oracle(token: string, keys: Jwk[], expected: { nowMs: number; maxLifetime?: number }): Verdict {
  const malformed = (what: string, reasons: readonly WorkloadRefusal[] | null = ['malformed']): Verdict => ({ accept: false, defects: [{ what, reasons }] });
  if (token.length === 0 || token.length > MAX_TOKEN) return malformed('size');
  const parts = token.split('.');
  if (parts.length !== 3 || parts.some((each) => each === '' || [...each].some((char) => !BASE64URL.includes(char)))) return malformed('not three base64url parts');
  const [headerPart, payloadPart, signaturePart] = parts as [string, string, string];
  const json = (text: string): JsonObject | null | 'not base64url' => {
    const bytes = base64url(text);
    if (bytes === null) return 'not base64url';
    try {
      const value: unknown = JSON.parse(new TextDecoder().decode(bytes));
      return isObject(value) ? value : null;
    } catch {
      return null;
    }
  };
  const [header, claims] = [json(headerPart), json(payloadPart)];
  if (header === 'not base64url' || claims === 'not base64url') return malformed('a part is not base64url', null);
  if (header === null || claims === null) return malformed('a part is not a JSON object');
  if (!text(claims.iss) || !text(claims.sub) || !finite(claims.exp) || !finite(claims.iat)) return malformed('claim types');
  if (claims.nbf !== undefined && !finite(claims.nbf)) return malformed('nbf type');

  if (header.crit !== undefined) return malformed('crit');

  const defects: Defect[] = [];
  const alg = header.alg;
  let either: string | null = null;
  if (alg !== 'RS256' && alg !== 'ES256') {
    defects.push({ what: `alg ${JSON.stringify(alg)}`, reasons: ['signature'] });
  } else {
    const kid = typeof header.kid === 'string' ? header.kid : undefined;
    const candidates = keys.filter((jwk) => mayVerify(jwk, alg, kid));
    const signature = base64url(signaturePart);
    const input = `${headerPart}.${payloadPart}`;
    if (candidates.length === 0) defects.push({ what: 'no key may verify', reasons: ['unknown_key'] });
    else if (signature === null || !candidates.some((jwk) => !weakRsa(jwk) && signs(jwk, alg, input, signature))) {
      defects.push({ what: 'signature', reasons: ['signature'] });
    } else if (candidates.some(weakRsa)) {
      either = 'a key under 2048 bits may verify too';
    }
  }
  if (claims.iss !== ISSUER) defects.push({ what: 'iss', reasons: ['signature'] });
  const t = expected.nowMs / 1000;
  const whole = Math.floor(t);
  if (!((claims.exp as number) > whole - TOLERANCE)) defects.push({ what: 'exp', reasons: ['expired'] });
  if (claims.nbf !== undefined && !((claims.nbf as number) <= whole + TOLERANCE)) defects.push({ what: 'nbf', reasons: ['not_yet_valid'] });
  if (!(t - (claims.iat as number) <= MAX_AGE) || !((claims.iat as number) <= t + TOLERANCE)) defects.push({ what: 'iat', reasons: ['too_old'] });
  if (expected.maxLifetime !== undefined && !((claims.exp as number) - (claims.iat as number) <= expected.maxLifetime)) {
    defects.push({ what: 'lifetime', reasons: ['too_long'] });
  }
  const aud = claims.aud;
  if (!(aud === AUDIENCE || (Array.isArray(aud) && aud.length === 1 && aud[0] === AUDIENCE))) defects.push({ what: 'aud', reasons: ['audience'] });
  if (either !== null) {
    if (defects.length === 0) return { accept: 'either', why: either };
    for (const defect of defects) defect.reasons = defect.reasons && [...defect.reasons, 'signature'];
  }
  if (defects.length > 0) return { accept: false, defects };
  return { accept: true, claims };
}

type Signing =
  | { kind: 'key'; key: KeyName; as?: unknown }
  | { kind: 'hmac'; key: KeyName; secret: 'pem' | 'der' | 'jwk' | 'n' }
  | { kind: 'bytes'; bytes: Uint8Array };

function signature(input: string, signing: Signing, published: Jwk[]): string {
  const data = Buffer.from(input, 'ascii');
  if (signing.kind === 'bytes') return Buffer.from(signing.bytes).toString('base64url');
  const { publicKey, privateKey } = POOL[signing.key];
  if (signing.kind === 'key') {
    if (publicKey.asymmetricKeyType === 'ec') return sign(signing.as === 'ES384' ? 'sha384' : 'sha256', data, { key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
    if (signing.as === 'PS256') return sign('sha256', data, { key: privateKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }).toString('base64url');
    return sign(signing.as === 'RS512' ? 'sha512' : 'sha256', data, privateKey).toString('base64url');
  }
  const jwk = published.find((each) => each.n === publicJwk(signing.key).n && each.x === publicJwk(signing.key).x) ?? publicJwk(signing.key);
  const secret = {
    pem: () => Buffer.from(publicKey.export({ type: 'spki', format: 'pem' })),
    der: () => publicKey.export({ type: 'spki', format: 'der' }),
    jwk: () => Buffer.from(JSON.stringify(jwk)),
    n: () => Buffer.from(jwk.n ?? jwk.x!, 'base64url'),
  }[signing.secret]();
  return createHmac('sha256', secret).update(data).digest('base64url');
}

const NUMBERS_WRONG = ['"1791028800"', '1e400', '-1e400', 'null', 'true', '[]', '{}', '"NaN"'];
const NUMBERS_ODD = ['-0', '1e308', '-1e308', '0.5', '9007199254740993'];
const CLAIM_EDITS: Record<string, readonly (string | null)[]> = {
  iss: [`"${ISSUER}/"`, `"${ISSUER.toUpperCase()}"`, `"${ISSUER.replace('kube', 'Kube')}"`, `" ${ISSUER}"`, '"https://evil.example"', '""', `"${ISSUER}\\u0000"`, `"${ISSUER}\\ud800"`, '7', 'null', `["${ISSUER}"]`, null],
  sub: ['""', '"s\\u0000"', '7', 'null', '["s"]', '{}', '"system:serviceaccount:ci:deploy"', null],
  aud: [
    `["${AUDIENCE}"]`, `["${AUDIENCE}","https://other.example"]`, `["https://other.example","${AUDIENCE}"]`, `["${AUDIENCE}","${AUDIENCE}"]`,
    '"https://other.example"', `"${AUDIENCE}/"`, `"${AUDIENCE.toUpperCase()}"`, '[]', 'null', '5', `{"aud":"${AUDIENCE}"}`, null,
  ],
  exp: [...NUMBERS_WRONG, ...NUMBERS_ODD, null],
  iat: [...NUMBERS_WRONG, ...NUMBERS_ODD, null],
  nbf: [...NUMBERS_WRONG, ...NUMBERS_ODD, null],
};

type TokenEdit = { edit: 'swap-payload' | 'swap-signature' | 'twin' | 'respell' | 'standard-base64' } | { edit: 'insert'; text: string; at: number };
type Mutation =
  | { kind: 'claim'; name: string; raw: string | null }
  | { kind: 'alg'; alg: JsonValue | undefined }
  | { kind: 'kid'; kid: JsonValue | undefined }
  | { kind: 'hmac'; secret: 'pem' | 'der' | 'jwk' | 'n' }
  | { kind: 'none'; bytes: Uint8Array }
  | { kind: 'embedded'; member: 'jwk' | 'jku' | 'x5u' | 'x5c' }
  | { kind: 'extra'; member: 'jwk' | 'jku' | 'x5u' | 'x5c' | 'typ' | 'cty' | 'b64' }
  | { kind: 'crit'; crit: JsonValue | undefined; b64: JsonValue | undefined }
  | { kind: 'signer'; key: KeyName }
  | { kind: 'set'; edit: 'enc' | 'use-sig' | 'alg' | 'key_ops' | 'verify-op' | 'drop' | 'rename' | 'duplicate' | 'weak' | 'p384' | 'outsider' | 'strip-kids' }
  | { kind: 'size'; target: number }
  | ({ kind: 'token' } & TokenEdit);

const claimEdit = gs.sampledFrom(Object.keys(CLAIM_EDITS)).flatMap((name) => gs.sampledFrom(CLAIM_EDITS[name]!).map((raw) => ({ kind: 'claim' as const, name, raw })));
const mutation = gs.oneOf<Mutation>(
  claimEdit, claimEdit, claimEdit,
  gs.sampledFrom<JsonValue | undefined>(['HS256', 'none', 'RS512', 'ES384', 'PS256', 'rs256', 'RS256', 'ES256', 'EdDSA', undefined, 5]).map((alg) => ({ kind: 'alg' as const, alg })),
  gs.oneOf<JsonValue | undefined>(
    gs.sampledFrom<JsonValue | undefined>([undefined, kidOf('rsaA'), kidOf('rsaB'), kidOf('ecA'), kidOf('ecB'), kidOf('rsaX'), kidOf('weak'), '', 5, null, ['kid-rsaA']]),
    gs.text({ maxSize: 8 }),
    gs.sampledFrom(['../keys/', '/etc/', 'kid-rsaA/../', 'https://evil.example/']).flatMap((prefix) => gs.sampledFrom(HONEST).map((name) => `${prefix}${kidOf(name)}`)),
  ).map((kid) => ({ kind: 'kid' as const, kid })),
  gs.sampledFrom(['pem', 'der', 'jwk', 'n'] as const).map((secret) => ({ kind: 'hmac' as const, secret })),
  gs.oneOf(gs.just(new Uint8Array()), gs.binary({ maxSize: 64 })).map((bytes) => ({ kind: 'none' as const, bytes })),
  gs.sampledFrom(['jwk', 'jku', 'x5u', 'x5c'] as const).map((member) => ({ kind: 'embedded' as const, member })),
  gs.sampledFrom(['jwk', 'jku', 'x5u', 'x5c', 'typ', 'cty', 'b64'] as const).map((member) => ({ kind: 'extra' as const, member })),
  gs.tuples(
    gs.sampledFrom<JsonValue | undefined>([[], ['b64'], ['x-nope'], ['b64', 'x-nope'], ['b64', 'b64'], 'b64', [5], ['']]),
    gs.sampledFrom<JsonValue | undefined>([undefined, true, false, 'true']),
  ).map(([crit, b64]) => ({ kind: 'crit' as const, crit, b64 })),
  gs.sampledFrom(Object.keys(POOL) as KeyName[]).map((key) => ({ kind: 'signer' as const, key })),
  gs.sampledFrom(['enc', 'use-sig', 'alg', 'key_ops', 'verify-op', 'drop', 'rename', 'duplicate', 'weak', 'p384', 'outsider', 'strip-kids'] as const).map((edit) => ({ kind: 'set' as const, edit })),
  gs.integers({ minValue: MAX_TOKEN - 3, maxValue: MAX_TOKEN + 3 }).map((target) => ({ kind: 'size' as const, target })),
  gs.oneOf<TokenEdit>(
    gs.sampledFrom(['swap-payload', 'swap-signature', 'twin', 'respell', 'standard-base64'] as const).map((edit) => ({ edit })),
    gs.tuples(gs.sampledFrom(['.', ' ', '\n', '=', '+', '/', '\t', '..', 'A', '==', 'é']), gs.integers({ minValue: 0, maxValue: 4000 })).map(([text, at]) => ({ edit: 'insert' as const, text, at })),
  ).map((edit) => ({ kind: 'token' as const, ...edit })),
);

const DELTAS = [-60, -1, -0.75, -0.25, 0, 0.25, 0.75, 1, 60];

type TokenCase = { token: string; keys: Jwk[]; nowMs: number; maxLifetime?: number; mutations: Mutation[] };

const tokenCase = (focus: 'adversarial' | 'claims') => gs.composite((tc): TokenCase => {
  const whole = tc.draw(gs.integers({ minValue: 1_600_000_000, maxValue: 2_000_000_000 }));
  const nowMs = whole * 1000 + tc.draw(gs.sampledFrom([0, 250, 500, 750]));
  const t = nowMs / 1000;
  const base = (clock: 'whole' | 't') => (clock === 'whole' ? whole : t);
  const maxLifetime = tc.draw(gs.booleans()) ? MAX_AGE : undefined;
  const signer = tc.draw(gs.sampledFrom(HONEST));
  const named = tc.draw(gs.booleans());

  const edge = focus === 'adversarial' ? tc.draw(gs.sampledFrom(['none', 'iat', 'exp', 'lifetime', 'nbf'] as const)) : null;
  const edgy = (field: typeof edge) => (edge === null ? tc.draw(gs.sampledFrom([true, false, false])) : edge === field);
  const [edgyIat, edgyExp, edgyLifetime, edgyNbf] = [edgy('iat'), edgy('exp'), edgy('lifetime'), edgy('nbf')];
  const delta = () => tc.draw(gs.sampledFrom(DELTAS));
  const clock = () => base(tc.draw(gs.sampledFrom(['whole', 't'] as const)));
  const iat = edgyIat ? (tc.draw(gs.booleans()) ? t - MAX_AGE : t + TOLERANCE) + delta() : t - 10;
  const exp = edgyExp ? clock() - TOLERANCE + delta() : edgyLifetime ? iat + MAX_AGE + delta() : t + 300;
  const nbf = edgyNbf ? (tc.draw(gs.booleans()) ? iat : clock() + TOLERANCE + delta()) : null;
  const payload: [string, string][] = [
    ['iss', JSON.stringify(ISSUER)],
    ['sub', JSON.stringify(tc.draw(gs.sampledFrom(['repo:acme/api:ref:refs/heads/main', 'system:serviceaccount:ci:deploy'])))],
    ['aud', JSON.stringify(AUDIENCE)],
    ['iat', JSON.stringify(iat)],
    ['exp', JSON.stringify(exp)],
  ];
  if (nbf !== null) payload.push(['nbf', JSON.stringify(nbf)]);
  if (tc.draw(gs.booleans())) payload.push(['kubernetes.io', JSON.stringify({ namespace: 'ci', serviceaccount: { name: 'deploy', uid: '4f1c' } })]);

  let keys: Jwk[] = HONEST.filter((name) => name === signer || tc.draw(gs.booleans())).map((name) => ({ ...publicJwk(name), ...(named ? { kid: kidOf(name) } : {}) }));
  const header: JsonObject = { alg: algOf(signer), ...(named && tc.draw(gs.booleans()) ? { kid: kidOf(signer) } : {}) };
  let signing: Signing = { kind: 'key', key: signer };
  const mine = (jwk: Jwk) => jwk.n === publicJwk(signer).n && jwk.x === publicJwk(signer).x;
  const outsider: KeyName = algOf(signer) === 'RS256' ? 'rsaX' : 'ecX';
  const edits: Extract<Mutation, { kind: 'token' }>[] = [];
  let target: number | null = null;

  const mutations: Mutation[] = focus === 'adversarial' ? tc.draw(gs.arrays(mutation, { maxSize: 3 })) : tc.draw(gs.arrays(claimEdit, { maxSize: 1 }));
  for (const m of mutations) {
    if (m.kind === 'claim') {
      const at = payload.findIndex(([name]) => name === m.name);
      if (m.raw === null) {
        if (at >= 0) payload.splice(at, 1);
      } else if (at >= 0) payload[at] = [m.name, m.raw];
      else payload.push([m.name, m.raw]);
    } else if (m.kind === 'alg') {
      header.alg = m.alg;
      if (signing.kind === 'key') signing = { kind: 'key', key: signing.key, as: m.alg };
    }
    else if (m.kind === 'kid') header.kid = m.kid;
    else if (m.kind === 'hmac') {
      header.alg = 'HS256';
      signing = { kind: 'hmac', key: signer, secret: m.secret };
    } else if (m.kind === 'none') {
      header.alg = 'none';
      signing = { kind: 'bytes', bytes: m.bytes };
    } else if (m.kind === 'embedded') {
      signing = { kind: 'key', key: outsider };
      const jwk = publicJwk(outsider);
      header[m.member] = { jwk, jku: 'https://evil.example/jwks.json', x5u: 'https://evil.example/cert.pem', x5c: ['MIIB'] }[m.member];
    } else if (m.kind === 'extra') {
      header[m.member] = { jwk: publicJwk(signer), jku: 'https://evil.example/jwks.json', x5u: 'https://evil.example/cert.pem', x5c: ['MIIB'], typ: 'JWT', cty: 'JWT', b64: false }[m.member];
    } else if (m.kind === 'crit') {
      header.crit = m.crit;
      if (m.b64 !== undefined) header.b64 = m.b64;
    } else if (m.kind === 'signer') signing = { kind: 'key', key: m.key };
    else if (m.kind === 'set') {
      const index = keys.findIndex(mine);
      const edit = (change: (jwk: Jwk) => Jwk) => {
        if (index >= 0) keys[index] = change(keys[index]!);
      };
      if (m.edit === 'enc') edit((jwk) => ({ ...jwk, use: 'enc' }));
      if (m.edit === 'use-sig') edit((jwk) => ({ ...jwk, use: 'sig' }));
      if (m.edit === 'alg') edit((jwk) => ({ ...jwk, alg: jwk.kty === 'RSA' ? 'RS512' : 'ES384' }));
      if (m.edit === 'key_ops') edit((jwk) => ({ ...jwk, key_ops: ['encrypt'] }));
      if (m.edit === 'verify-op') edit((jwk) => ({ ...jwk, key_ops: ['verify'], alg: algOf(signer) }));
      if (m.edit === 'drop') keys = keys.filter((jwk) => !mine(jwk));
      if (m.edit === 'rename') edit((jwk) => ({ ...jwk, kid: 'renamed' }));
      if (m.edit === 'strip-kids') keys = keys.map(({ kid: _, ...jwk }) => jwk);
      const twin: KeyName = { rsaA: 'rsaB', rsaB: 'rsaA', ecA: 'ecB', ecB: 'ecA' }[signer] as KeyName;
      if (m.edit === 'duplicate') keys.unshift({ ...publicJwk(twin), kid: kidOf(signer) });
      const extra = { weak: 'weak', p384: 'p384', outsider } as Record<string, KeyName>;
      if (m.edit in extra) keys.unshift({ ...publicJwk(extra[m.edit]!), ...(named ? { kid: kidOf(extra[m.edit]!) } : {}) });
    } else if (m.kind === 'size') target = m.target;
    else edits.push(m);
  }

  const payloadText = (entries: [string, string][]) => `{${entries.map(([name, raw]) => `${JSON.stringify(name)}:${raw}`).join(',')}}`;
  const build = (entries: [string, string][]) => {
    const input = `${part(JSON.stringify(header))}.${part(payloadText(entries))}`;
    return `${input}.${signature(input, signing, keys)}`;
  };
  if (target !== null) {
    const signed = build(payload);
    const length = (filler: number) => signed.length - part(payloadText(payload)).length + part(payloadText([...payload, ['pad', JSON.stringify('x'.repeat(filler))]])).length;
    let filler = Math.max(0, Math.floor(((target - length(0)) * 3) / 4) - 4);
    while (length(filler) < target) filler++;
    payload.push(['pad', JSON.stringify('x'.repeat(filler))]);
  }
  let token = build(payload);
  const other = () => build(payload.map(([name, raw]) => [name, name === 'sub' ? '"repo:acme/other:ref:refs/heads/main"' : raw]));
  for (const edit of edits) {
    const [h, p, s] = token.split('.');
    if (edit.edit === 'swap-payload') token = `${h}.${other().split('.')[1]}.${s}`;
    else if (edit.edit === 'swap-signature') token = `${h}.${p}.${other().split('.')[2]}`;
    else if (edit.edit === 'twin' && s !== undefined && Buffer.from(s, 'base64url').length === 64) {
      const n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
      const bytes = Buffer.from(s, 'base64url');
      const high = (n - BigInt(`0x${bytes.subarray(32).toString('hex')}`)).toString(16).padStart(64, '0');
      token = `${h}.${p}.${Buffer.concat([bytes.subarray(0, 32), Buffer.from(high, 'hex')]).toString('base64url')}`;
    } else if (edit.edit === 'respell' && s !== undefined && s.length > 0) {
      const last = BASE64URL.indexOf(s.at(-1)!);
      if (last >= 0) token = `${h}.${p}.${s.slice(0, -1)}${BASE64URL[last | 1]}`;
    } else if (edit.edit === 'standard-base64') {
      const standard = (text: string | undefined) => Buffer.from(text ?? '', 'base64url').toString('base64');
      token = `${standard(h)}.${standard(p)}.${standard(s)}`;
    } else if (edit.edit === 'insert') {
      const at = edit.at % (token.length + 1);
      token = `${token.slice(0, at)}${edit.text}${token.slice(at)}`;
    }
  }
  return { token, keys, nowMs, ...(maxLifetime === undefined ? {} : { maxLifetime }), mutations };
});

async function pipeline(token: string, keys: Jwk[], nowMs: number, maxLifetime?: number) {
  try {
    const decoded = decodeWorkloadToken(token);
    const claims = await verifyWorkloadToken(token, { keys }, { issuer: ISSUER, audience: AUDIENCE, now: new Date(nowMs), ...(maxLifetime === undefined ? {} : { maxLifetime }) });
    return { claims, decoded };
  } catch (error) {
    if (!(error instanceof WorkloadTokenRefused)) throw error;
    return { refused: error.reason };
  }
}

async function holds(tc: hegel.TestCase, generated: gs.Generator<TokenCase>) {
  const { token, keys, nowMs, maxLifetime, mutations } = tc.draw(generated);
  tc.note(JSON.stringify({ mutations, token, keys: keys.map(({ kty, kid, use, alg, crv }) => ({ kty, kid, use, alg, crv })), nowMs, maxLifetime }));
  const expected = oracle(token, keys, { nowMs, ...(maxLifetime === undefined ? {} : { maxLifetime }) });
  const got = await pipeline(token, keys, nowMs, maxLifetime);
  tc.note(JSON.stringify({ expected, got: 'refused' in got ? got.refused : 'accepted' }));
  if (expected.accept === 'either') return;
  if (expected.accept) {
    assert.ok('claims' in got, `refused as ${'refused' in got ? got.refused : ''}, though valid`);
    assert.deepEqual(got.claims, expected.claims, 'the claims returned are the ones signed');
    assert.deepEqual(got.decoded.signingInputHash, createHash('sha256').update(token.split('.').slice(0, 2).join('.')).digest());
    return;
  }
  assert.ok('refused' in got, `accepted, though ${expected.defects.map(({ what }) => what).join(', ')}`);
  const [only] = expected.defects;
  if (expected.defects.length === 1 && only!.reasons !== null && got.refused !== undefined) {
    assert.ok(only!.reasons.includes(got.refused), `refused as ${got.refused}, for ${only!.what}`);
  }
}

const adversarial = tokenCase('adversarial');
const tokenSettings = propertySettings(300);

test(`a workload token is accepted exactly when well formed, signed by a key of the set that may verify it, from the issuer, for this instance alone and in time, and its claims are what was signed, seed ${tokenSettings.seed}`, () => hegel.testAsync((tc) => holds(tc, adversarial), tokenSettings));

const atEdges = tokenCase('claims');
const edgeSettings = propertySettings(800, 25);

test(`an honestly signed token is accepted exactly when its times, issuer and audience are within section 3's bounds, to the second and the quarter second, seed ${edgeSettings.seed}`, () => hegel.testAsync((tc) => holds(tc, atEdges), edgeSettings));

const P = 2n ** 256n - 2n ** 224n + 2n ** 192n + 2n ** 96n - 1n;
const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
const unsigned = (bytes: Buffer) => (bytes.length === 0 ? 0n : BigInt(`0x${bytes.toString('hex')}`));
const onCurve = (x: bigint, y: bigint) => x < P && y < P && (y * y - (x * x * x - 3n * x + B)) % P === 0n;
const asBase64url = (value: bigint, leadingZero = false) => {
  const hex = value.toString(16);
  return Buffer.from(`${leadingZero ? '00' : ''}${hex.length % 2 ? '0' : ''}${hex}`, 'hex').toString('base64url');
};

function jwkInteger(value: unknown): bigint | null {
  if (typeof value !== 'string') return null;
  const bytes = base64url(value);
  if (bytes === null || bytes.length === 0 || bytes[0] === 0 || bytes.toString('base64url') !== value) return null;
  return unsigned(bytes);
}
function coordinate(value: unknown): bigint | null {
  if (typeof value !== 'string') return null;
  const bytes = base64url(value);
  return bytes !== null && bytes.length === 32 && bytes.toString('base64url') === value ? unsigned(bytes) : null;
}

const thumbprint = (jwk: JsonObject) =>
  createHash('sha256')
    .update(
      jwk.kty === 'RSA'
        ? JSON.stringify({ e: jwk.e, kty: 'RSA', n: jwk.n })
        : JSON.stringify({ crv: 'P-256', kty: 'EC', x: jwk.x, y: jwk.y }),
    )
    .digest('base64url');

const PRIVATE = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'];

function keptKeys(value: unknown): JsonObject[] | null {
  if (!isObject(value) || !Array.isArray(value.keys) || value.keys.length > MAX_KEYS) return null;
  const kept: JsonObject[] = [];
  for (const jwk of value.keys as unknown[]) {
    if (!isObject(jwk) || PRIVATE.some((member) => Object.hasOwn(jwk, member))) return null;
    if (jwk.use === 'enc') continue;
    if (jwk.use !== undefined && jwk.use !== 'sig') return null;
    if (jwk.kid !== undefined && !(nonempty(jwk.kid) && jwk.kid.length <= 256)) return null;
    const named = { ...(jwk.kid === undefined ? {} : { kid: jwk.kid }), ...(jwk.use === undefined ? {} : { use: 'sig' }) };
    if (jwk.kty === 'RSA' && (jwk.alg === undefined || jwk.alg === 'RS256')) {
      const [n, e] = [jwkInteger(jwk.n), jwkInteger(jwk.e)];
      if (n === null || e === null || n < 2n ** 2047n || n % 2n === 0n || e % 2n === 0n || e < 65537n || e >= 2n ** 256n) return null;
      kept.push({ kty: 'RSA', ...named, alg: 'RS256', n: jwk.n, e: jwk.e });
    } else if (jwk.kty === 'EC' && jwk.crv === 'P-256' && (jwk.alg === undefined || jwk.alg === 'ES256')) {
      const [x, y] = [coordinate(jwk.x), coordinate(jwk.y)];
      if (x === null || y === null || !onCurve(x, y)) return null;
      kept.push({ kty: 'EC', ...named, alg: 'ES256', crv: 'P-256', x: jwk.x, y: jwk.y });
    } else return null;
  }
  const kids = kept.flatMap(({ kid }) => (kid === undefined ? [] : [kid]));
  return kept.length > 0 && new Set(kids).size === kids.length ? kept : null;
}

const RSA_EXPONENTS: Record<string, bigint> = {
  'e-1': 1n, 'e-3': 3n, 'e-65535': 65535n, 'e-65536': 65536n, 'e-65537': 65537n, 'e-65539': 65539n,
  'e-2^255+1': 2n ** 255n + 1n, 'e-2^256-1': 2n ** 256n - 1n, 'e-2^256+1': 2n ** 256n + 1n,
};
const ANY_KEY_CHANGES = [
  'kid-empty', 'kid-257', 'kid-256', 'kid-number', 'kid-text', 'use-enc', 'use-foo', 'use-number', 'RS512', 'ES384', 'other-alg', 'alg-none', 'd', 'k', 'oth', 'qi',
];
const RSA_CHANGES = [
  'weak', 'n-leading-zero', 'n-even', 'n-2047', 'n-2048', 'n-2041', 'n-short', 'n-padded', 'n-standard', 'n-number', ...Object.keys(RSA_EXPONENTS), 'e-leading-zero', 'no-e',
];
const EC_CHANGES = ['p384', 'x-padded', 'x-short', 'x-long', 'x-respelled', 'swap', 'mirror', 'x-p', 'y-null', 'crv'];

const uploadedJwk = gs.composite((tc) => {
  const rsa = tc.draw(gs.booleans());
  const ofKind = gs.sampledFrom(rsa ? RSA_CHANGES : EC_CHANGES);
  const change = tc.draw(gs.booleans()) ? tc.draw(gs.oneOf(gs.sampledFrom(ANY_KEY_CHANGES), ofKind, ofKind)) : null;
  const name: KeyName = change === 'weak' || change === 'p384' ? change : tc.draw(gs.sampledFrom(rsa ? ['rsaA', 'rsaB', 'rsaX'] as const : ['ecA', 'ecB', 'ecX'] as const));
  const jwk: JsonObject = { ...publicJwk(name) };
  const kid = tc.draw(gs.sampledFrom(['own', 'own', 'none', 'k1'] as const));
  if (kid !== 'none') jwk.kid = kid === 'own' ? kidOf(name) : kid;
  if (tc.draw(gs.booleans())) jwk.use = 'sig';
  if (tc.draw(gs.booleans())) jwk.alg = rsa ? 'RS256' : 'ES256';
  for (const extra of tc.draw(gs.arrays(gs.sampledFrom(['x5c', 'key_ops', 'ext', 'x5t'] as const), { maxSize: 2, unique: true }))) {
    jwk[extra] = { x5c: ['MIIB'], key_ops: ['verify'], ext: true, x5t: 'AQAB' }[extra];
  }
  const n = Buffer.from((jwk.n ?? '') as string, 'base64url');
  const x = Buffer.from((jwk.x ?? '') as string, 'base64url');
  const leading = (bytes: Buffer, byte: number) => Buffer.concat([Buffer.from([byte]), bytes.subarray(1)]).toString('base64url');
  if (change !== null && change in RSA_EXPONENTS) jwk.e = asBase64url(RSA_EXPONENTS[change]!);
  switch (change) {
    case null: break;
    case 'kid-empty': jwk.kid = ''; break;
    case 'kid-257': jwk.kid = 'k'.repeat(257); break;
    case 'kid-256': jwk.kid = 'k'.repeat(256); break;
    case 'kid-number': jwk.kid = 5; break;
    case 'kid-text': jwk.kid = tc.draw(gs.text({ maxSize: 6 })); break;
    case 'use-enc': jwk.use = 'enc'; break;
    case 'use-foo': jwk.use = 'foo'; break;
    case 'use-number': jwk.use = 5; break;
    case 'RS512': case 'ES384': jwk.alg = change; break;
    case 'other-alg': jwk.alg = rsa ? 'ES256' : 'RS256'; break;
    case 'alg-none': jwk.alg = 'none'; break;
    case 'd': case 'qi': jwk[change] = 'AQAB'; break;
    case 'k': jwk.k = 'c2VjcmV0'; break;
    case 'oth': jwk.oth = []; break;
    case 'n-leading-zero': if (rsa) jwk.n = Buffer.concat([Buffer.from([0]), n]).toString('base64url'); break;
    case 'n-even': if (rsa) jwk.n = Buffer.concat([n.subarray(0, -1), Buffer.from([n.at(-1)! & 0xfe])]).toString('base64url'); break;
    case 'n-2047': if (rsa) jwk.n = leading(n, 0x7f); break;
    case 'n-2048': if (rsa) jwk.n = leading(n, 0x80); break;
    case 'n-2041': if (rsa) jwk.n = leading(n, 0x01); break;
    case 'n-short': if (rsa) jwk.n = n.subarray(1).toString('base64url'); break;
    case 'n-padded': if (rsa && typeof jwk.n === 'string') jwk.n = `${jwk.n}=`; break;
    case 'n-standard': if (rsa) jwk.n = n.toString('base64'); break;
    case 'n-number': if (rsa) jwk.n = 5; break;
    case 'e-leading-zero': if (rsa) jwk.e = asBase64url(65537n, true); break;
    case 'no-e': if (rsa) delete jwk.e; break;
    case 'x-padded': if (!rsa && typeof jwk.x === 'string') jwk.x = `${jwk.x}=`; break;
    case 'x-short': if (!rsa) jwk.x = x.subarray(1).toString('base64url'); break;
    case 'x-long': if (!rsa) jwk.x = Buffer.concat([Buffer.from([0]), x]).toString('base64url'); break;
    case 'x-respelled': if (!rsa) jwk.x = `${(jwk.x as string).slice(0, -1)}${BASE64URL[BASE64URL.indexOf((jwk.x as string).at(-1)!) | 1]}`; break;
    case 'swap': if (!rsa) [jwk.x, jwk.y] = [jwk.y, jwk.x]; break;
    case 'mirror': if (jwk.crv === 'P-256') jwk.y = Buffer.from((P - unsigned(Buffer.from(jwk.y as string, 'base64url'))).toString(16).padStart(64, '0'), 'hex').toString('base64url'); break;
    case 'x-p': if (!rsa) jwk.x = asBase64url(P); break;
    case 'y-null': if (!rsa) jwk.y = null; break;
    case 'crv': if (!rsa) jwk.crv = jwk.crv === 'P-256' ? 'P-384' : 'P-256'; break;
  }
  return jwk;
});

const uploadedSet = gs.oneOf(
  gs.arrays(uploadedJwk, { minSize: 1, maxSize: 3 }).map((keys) => ({ keys })),
  gs.tuples(gs.sampledFrom(['rsaA', 'ecA'] as const), gs.integers({ minValue: MAX_KEYS - 1, maxValue: MAX_KEYS + 2 })).map(([name, count]) => {
    const { kid: _, ...jwk } = publicJwk(name) as JsonObject;
    return { keys: Array.from({ length: count }, () => ({ ...jwk })) };
  }),
  gs.sampledFrom([null, 'keys', 5, [], {}, { keys: 'x' }, { keys: {} }, { keys: null }, [publicJwk('rsaA')], { keys: [null] }, { keys: [[]] }, { keys: ['k'] }]),
);

const keySettings = propertySettings(400, 40);

test(`an uploaded key set keeps exactly the signing keys section 8 allows, in thumbprint order, and refuses any other set with KeysInvalid alone, seed ${keySettings.seed}`, () => hegel.testAsync(async (tc) => {
  const value = tc.draw(uploadedSet);
  tc.note(JSON.stringify(value));
  const expected = keptKeys(value);
  let result: Awaited<ReturnType<typeof uploadedKeys>>;
  try {
    result = await uploadedKeys(value);
  } catch (error) {
    if (!(error instanceof KeysInvalid)) throw error;
    assert.equal(expected, null, `refused: ${error.message}`);
    return;
  }
  assert.notEqual(expected, null, 'kept a set section 8 refuses');
  const kept = (parseJson(result.jwks) as { keys: JsonObject[] }).keys;
  const canonical = (keys: JsonObject[]) => keys.map((key) => JSON.stringify(Object.entries(key).sort(([a], [b]) => (a < b ? -1 : 1)))).sort();
  assert.deepEqual(canonical(kept), canonical(expected!), 'every signing key, with only the members that verify');
  const prints = kept.map(thumbprint);
  assert.deepEqual(prints, prints.toSorted(), 'in the order of their thumbprints');
  assert.equal(result.digest, createHash('sha256').update(result.jwks).digest('hex'));
  const summaries = kept.map((key, i) => ({ kid: key.kid ?? null, alg: key.kty === 'RSA' ? 'RS256' : 'ES256', thumbprint: prints[i] }));
  assert.deepEqual(result.keys, summaries);
  assert.deepEqual(keySummaries(result.jwks), summaries);
  const listed = (value as { keys: JsonObject[] }).keys;
  const order = tc.draw(gs.arrays(gs.integers({ minValue: 0, maxValue: 1000 }), { minSize: listed.length, maxSize: listed.length }));
  const shuffled = listed.map((key, i) => [order[i]!, Object.fromEntries(Object.entries(key).reverse())] as const).sort(([a], [b]) => a - b).map(([, key]) => key);
  assert.equal((await uploadedKeys({ keys: shuffled })).jwks, result.jwks);
}, keySettings));

const PROFILES: readonly WorkloadProfile[] = ['github', 'github-reusable', 'github-reusable-organization', 'gitlab', 'custom'];
const EVENTS: Partial<Record<WorkloadProfile, { name: string; values: string[] }>> = {
  github: { name: 'event_name', values: ['push', 'workflow_dispatch', 'schedule', 'release', 'pull_request', 'workflow_run'] },
  'github-reusable': { name: 'event_name', values: ['push', 'workflow_dispatch', 'pull_request'] },
  'github-reusable-organization': { name: 'event_name', values: ['push', 'pull_request'] },
  gitlab: { name: 'pipeline_source', values: ['push', 'web', 'schedule'] },
};
const CLAIM_NAMES = [
  'repository_id', 'repository_owner_id', 'ref', 'workflow_ref', 'environment', 'sub', 'project_id', 'job_workflow_sha',
  'kubernetes.io.namespace', 'kubernetes.io.serviceaccount.uid', 'a.b', 'a.b.c', 'oidc.circleci.com/vcs-origin',
  'constructor', 'toString', '__proto__', 'hasOwnProperty', 'length', '0',
];
const VALUES = [
  'refs/heads/main', 'refs/heads/Main', 'refs/heads/main/x', 'refs/heads/*', 'main', '41532', '9919', 'production', 'Production', 'Staging EU',
  'acme/api/.github/workflows/ci.yml@refs/heads/main', 'system:serviceaccount:ci:deploy', 'ci', '4f1c', 'İstanbul', 'straße',
];

const put = (object: JsonObject, key: string, value: unknown) => Object.defineProperty(object, key, { value, enumerable: true, writable: true, configurable: true });

function place(token: JsonObject, keys: string[], value: unknown) {
  let at = token;
  for (const key of keys.slice(0, -1)) {
    if (!Object.hasOwn(at, key)) put(at, key, {});
    const next = at[key];
    if (!isObject(next)) return;
    at = next;
  }
  if (!Object.hasOwn(at, keys.at(-1)!)) put(at, keys.at(-1)!, value);
}

const bindingCase = gs.composite((tc) => {
  const profile = tc.draw(gs.sampledFrom(PROFILES));
  const event = EVENTS[profile];
  const names = tc.draw(gs.arrays(gs.sampledFrom(event ? [...CLAIM_NAMES, event.name, event.name] : CLAIM_NAMES), { minSize: 1, maxSize: 5, unique: true }));
  const binding: Record<string, string | string[]> = {};
  const token: JsonObject = {};
  for (const name of names) {
    const value = name === event?.name
      ? tc.draw(gs.oneOf<string | string[]>(gs.sampledFrom(event.values), gs.arrays(gs.sampledFrom(event.values), { minSize: 1, maxSize: 3, unique: true })))
      : tc.draw(gs.sampledFrom(VALUES));
    put(binding, name, value);
    const one = typeof value === 'string' ? value : tc.draw(gs.sampledFrom(value));
    const how = tc.draw(gs.sampledFrom(['exact', 'exact', 'exact', 'upper', 'lower', 'prefix', 'suffix', 'slash', 'glob', 'space', 'number', 'list', 'object', 'null', 'missing', 'other'] as const));
    if (how === 'missing') continue;
    const carried = {
      exact: one, upper: one.toUpperCase(), lower: one.toLowerCase(), prefix: one.slice(0, -1), suffix: `${one}x`, slash: `${one}/`, glob: `${one.slice(0, -1)}*`,
      space: ` ${one}`, number: Number(one) || 41532, list: [one], object: { [name]: one }, null: null, other: tc.draw(gs.sampledFrom(VALUES)),
    }[how];
    const parts = name.split('.');
    const keys = (cuts: boolean[]) => {
      const result: string[] = [];
      for (const [i, part] of parts.entries()) {
        if (i === 0 || cuts[i - 1]) result.push(part);
        else result[result.length - 1] += `.${part}`;
      }
      return result;
    };
    const cuts = () => tc.draw(gs.arrays(gs.booleans(), { minSize: parts.length - 1, maxSize: parts.length - 1 }));
    place(token, keys(cuts()), carried);
    if (parts.length > 1 && tc.draw(gs.integers({ minValue: 0, maxValue: 3 })) === 0) place(token, keys(cuts()), tc.draw(gs.sampledFrom([one, 'other'])));
  }
  if (profile.startsWith('github') && tc.draw(gs.booleans())) {
    const ref = tc.draw(gs.sampledFrom(['refs/pull/3/merge', 'refs/heads/main', '']));
    put(token, 'event_name', tc.draw(gs.sampledFrom(['pull_request', 'pull_request', 'pull_request_target'])));
    put(token, 'ref', ref);
    put(token, 'base_ref', tc.draw(gs.sampledFrom(['main', 'Main', '', 'main/x', null])));
    put(token, 'workflow_ref', tc.draw(gs.sampledFrom([`acme/api/.github/workflows/ci.yml@${ref}`, 'acme/api/.github/workflows/ci.yml@refs/heads/main', `${ref}`, 5])));
  }
  return { profile, binding, token: JSON.parse(JSON.stringify(token)) as JsonObject };
});

function read(claims: JsonObject, name: string) {
  const parts = name.split('.');
  const found: unknown[] = [];
  for (let mask = 0; mask < 2 ** (parts.length - 1); mask++) {
    const keys = [parts[0]!];
    for (let i = 1; i < parts.length; i++) {
      if (mask & (1 << (i - 1))) keys.push(parts[i]!);
      else keys[keys.length - 1] += `.${parts[i]}`;
    }
    let at: unknown = claims;
    let reached = true;
    for (const key of keys) {
      if (!isObject(at) || !Object.hasOwn(at, key)) {
        reached = false;
        break;
      }
      at = at[key];
    }
    if (reached) found.push(at);
  }
  return found.length === 1 ? found[0] : undefined;
}

function unmet(profile: WorkloadProfile, binding: Record<string, string | string[]>, token: JsonObject): string[] {
  const github = profile.startsWith('github');
  let claims = token;
  const { event_name: event, ref, base_ref: base, workflow_ref: workflow } = token;
  if (github && event === 'pull_request' && typeof ref === 'string' && nonempty(base)) {
    const at = `refs/heads/${base}`;
    const file = typeof workflow === 'string' && workflow.endsWith(`@${ref}`) ? `${workflow.slice(0, workflow.length - ref.length)}${at}` : workflow;
    claims = { ...token, ref: at, workflow_ref: file };
  }
  return Object.entries(binding).filter(([name, value]) => {
    const actual = read(claims, name);
    if (typeof actual !== 'string') return true;
    const values = typeof value === 'string' ? [value] : value;
    if (github && name === 'environment') return !values.some((each) => each.toLowerCase() === actual.toLowerCase());
    return !values.includes(actual);
  }).map(([name]) => name);
}

const bindingSettings = propertySettings(400);

test(`a binding matches a token only on the claims it names, each read once and equal to its value or one of its values, seed ${bindingSettings.seed}`, () => hegel.test((tc) => {
  const { profile, binding, token } = tc.draw(bindingCase);
  tc.note(JSON.stringify({ profile, binding, token }));
  assert.deepEqual(differingClaims(profile, binding, token), unmet(profile, binding, token));
}, bindingSettings));

const pathKey = gs.sampledFrom(['a', 'b', 'a.b', 'b.c', 'kubernetes.io', 'io', 'c', '__proto__', 'constructor']);
const nested: gs.Generator<unknown> = gs.composite((tc) => {
  const depth = tc.draw(gs.integers({ minValue: 0, maxValue: 3 }));
  const leaf = () => tc.draw(gs.sampledFrom<unknown>(['v', 'w', 5, null, ['v'], true]));
  const object = (level: number): JsonObject => {
    const out: JsonObject = {};
    for (const key of tc.draw(gs.arrays(pathKey, { maxSize: 3, unique: true }))) put(out, key, level > 0 && tc.draw(gs.booleans()) ? object(level - 1) : leaf());
    return out;
  };
  return JSON.parse(JSON.stringify(object(depth))) as unknown;
});

const pathSettings = propertySettings(400);

test(`a claim name reads a value only when exactly one way of splitting it at its dots reaches one, seed ${pathSettings.seed}`, () => hegel.test((tc) => {
  const claims = tc.draw(nested) as JsonObject;
  const name = tc.draw(gs.arrays(gs.sampledFrom(['a', 'b', 'c', 'io', 'kubernetes', '__proto__', 'constructor']), { minSize: 1, maxSize: 5 })).join('.');
  tc.note(JSON.stringify({ claims, name }));
  assert.deepEqual(claimAt(claims, name), read(claims, name));
}, pathSettings));

const keptSettings = propertySettings(200);

test(`a binding that checks keeps every claim it was given, under its own name, seed ${keptSettings.seed}`, () => hegel.test((tc) => {
  const names = tc.draw(gs.arrays(gs.oneOf(gs.sampledFrom(CLAIM_NAMES), gs.fromRegex('[A-Za-z0-9_.:/-]{1,12}', { fullmatch: true })), { maxSize: 4, unique: true }));
  const claims: JsonObject = { sub: 'system:serviceaccount:ci:deploy' };
  for (const name of names) put(claims, name, tc.draw(gs.sampledFrom(VALUES)));
  tc.note(JSON.stringify(claims));
  let stored: JsonObject;
  try {
    stored = checkBinding({ profile: 'custom', issuer: 'https://kube.acme.example', claims }).claims;
  } catch {
    return;
  }
  assert.deepEqual(Object.keys(stored).sort(), Object.keys(claims).sort());
  for (const name of Object.keys(claims)) assert.equal(Object.hasOwn(stored, name) ? stored[name] : undefined, claims[name], name);
}, keptSettings));

function principalOf(claims: { sub?: unknown; email?: unknown; email_verified?: unknown; common_name?: unknown }) {
  if (nonempty(claims.common_name)) return { type: 'service', id: claims.common_name, commonName: claims.common_name };
  if (nonempty(claims.email) && nonempty(claims.sub)) {
    const id = claims.email.toLowerCase();
    return { type: 'user', id, email: id, subject: claims.sub };
  }
  return null;
}

const identityClaims = gs.record({
  common_name: gs.sampledFrom([undefined, '', 'ci-deploy.access', 5, null]),
  email: gs.sampledFrom([undefined, '', 'Admin@Acme.example', 'bo@acme.example', 7, ['a@b.c']]),
  sub: gs.sampledFrom([undefined, '', '0c5f2a6e-uuid', 0]),
});

const ACCESS_ISSUER = 'https://acme.cloudflareaccess.com';
const ACCESS_AUDIENCE = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';
const ACCESS_KEYS: Jwk[] = [{ ...publicJwk('rsaA'), kid: 'access-rsa' }, { ...publicJwk('ecA'), kid: 'access-ec' }];
let jwks: ReturnType<typeof createServer>;
let jwksUrl: string;

before(async () => {
  jwks = createServer((_, response) => response.setHeader('content-type', 'application/json').end(JSON.stringify({ keys: ACCESS_KEYS })));
  await new Promise<void>((resolve) => jwks.listen(0, '127.0.0.1', resolve));
  jwksUrl = `http://127.0.0.1:${(jwks.address() as { port: number }).port}/cdn-cgi/access/certs`;
});
after(() => jwks.close());

const accessSettings = propertySettings(300);

test(`an Access assertion names a caller exactly when signed by the team's key with RS256 or ES256, from the team, for the application, in time, and naming someone, seed ${accessSettings.seed}`, async () => {
  const tolerance = [0, 30];
  const verifiers = tolerance.map((clockToleranceSeconds) => new AccessIdentityVerifier({ issuer: ACCESS_ISSUER, jwksUrl, audience: ACCESS_AUDIENCE, clockToleranceSeconds }));
  await hegel.testAsync(async (tc) => {
    const which = tc.draw(gs.integers({ minValue: 0, maxValue: 1 }));
    const off = new Set(tc.draw(gs.arrays(gs.sampledFrom(['signer', 'alg', 'kid', 'header', 'iss', 'aud', 'exp', 'nbf', 'iat', 'identity', 'hmac'] as const), { maxSize: 2 })));
    const honest = <T>(field: Parameters<typeof off.has>[0], usual: readonly T[], others: readonly T[]): T => tc.draw(gs.sampledFrom(off.has(field) ? others : usual));
    const signer = honest('signer', ['rsaA', 'ecA'] as const, ['rsaX', 'ecB'] as const);
    const natural = algOf(signer);
    const kid = honest('kid', [undefined, natural === 'RS256' ? 'access-rsa' : 'access-ec'], ['elsewhere', natural === 'RS256' ? 'access-ec' : 'access-rsa']);
    const header: JsonObject & { alg: string; kid?: string } = {
      alg: honest('alg', [natural], ['HS256', 'none', 'RS512', natural === 'RS256' ? 'ES256' : 'RS256']),
      ...(kid === undefined ? {} : { kid }),
      ...honest<JsonObject>('header', [{}], [{ jwk: publicJwk(signer) }, { jku: `${jwksUrl}?evil` }, { crit: ['x-nope'], 'x-nope': 1 }]),
    };
    const now = Date.now() / 1000;
    const at = (offset: number | string | undefined) => (typeof offset === 'number' ? Math.floor(now) + offset : offset);
    const exp = honest<number | string | undefined>('exp', [3600, 300], [undefined, -3600, -40, -20, -5, 'soon']);
    const nbf = honest<number | string | undefined>('nbf', [undefined, -20], [5, 20, 40, 3600, 'soon']);
    const iat = honest<number | string | undefined>('iat', [undefined, -5], [-86_400, 3600, 'soon']);
    const claims = Object.fromEntries(Object.entries({
      iss: honest('iss', [ACCESS_ISSUER], [`${ACCESS_ISSUER}/`, ACCESS_ISSUER.toUpperCase(), 'https://evil.cloudflareaccess.com']),
      aud: honest<unknown>('aud', [[ACCESS_AUDIENCE], ACCESS_AUDIENCE], [[ACCESS_AUDIENCE, 'other'], ['other'], 'other', [], undefined, `${ACCESS_AUDIENCE} `]),
      exp: at(exp), nbf: at(nbf), iat: at(iat),
      ...(off.has('identity') ? tc.draw(identityClaims) : tc.draw(gs.sampledFrom([{ sub: '0c5f2a6e-uuid', email: 'Admin@Acme.example' }, { sub: '', common_name: 'ci-deploy.access' }]))),
    }).filter(([, value]) => value !== undefined));
    const input = `${part(JSON.stringify(header))}.${part(JSON.stringify(claims))}`;
    const token = `${input}.${signature(input, off.has('hmac') ? { kind: 'hmac', key: signer, secret: tc.draw(gs.sampledFrom(['jwk', 'pem', 'der', 'n'] as const)) } : { kind: 'key', key: signer, as: header.alg }, ACCESS_KEYS)}`;
    tc.note(JSON.stringify({ header, claims, tolerance: tolerance[which] }));

    const tol = tolerance[which]!;
    const alg = header.alg;
    const signed = (alg === 'RS256' || alg === 'ES256') && !('crit' in header)
      && ACCESS_KEYS.some((jwk) => mayVerify(jwk, alg, header.kid) && signs(jwk, alg, input, Buffer.from(token.split('.')[2]!, 'base64url')));
    const aud = claims.aud;
    const timely = (exp === undefined || (typeof claims.exp === 'number' && claims.exp > now - tol))
      && (nbf === undefined || (typeof claims.nbf === 'number' && claims.nbf <= now + tol))
      && (iat === undefined || typeof claims.iat === 'number');
    const expected = signed && claims.iss === ACCESS_ISSUER && timely && (aud === ACCESS_AUDIENCE || (Array.isArray(aud) && aud.includes(ACCESS_AUDIENCE)))
      ? principalOf(claims)
      : null;
    const got = await verifiers[which]!.verify(token).catch((error: unknown) => {
      const fetching = error instanceof jose.JWKSTimeout || error instanceof jose.JWKSInvalid;
      if (fetching || !(error instanceof Error) || error instanceof TypeError || error instanceof RangeError || error instanceof ReferenceError) throw error;
      return null;
    });
    assert.deepEqual(got, expected);
  }, accessSettings);
});

const principalSettings = propertySettings(200);

test(`verified Access claims name a service by common_name, else a person by email and sub, and nobody otherwise, seed ${principalSettings.seed}`, () => hegel.test((tc) => {
  const claims = Object.fromEntries(Object.entries(tc.draw(identityClaims)).filter(([, value]) => value !== undefined));
  let got: unknown = null;
  try {
    got = toPrincipal(claims);
  } catch {
    got = null;
  }
  assert.deepEqual(got, principalOf(claims));
}, principalSettings));
