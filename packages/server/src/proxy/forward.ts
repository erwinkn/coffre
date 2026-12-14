import { Buffer } from 'node:buffer';

import { CoffreError, isJsonObject, parseJson, type JsonObject, type JsonValue } from '@coffre/client';
import { bodyDigest, bodyLine, contentDigest, declaredDigest, MAX_DIGESTED_BODY, UNSIGNED_BODY } from '@coffre/client/dpop';
import { COFFRE_TOKEN, constraintsAllow } from '@coffre/core/identity';
import { parseRecipe } from '@coffre/core/recipe';
import type { Upstream } from '@coffre/core/vault';

import type { Exposed, PluginContext, WorkloadUse } from '../plugins.ts';
import {
  aimInject, applyInject, appSegment, carriesHandle, countsOf, extractInject, forEnvironment, inBody,
  keyedEntries, ofKind, passes, pathSlot, readOf, rewriteRedirectInject, ruledOut,
  type Aim, type Applied, type BodyCheck, type BodyRule, type Carried, type Field, type Fillable,
  type Located, type Proxy, type Resolved, type Sending,
} from './catalog.ts';
import {
  answer, answering, base64url, bearer, binary, binaryBytes, boundedBody, bytesOf, climbs, declaredBody,
  DROPPED, DROPPED_ANSWER, ENCODER, failure, HANDLE, HANDLE_LENGTH, JSON_TYPE, MAX_BODY_BYTES, MAX_DEPTH,
  MAX_FIELD_BODY, MAX_FIELDS, MAX_STREAM_BYTES, MIN_REDACTED, overrideRefused, parseContentType, placeOf,
  REDACTED, render, sessionToken, takes, UNSIGNED, WHOLE_HANDLE, workloadOf,
} from './http.ts';

const methodLimit = (credential: Resolved): string | undefined => takes(credential.methods) ?? (credential.ruled === undefined ? undefined : 'holds each method to its rules');
const sentTo = (credential: Resolved, target: URL): Upstream => ({ credential: credential.name, host: target.hostname, ...(credential.egress === undefined ? {} : { egress: true }) });

export async function plan(request: Request, coffre: PluginContext, proxy: Proxy, path: string): Promise<Response> {
  const caller = await workloadOf(request, coffre, { place: path, body: await bodyDigest(new Uint8Array(0)) });
  if (caller instanceof Response) return caller;
  if (caller !== null && coffre.bound) return failure(403, 'a call over a service binding uses credentials through coffre and is handed no values: it has no plan', 'bound');
  if (caller !== null) return answering(caller, () => workloadPlan(coffre, proxy, caller, caller.path ?? path));
  const handle = bearer(request);
  if (handle === null || !WHOLE_HANDLE.test(handle)) return failure(401, 'send the handle `coffre run` made as a bearer token');
  const read = readOf(proxy, path);
  const { personal, items: held } = await coffre.held(handle, read);
  const usable = new Map(held.flatMap((item) => ('refused' in item ? [] : [[item.key, item.nature] as const])));
  const holds = (key: string) => usable.has(key);
  const using = ofKind(proxy, 'credential').filter((entry) => entry.keys.every(holds));
  const signers = keyedEntries(proxy).filter((entry) => holds(entry.keys[0]));
  const tunnels = ofKind(proxy, 'tunnel').filter((entry) => holds(entry.keys[0]));
  const covered = new Set([...using.flatMap((entry) => entry.keys), ...signers.map((entry) => entry.keys[0]), ...tunnels.map((entry) => entry.keys[0])]);
  const plain = new Set([...usable].filter(([, nature]) => nature === 'plain').map(([key]) => key));
  const filled = new Set([...signers.map((entry) => entry.keys[0]), ...tunnels.map((entry) => entry.keys[0]), ...using.filter((entry) => !carriesHandle(entry.value.inject, plain)).flatMap((entry) => entry.keys)]);
  const asked = [...usable].filter(([key, nature]) => (nature === 'plain' && !filled.has(key)) || (nature !== 'sensitive' && !covered.has(key))).map(([key]) => key);
  const exposed = asked.length === 0 ? null : await coffre.expose(handle, { path: read, keys: asked });
  const env = new Map<string, string>();
  const credentials: Record<string, string> = {};
  const placed = new Set<string>();
  const placeholders = await Promise.all(
    using.map(async ({ value: credential }) => [
      credential,
      credential.placeholder === undefined ? handle : await shaped(coffre, credential, handle, read),
    ] as const),
  );
  for (const [credential, placeholder] of placeholders) {
    credentials[credential.name] = `${coffre.publicUrl}/use/${path}/${credential.name}`;
    const reaches = !(forEnvironment(credential, read) instanceof Response);
    for (const key of credential.keys) {
      if (!reaches && placed.has(key)) continue;
      env.set(key, placeholder);
      placed.add(key);
    }
  }
  if (exposed !== null) {
    for (const [key, value] of Object.entries(exposed.values)) {
      if (filled.has(key) || (covered.has(key) && !exposed.plain.includes(key))) continue;
      env.set(key, value);
      placed.add(key);
    }
  }
  for (const { name, keys: [key] } of signers) {
    credentials[name] = `${coffre.publicUrl}/use/${path}/${name}`;
    env.set(key, handle);
    placed.add(key);
  }
  const listeners: Record<string, { key: string; url: string }> = {};
  for (const { name, keys: [key] } of tunnels) {
    listeners[name] = { key, url: `${coffre.publicUrl.replace(/^http/, 'ws')}/use/${path}/${name}` };
    env.delete(key);
    placed.add(key);
  }
  const making = proxy.generate.get(path.replace(/@me$/, ''));
  const generate: Record<string, { recipe: string; replaces: string; sensitivity: 'secret' }> = {};
  const generates = (key: string) => making === 'all' || making?.includes(key) === true;
  for (const item of held) {
    if ('refused' in item || !generates(item.key) || placed.has(item.key) || item.recipe === null || !makesOne(item.recipe)) continue;
    if (item.own && item.nature === 'sensitive') continue;
    generate[item.key] = { recipe: item.recipe, replaces: item.versionId, sensitivity: 'secret' };
  }
  return answer({
    environment: personal ? `${path.replace(/@me$/, '')}@me` : path,
    env: Object.fromEntries(env),
    credentials,
    tunnels: listeners,
    left: held.map((item) => item.key).filter((key) => !placed.has(key)),
    ...(making === undefined ? {} : { generate }),
  });
}

function makesOne(recipe: string): boolean {
  try {
    return parseRecipe(recipe).kind !== 'pair';
  } catch {
    return false;
  }
}

async function workloadPlan(coffre: PluginContext, proxy: Proxy, caller: WorkloadUse, path: string): Promise<Response> {
  const exposed: Exposed = await coffre.expose(caller, { path, keys: null });
  const keys = [...Object.keys(exposed.values), ...Object.keys(exposed.refused)].sort();
  const holds = (wanted: readonly string[]) => wanted.every((key) => keys.includes(key));
  return answer({
    environment: path,
    values: { ...exposed.values },
    credentials: [...ofKind(proxy, 'credential'), ...keyedEntries(proxy)].filter((entry) => holds(entry.keys)).map((entry) => entry.name),
    tunnels: Object.fromEntries(ofKind(proxy, 'tunnel').filter((entry) => holds(entry.keys)).map((entry) => [entry.name, { key: entry.keys[0], url: `${coffre.publicUrl.replace(/^http/, 'ws')}/use/${path}/${entry.name}` }])),
    useOnly: keys.filter((key) => !Object.hasOwn(exposed.values, key)),
  });
}

async function shaped(coffre: PluginContext, credential: Resolved, handle: string, path: string): Promise<string> {
  const placeholder = credential.placeholder;
  if (placeholder === undefined) return handle;
  if (placeholder.kind === 'prefix') return `${placeholder.prefix}${handle}`;
  if (forEnvironment(credential, path) instanceof Response) return handle;
  const [key] = credential.keys;
  if (key === undefined) return handle;
  const used = await coffre.use(handle, { path, keys: [key], purpose: 'use', upstream: { credential: credential.name } });
  const real = claimsOf(used.values[key]);
  if (real === null) throw new CoffreError(409, 'conflict', `${path}'s ${key} is no JWT, which ${credential.name}'s placeholder copies its claims from`);
  const { expiresAt } = await coffre.handle(handle);
  const claims = Object.fromEntries(placeholder.claims.filter((claim) => Object.hasOwn(real, claim)).map((claim) => [claim, real[claim]]));
  return `${UNSIGNED}.${base64url(ENCODER.encode(JSON.stringify({ ...claims, exp: Math.floor(Date.parse(expiresAt) / 1000) })))}.${handle}`;
}

function claimsOf(token: string | undefined): JsonObject | null {
  const parts = token?.split('.') ?? [];
  const payload = parts[1];
  if (parts.length !== 3 || payload === undefined) return null;
  try {
    const claims = parseJson(new TextDecoder('utf-8', { fatal: true }).decode(Uint8Array.from(atob(payload.replace(/-/g, '+').replace(/_/g, '/')), (char) => char.charCodeAt(0))));
    return isJsonObject(claims) ? claims : null;
  } catch {
    return null;
  }
}

function targetOf(base: URL, checked: Omit<Aim, 'target' | 'under'>, hasPath: boolean, search: string): Aim | Response {
  const under = base.pathname.replace(/\/$/, '');
  const pathname = hasPath ? under + checked.relative : base.pathname;
  const target = new URL(base);
  target.pathname = pathname;
  target.search = search;
  if (target.pathname !== pathname) return failure(400, 'the request path changes when appended to the upstream');
  return { ...checked, target, under };
}

function isJsonArray(value: JsonValue | undefined): value is readonly JsonValue[] {
  return Array.isArray(value);
}

function normalizeJsonValue(root: JsonValue): JsonValue {
  const normalize = (n: number) => (Number.isFinite(n) ? n || 0 : null);
  if (typeof root === 'number') return normalize(root);
  type Work = { kind: 'array'; list: JsonValue[] } | { kind: 'object'; obj: JsonObject };
  const stack: Work[] = [];
  let result: JsonValue;
  if (isJsonArray(root)) {
    const list: JsonValue[] = [...root];
    result = list;
    stack.push({ kind: 'array', list });
  } else if (isJsonObject(root)) {
    const obj: JsonObject = { ...root };
    result = obj;
    stack.push({ kind: 'object', obj });
  } else {
    return root;
  }
  while (stack.length > 0) {
    const current = stack.pop();
    if (current === undefined) break;
    if (current.kind === 'array') {
      const { list } = current;
      for (let i = 0; i < list.length; i++) {
        const child = list[i];
        if (typeof child === 'number') list[i] = normalize(child);
        else if (isJsonArray(child)) {
          const next: JsonValue[] = [...child];
          list[i] = next;
          stack.push({ kind: 'array', list: next });
        } else if (isJsonObject(child)) {
          const next: JsonObject = { ...child };
          list[i] = next;
          stack.push({ kind: 'object', obj: next });
        }
      }
    } else {
      const { obj } = current;
      for (const [key, child] of Object.entries(obj)) {
        if (typeof child === 'number') obj[key] = normalize(child);
        else if (isJsonArray(child)) {
          const next: JsonValue[] = [...child];
          obj[key] = next;
          stack.push({ kind: 'array', list: next });
        } else if (isJsonObject(child)) {
          const next: JsonObject = { ...child };
          obj[key] = next;
          stack.push({ kind: 'object', obj: next });
        }
      }
    }
  }
  return result;
}

function checkedBody(request: Request, credential: Resolved, relative: string, checks: BodyCheck, body: Uint8Array | undefined, path: string): Uint8Array<ArrayBuffer> | Response {
  const asked = `${request.method.toUpperCase()} ${relative}`;
  if (body === undefined || body.length === 0 || parseContentType(request) !== JSON_TYPE) {
    return failure(403, `${credential.name} allows ${asked} with a JSON body it checks: application/json, UTF-8 and not compressed`, 'rule');
  }
  let value: JsonValue;
  let text: string;
  try {
    value = parseJson(new TextDecoder('utf-8', { fatal: true }).decode(body));
    text = JSON.stringify(value);
  } catch {
    return failure(403, `${credential.name} allows ${asked} with a JSON body it checks, and this one is no JSON`, 'rule');
  }
  return passes(checks, normalizeJsonValue(value), placeOf(path)) ? ENCODER.encode(text) : failure(403, `${credential.name} refuses ${asked}: its body is none its allow takes`, 'rule');
}

function aim(request: Request, credential: Resolved, rest: string[], search: string): Omit<Aim, 'target' | 'under'> | Response {
  if (rest.some(climbs)) return failure(400, "the path may not climb out of the credential's upstream");
  const relative = `/${rest.join('/')}`;
  if (credential.methods !== undefined && !credential.methods.includes(request.method)) return failure(405, `${credential.name} takes ${credential.methods.join(', ')}`);
  if (credential.paths !== undefined && !credential.paths.some((prefix) => relative === prefix || relative.startsWith(prefix.endsWith('/') ? prefix : `${prefix}/`))) {
    return failure(403, `${credential.name} is not for ${relative}`);
  }
  const ruled = ruledOut(credential, request.method, relative);
  if (ruled instanceof Response) return ruled;
  const slot = credential.framed === undefined ? -1 : pathSlot(credential.framed, relative);
  if (credential.framed !== undefined && slot === -1) return failure(400, `${credential.name} takes its key in a segment of the path, and this path has none`);
  const refused = aimInject(request, credential, search);
  if (refused !== null) return refused;
  return { relative, slot, checks: ruled?.body ?? null };
}

async function carried(request: Request, credential: Resolved, checks: BodyCheck | null): Promise<Carried | Response> {
  const declared = request.headers.get('content-length') ?? '';
  const field = inBody(credential.inject) || checks !== null;
  const amz = credential.inject.kind === 'sigv4' && request.headers.has('x-amz-content-sha256');
  let digest: string | null = null;
  try {
    digest = amz ? null : declaredDigest(request.headers.get('content-digest') ?? '');
  } catch (error) {
    return failure(400, error instanceof Error ? error.message : String(error));
  }
  const streamed = !field && (amz || (digest !== null && Number(declared) > 0)) && request.body !== null && /^\d+$/.test(declared);
  if (streamed && amz && Number(declared) > MAX_STREAM_BYTES) return failure(413, `an upload through the proxy carries at most ${MAX_STREAM_BYTES / 1024 ** 3} GiB: send a larger one in parts`);
  if (streamed && !amz && Number(declared) > MAX_DIGESTED_BODY) {
    return failure(413, `a body that declares its digest streams through the proxy up to ${MAX_DIGESTED_BODY / 1024 / 1024} MiB, under the 100 MB a Cloudflare zone takes: send a larger one in parts`);
  }
  const body = request.method === 'GET' || request.method === 'HEAD' || streamed ? undefined : await boundedBody(request, field ? MAX_FIELD_BODY : MAX_BODY_BYTES);
  if (body === null && field) return failure(413, `${credential.name} ${checks === null ? 'fills a field of' : 'checks'} a body read whole, ${MAX_FIELD_BODY / 1024} KiB at most`);
  if (body === null) {
    return failure(413, `a request through the proxy carries at most ${MAX_BODY_BYTES / 1024 / 1024} MiB read whole; one that says its length and declares its SHA-256 streams, up to ${MAX_DIGESTED_BODY / 1024 / 1024} MiB: Content-Digest: sha-256=:<base64>:, as coffre serve and @coffre/client/workload send it, or x-amz-content-sha256 through an AWS-signed credential`);
  }
  if (digest !== null && !streamed && (await bodyDigest(body ?? new Uint8Array(0))) !== digest) return failure(400, 'the body is not what its Content-Digest says');
  return { body, streamed, declared: streamed ? String(Number(declared)) : declared, digest };
}

export async function forward(request: Request, coffre: PluginContext, proxy: Proxy, path: string, named: Resolved, rest: string[], search: string, peeked?: Fillable): Promise<Response> {
  const credential = forEnvironment(named, path);
  if (credential instanceof Response) return credential;
  const checked = aim(request, credential, rest, search);
  if (checked instanceof Response) return checked;
  const aimed = targetOf(credential.base, checked, rest.length !== 0, search);
  if (aimed instanceof Response) return aimed;
  const headers = outbound(request, null);
  const override = overrideRefused(methodLimit(credential), credential.name, headers, aimed.target.search);
  if (override !== null) return override;
  const { target, relative } = aimed;
  const inject = credential.inject;
  const early = peeked ?? (inBody(inject) ? await fillable(request, credential, inject) : null);
  if (early instanceof Response) return early;
  const field = early?.field ?? null;
  const handle = handleIn(request, credential, target, relative, field?.value ?? null);
  if (handle === null) return failure(401, `send what \`coffre run\` gave your app for its key where ${credential.name} takes it, or the handle as x-coffre-handle`);
  if (field !== null && handleOf(credential, field.value) !== handle) return failure(400, `the handle is not in the field where ${credential.name} takes its key`);
  if (inject.kind === 'path' && handleOf(credential, appSegment(credential, relative) ?? '') !== handle) {
    return failure(400, `the handle is not in the segment of the path where ${credential.name} takes its key`);
  }
  const [firstKey = ''] = credential.keys;
  const given = inject.kind === 'query' ? target.searchParams.get(inject.name) : null;
  const back = inject.kind !== 'query' ? null : given !== null && handleOf(credential, given) === handle ? given
    : credential.placeholder === undefined ? handle : render(inject.template, { [firstKey]: credential.placeholder.kind === 'prefix' ? `${credential.placeholder.prefix}${handle}` : `${UNSIGNED}.e30.${handle}` });
  const carrying = early?.content ?? (await carried(request, credential, aimed.checks));
  if (carrying instanceof Response) return carrying;
  return forwardTo(request, coffre, credential, aimed, carrying, path, path, { handle, headers, back, field, read: readOf(proxy, path) });
}

const sent = (name: string) => !DROPPED.has(name) && !name.startsWith('cf-') && !name.startsWith('x-forwarded-');

function outbound(request: Request, signed: readonly string[] | null): Headers {
  const headers = new Headers();
  for (const [name, value] of request.headers) if ((signed === null || signed.includes(name)) && sent(name)) headers.set(name, value);
  return headers;
}

export async function workloadForward(request: Request, coffre: PluginContext, path: string | null, credential: Resolved, rest: string[], search: string): Promise<Response | null> {
  if (!coffre.bound && sessionToken(request) === null) return null;
  const checked = aim(request, credential, rest, search);
  if (checked instanceof Response) return checked;
  const queried = overrideRefused(methodLimit(credential), credential.name, new Headers(), search);
  if (queried !== null) return queried;
  const content = await carried(request, credential, checked.checks);
  if (content instanceof Response) return content;
  const amz = content.digest === null && credential.inject.kind === 'sigv4' ? request.headers.get('x-amz-content-sha256') : null;
  const declared = content.digest ?? amz;
  const length = content.streamed ? Number(content.declared) : (content.body?.byteLength ?? 0);
  const declaring = declared === null || length === 0 ? null : content.digest !== null ? 'content-digest' : 'x-amz-content-sha256';
  const body = coffre.bound && credential.inject.kind !== 'sigv4' ? undefined : await bodyLine({ declared, length, bytes: content.body ?? null });
  if (amz !== null && length !== 0 && !content.streamed && content.body !== undefined && body !== UNSIGNED_BODY && body !== (await bodyDigest(content.body))) {
    return failure(400, 'the body is not what its x-amz-content-sha256 says');
  }
  const caller = await workloadOf(request, coffre, { place: path, ...(body === undefined ? {} : { body }), ...countsOf(credential.name, credential.limit) });
  if (caller === null || caller instanceof Response) return caller;
  return answering(caller, async () => {
    if (declaring !== null && caller.hdr !== null && !caller.hdr.includes(declaring)) {
      return failure(400, `${declaring} says what binds the body, so the proof signs it: name it in hdr`);
    }
    if (caller.path === null) return failure(409, `name the environment, ${coffre.publicUrl}/use/<project>/<environment>/${credential.name}: this session was made for none, several, or one since deleted`);
    const bound = forEnvironment(credential, caller.path);
    if (bound instanceof Response) return bound;
    const aimed = targetOf(bound.base, checked, rest.length !== 0, search);
    if (aimed instanceof Response) return aimed;
    return forwardTo(request, coffre, bound, aimed, content, caller.path, path, { caller, payload: body });
  });
}

type Admission =
  | { handle: string; headers: Headers; back: string | null; field: Field | null; read: string }
  | { caller: WorkloadUse; payload: string | undefined };

async function forwardTo(request: Request, coffre: PluginContext, credential: Located, aimed: Aim, content: Carried, path: string, prefix: string | null, admission: Admission): Promise<Response> {
  const { target, checks, relative } = aimed;
  const body = checks === null ? content.body : checkedBody(request, credential, relative, checks, content.body, path);
  if (body instanceof Response) return body;
  const workload = 'caller' in admission;
  const field = workload ? (inBody(credential.inject) ? fieldIn(request, content.body, credential.name, credential.inject) : null) : admission.field;
  if (field instanceof Response) return field;
  const headers = workload ? outbound(request, admission.caller.hdr) : admission.headers;
  if (checks !== null) headers.set('content-type', JSON_TYPE);
  if (workload) {
    const override = overrideRefused(methodLimit(credential), credential.name, headers, target.search);
    if (override !== null) return override;
  }
  const opened = await coffre.use(workload ? admission.caller : admission.handle, {
    path: workload ? path : admission.read, keys: credential.keys, purpose: 'use', upstream: sentTo(credential, target),
  });
  const proxied = `${coffre.publicUrl}/use/${prefix === null ? '' : `${prefix}/`}${credential.name}`;
  const out = { ...aimed, ...content, body, opened, headers, proxied, field };
  if (!workload) return send(request, credential, { ...out, back: admission.back, secret: { pattern: HANDLE, length: HANDLE_LENGTH, what: 'the handle' } });
  const constraints = opened.workload?.constraints ?? null;
  if (!constraintsAllow(constraints, { place: path, credential: credential.name, request: { method: request.method, url: aimed.target } })) {
    return failure(403, `this narrowed session may not ${request.method} ${aimed.relative} through ${credential.name}`, 'narrowed');
  }
  const narrowed = overrideRefused(takes(constraints?.methods), 'this narrowed session', headers, aimed.target.search, true);
  if (narrowed !== null) return narrowed;
  if (!coffre.bound && admission.payload === UNSIGNED_BODY && opened.workload?.policy.unsignedUploads !== true) {
    return failure(403, "an unsigned upload (UNSIGNED-PAYLOAD) binds no body to its proof, and this workload's binding does not say unsignedUploads: send x-amz-content-sha256 as the body's SHA-256", 'unsigned_upload');
  }
  const token = coffre.bound ? null : sessionToken(request);
  const secret = token === null
    ? { pattern: COFFRE_TOKEN, length: HANDLE_LENGTH, what: 'a coffre token' }
    : { pattern: new RegExp(token.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')), length: token.length, what: 'the session token' };
  return send(request, credential, { ...out, back: null, secret, ...(admission.payload === undefined ? {} : { payload: admission.payload }) });
}

type FixedLengthCtor = new (length: number) => TransformStream<Uint8Array, Uint8Array>;

function isFixedLengthHost(host: object): host is { FixedLengthStream: FixedLengthCtor } {
  return 'FixedLengthStream' in host && typeof host.FixedLengthStream === 'function';
}

async function send(request: Request, credential: Located, out: Sending): Promise<Response> {
  const { target, under, streamed, declared, digest, headers, opened: { values, plain }, secret } = out;
  const inject = credential.inject;
  const asSent = new URL(target.href);
  if (streamed) headers.set('content-length', declared);
  let applied: Applied | Response;
  try {
    applied = await applyInject(request, credential, out, values, out.body);
  } catch {
    return failure(409, `${credential.name}'s value is no valid ${inject.kind === 'query' ? 'query parameter' : 'header value'}: a line break in it, say`);
  }
  if (applied instanceof Response) return applied;
  const { body, swap, injected } = applied;
  if (out.field !== null || out.checks !== null) {
    for (const name of ['repr-digest', 'digest', 'content-md5']) headers.delete(name);
    if (headers.has('content-digest') && body !== undefined) headers.set('content-digest', contentDigest(await bodyDigest(body)));
  }
  if (secret !== null) {
    const leaked = [...headers].find(([, value]) => carries(value, secret.pattern)) ?? (carries(bytesOf(target.href), secret.pattern) ? ['URL'] : undefined)
      ?? ((body !== undefined && secret.pattern.test(binary(body))) || (out.field !== null && secret.pattern.test(out.field.rest)) ? ['body'] : undefined);
    if (leaked !== undefined) {
      return failure(400, `${secret.what} is somewhere ${credential.name} does not take its key: ${leaked[0] === 'URL' || leaked[0] === 'body' ? `the ${leaked[0]}` : `the ${leaked[0]} header`}`);
    }
  }

  const plainSet = plain.length === 0 ? null : new Set(plain);
  const secrets: string[] = [];
  for (const [key, value] of Object.entries(values)) {
    if (plainSet?.has(key)) continue;
    secrets.push(value);
    const trimmed = value.trim();
    if (trimmed !== value) secrets.push(trimmed);
  }
  let echoes: string[] = [];
  let redact: Redactor = NOOP_REDACTOR;
  if (secrets.length > 0) {
    const seen = new Set<string>();
    for (const value of secrets) for (const form of echoed(value)) seen.add(form);
    for (const value of injected) for (const form of echoed(value)) seen.add(form);
    echoes = [...seen];
    redact = redactor(echoes);
  }

  const upload = streamed && request.body !== null ? scanned(request.body, Number(declared), secret, digest) : null;
  let upstream: Response;
  try {
    const init: RequestInit & { duplex?: 'half' } = {
      method: request.method,
      headers,
      body: upload?.body ?? body ?? null,
      redirect: 'manual',
      ...(streamed ? { duplex: 'half' } : {}),
    };
    upstream = await (credential.egress ?? globalThis).fetch(target, init);
  } catch (error) {
    const refused = upload?.refused() ?? null;
    if (refused !== null) return failure(400, refused);
    const said = binary(ENCODER.encode(error instanceof Error ? error.message : String(error)));
    const message = new TextDecoder().decode(Buffer.from(redact.whole(said), 'latin1'));
    return failure(502, `${target.host} did not answer${credential.egress === undefined ? '' : ` through ${credential.name}'s egress`}: ${message}`);
  }
  const raw = upstream.headers.get('location');
  const location = raw === null ? null : swap === null ? redact.whole(raw) : raw.replace(/[\u0080-\u00ff]/g, (char) => `%${char.charCodeAt(0).toString(16).toUpperCase()}`);
  let at: string | null = null;
  if (location !== null && raw !== null) {
    const to = URL.canParse(location, asSent) ? new URL(location, asSent) : null;
    const inside = to !== null && to.origin === credential.base.origin && (to.pathname === under || to.pathname.startsWith(`${under}/`));
    if (inside) {
      const moved = new URL(`${out.proxied}${swap === null ? to.pathname.slice(under.length) : swappedBack(to.pathname.slice(under.length), swap)}${to.search}`);
      rewriteRedirectInject(moved, out.back, inject);
      at = swap === null ? moved.href : redact.whole(moved.href);
    } else if (upstream.status >= 300 && upstream.status < 400) {
      await upstream.body?.cancel();
      return failure(502, `the upstream redirected outside ${credential.name}'s, where its key does not go`);
    } else at = redact.whole(raw);
    if (swap !== null && at !== null && redact.any) {
      const read = readAsURL(at);
      if (redactor(echoes.flatMap((form) => [form, readAsURL(form)])).whole(read) !== read) {
        await upstream.body?.cancel();
        return failure(502, `the upstream's Location quoted what ${credential.name} sent, in a form coffre does not mask`);
      }
    }
  }
  const refused = upload?.refused() ?? null;
  if (refused !== null) {
    await upstream.body?.cancel();
    return failure(400, refused);
  }
  return redacted(upstream, redact, at);
}

const readAsURL = (text: string) => bytesOf(text).replace(/[\t\n\r]/g, '').replaceAll('\\', '/');

function swappedBack(path: string, { sent, app }: { sent: string; app: string }): string {
  const value = bytesOf(sent);
  return path.split('/').map((segment) => (bytesOf(segment) === value ? app : segment)).join('/');
}

function echoed(value: string): string[] {
  const js = JSON.stringify(value).slice(1, -1);
  const go = js.replace(/[<>&]/g, (char) => `\\u00${char.charCodeAt(0).toString(16)}`);
  const python = js.replace(/[\u0080-\uffff]/g, (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, '0')}`);
  const entities = (text: string, quote: string) => text.replace(/[&<>"']/g, (char) => (char === "'" ? quote : `&${{ '&': 'amp', '<': 'lt', '>': 'gt', '"': 'quot' }[char]};`));
  return [
    value,
    encodeURIComponent(value),
    new URLSearchParams({ v: value }).toString().slice(2),
    entities(value, '&#39;'),
    entities(value, '&apos;'),
    entities(value, '&#x27;'),
    ...[js, go, python].flatMap((json) => [json, json.replaceAll('/', '\\/')]),
  ];
}

function scanned(body: ReadableStream<Uint8Array>, length: number, secret: Sending['secret'], digest: string | null): { body: ReadableStream<Uint8Array>; refused: () => string | null } {
  let held = new Uint8Array(0);
  const declared = declaredBody(length, digest);
  let refusal: string | null = null;
  const refuse = (why: string): never => {
    refusal = why;
    throw new Error(why);
  };
  const keep = Math.max(1, (secret?.length ?? 0) - 1);
  const checked = body.pipeThrough(
    new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, out) {
        const past = declared.take(chunk);
        if (past !== null) refuse(past);
        const window = new Uint8Array(held.length + chunk.length);
        window.set(held);
        window.set(chunk, held.length);
        if (secret?.pattern.test(binary(window))) refuse(`${secret.what} is in the body`);
        const kept = Math.min(window.length, keep);
        if (window.length > kept) out.enqueue(window.slice(0, window.length - kept));
        held = window.slice(window.length - kept);
      },
      flush(out) {
        const ended = declared.end();
        if (ended !== null) refuse(ended);
        if (held.length > 0) out.enqueue(held);
      },
    }),
  );
  const host: object = globalThis;
  const fixed = isFixedLengthHost(host) ? new host.FixedLengthStream(length) : null;
  return { body: fixed === null ? checked : checked.pipeThrough(fixed), refused: () => refusal };
}

function carries(value: string, pattern: RegExp = HANDLE): boolean {
  if (pattern.test(value)) return true;
  const basic = /^Basic\s+(\S+)$/i.exec(value);
  if (basic?.[1] === undefined) return false;
  try {
    return pattern.test(atob(basic[1]));
  } catch {
    return false;
  }
}

export function handleIn(request: Request, credential: Resolved, target: URL, relative: string | null, field: string | null = null): string | null {
  const explicit = request.headers.get('x-coffre-handle');
  if (explicit !== null) return HANDLE.exec(explicit)?.[0] ?? null;
  const slot = extractInject(request, target, credential, relative, field);
  return slot === null ? null : handleOf(credential, slot);
}

const handleOf = (credential: Resolved, slot: string) =>
  credential.shape === undefined ? (HANDLE.exec(slot)?.[0] ?? null) : (credential.shape.exec(slot)?.[1] ?? null);

function fieldIn(request: Request, body: Uint8Array | undefined, name: string, inject: BodyRule): Field | Response {
  const type = inject.kind === 'form' ? 'application/x-www-form-urlencoded' : 'application/json';
  if (body === undefined || body.length === 0) return failure(400, `${name} takes its key in the ${inject.name} field of the body: send one, ${type}, with a POST or the like`);
  if (parseContentType(request) !== type) return failure(415, `${name} takes its key in the ${inject.name} field of an ${type} body, UTF-8 and not compressed`);
  const found = (inject.kind === 'form' ? formField : jsonField)(body, inject.name);
  return typeof found === 'string' ? failure(400, `the body ${found}, where ${name} takes its key`) : found;
}

const alike = (name: string) => (name.split('[', 1)[0] ?? '').toUpperCase().toLowerCase().replace(/[^a-z0-9]/g, '');

function formField(bytes: Uint8Array, name: string): Field | string {
  const pairs = binary(bytes).split('&', MAX_FIELDS + 1);
  if (pairs.length > MAX_FIELDS) return `has more than ${MAX_FIELDS} fields`;
  const decoded = (part: string) => bytesOf(part.replace(/\+/g, ' '));
  const names = pairs.map((pair) => {
    const equals = pair.indexOf('=');
    const key = equals === -1 ? pair : pair.slice(0, equals);
    return /[%+]/.test(key) ? decoded(key) : key;
  });
  const at = names.flatMap((key, index) => (key === name ? [index] : []));
  if (at.length === 0) return `has no ${name} field`;
  const as = alike(name);
  if (at.length > 1) return `has the ${name} field more than once`;
  if (names.filter((key) => alike(key) === as).length > 1) return `has a name alike ${name}, which some upstreams read as it`;
  const index = at[0];
  const pair = index === undefined ? undefined : pairs[index];
  if (index === undefined || pair === undefined) return `has no ${name} field`;
  const equals = pair.indexOf('=');
  const written = equals === -1 ? pair : pair.slice(0, equals);
  const value = new TextDecoder().decode(binaryBytes(decoded(equals === -1 ? '' : pair.slice(equals + 1))));
  return {
    value,
    rest: decoded(pairs.filter((_, other) => other !== index).join('\n')),
    fill: (filled) => binaryBytes(pairs.map((other, pos) => (pos === index ? `${written}=${new URLSearchParams([['', filled]]).toString().slice(1)}` : other)).join('&')),
  };
}

function jsonField(bytes: Uint8Array, name: string): Field | string {
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return 'is no JSON';
  }
  let depth = 0;
  let from = 0;
  let fields = 0;
  let named = false;
  let found: { start: number; end: number; value: string } | null = null;
  const rest: string[] = [];
  const as = alike(name);
  const colon = /\s*:/y;
  const deeper = (gap: string): boolean => {
    for (const char of gap) {
      depth += char === '{' || char === '[' ? 1 : char === '}' || char === ']' ? -1 : 0;
      if (depth > MAX_DEPTH) return true;
    }
    return false;
  };
  let parsed: JsonValue;
  try {
    for (const match of text.matchAll(/"[^"\\]*(?:\\.[^"\\]*)*"/g)) {
      const gap = text.slice(from, match.index);
      if (deeper(gap)) return `nests deeper than ${MAX_DEPTH}`;
      from = match.index + match[0].length;
      let string: string;
      if (match[0].includes('\\')) {
        const decoded = parseJson(match[0]);
        if (typeof decoded !== 'string') return 'is no JSON';
        string = decoded;
      } else {
        string = match[0].slice(1, -1);
      }
      if (named) {
        if (!/^\s*:\s*$/.test(gap)) return `gives ${name} as no string`;
        found = { start: match.index, end: from, value: string };
        named = false;
      } else if (depth === 1 && ((colon.lastIndex = from), colon.test(text))) {
        if (++fields > MAX_FIELDS) return `has more than ${MAX_FIELDS} fields`;
        if (string === name && found === null) named = true;
        else if (alike(string) === as) return string === name ? `has the ${name} field more than once` : `has a name alike ${name}, which some upstreams read as it`;
        else rest.push(string);
      } else rest.push(string);
    }
    if (deeper(text.slice(from))) return `nests deeper than ${MAX_DEPTH}`;
    parsed = parseJson(text.replace(/^\uFEFF/, ''));
  } catch {
    return 'is no JSON';
  }
  if (!isJsonObject(parsed)) return 'is no JSON object';
  if (named) return `gives ${name} as no string`;
  if (found === null) return `has no ${name} field at its top`;
  const { start, end, value } = found;
  return { value, rest: rest.join('\n'), fill: (filled) => ENCODER.encode(`${text.slice(0, start)}${JSON.stringify(filled)}${text.slice(end)}`) };
}

async function fillable(request: Request, credential: Resolved, inject: BodyRule): Promise<Fillable | Response> {
  const content = await carried(request, credential, null);
  if (content instanceof Response) return content;
  const field = fieldIn(request, content.body, credential.name, inject);
  return field instanceof Response ? field : { content, field };
}

export async function peekField(request: Request, credential: Resolved): Promise<Fillable | Response | null> {
  const inject = credential.inject;
  if (!inBody(inject)) return null;
  const copy = request.clone();
  try {
    return await fillable(copy, credential, inject);
  } finally {
    if (!copy.bodyUsed) void Promise.allSettled([copy.body?.cancel()]);
  }
}

type Redactor = { scrub: (text: string, final: boolean) => { done: string; rest: string }; whole: (text: string) => string; any: boolean };
const NOOP_REDACTOR: Redactor = { scrub: (text) => ({ done: text, rest: '' }), whole: (text) => text, any: false };

function redactor(values: string[]): Redactor {
  const forms = values.filter((value) => value.length >= MIN_REDACTED).flatMap((value) => {
    const utf8 = Buffer.from(value).toString('latin1');
    return /^[\u0000-\u00ff]*$/.test(value) && value !== utf8 ? [utf8, value] : [utf8];
  });
  const secrets = [...new Set(forms)].sort((a, b) => b.length - a.length);
  const longest = secrets[0]?.length;
  if (longest === undefined) return NOOP_REDACTOR;
  const pattern = new RegExp(secrets.map((secret) => secret.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|'), 'g');
  const scrub = (text: string, final: boolean): { done: string; rest: string } => {
    const settled = final ? text.length : Math.max(0, text.length - longest + 1);
    let done = '';
    let from = 0;
    pattern.lastIndex = 0;
    for (let match = pattern.exec(text); match !== null && match.index < settled; match = pattern.exec(text)) {
      done += text.slice(from, match.index) + REDACTED;
      from = match.index + match[0].length;
    }
    const cut = Math.max(from, settled);
    if (final) return { done: done + text.slice(from), rest: '' };
    let hold = cut;
    while (hold < text.length && !secrets.some((secret) => secret.startsWith(text.slice(hold)) || text.startsWith(secret, hold))) hold += 1;
    return { done: done + text.slice(from, hold), rest: text.slice(hold) };
  };
  return { scrub, whole: (text) => scrub(text, true).done, any: true };
}

function redacted(upstream: Response, { scrub, whole, any }: Redactor, location: string | null): Response {
  const headers = new Headers();
  for (const [name, value] of upstream.headers) if (!DROPPED_ANSWER.has(name)) headers.set(name, any ? whole(value) : value);
  if (location !== null) headers.set('location', location);
  for (const name of ['expires', 'pragma', 'age', 'surrogate-control', 'cdn-cache-control', 'cloudflare-cdn-cache-control']) headers.delete(name);
  headers.set('cache-control', 'no-store');
  headers.set('content-security-policy', "sandbox; default-src 'none'; frame-ancestors 'none'");
  headers.set('x-content-type-options', 'nosniff');
  const init = { status: upstream.status, statusText: any ? whole(upstream.statusText) : upstream.statusText, headers };
  const type = upstream.headers.get('content-type') ?? '';
  const text = /^text\/|json|xml|javascript|x-www-form-urlencoded|event-stream/i.test(type);
  if (upstream.body === null || !text || !any) return new Response(upstream.body, init);
  let carry = '';
  const body = upstream.body.pipeThrough(
    new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, out) {
        const { done, rest } = scrub(carry + binary(chunk), false);
        carry = rest;
        if (done.length > 0) out.enqueue(binaryBytes(done));
      },
      flush(out) {
        const last = whole(carry);
        if (last.length > 0) out.enqueue(binaryBytes(last));
      },
    }),
  );
  return new Response(body, init);
}
