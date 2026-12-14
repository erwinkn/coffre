import { decodeJson, isJsonObject, type JsonObject } from './json.ts';
import { computeFailure, computeMethods, signMethod } from './compute.ts';
import { credentialPath, type ProxiedCredential } from './credential.ts';
import type {
  BatchOptions, Decrypted, DecryptBatchItem, DecryptOptions, EncryptBatchItem, EncryptOptions, Jwks, PresignOptions, RewrapBatchItem,
  Rewrapped, RewrapOptions, Sealed, SignatureFormat, SignBatchItem, Signed, VerifyBatchItem, Verified,
} from './credential.ts';
export type {
  BatchOptions, DecryptBatchItem, Decrypted, DecryptOptions, EncryptBatchItem, EncryptOptions, Jwks, JwksKey, PresignOptions, RewrapBatchItem,
  Rewrapped, RewrapOptions, Sealed, SignatureFormat, SignBatchItem, Signed, SignOptions, VerifyBatchItem, Verified, VerifyOptions,
} from './credential.ts';
import { bodyDigest, bodyLine, contentDigest, createProof, declaredDigest, generateProofKey, thumbprint, type ProofKey, type PublicJwk } from './dpop.ts';
import { CoffreError, createClient, type CoffreClient } from './index.ts';
import {
  createWorkloadState,
  defaultClientEnv,
  selectCurrent,
  shouldRefreshNonce,
  stepWorkload,
  type ClientRuntimeEnv,
  type ClientTimer,
  type NonceState,
  type WorkloadMachineEffect,
  type WorkloadMachineEvent,
  type WorkloadSession,
} from './workload-machine.ts';
import { sleep, type Proof, type ProofContext } from './workload-proofs.ts';

export { aws, azure, enrollment, fly, gcp, github, keyAudience, kubernetes, KUBERNETES_TOKEN, oidc, vercel } from './workload-proofs.ts';
export type { AwsCredentials, PlatformProof, Proof, ProofContext } from './workload-proofs.ts';
export type { ClientRuntimeEnv } from './workload-machine.ts';
export { CoffreError } from './index.ts';
export {
  bytesInput, COMPUTE_BATCH_FIELDS, COMPUTE_OPERATIONS, decodePlaintext, decodeRewrapped, isVersion, measureWireBytes,
  namedCredential, parseAesByteItem, parseBatchByteCall, parsePresignByteCall, parseSealedByteCall, plainObject, rawSignQuery,
  type AesOp, type BatchOp, type ByteCall, type ByteItem, type ComputeOp,
} from './compute.ts';

type Fetch = typeof fetch;

export type WorkloadOptions = {
  url: string;
  service: string;
  proof: Proof;
  place?: string;
  fetch?: Fetch;
  log?: (line: string) => void;
  sigterm?: boolean;
  env?: ClientRuntimeEnv;
};

export type NarrowOptions = {
  places?: string[];
  credentials?: string[];
  methods?: string[];
  paths?: string[];
  expiresIn?: number;
  label?: string;
};

export interface Workload {
  readonly client: CoffreClient;
  readonly service: string;
  readonly places: readonly string[];
  readonly fetch: Fetch;
  url(name: string): string;
  credential(name: string): UsedCredential;
  read(key: string): Promise<string>;
  write(key: string, value: string | null): Promise<void>;
  narrow(options: NarrowOptions & { key: PublicJwk }): Promise<{ token: string; expiresAt: string }>;
  narrow(options: NarrowOptions): Promise<Workload>;
  close(): Promise<void>;
}

export interface UsedCredential extends Omit<ProxiedCredential, 'url'> {
  mint<T = Record<string, string>>(): Promise<T & { expiresAt: string }>;
}

export interface CoffreBinding {
  fetch(input: Request | string | URL, init?: RequestInit): Promise<Response>;
  sign(signer: string, message: string | Uint8Array, options?: { place?: string; purpose?: string; format?: SignatureFormat }): Promise<string>;
  verify(verifier: string, message: string | Uint8Array, signature: string, options?: { place?: string; purpose?: string; version?: number }): Promise<boolean>;
  signBatch(signer: string, items: readonly SignBatchItem[], options?: BatchOptions & { place?: string }): Promise<Signed[]>;
  verifyBatch(verifier: string, items: readonly VerifyBatchItem[], options?: BatchOptions & { place?: string }): Promise<Verified[]>;
  jwks(signer: string, options?: { place?: string }): Promise<Jwks>;
  presign(credential: string, path: string, options?: PresignOptions & { place?: string }): Promise<{ url: string; expiresAt: string }>;
  encrypt(cipher: string, plaintext: string | Uint8Array, options?: EncryptOptions & { place?: string }): Promise<Sealed>;
  decrypt(cipher: string, sealed: Sealed, options?: DecryptOptions & { place?: string; details?: false }): Promise<Uint8Array | null>;
  decrypt(cipher: string, sealed: Sealed, options: DecryptOptions & { place?: string; details: true }): Promise<Decrypted | null>;
  rewrap(cipher: string, sealed: Sealed, options?: RewrapOptions & { place?: string }): Promise<Rewrapped | null>;
  encryptBatch(cipher: string, items: readonly EncryptBatchItem[], options?: BatchOptions & { place?: string }): Promise<Rewrapped[]>;
  decryptBatch(cipher: string, items: readonly DecryptBatchItem[], options?: BatchOptions & { place?: string; details?: false }): Promise<(Uint8Array | null)[]>;
  decryptBatch(cipher: string, items: readonly DecryptBatchItem[], options: BatchOptions & { place?: string; details: true }): Promise<(Decrypted | null)[]>;
  rewrapBatch(cipher: string, items: readonly RewrapBatchItem[], options?: BatchOptions & { place?: string }): Promise<(Rewrapped | null)[]>;
}

type NonceAdapter = {
  current(): NonceState;
  dispatch(): { seq: number; at: number };
  note(response: { headers: { get(name: string): string | null } }, sent: { seq: number; at: number }): void;
  invalidate(): void;
};

const LOGOUT_MS = 3000;
const REDIRECTS = new Set([301, 302, 303, 307, 308]);
const MOST_REDIRECTS = 20;

const TERMINATING = new WeakSet<object>();

const UPGRADES = new WeakMap<Workload, { sign: (url: string) => Promise<Record<string, string>>; refused: () => void }>();

async function readJsonBody(response: Response): Promise<JsonObject | null> {
  const text = await response.text().catch(() => '');
  if (text === '') return null;
  const decoded = decodeJson(text);
  return decoded.ok && isJsonObject(decoded.value) ? decoded.value : null;
}

export async function workload(options: WorkloadOptions): Promise<Workload> {
  const url = new URL(options.url);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && /^(localhost|127(\.\d{1,3}){3}|\[::1\])$/.test(url.hostname))) {
    throw new TypeError(`workload() talks to coffre over https, or http on this machine: not ${url.origin}`);
  }
  const env = options.env ?? defaultClientEnv;
  const origin = url.origin;
  const base: Fetch = options.fetch ?? ((input, init) => fetch(input, init));
  const log = options.log ?? ((line: string) => console.error(line));
  const key = await generateProofKey();
  const lifetime = new AbortController();
  const proofFetch: ProofContext['fetch'] = (input, init = {}) => base(input, { ...init, signal: init.signal ? anySignal([init.signal, lifetime.signal]) : lifetime.signal });
  const context: ProofContext = { audience: origin, jkt: await thumbprint(key.jwk), fetch: proofFetch, log, signal: lifetime.signal };
  const enrolled = options.proof.kind === 'enrollment';

  let state = createWorkloadState(
    {
      service: options.service,
      enrolled,
      proofName: options.proof.name,
      singleUse: options.proof.singleUse === true,
      fixedCode: options.proof.fixedCode === true,
    },
    env.clock(),
  );

  const timers: Record<'renew' | 'prove', ClientTimer | undefined> = { renew: undefined, prove: undefined };
  const clearTimer = (which: keyof typeof timers) => {
    env.scheduler.clearTimeout(timers[which]);
    timers[which] = undefined;
  };
  const scheduleAt = (which: keyof typeof timers, when: number, run: () => void) => {
    clearTimer(which);
    if (state.phase.kind === 'closed') return;
    const delay = Math.max(0, when - env.clock());
    const timer = delay > 2_147_483_647
      ? env.scheduler.setTimeout(() => scheduleAt(which, when, run), 2_147_483_647)
      : env.scheduler.setTimeout(run, delay);
    timers[which] = timer;
    if (typeof timer === 'object' && timer !== null && 'unref' in timer && typeof timer.unref === 'function') {
      timer.unref();
    }
  };

  const dispatchEvent = (event: WorkloadMachineEvent): readonly WorkloadMachineEffect[] => {
    const stepped = stepWorkload(state, event, env.clock());
    state = stepped.state;
    return stepped.effects;
  };

  const nonces: NonceAdapter = {
    current: () => state.nonces,
    dispatch: () => {
      dispatchEvent({ type: 'nonce_dispatch' });
      return { seq: state.nonces.sent, at: env.clock() };
    },
    note: (response, sent) => {
      dispatchEvent({ type: 'nonce_received', seq: sent.seq, sentAt: sent.at, nonce: response.headers.get('dpop-nonce') });
    },
    invalidate: () => {
      dispatchEvent({ type: 'nonce_invalidate' });
    },
  };
  const api = apiOf({ origin, base, key, nonces });

  const runEffects = (effects: readonly WorkloadMachineEffect[]): string[] => {
    const logoutTokens: string[] = [];
    for (const effect of effects) {
      switch (effect.type) {
        case 'schedule_renew':
          scheduleAt('renew', effect.at, () => void renew());
          break;
        case 'clear_renew':
          clearTimer('renew');
          break;
        case 'schedule_prove':
          scheduleAt('prove', effect.at, () => void Promise.allSettled([prove()]));
          break;
        case 'clear_prove':
          clearTimer('prove');
          break;
        case 'start_prove':
          void Promise.allSettled([prove()]);
          break;
        case 'log':
          log(effect.line);
          break;
        case 'logout':
          logoutTokens.push(...effect.tokens);
          break;
        case 'abort':
          lifetime.abort();
          break;
        case 'wait_exchange':
          break;
      }
    }
    return logoutTokens;
  };

  const exchange = async (): Promise<WorkloadSession> => {
    for (;;) {
      lifetime.signal.throwIfAborted();
      const proof = await options.proof.prove(context);
      const authUrl = `${origin}/api/auth/workload`;
      const sent = nonces.dispatch();
      const dpop = await createProof(key, { method: 'POST', url: authUrl });
      lifetime.signal.throwIfAborted();
      const response = await base(authUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json', dpop },
        body: JSON.stringify({ service: options.service, proof }),
        signal: lifetime.signal,
        redirect: 'error',
      });
      nonces.note(response, sent);
      const body = await readJsonBody(response);
      const [expiresAt, notAfter] = [
        typeof body?.expiresAt === 'string' ? Date.parse(body.expiresAt) : Number.NaN,
        typeof body?.notAfter === 'string' ? Date.parse(body.notAfter) : Number.NaN,
      ];
      if (response.status === 200 && typeof body?.token === 'string' && Number.isFinite(expiresAt) && Number.isFinite(notAfter)) {
        options.proof.accepted?.();
        const places = Array.isArray(body.places) ? body.places.filter((place): place is string => typeof place === 'string' && PLACE.test(place)) : [];
        return { token: body.token, expiresAt, notAfter, places, issuedAt: env.clock() };
      }
      const reason = typeof body?.reason === 'string' ? body.reason : undefined;
      const waitEffects = dispatchEvent({
        type: 'exchange_wait_check',
        status: response.status,
        reason,
        retryAfterMs: retryAfter(response, 0),
      });
      runEffects(waitEffects);
      const waitEffect = waitEffects.find((e): e is Extract<WorkloadMachineEffect, { type: 'wait_exchange' }> => e.type === 'wait_exchange');
      if (waitEffect !== undefined) {
        await sleep(waitEffect.delayMs, lifetime.signal);
        if (env.clock() <= waitEffect.deadline) continue;
      }
      if (reason === 'replayed' && options.proof.spent !== undefined && (await options.proof.spent(context))) continue;
      throw refusal(response.status, body, `${origin} would not sign ${options.service} in with its ${options.proof.name} proof`);
    }
  };

  runEffects(dispatchEvent({ type: 'exchange_start' }));
  const initial = await exchange();
  if (options.place !== undefined && !initial.places.includes(options.place)) {
    await logout(api, initial.token).catch(() => undefined);
    throw new Error(`${options.service} reaches ${initial.places.join(', ') || 'no environment'}, not ${options.place}`);
  }
  runEffects(dispatchEvent({ type: 'exchange_succeeded', session: initial }));

  let attempt: Promise<WorkloadSession> | null = null;
  const renewals = new Map<string, Promise<void>>();

  const prove = (): Promise<WorkloadSession> => {
    if (attempt !== null) return attempt;
    if (state.failure?.terminal === true) return Promise.reject(state.failure.error);
    runEffects(dispatchEvent({ type: 'exchange_start' }));
    attempt = exchange()
      .then((next) => {
        const effects = dispatchEvent({ type: 'exchange_succeeded', session: next });
        const toLogout = runEffects(effects);
        if (state.phase.kind === 'closed') {
          for (const token of toLogout) void Promise.allSettled([logout(api, token)]);
          throw new Error(`${options.service}'s session with coffre is closed`);
        }
        return next;
      })
      .catch((error: unknown) => {
        if (state.phase.kind === 'closed') throw error;
        const reason = error instanceof CoffreError ? error.reason : undefined;
        runEffects(
          dispatchEvent({
            type: 'exchange_failed',
            error,
            reason,
            retryAfterMs: 0,
            jitter1: env.rng(),
            jitter2: env.rng(),
          }),
        );
        throw error;
      })
      .finally(() => {
        attempt = null;
      });
    return attempt;
  };

  const renew = (): Promise<void> => {
    const held = state.session;
    if (held === null || state.phase.kind === 'closed') return Promise.resolve();
    const running = renewals.get(held.token);
    if (running !== undefined) return running;
    dispatchEvent({ type: 'renew_start' });
    const renewal = (async () => {
      try {
        const { response, body } = await api('/api/auth/workload/renew', held.token, undefined, lifetime.signal);
        if (response.ok && typeof body?.expiresAt === 'string') {
          runEffects(dispatchEvent({ type: 'renew_succeeded', token: held.token, expiresAt: Date.parse(body.expiresAt) }));
          return;
        }
        const unauthorized = (response.status === 401 || response.status === 403) && !askedNonce(response);
        if (unauthorized) {
          runEffects(dispatchEvent({ type: 'renew_failed', token: held.token, unauthorized: true }));
          return;
        }
        throw new Error(`renewal answered ${response.status}`);
      } catch {
        runEffects(dispatchEvent({ type: 'renew_failed', token: held.token, unauthorized: false }));
      }
    })().finally(() => {
      renewals.delete(held.token);
    });
    renewals.set(held.token, renewal);
    return renewal;
  };

  const current = async (): Promise<WorkloadSession> => {
    const decision = selectCurrent(state, env.clock());
    switch (decision.kind) {
      case 'closed':
        throw new Error(`${options.service}'s session with coffre is closed`);
      case 'session':
        return decision.session;
      case 'await_exchange':
        if (attempt !== null) return attempt;
        return prove();
      case 'error':
        throw decision.error;
      case 'need_prove':
        return prove();
    }
  };

  const signals = typeof process !== 'undefined' ? process : undefined;
  let closing: Promise<void> | null = null;
  const close = () =>
    (closing ??= (async () => {
      const toLogout = runEffects(dispatchEvent({ type: 'close' }));
      try {
        const ended = await Promise.allSettled(toLogout.map((token) => logout(api, token)));
        const failed = ended.find((each): each is PromiseRejectedResult => each.status === 'rejected');
        if (failed !== undefined) throw failed.reason;
      } finally {
        signals?.off?.('SIGTERM', onTerm);
        TERMINATING.delete(onTerm);
      }
    })());
  const onTerm = () => {
    if (signals === undefined) return;
    const alone = signals.listeners('SIGTERM').every((listener) => TERMINATING.has(listener));
    void Promise.allSettled([close()]).then(() => alone && signals.listenerCount('SIGTERM') === 0 && signals.kill(signals.pid, 'SIGTERM'));
  };
  if (options.sigterm !== false) {
    TERMINATING.add(onTerm);
    signals?.on?.('SIGTERM', onTerm);
  }

  return surface({
    origin,
    base,
    key,
    nonces,
    api,
    env,
    service: options.service,
    place: options.place,
    current,
    places: () => [...state.places],
    refresh: renew,
    close,
  });
}

type Core = {
  origin: string;
  base: Fetch;
  key: ProofKey;
  nonces: NonceAdapter;
  api: Api;
  env: ClientRuntimeEnv;
  service: string;
  place: string | undefined;
  current: () => Promise<WorkloadSession>;
  places: () => string[];
  refresh: () => Promise<void>;
  close: () => Promise<void>;
};

function surface(core: Core): Workload {
  const { origin, key, nonces } = core;
  const under = (url: string) => {
    try {
      const parsed = new URL(url);
      return parsed.origin === origin && /^\/(?:use|compute)(?:\/|$)/.test(parsed.pathname);
    } catch {
      return false;
    }
  };
  const fresh = async () => {
    if (shouldRefreshNonce(nonces.current(), core.env.clock())) await core.refresh().catch(() => undefined);
  };

  const go = async (input: RequestInfo | URL, init: RequestInit | undefined, hops: number): Promise<Response> => {
    const url = input instanceof Request ? input.url : input instanceof URL ? input.href : String(input);
    if (!under(url)) return core.base(input, init);
    const request = new Request(input, init);
    const own = request.headers.get('content-digest');
    const declared = request.headers.get('x-amz-content-sha256') ?? (own === null ? null : declaredDigest(own));
    const streamed = init?.body instanceof ReadableStream || (input instanceof Request && init?.body === undefined);
    const stream = declared !== null && request.body !== null && streamed ? request.body : null;
    const bytes = stream === null && request.body !== null ? new Uint8Array(await request.arrayBuffer()) : null;
    const stated = request.headers.get('content-length');
    const length = stream === null ? (bytes?.length ?? 0) : stated !== null && /^\d+$/.test(stated) ? Number(stated) : null;
    const line = await bodyLine({ declared, length, bytes });
    const content = new Headers(request.headers);
    if (declared === null && own === null && length !== 0) content.set('content-digest', contentDigest(line));
    const send = async () => {
      const { token } = await core.current();
      const headers = new Headers(content);
      if (bytes !== null) headers.set('content-length', String(bytes.length));
      headers.set('authorization', `DPoP ${token}`);
      const nonceValue = nonces.current().value;
      headers.set('dpop', await createProof(key, { method: request.method, url: request.url, token, ...(nonceValue === undefined ? {} : { nonce: nonceValue }), content: { headers: content, body: line } }));
      const sent = nonces.dispatch();
      const response = await core.base(request.url, {
        method: request.method,
        headers,
        body: stream ?? (bytes as Uint8Array<ArrayBuffer> | null),
        signal: request.signal,
        redirect: 'manual',
        ...(stream === null ? {} : { duplex: 'half' }),
      } as RequestInit);
      nonces.note(response, sent);
      return response;
    };
    let response: Response;
    if (stream !== null) {
      await fresh();
      response = await send();
    } else {
      response = await send();
      if (askedNonce(response)) {
        await response.body?.cancel();
        response = await send();
      }
    }
    const location = response.headers.get('location');
    if (request.redirect === 'manual' || !REDIRECTS.has(response.status) || location === null) return response;
    await response.body?.cancel();
    if (request.redirect === 'error') throw new TypeError(`fetch failed: ${request.url} redirects, and redirect is "error"`);
    if (hops >= MOST_REDIRECTS) throw new TypeError(`fetch failed: more than ${MOST_REDIRECTS} redirects`);
    const asGet = (response.status === 303 && request.method !== 'HEAD') || ((response.status === 301 || response.status === 302) && request.method === 'POST');
    if (!asGet && stream !== null) throw new TypeError(`fetch failed: ${request.url} redirects a streamed body, which cannot be sent again`);
    const next = new URL(location, request.url);
    const headers = new Headers(request.headers);
    if (asGet) for (const name of ['content-type', 'content-length', 'content-encoding', 'content-language', 'content-location', 'content-digest']) headers.delete(name);
    if (next.origin !== new URL(request.url).origin) for (const name of ['authorization', 'cookie', 'proxy-authorization']) headers.delete(name);
    return go(next, { method: asGet ? 'GET' : request.method, headers, body: asGet ? null : (bytes as Uint8Array<ArrayBuffer> | null), signal: request.signal, redirect: 'follow' }, hops + 1);
  };
  const signed: Fetch = (input, init) => go(input, init, 0);

  const placeOf = (): string => {
    const places = core.places();
    const place = core.place ?? (places.length === 1 ? places[0] : undefined);
    if (place === undefined) throw new Error(`${core.service} reaches ${places.join(', ') || 'no environment'}: name the one to use, workload({ place })`);
    return place;
  };
  const encoded = (place: string) => place.split('/').map(encodeURIComponent).join('/');
  const url = (name: string) => (core.places().length === 1 ? `${origin}/use/${encodeURIComponent(name)}` : `${origin}/use/${encoded(placeOf())}/${encodeURIComponent(name)}`);
  const compute = (asked: JsonObject, what: string) => computed('', { 'content-type': 'application/json' }, JSON.stringify(asked), what);
  const computed = async (query: string, headers: Record<string, string>, sent: BodyInit, what: string): Promise<JsonObject> => {
    const place = core.place === undefined && core.places().length === 1 ? '' : `/${encoded(placeOf())}`;
    const response = await signed(`${origin}/compute${place}${query}`, { method: 'POST', headers: { ...headers, accept: 'application/json' }, body: sent });
    const body = (await response.json().catch(() => null)) as JsonObject | null;
    if (!response.ok || body === null) throw refusal(response.status, body, `coffre ${what} nothing`);
    return body;
  };

  const workload: Workload = {
    get client() {
      return createClient({ url: origin, transport: async request => {
        const { token } = await core.current();
        return signedApiRequest(core, token, request, request.body === null ? undefined : await request.text());
      } });
    },
    service: core.service,
    get places() {
      return core.places();
    },
    fetch: signed,
    url,
    credential: (name) => {
      return {
        fetch: async (path, init) => {
          if (name.startsWith('_')) throw new TypeError(`${JSON.stringify(name)} is no credential's name`);
          return signed(credentialPath(url(name), path, name), init);
        },
        sign: signMethod(
          name,
          (asked) => compute(asked, 'signed'),
          (query, bytes) => computed(query, { 'content-type': 'application/octet-stream' }, bytes, 'signed'),
          body => {
            if (typeof body.signature !== 'string') throw new Error('coffre signed nothing');
            return body.signature;
          },
        ),
        ...computeMethods(name, async (asked, what) => ({
          body: await compute(asked, what),
          invalid: () => new Error(computeFailure(what)),
        })),
        presign: async (path, options = {}) => {
          const body = await compute({ presign: { credential: name, path, ...options } }, 'presigned');
          if (typeof body.url !== 'string' || typeof body.expiresAt !== 'string') throw new Error('coffre presigned nothing');
          return { url: body.url, expiresAt: body.expiresAt };
        },
        mint: async <T>() => (await compute({ mint: { credential: name } }, 'minted')) as T & { expiresAt: string },
      };
    },
    read: async (path) => {
      const parts = path.split('/');
      if ((parts.length !== 1 && parts.length !== 3) || parts.includes('')) throw new TypeError(`read a key as KEY, in the session's place, or as <project>/<environment>/KEY; got ${JSON.stringify(path)}`);
      const name = parts.at(-1)!;
      const place = parts.length === 3 ? `${parts[0]}/${parts[1]}` : placeOf();
      if (!core.places().includes(place)) throw new CoffreError(404, 'not_found', `${core.service} reaches ${core.places().join(', ') || 'no environment'}, not ${place}`);
      const unanswered = new Error(`coffre answered no plan for ${place}`);
      let response: Response;
      let body: JsonObject | null;
      try {
        response = await signed(`${origin}/use/${encoded(place)}`, { headers: { accept: 'application/json' }, redirect: 'error' });
        body = (await response.json().catch(() => null)) as JsonObject | null;
      } catch (error) {
        if (!(error instanceof CoffreError) || error.status < 400) throw unanswered;
        throw refused(error.status, error.code, error.reason, `${core.service} could not sign in to read in ${place}`);
      }
      if (response.status < 400 && response.status !== 200) throw unanswered;
      if (!response.ok) throw refused(response.status, body?.error, body?.reason, `coffre refused ${core.service} its plan for ${place}`);
      const values = body?.values;
      if (body?.environment !== place || typeof values !== 'object' || values === null || Array.isArray(values) || Object.values(values).some((value) => typeof value !== 'string')) throw unanswered;
      if (Object.hasOwn(values, name)) return (values as Record<string, string>)[name]!;
      throw new CoffreError(403, 'forbidden', `${core.service} reads no ${name} in ${place}: it reads plain values and those its binding lists in reads, and uses every other through coffre`, 'use_only');
    },
    write: async (path, value) => {
      const parts = path.split('/');
      if ((parts.length !== 1 && parts.length !== 3) || parts.includes('')) throw new TypeError(`write a key as KEY, in the session's place, or as <project>/<environment>/KEY; got ${JSON.stringify(path)}`);
      const key = parts.at(-1)!;
      const place = parts.length === 3 ? `${parts[0]}/${parts[1]}` : placeOf();
      const { token } = await core.current();
      const { response, body } = await core.api(`/api/secrets/${place.split('/').map(encodeURIComponent).join('/')}`, token, { [key]: value }, undefined, 'PATCH');
      if (!response.ok) throw refusal(response.status, body, `coffre wrote no ${key} in ${place}`);
    },
    narrow: (async (options: NarrowOptions & { key?: PublicJwk }) => {
      const own = options.key === undefined ? await generateProofKey() : null;
      const { token } = await core.current();
      const { key: given, expiresIn, label, ...constraints } = options;
      const { response, body } = await core.api('/api/auth/workload/narrow', token, { key: given ?? own!.jwk, label, constraints, expiresIn });
      if (!response.ok || typeof body?.token !== 'string' || typeof body.expiresAt !== 'string') throw refusal(response.status, body, `coffre narrowed ${core.service} to nothing`);
      if (own === null) return { token: body.token, expiresAt: body.expiresAt };
      return child(core, own, body.token, Date.parse(body.expiresAt), options.places ?? core.places());
    }) as Workload['narrow'],
    close: core.close,
  };
  UPGRADES.set(workload, {
    sign: async (target) => {
      await fresh();
      const { token } = await core.current();
      const url = target.replace(/^ws/, 'http');
      const nonceValue = nonces.current().value;
      return { authorization: `DPoP ${token}`, dpop: await createProof(key, { method: 'GET', url, token, ...(nonceValue === undefined ? {} : { nonce: nonceValue }) }) };
    },
    refused: () => nonces.invalidate(),
  });
  return workload;
}

function child(parent: Core, key: ProofKey, token: string, expiresAt: number, places: string[]): Workload {
  let closed = false;
  let closing: Promise<void> | null = null;
  const held: WorkloadSession = { token, expiresAt, notAfter: expiresAt, places, issuedAt: parent.env.clock() };
  const api = apiOf({ origin: parent.origin, base: parent.base, key, nonces: parent.nonces });
  return surface({
    ...parent,
    key,
    api,
    places: () => places,
    place: parent.place !== undefined && places.includes(parent.place) ? parent.place : undefined,
    current: async () => {
      if (closed || parent.env.clock() >= held.expiresAt) throw new Error(`this narrowed session of ${parent.service} has ended`);
      return held;
    },
    refresh: parent.refresh,
    close: () =>
      (closing ??= (async () => {
        closed = true;
        await logout(api, token);
      })()),
  });
}

export function upgradeHeaders(coffre: Workload, url: string): Promise<Record<string, string>> {
  const upgrade = UPGRADES.get(coffre);
  if (upgrade === undefined) throw new TypeError('upgradeHeaders takes a workload() session');
  return upgrade.sign(url);
}

export function upgradeRefused(coffre: Workload): void {
  UPGRADES.get(coffre)?.refused();
}

export function fromCoffre(coffre: Workload, minter: string): () => Promise<{ accessKeyId: string; secretAccessKey: string; sessionToken?: string; expiration: Date }> {
  let held: { value: { accessKeyId: string; secretAccessKey: string; sessionToken?: string; expiration: Date }; until: number } | null = null;
  return async () => {
    if (held !== null && Date.now() < held.until) return held.value;
    const minted = await coffre.credential(minter).mint<{ accessKeyId: string; secretAccessKey: string; sessionToken?: string }>();
    if (typeof minted.accessKeyId !== 'string' || typeof minted.secretAccessKey !== 'string') throw new Error(`${minter} minted no AWS credentials`);
    const expiration = new Date(minted.expiresAt);
    const value = {
      accessKeyId: minted.accessKeyId,
      secretAccessKey: minted.secretAccessKey,
      ...(minted.sessionToken === undefined ? {} : { sessionToken: minted.sessionToken }),
      expiration,
    };
    held = { value, until: expiration.getTime() - 60_000 };
    return value;
  };
}

type Api = (path: string, token: string, body?: unknown, signal?: AbortSignal, method?: 'POST' | 'PATCH') => Promise<{ response: Response; body: JsonObject | null }>;

function apiOf(core: Pick<Core, 'origin' | 'base' | 'key' | 'nonces'>): Api {
  return async (path, token, body, signal, method = 'POST') => {
    const json = body === undefined ? undefined : JSON.stringify(body);
    const headers = { accept: 'application/json', ...(json === undefined ? {} : { 'content-type': 'application/json' }) };
    const request = new Request(core.origin + path, { method, headers, ...(signal === undefined ? {} : { signal }) });
    const content = json === undefined || method === 'PATCH' ? undefined : { headers, body: await bodyDigest(json) };
    const response = await signedApiRequest(core, token, request, json, content);
    return { response, body: await readJsonBody(response) };
  };
}

async function signedApiRequest(
  { base, key, nonces }: Pick<Core, 'base' | 'key' | 'nonces'>,
  token: string, request: Request, body?: string, content?: { headers: HeadersInit; body: string },
): Promise<Response> {
  const { method, url, signal } = request;
  const send = async () => {
    const sent = nonces.dispatch();
    const headers = new Headers(request.headers);
    headers.set('authorization', `DPoP ${token}`);
    const nonceValue = nonces.current().value;
    headers.set('dpop', await createProof(key, {
      method,
      url,
      token,
      ...(nonceValue === undefined ? {} : { nonce: nonceValue }),
      ...(content === undefined ? {} : { content }),
    }));
    const response = await base(url, { method, headers, ...(body === undefined ? {} : { body }), signal, redirect: 'error' });
    nonces.note(response, sent);
    return response;
  };
  const response = await send();
  if (!askedNonce(response)) return response;
  await response.body?.cancel();
  return send();
}

async function logout(api: Api, token: string): Promise<void> {
  const { response, body } = await api('/api/auth/logout', token, undefined, AbortSignal.timeout(LOGOUT_MS));
  if (!response.ok && (response.status !== 401 || askedNonce(response))) throw refusal(response.status, body, 'coffre did not end the session');
}

export function askedNonce(response: Response): boolean {
  return response.status === 401 && /error="?use_dpop_nonce/.test(response.headers.get('www-authenticate') ?? '') && response.headers.has('dpop-nonce');
}

function refusal(status: number, body: JsonObject | null, what: string): CoffreError {
  const reason = typeof body?.reason === 'string' ? body.reason : undefined;
  const message = typeof body?.message === 'string' ? body.message : `status ${status}`;
  return new CoffreError(status, typeof body?.error === 'string' ? body.error : 'refused', `${what}${reason === undefined ? '' : ` (${reason})`}: ${message}`, reason);
}

export const REFUSAL_ERRORS = [
  'bad_request', 'unauthenticated', 'forbidden', 'registration_required', 'cross_origin', 'vault_refused', 'bulk_limit', 'insufficient_scope', 'not_found',
  'method_not_allowed', 'conflict', 'too_many_requests', 'not_implemented', 'unavailable', 'migrating', 'adopting', 'tampered', 'internal_error', 'credential_proxy',
] as const;
export const REFUSAL_REASONS = [
  ...REFUSAL_ERRORS,
  'removed', 'not_a_member', 'no_grant', 'expired', 'bad_claim', 'sensitive', 'not_owner_issued', 'use_only', 'deleted', 'ended', 'personal', 'not_allowed', 'last_owner', 'invalid', 'policy_changed', 'access_changed', 'wrong_kek',
  'no_access', 'parent_unreadable', 'no_value', 'unknown_version', 'unreadable', 'archived', 'broken_chain', 'exists', 'referenced', 'reference_to_itself',
  'reference_to_reference', 'reference_not_owner', 'no_reference', 'stale', 'duplicate_key', 'duplicate_key_below', 'no_folder', 'not_inherited', 'inherited', 'not_archived', 'held_here',
  'fresh_check_required', 'add_passkey', 'touch_required', 'passkey_needed', 'touch_failed', 'last_passkey', 'no_passkeys', 'too_many_passkeys',
  'no_config', 'too_many_dismissals', 'is_reference', 'inherited_key', 'looser', 'not_owner', 'too_much_to_copy', 'too_many_keys', 'too_large', 'parent_archived',
  'too_deep', 'personal_token', 'workload_cannot_issue', 'not_a_person', 'configured_owner', 'role_granted', 'unknown_principal', 'no_grants', 'unknown_binding',
  'keys_differ', 'same_keys', 'too_many_bindings', 'too_many_codes', 'unknown_identity', 'unknown_code', 'unknown_credential', 'unknown_approval', 'disconnected',
  'malformed', 'key', 'jkt', 'signature', 'htm', 'htu', 'ath', 'req', 'iat',
  'use_dpop_nonce', 'replayed', 'overloaded', 'limit', 'pending', 'no_reads', 'source', 'frozen', 'no_gate',
  'bound', 'narrowed', 'rule', 'late', 'no_upstream', 'unsigned_upload', 'handle', 'workload',
  'issuer_unavailable', 'no_match', 'audience', 'full', 'superseded', 'busy', 'dpop', 'route_changed', 'route_limit', 'unknown_route', 'unknown_key', 'too_old', 'too_long', 'not_yet_valid', 'browsers_only',
  'unknown_signer', 'not_registered', 'already_linked', 'taken', 'account_mismatch', 'denied', 'none',
  'mcp_no_reveal', 'invalid_scope', 'too_many_connections', 'unknown_client', 'unknown_grant', 'deactivated', 'wrong_client', 'wrong_redirect', 'wrong_verifier',
] as const;
const ERRORS = new Set<string>(REFUSAL_ERRORS);
const REASONS = new Set<string>(REFUSAL_REASONS);
const PLACE = /^[a-z0-9][a-z0-9-]{0,62}\/[a-z0-9][a-z0-9-]{0,62}$/;

function refused(status: number, error: unknown, reason: unknown, what: string): CoffreError {
  const [code, why] = [typeof error === 'string' && ERRORS.has(error) ? error : 'refused', typeof reason === 'string' && REASONS.has(reason) ? reason : undefined];
  return new CoffreError(status, code, `${what}${why === undefined ? '' : ` (${why})`}: status ${status}`, why);
}

function retryAfter(response: Response, fallback: number): number {
  const seconds = Number(response.headers.get('retry-after'));
  return Number.isFinite(seconds) && seconds > 0 ? seconds * 1000 : fallback;
}

function anySignal(signals: AbortSignal[]): AbortSignal {
  if (typeof AbortSignal.any === 'function') return AbortSignal.any(signals);
  const controller = new AbortController();
  for (const signal of signals) {
    if (signal.aborted) controller.abort(signal.reason);
    else signal.addEventListener('abort', () => controller.abort(signal.reason), { once: true });
  }
  return controller.signal;
}
