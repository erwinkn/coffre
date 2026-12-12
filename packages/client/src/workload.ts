import { computeFailure, computeMethods, decodeSignature, signRequest } from './compute.ts';
import {
  credentialPath,
  type BatchOptions,
  type DecryptBatchItem,
  type Decrypted,
  type DecryptOptions,
  type EncryptBatchItem,
  type EncryptOptions,
  type Jwks,
  type JwksKey,
  type RewrapBatchItem,
  type Rewrapped,
  type RewrapOptions,
  type Sealed,
  type SignatureFormat,
  type SignBatchItem,
  type Signed,
  type SignOptions,
  type VerifyBatchItem,
  type Verified,
  type VerifyOptions,
} from './credential.ts';

export type {
  BatchOptions,
  DecryptBatchItem,
  Decrypted,
  DecryptOptions,
  EncryptBatchItem,
  EncryptOptions,
  Jwks,
  JwksKey,
  RewrapBatchItem,
  Rewrapped,
  RewrapOptions,
  Sealed,
  SignatureFormat,
  SignBatchItem,
  Signed,
  SignOptions,
  VerifyBatchItem,
  Verified,
  VerifyOptions,
};
import { bodyDigest, bodyLine, contentDigest, createProof, declaredDigest, generateProofKey, JSON_MESSAGE_BYTES, thumbprint, type ProofKey, type PublicJwk } from './dpop.ts';
import { CoffreError, createClient, type CoffreClient } from './index.ts';
import { sleep, type Proof, type ProofContext } from './workload-proofs.ts';

export { aws, azure, enrollment, fly, gcp, github, keyAudience, kubernetes, KUBERNETES_TOKEN, oidc, vercel } from './workload-proofs.ts';
export type { AwsCredentials, PlatformProof, Proof, ProofContext } from './workload-proofs.ts';
export { CoffreError } from './index.ts';

type Fetch = typeof fetch;

export type WorkloadOptions = {
  url: string;
  service: string;
  proof: Proof;
  place?: string;
  fetch?: Fetch;
  log?: (line: string) => void;
  sigterm?: boolean;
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

export interface UsedCredential {
  fetch(path: string, init?: RequestInit): Promise<Response>;
  sign(message: string | Uint8Array, options?: SignOptions & { details?: false }): Promise<string>;
  sign(message: string | Uint8Array, options: SignOptions & { details: true }): Promise<Signed>;
  verify(message: string | Uint8Array, signature: string, options?: VerifyOptions & { details?: false }): Promise<boolean>;
  verify(message: string | Uint8Array, signature: string, options: VerifyOptions & { details: true }): Promise<Verified>;
  signBatch(items: readonly SignBatchItem[], options?: BatchOptions): Promise<Signed[]>;
  verifyBatch(items: readonly VerifyBatchItem[], options?: BatchOptions): Promise<Verified[]>;
  encrypt(plaintext: string | Uint8Array, aadOrOptions?: string | Uint8Array | EncryptOptions): Promise<Sealed>;
  decrypt(sealed: Sealed, aadOrOptions?: string | Uint8Array | (DecryptOptions & { details?: false })): Promise<Uint8Array | null>;
  decrypt(sealed: Sealed, options: DecryptOptions & { details: true }): Promise<Decrypted | null>;
  rewrap(sealed: Sealed, aadOrOptions?: string | Uint8Array | RewrapOptions): Promise<Rewrapped | null>;
  encryptBatch(items: readonly EncryptBatchItem[], options?: BatchOptions): Promise<Rewrapped[]>;
  decryptBatch(items: readonly DecryptBatchItem[], options?: BatchOptions & { details?: false }): Promise<(Uint8Array | null)[]>;
  decryptBatch(items: readonly DecryptBatchItem[], options: BatchOptions & { details: true }): Promise<(Decrypted | null)[]>;
  rewrapBatch(items: readonly RewrapBatchItem[], options?: BatchOptions): Promise<(Rewrapped | null)[]>;
  jwks(): Promise<Jwks>;
  presign(path: string, options?: PresignOptions): Promise<{ url: string; expiresAt: string }>;
  mint<T = Record<string, string>>(): Promise<T & { expiresAt: string }>;
}

export type PresignOptions = { expiresIn?: number; method?: 'GET' | 'HEAD'; query?: Record<string, string> };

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

type Session = { token: string; expiresAt: number; notAfter: number; places: string[]; issuedAt: number };

type Nonces = { value: string | undefined; at: number; seq: number; sent: number };
type Sent = { seq: number; at: number };
const dispatch = (nonces: Nonces): Sent => ({ seq: ++nonces.sent, at: Date.now() });

const FRESH_NONCE_MS = 100_000;
const FULL_MS = 5 * 60_000;
const PENDING_MS = 10 * 60_000;
const ENROLLMENT_RENEW_MS = 30_000;

const LOGOUT_MS = 3000;
const REDIRECTS = new Set([301, 302, 303, 307, 308]);
const MOST_REDIRECTS = 20;

const TERMINATING = new WeakSet<object>();

const UPGRADES = new WeakMap<Workload, { sign: (url: string) => Promise<Record<string, string>>; refused: () => void }>();

export async function workload(options: WorkloadOptions): Promise<Workload> {
  const url = new URL(options.url);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && /^(localhost|127(\.\d{1,3}){3}|\[::1\])$/.test(url.hostname))) {
    throw new TypeError(`workload() talks to coffre over https, or http on this machine: not ${url.origin}`);
  }
  const origin = url.origin;
  const base: Fetch = options.fetch ?? ((input, init) => fetch(input, init));
  const log = options.log ?? ((line: string) => console.error(line));
  const key = await generateProofKey();
  const lifetime = new AbortController();
  const proofFetch: ProofContext['fetch'] = (input, init = {}) => base(input, { ...init, signal: init.signal ? anySignal([init.signal, lifetime.signal]) : lifetime.signal });
  const context: ProofContext = { audience: origin, jkt: await thumbprint(key.jwk), fetch: proofFetch, log, signal: lifetime.signal };
  const nonces: Nonces = { value: undefined, at: 0, seq: 0, sent: 0 };
  const enrolled = options.proof.kind === 'enrollment';
  const api = apiOf({ origin, base, key, nonces });

  let toldToWait = 0;

  const exchange = async (): Promise<Session> => {
    const start = Date.now();
    toldToWait = 0;
    const said = new Set<string>();
    const say = (line: string) => void (said.has(line) || (said.add(line), log(line)));
    for (;;) {
      lifetime.signal.throwIfAborted();
      const proof = await options.proof.prove(context);
      const url = `${origin}/api/auth/workload`;
      const sent = dispatch(nonces);
      const response = await base(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json', dpop: await createProof(key, { method: 'POST', url }) },
        body: JSON.stringify({ service: options.service, proof }),
        signal: lifetime.signal,
        redirect: 'error',
      });
      note(nonces, response, sent);
      const body = (await response.json().catch(() => null)) as Record<string, unknown> | null;
      const [expiresAt, notAfter] = [Date.parse(String(body?.expiresAt)), Date.parse(String(body?.notAfter))];
      if (response.status === 200 && typeof body?.token === 'string' && Number.isFinite(expiresAt) && Number.isFinite(notAfter)) {
        options.proof.accepted?.();
        const places = Array.isArray(body.places) ? body.places.filter((place): place is string => typeof place === 'string' && PLACE.test(place)) : [];
        return { token: body.token, expiresAt, notAfter, places, issuedAt: Date.now() };
      }
      const reason = typeof body?.reason === 'string' ? body.reason : undefined;
      if (response.status === 202 && Date.now() - start < PENDING_MS) {
        say(`coffre: ${options.service}'s session waits for a person to approve it in coffre`);
        await sleep(5000, lifetime.signal);
        continue;
      }
      if (response.status === 429 && reason === 'full' && Date.now() - start < FULL_MS) {
        say(`coffre: ${options.service}'s enrollment code holds all the sessions it admits; waiting for one to end, up to 5 minutes`);
        await sleep(retryAfter(response, 30_000), lifetime.signal);
        continue;
      }
      if (reason === 'replayed' && options.proof.spent !== undefined && (await options.proof.spent(context))) continue;
      toldToWait = retryAfter(response, 0);
      throw refusal(response.status, body, `${origin} would not sign ${options.service} in with its ${options.proof.name} proof`);
    }
  };

  let session: Session | null = await exchange();
  if (options.place !== undefined && !session.places.includes(options.place)) {
    await logout(api, session.token).catch(() => undefined);
    throw new Error(`${options.service} reaches ${session.places.join(', ') || 'no environment'}, not ${options.place}`);
  }
  let places = session.places;
  let roots: Session[] = [session];
  let closed = false;
  let attempt: Promise<Session> | null = null;
  let failure: unknown = null;
  let final: unknown = null;
  let tries = 0;
  const renewals = new WeakMap<Session, Promise<void>>();
  const timers = { renew: undefined as Timer | undefined, prove: undefined as Timer | undefined, retry: undefined as Timer | undefined };
  const at = (which: keyof typeof timers, when: number, run: () => unknown) => {
    clearTimeout(timers[which]);
    if (closed) return;
    timers[which] = setTimeout(() => void run(), Math.max(0, when - Date.now()));
    (timers[which] as { unref?: () => void }).unref?.();
  };

  const plan = (held: Session) => {
    const now = Date.now();
    at('renew', enrolled ? now + ENROLLMENT_RENEW_MS : now + Math.max(1000, (held.expiresAt - now) / 2), renew);
    if (!enrolled) at('prove', held.notAfter - (held.notAfter - held.issuedAt) / 10, () => prove().catch(() => undefined));
  };

  const prove = (): Promise<Session> => {
    if (final !== null) return Promise.reject(final);
    attempt ??= exchange()
      .then((next) => {
        if (closed) {
          void logout(api, next.token).catch(() => undefined);
          throw new Error(`${options.service}'s session with coffre is closed`);
        }
        session = next;
        places = next.places;
        roots = [...roots.filter((root) => root.notAfter > Date.now()), next];
        failure = null;
        tries = 0;
        plan(next);
        return next;
      })
      .catch((error: unknown) => {
        failure = error;
        const spent = error instanceof CoffreError && error.reason === 'replayed' && options.proof.singleUse === true;
        if (spent) log(`coffre: ${options.service}'s ${options.proof.name} proof was spent, and it gives no fresh one: the session ends at its expiry`);
        const expired = enrolled && options.proof.fixedCode === true && error instanceof CoffreError && error.reason === 'expired';
        if (spent || expired || (error instanceof CoffreError && error.reason === 'superseded')) final = error;
        else if (!closed) at('retry', Date.now() + Math.max(backoff(tries++), toldToWait * (1 + Math.random() / 2)), () => prove().catch(() => undefined));
        throw error;
      })
      .finally(() => (attempt = null));
    return attempt;
  };

  const renew = (): Promise<void> => {
    const held = session;
    if (held === null || closed) return Promise.resolve();
    const running = renewals.get(held);
    if (running !== undefined) return running;
    const renewal = (async () => {
      try {
        const { response, body } = await api('/api/auth/workload/renew', held.token);
        if (response.ok && typeof body?.expiresAt === 'string') {
          held.expiresAt = Date.parse(body.expiresAt);
          if (session === held) at('renew', enrolled ? Date.now() + ENROLLMENT_RENEW_MS : Date.now() + Math.max(1000, (held.expiresAt - Date.now()) / 2), renew);
          return;
        }
        if ((response.status !== 401 && response.status !== 403) || askedNonce(response)) throw new Error(`renewal answered ${response.status}`);
        if (session === held) lose();
      } catch {
        if (session !== held) return;
        if (Date.now() >= held.expiresAt) return lose();
        at('renew', Math.min(Date.now() + (enrolled ? 5000 : 30_000), held.expiresAt), renew);
      }
    })().finally(() => renewals.delete(held));
    renewals.set(held, renewal);
    return renewal;
  };

  const lose = () => {
    if (closed) return;
    session = null;
    clearTimeout(timers.renew);
    clearTimeout(timers.prove);
    prove().catch(() => undefined);
  };

  const current = async (): Promise<Session> => {
    if (closed) throw new Error(`${options.service}'s session with coffre is closed`);
    if (session !== null && Date.now() < session.expiresAt - 5000) return session;
    if (attempt !== null) return attempt;
    if (failure !== null) throw failure;
    return prove();
  };

  plan(session);

  const signals = (globalThis as { process?: NodeJS.Process }).process;
  let closing: Promise<void> | null = null;
  const close = () =>
    (closing ??= (async () => {
      closed = true;
      lifetime.abort();
      for (const timer of Object.values(timers)) clearTimeout(timer);
      session = null;
      try {
        const ended = await Promise.allSettled(roots.filter((root) => root.notAfter > Date.now()).map((root) => logout(api, root.token)));
        const failed = ended.find((each): each is PromiseRejectedResult => each.status === 'rejected');
        if (failed !== undefined) throw failed.reason;
      } finally {
        signals?.off?.('SIGTERM', onTerm);
        TERMINATING.delete(onTerm);
      }
    })());
  const onTerm = () => {
    const alone = signals!.listeners('SIGTERM').every((listener) => TERMINATING.has(listener));
    void close()
      .catch(() => undefined)
      .finally(() => alone && signals!.listenerCount('SIGTERM') === 0 && signals!.kill(signals!.pid, 'SIGTERM'));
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
    service: options.service,
    place: options.place,
    current,
    places: () => places,
    refresh: renew,
    close,
  });
}

type Timer = ReturnType<typeof setTimeout>;

type Core = {
  origin: string;
  base: Fetch;
  key: ProofKey;
  nonces: Nonces;
  api: Api;
  service: string;
  place: string | undefined;
  current: () => Promise<Session>;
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
    if (Date.now() - nonces.at > FRESH_NONCE_MS) await core.refresh().catch(() => undefined);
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
      headers.set('dpop', await createProof(key, { method: request.method, url: request.url, token, nonce: nonces.value, content: { headers: content, body: line } }));
      const sent = dispatch(nonces);
      const response = await core.base(request.url, {
        method: request.method,
        headers,
        body: stream ?? (bytes as Uint8Array<ArrayBuffer> | null),
        signal: request.signal,
        redirect: 'manual',
        ...(stream === null ? {} : { duplex: 'half' }),
      } as RequestInit);
      note(nonces, response, sent);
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
  const compute = (asked: Record<string, unknown>, what: string) => computed('', { 'content-type': 'application/json' }, JSON.stringify(asked), what);
  const computed = async (query: string, headers: Record<string, string>, sent: BodyInit, what: string): Promise<Record<string, unknown>> => {
    const place = core.place === undefined && core.places().length === 1 ? '' : `/${encoded(placeOf())}`;
    const response = await signed(`${origin}/compute${place}${query}`, { method: 'POST', headers: { ...headers, accept: 'application/json' }, body: sent });
    const body = (await response.json().catch(() => null)) as Record<string, unknown> | null;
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
      const signImpl = async (message: string | Uint8Array, options: SignOptions & { details?: boolean } = {}) => {
        const bytes = typeof message === 'string' ? new TextEncoder().encode(message) : message;
        const query = `?sign=${encodeURIComponent(name)}${options.purpose === undefined ? '' : `&purpose=${encodeURIComponent(options.purpose)}`}${options.format === undefined ? '' : `&format=${encodeURIComponent(options.format)}`}`;
        const body = await (bytes.length > JSON_MESSAGE_BYTES
          ? computed(query, { 'content-type': 'application/octet-stream' }, bytes as Uint8Array<ArrayBuffer>, 'signed')
          : compute(signRequest(name, bytes, options), 'signed'));
        if (typeof body.signature !== 'string') throw new Error('coffre signed nothing');
        return decodeSignature(body.signature, body, options.details);
      };
      return {
        fetch: async (path, init) => {
          if (name.startsWith('_')) throw new TypeError(`${JSON.stringify(name)} is no credential's name`);
          return signed(credentialPath(url(name), path, name), init);
        },
        sign: signImpl as UsedCredential['sign'],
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
      let body: Record<string, unknown> | null;
      try {
        response = await signed(`${origin}/use/${encoded(place)}`, { headers: { accept: 'application/json' }, redirect: 'error' });
        body = (await response.json().catch(() => null)) as Record<string, unknown> | null;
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
      return { authorization: `DPoP ${token}`, dpop: await createProof(key, { method: 'GET', url, token, nonce: nonces.value }) };
    },
    refused: () => (nonces.at = 0),
  });
  return workload;
}

function child(parent: Core, key: ProofKey, token: string, expiresAt: number, places: string[]): Workload {
  let closed = false;
  let closing: Promise<void> | null = null;
  const held: Session = { token, expiresAt, notAfter: expiresAt, places, issuedAt: Date.now() };
  const api = apiOf({ origin: parent.origin, base: parent.base, key, nonces: parent.nonces });
  return surface({
    ...parent,
    key,
    api,
    places: () => places,
    place: parent.place !== undefined && places.includes(parent.place) ? parent.place : undefined,
    current: async () => {
      if (closed || Date.now() >= held.expiresAt) throw new Error(`this narrowed session of ${parent.service} has ended`);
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
    held = { value: { accessKeyId: minted.accessKeyId, secretAccessKey: minted.secretAccessKey, sessionToken: minted.sessionToken, expiration }, until: expiration.getTime() - 60_000 };
    return held.value;
  };
}

function note(nonces: Nonces, response: { headers: { get(name: string): string | null } }, sent: Sent): void {
  const nonce = response.headers.get('dpop-nonce');
  if (nonce !== null && nonce !== '' && sent.seq > nonces.seq) {
    nonces.value = nonce;
    nonces.at = sent.at;
    nonces.seq = sent.seq;
  }
}

type Api = (path: string, token: string, body?: unknown, signal?: AbortSignal, method?: 'POST' | 'PATCH') => Promise<{ response: Response; body: Record<string, unknown> | null }>;

function apiOf(core: Pick<Core, 'origin' | 'base' | 'key' | 'nonces'>): Api {
  return async (path, token, body, signal, method = 'POST') => {
    const json = body === undefined ? undefined : JSON.stringify(body);
    const headers = { accept: 'application/json', ...(json === undefined ? {} : { 'content-type': 'application/json' }) };
    const request = new Request(core.origin + path, { method, headers, signal });
    const content = json === undefined || method === 'PATCH' ? undefined : { headers, body: await bodyDigest(json) };
    const response = await signedApiRequest(core, token, request, json, content);
    return { response, body: (await response.json().catch(() => null)) as Record<string, unknown> | null };
  };
}

async function signedApiRequest(
  { base, key, nonces }: Pick<Core, 'base' | 'key' | 'nonces'>,
  token: string, request: Request, body?: string, content?: { headers: HeadersInit; body: string },
): Promise<Response> {
  const { method, url, signal } = request;
  const send = async () => {
    const sent = dispatch(nonces);
    const headers = new Headers(request.headers);
    headers.set('authorization', `DPoP ${token}`);
    headers.set('dpop', await createProof(key, { method, url, token, nonce: nonces.value, content }));
    const response = await base(url, { method, headers, body, signal, redirect: 'error' });
    note(nonces, response, sent);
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

function refusal(status: number, body: Record<string, unknown> | null, what: string): CoffreError {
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
  return Number.isFinite(seconds) && seconds > 0 ? Math.min(seconds, 300) * 1000 : fallback;
}

function backoff(tries: number): number {
  return Math.min(60_000, 1000 * 2 ** tries) * (0.75 + Math.random() / 2);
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
