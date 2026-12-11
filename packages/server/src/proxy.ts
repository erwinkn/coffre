/**
 * The credential proxy: a person's app,
 * an agent's included, uses secrets without ever holding them. `coffre run`
 * gives it a placeholder for each, a handle (`coffre_use_…`) that reaches
 * nothing but this proxy, and the app's own config points its client here;
 * the proxy swaps in the real value at the edge, for the credential's own
 * upstream only. In the deployment's configuration:
 *
 *   import { header, hmac, privateKey, sigv4 } from '@coffre/server/plugins/credential-proxy';
 *   proxy: {
 *     credentials: {
 *       schumann: { upstream: 'https://api.schumann.example/v1', inject: header('x-api-key', '{SCHUMANN_API_KEY}') },
 *       s3: { upstream: 'https://s3.eu-west-3.amazonaws.com', inject: sigv4({ accessKeyId: '{AWS_ACCESS_KEY_ID}', secretAccessKey: '{AWS_SECRET_ACCESS_KEY}', region: 'eu-west-3', service: 's3' }) },
 *     },
 *     signers: { 'dfns-key': privateKey('DFNS_PRIVATE_KEY') },
 *     verifiers: { yousign: hmac('YOUSIGN_WEBHOOK_SECRET', { encoding: 'hex', prefix: 'sha256=' }) },
 *   },
 *
 * and its app's routes, `routes/use.$.ts` and `routes/compute.$.ts`, each mounting `plugin`.
 * Then, for a person's `coffre run market/dev`:
 *
 *   GET /use/market/dev                     what the app's environment holds: placeholders, and the values its person reads
 *   ANY /use/schumann/<path>                the request, sent to https://api.schumann.example/v1/<path> with market/dev's key
 *   ANY /use/market/dev/schumann/<path>     the same, naming the environment
 *   POST /use/market/dev                    a presigned URL, a signature by a signer's key, or whether a webhook's signature is a verifier's, made with the values and never them
 *   POST /compute[/market/dev]             sign, verify, presign, encrypt or decrypt
 *
 * The first is the stable URL, the same for every environment, which the
 * app's own config names: its environment is the one the handle was made
 * for. `/use/<a>/<b>/…` names an environment when `<a>/<b>` is one the
 * handle was made for, and is the stable URL of credential `<a>` otherwise.
 *
 * Each credential names the keys its rule reads, from the environment the
 * request names, and one upstream, or one for each environment that uses it
 * where a provider's production has a host of its own: the request goes to
 * its environment's or nowhere, over
 * HTTPS, through the global `fetch` or the credential's `egress` (a VPC
 * Service binding, for an upstream that allowlists the addresses it lets
 * in), its redirects never followed, and a value the upstream echoes is
 * redacted from its answer, unless it is plain. A handle opens values for
 * its person as a read does, by their grants and its scope, never handed
 * back. The app holds as they are the values its person may read, plain
 * and secret ones, never a sensitive one.
 *
 * On 0.16, each request is one `use` of
 * the vault, which decides on its own rows and logs it once a minute per
 * key and credential; the proxy keeps no value. `/use/<credential>` reads
 * the handle's or session's row first, unchecked, for the place it was made
 * for. The plan of an environment is a peek and one use, which opens only
 * what the app is handed. A tunnel's connection is one `use`, which opens
 * the database's URL, and its group of connections is asked again on a
 * timer, a `peek` that opens nothing. A presigned URL, a signature, a
 * verification or a cipher's work is one `use`, naming the signer, verifier,
 * cipher or credential as its upstream.
 */
import { keyReference, parseDefinition, type Definition } from './plugins/definition.ts';
import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';

import { CoffreError } from '@coffre/client';
import { bodyDigest, bodyLine, contentDigest, declaredDigest, MAX_DIGESTED_BODY, UNSIGNED_BODY } from '@coffre/client/dpop';
import { canonicalHost, isPublicAddress, isPublicHost } from '@coffre/core/workloads';
import { COFFRE_TOKEN, constraintsAllow } from '@coffre/core/identity';
import { parseRecipe } from '@coffre/core/recipe';
import { MAX_LIVE_VERSIONS, proxyRoutesDigest, type Upstream } from '@coffre/core/vault';

import { proxyReader, type ProxyRow } from './db/queries/proxy.ts';
import { UNAVAILABLE_RETRY_AFTER } from './api/errors.ts';
import { WorkloadRefused, type CoffrePlugin, type Connect, type Exposed, type PluginContext, type SocketSession, type Used, type UsedVersion, type WorkloadAt, type WorkloadUse } from './plugins.ts';
import { deriveHkdfKey, parsePurpose } from './plugins/hkdf.ts';
import { hmacParts, hmacSign, hmacVerify, importHmacKey, keyBytes, type Encoding, type HmacHash } from './plugins/hmac.ts';
import { publicKeyFrom, SignatureFormatError, signWithInfo, SigningKeyError, type SignatureFormat } from './plugins/sign.ts';
import { database, tunnel as tunnelPostgres, type Database } from './plugins/postgres-tunnel.ts';
import { presignV4, signV4 } from './plugins/sigv4.ts';
import { workersSocket, type WorkersSocket } from './workers-socket.ts';

/** How a credential's values reach its upstream: in a header, a query parameter, a field of a form or JSON body, a segment of the path, Basic authentication, or an AWS signature. */
export type Inject =
  | { kind: 'header'; name: string; template: string }
  | { kind: 'query'; name: string; template: string }
  | { kind: 'form' | 'json'; name: string; template: string }
  | { kind: 'path'; template: string }
  | { kind: 'basic'; user: string; password: string }
  | ({ kind: 'sigv4' } & SigV4);

/** An AWS Signature Version 4 key pair, each a template, and where it signs for. */
export type SigV4 = { accessKeyId: string; secretAccessKey: string; sessionToken?: string; region: string; service: string };

/** A header the upstream reads its key from: `header('authorization', 'Bearer {OPENAI_API_KEY}')`, each `{KEY}` the environment's value. */
export function header(name: string, template: string): Inject {
  return { kind: 'header', name: name.toLowerCase(), template };
}

/** A query parameter the upstream reads its key from: `query('key', '{MAPS_API_KEY}')`. */
export function query(name: string, template: string): Inject {
  return { kind: 'query', name, template };
}

/**
 * A field of a form body (`application/x-www-form-urlencoded`) the upstream
 * reads its key from: `form('refresh_token', '{GATHER_REFRESH_TOKEN}')`. The
 * app sends the body with the handle as that field's value, once; coffre
 * puts the value in its place and leaves every other byte as it was. A
 * body of 64 KiB at most, read whole.
 */
export function form(name: string, template: string): Inject {
  return { kind: 'form', name, template };
}

/**
 * A field at the top of a JSON body's object the upstream reads its key
 * from, as a string: `json('secret', '{TURNSTILE_SECRET_KEY}')`. As `form`,
 * the handle is that field's value, once, and every other byte stays as it
 * was.
 */
export function json(name: string, template: string): Inject {
  return { kind: 'json', name, template };
}

/**
 * A segment of the path the upstream reads its key from, as Telegram's Bot
 * API does: `path('bot{TELEGRAM_BOT_TOKEN}')`. The app's SDK puts what it
 * holds for the key there (`/botcoffre_use_…/sendMessage`); coffre puts the
 * value in its place, percent-encoded, in the first segment under the
 * upstream that the template frames, after `methods` and `paths` have read
 * the path as the app sent it. A value a server might read as another path
 * (`/`, `..`, `?`, `%`, …) goes nowhere.
 */
export function path(template: string): Inject {
  return { kind: 'path', template };
}

/** HTTP Basic authentication: `basic('{TWILIO_SID}', '{TWILIO_TOKEN}')`. */
export function basic(user: string, password: string): Inject {
  return { kind: 'basic', user, password };
}

/**
 * The request signed again with an AWS key pair, for S3 and the like:
 * `sigv4({ accessKeyId: '{AWS_ACCESS_KEY_ID}', secretAccessKey:
 * '{AWS_SECRET_ACCESS_KEY}', region: 'eu-west-3', service: 's3' })`. The
 * app's SDK signs with the handle as its access key, and the proxy discards
 * that signature. Its payload hash stands: a literal SHA-256, which the
 * upstream checks against the body, or `UNSIGNED-PAYLOAD`. An aws-chunked
 * upload (`STREAMING-…`) and a presigned URL are refused: each signs with
 * the real key in a way the proxy cannot sign again.
 */
export function sigv4(keys: SigV4): Inject {
  return { kind: 'sigv4', ...keys };
}

/**
 * What the app holds in place of a credential's key, when its client checks
 * the key's shape before it sends it: a JWT whose claims it reads, or a
 * prefix it expects. Unless set, the handle as it is.
 */
export type Placeholder = { kind: 'jwt'; claims: readonly string[] } | { kind: 'prefix'; prefix: string };

/**
 * A placeholder shaped as a JWT, for a client that reads the token's claims
 * before it sends it, as DFNS's SDK reads its organization from
 * `https://custom/app_metadata`: `jwt({ claims: ['https://custom/app_metadata'] })`.
 * The app holds `header.payload.<handle>`, an unsigned header, and a payload
 * of the named claims, copied from the real token when the plan is made,
 * with `exp` the handle's end. The proxy takes the handle from the third
 * part and replaces the whole token with the real one.
 */
export function jwt(options: { claims?: readonly string[] } = {}): Placeholder {
  return { kind: 'jwt', claims: options.claims ?? [] };
}

/** A placeholder that starts as the real key does, for a client that checks it: `prefix('sk_test_')` gives `sk_test_coffre_use_…`. */
export function prefix(prefix: string): Placeholder {
  return { kind: 'prefix', prefix };
}

/**
 * One of a credential's `rules`: whether a request of these methods to a
 * path of this pattern goes on, `allow(…)`, or is refused, `deny(…)`; and,
 * of an allow, the JSON bodies it lets go on, `body`.
 */
export type Rule = { verdict: 'allow' | 'deny'; methods: '*' | readonly string[]; path: string; body?: BodyCheck };

/**
 * Whether an allow lets a request's JSON body go on: given the body and the
 * place the request comes from (`{ project: 'ops', environment: 'prod' }`,
 * a personal config's its environment's), `true` lets it, anything else (a
 * throw included) refuses it. The body it is given is what goes upstream:
 * the parsed JSON with numbers normalized as JSON.stringify writes them.
 * For example, `1e400` goes upstream as `null` and is checked as `null`.
 */
export type BodyCheck = (body: unknown, place: Place) => boolean;

/** A request's place, as a body check reads it. */
export type Place = { project: string; environment: string };

/** The place at `path` (`market/dev`), a personal config's (`market/dev@me`) its environment's. */
function placeOf(path: string): Place {
  const at = path.indexOf('/');
  return { project: path.slice(0, at), environment: path.slice(at + 1).replace(/@me$/, '') };
}

/**
 * A rule that lets requests of `methods` (`'GET'`, `['PATCH', 'DELETE']`, or
 * `'*'` for any) to paths of `pattern` go on: `allow('POST',
 * '/instances/{uuid}/snapshots')`. The pattern is the path under the
 * upstream, a segment at a time: a segment as written matches itself
 * exactly, as the app sent it, percent-encoding, case and all; `*` matches
 * any one segment but an empty one; `{uuid}` matches one UUID, written as
 * servers write them, lowercase and dashed (`8-4-4-4-12`); and `**`, last,
 * matches whatever follows, nothing included: `/instances/{uuid}/**` is the
 * instance and everything under it.
 *
 * With `body`, it lets only the JSON bodies `body` passes go on:
 * `allow('POST', '/instances/{uuid}/endpoints', { body: (spec) => … })`,
 * where which address an endpoint takes is in the body, and `body` is also
 * given the request's place, so each environment's may differ. Matched, it
 * decides as any rule does: a body it refuses is refused, never left to the
 * rules after it. The body is read whole, 64 KiB at most, `application/json`,
 * UTF-8 and not compressed, and parsed; what goes upstream is that value
 * written again (`JSON.stringify`), as `Content-Type: application/json`, and
 * `body` checks the value those bytes represent: a key the body gives twice, an
 * escape or a number JSON cannot hold reads upstream as `body` read it. A
 * credential whose key goes in the body, or signs it (`sigv4`), checks none.
 */
export function allow(methods: '*' | string | readonly string[], pattern: string, options: { body?: BodyCheck } = {}): Rule {
  return { verdict: 'allow', methods: methods === '*' ? '*' : typeof methods === 'string' ? [methods] : methods, path: pattern, ...(options.body === undefined ? {} : { body: options.body }) };
}

/**
 * A rule that refuses requests of `methods` to paths of `pattern`, as
 * `allow` reads them: `deny('*', '/instances/0d6f…/**')`. Where an id is
 * denied by name, the allows after it match ids with `{uuid}`, never `*`: a
 * server that also reads `0D6F…`, `{0d6f…}`, `urn:uuid:0d6f…` or the 32
 * digits alone as that id would otherwise let one of them past the deny.
 */
export function deny(methods: '*' | string | readonly string[], pattern: string): Rule {
  return { ...allow(methods, pattern), verdict: 'deny' };
}

/**
 * What a credential's requests leave through, in place of the global
 * `fetch`: a Workers VPC Service binding (`env.SCHUMAN_EGRESS`), a service
 * binding, or the deployment's own `{ fetch }`. It is given the request as
 * the proxy made it, real key and all, and its answer goes back to the app
 * as the upstream's would, redacted.
 */
export type Egress = { fetch(input: URL, init: RequestInit): Promise<Response> };

/** One credential: its upstream, how its keys reach it, and what of it a caller may ask. */
export type Credential = {
  /**
   * Where its requests go, `https://api.schumann.example/v1`: `/use/<name>/<path>` goes to `<upstream>/<path>`, and nowhere else.
   * Or one for each environment, by its name, where a provider's production has a host of its own:
   * `{ prod: 'https://api.yousign.app/v3', dev: 'https://api-sandbox.yousign.app/v3' }`, prod's key and the sandbox's under
   * one name. A request goes to its environment's, `prod`'s for `market/prod` (and a personal config's, `dev@me`, to
   * `dev`'s); one from an environment the map does not name, a fork's included, is refused before anything opens, so a
   * key never reaches another environment's host. Each may have its own base path.
   */
  upstream: string | Readonly<Record<string, string>>;
  inject: Inject;
  /**
   * @deprecated Gone in 0.9, and refused: `coffre run` sets no base URL.
   * The app's own config points at the proxy's stable URL for the
   * credential, `<publicUrl>/use/<name>`, the same for every environment.
   */
  baseUrl?: "gone in 0.9: point the app's own config at <publicUrl>/use/<name>, the proxy's stable URL for this credential";
  /** @deprecated Called `placeholder` in 0.10, and refused: rename it. */
  standIn?: 'called placeholder in 0.10: rename it';
  /**
   * @deprecated Gone in 0.10, and refused: mark each key plain instead
   * (`coffre set <env>/TWILIO_SID <sid> --plain`), which says it in the data,
   * for every environment and fork alike.
   */
  identifiers?: 'gone in 0.10: mark each key plain instead, coffre set <env>/<KEY> <value> --plain';
  /** The shape of what the app holds for its key, `jwt(…)` or `prefix(…)`, where a header, query, form, JSON or path rule carries that one key: the handle as it is, unless set. */
  placeholder?: Placeholder;
  /** The methods it may be used with, `['GET', 'POST']`; any, unless set. */
  methods?: readonly string[];
  /** The paths under `upstream` it may be used on, by prefix, `['/companies']`; any, unless set. */
  paths?: readonly string[];
  /**
   * Which requests it may be used for, by method and path, `[allow('GET',
   * '/instances/**'), deny('*', '/instances/<id>/**'), allow('*',
   * '/instances/{uuid}/**')]`: the first rule that matches decides, and a
   * request none matches is refused, so it is used for nothing the rules do
   * not name. Read with `methods` and `paths`, before anything opens, on
   * the path as the app sent it; its query is not read. With rules, a method
   * override is refused, as with `methods`. An allow with `body` holds the
   * JSON body too. Any request, unless set.
   */
  rules?: readonly Rule[];
  /**
   * What its requests leave through, for an upstream that lets in only
   * known addresses: `env.SCHUMAN_EGRESS`, a VPC Service binding whose
   * host is `upstream`'s. The global `fetch` unless set; named but missing
   * (a binding the Worker lacks is `undefined`), the configuration fails,
   * and never falls back to it.
   */
  egress?: Egress;
  /**
   * How often a workload may use it: `{ perMinute: 120, perDay: 20_000 }`, counted per workload by its
   * gate, in fixed windows on the clock; or, for a limit per workload, a
   * function of the service, `token:<name>`. Past one, 429 with
   * `Retry-After`, nothing sent, and one `workload.alert` per workload,
   * credential and window. No limit unless set; a person's handle is not
   * counted.
   */
  limit?: Limits;
};

/** How many uses of a credential or signer a workload makes, a minute and a day: each a whole number, at least 1, or no limit there. */
export type Limit = { perMinute?: number; perDay?: number };

/** A limit for every workload, or one per workload, a function of its service, `token:<name>` (undefined: none). */
export type Limits = Limit | ((service: string) => Limit | undefined);

/**
 * What a tunnel dials through, in place of the platform's TCP: a Workers
 * VPC Network binding (`env.REPLICA_NET`), whose `connect('10.0.1.5:5432')`
 * reaches a private network through a Cloudflare Tunnel, plaintext.
 */
export type Network = { connect(address: string): WorkersSocket | Promise<WorkersSocket> };

/** A database the proxy tunnels to: the key that holds its URL, the hosts that URL may name, and what it dials through. */
export type Tunnel = { kind: 'postgres'; key: string; hosts?: readonly string[]; connect?: Network };

/**
 * A Postgres database, reached through `coffre run`'s local listener and
 * coffre's tunnel: `postgres('DATABASE_URL', { hosts: ['db.acme.example'] })`.
 * The environment's `DATABASE_URL` is the real one, `postgres://…`, which
 * coffre logs in with; the app's is the listener's, with the handle as its
 * password. `hosts`, when set, are the only ones the URL may name.
 * Without them, the URL names its host by address, never by name: whoever
 * writes the value picks the name, and a name may resolve to a private
 * address. `insecureUpstreams` lifts this, as it lifts the rest.
 *
 * A database inside a private network, through a VPC Network binding:
 * `postgres('REPLICA_URL', { hosts: ['10.0.1.5'], connect: env.REPLICA_NET })`.
 * Then `hosts` is required, may name private addresses, and the URL says
 * `sslmode=disable`: the binding carries plaintext TCP only, and the last
 * leg, from the tunnel's connector to the database, stays inside that
 * network. Named but missing (a binding the Worker lacks is `undefined`),
 * the configuration fails, and never dials without it.
 */
export function postgres(key: string, options: { hosts?: readonly string[]; connect?: Network } = {}): Tunnel {
  return { kind: 'postgres', key, ...options };
}

/** A key coffre signs with for the app, which never holds it: a private key, `privateKey(…)`, or an HMAC secret, `hmac(…)`. */
export type Signer = { kind: 'private-key'; key: string; limit?: Limits } | Hmac;

/**
 * A private key the app signs with through coffre, `credential(name).sign(message)`:
 * `privateKey('DFNS_PRIVATE_KEY')`. The environment's value is a PKCS#8
 * PEM or raw base64 PKCS#8 DER, Ed25519, P-256 or RSA; the app holds the handle where it was, and
 * each signature is one use in the log. `limit`, as a credential's, counts
 * a workload's signatures: `privateKey('DFNS_PRIVATE_KEY', { limit: { perMinute: 10 } })`.
 */
export function privateKey(key: string, options: { limit?: Limits } = {}): Signer {
  return { kind: 'private-key', key, ...options };
}

export type { Encoding, HmacHash };

/** An HMAC (SHA-256 by default, or SHA-512) secret coffre signs or checks signatures with for the app: the key that holds it, how its signatures are written, and how often a workload may use it. */
export type Hmac = { kind: 'hmac'; key: string; encoding: Encoding; hash?: HmacHash; prefix?: string; keyEncoding?: Encoding; maxBytes?: number; hkdf?: boolean; multiVersion?: boolean; limit?: Limits };

/**
 * An HMAC (SHA-256 by default, or SHA-512 with `hash: 'sha512'`) secret the app never holds: an inbound webhook's, among
 * `verifiers`, which the app asks whether a signature is the secret's
 * (`credential(name).verify(body, signature)`), or a key of the app's own
 * among `signers`, which also signs (`credential(name).sign(message)`).
 * The key is the environment's value, as its UTF-8 bytes, or the bytes it
 * writes in `keyEncoding`, `hex`, `base64` or `base64url`: a value outside
 * its alphabet or padding is a 409, never signed with. With `hkdf: true`,
 * each sign or verify requires a printable ASCII `purpose` and derives a
 * domain-separated 32-byte subkey with HKDF-SHA256 inside coffre. With
 * `multiVersion: true`, unversioned `verify` checks every non-pruned live
 * version in constant time rather than `currentVersion` alone. The signature
 * is written in `encoding`, one of the same, after
 * `prefix`: `hmac('YOUSIGN_WEBHOOK_SECRET', { encoding: 'hex', prefix: 'sha256=' })`
 * checks Yousign's `x-yousign-signature-256`, and
 * `hmac('MONERIUM_WEBHOOK_SECRET', { encoding: 'base64', prefix: 'v1,', keyEncoding: 'base64' })`
 * one of Standard Webhooks' `v1,<base64>` signatures, its value the base64 after `whsec_`. `maxBytes` is the longest
 * message it signs or checks, 64 KiB unless set. A message goes as JSON up
 * to 1 MiB (about 5 ms of CPU, of a Worker's 10 ms on the Free plan); a
 * signer's longer one goes raw, its bytes as the request's body, never
 * held (`signRaw`), up to `MAX_RAW_MESSAGE_BYTES`: SumSub's document
 * upload, `hmac('SUMSUB_SECRET_KEY', { encoding: 'hex', maxBytes: 11 * 1024 * 1024 })`.
 * A verifier checks JSON alone, 1 MiB at most: a webhook's body is small.
 * `limit`, as a credential's.
 */
export function hmac(key: string, options: { encoding: Encoding; hash?: HmacHash; prefix?: string; keyEncoding?: Encoding; maxBytes?: number; hkdf?: boolean; multiVersion?: boolean; limit?: Limits }): Hmac {
  return { kind: 'hmac', key, ...options };
}

/** An AES-256-GCM key coffre encrypts and decrypts with for the app: the key that holds it, how its value writes the 32 bytes, and how much it takes. */
export type Cipher = { kind: 'aes-gcm'; key: string; keyEncoding: Encoding; maxBytes?: number; hkdf?: boolean; limit?: Limits };

/**
 * An AES-256-GCM key the app never holds, among `ciphers`: `credential(name).encrypt(plaintext, aad?)` and
 * `.decrypt({ iv, ciphertext, tag }, aad?)`. The key is exactly 32 bytes, written in `keyEncoding`, `hex`, `base64` or
 * `base64url`: `aesGcm('BILLING_TOKEN_KEY', { keyEncoding: 'hex' })`. With `hkdf: true`, each encrypt or decrypt
 * requires a printable ASCII `purpose` and derives a domain-separated 32-byte subkey with HKDF-SHA256 inside coffre;
 * otherwise coffre derives nothing. `maxBytes` is the longest plaintext with its AAD, 64 KiB
 * unless set, 1 MiB at most; `limit`, as a credential's.
 */
export function aesGcm(key: string, options: { keyEncoding: Encoding; maxBytes?: number; hkdf?: boolean; limit?: Limits }): Cipher {
  return { kind: 'aes-gcm', key, ...options };
}

export type ProxyOptions = {
  /** By name, as the proxy's URLs say it: lowercase letters, digits and dashes. */
  credentials?: Record<string, Credential>;
  /** Databases, by name as credentials are, which `coffre run` tunnels to: `{ db: postgres('DATABASE_URL', { hosts: ['db.acme.example'] }) }`. */
  tunnels?: Record<string, Tunnel>;
  /** Private keys and HMAC secrets, by name as credentials are, that coffre signs with for the app: `{ 'dfns-key': privateKey('DFNS_PRIVATE_KEY') }`. */
  signers?: Record<string, Signer>;
  /** HMAC secrets, by name as credentials are, that coffre checks signatures with for the app, and never signs with: an inbound webhook's, `{ yousign: hmac('YOUSIGN_WEBHOOK_SECRET', { encoding: 'hex', prefix: 'sha256=' }) }`. */
  verifiers?: Record<string, Hmac>;
  /** AES-256-GCM keys, by name as credentials are, that coffre encrypts and decrypts with for the app: `{ 'billing-tokens': aesGcm('BILLING_TOKEN_KEY', { keyEncoding: 'hex' }) }`. */
  ciphers?: Record<string, Cipher>;
  /**
   * How often an open tunnel asks the vault whether its handle still
   * stands, ending when it does not: 60 seconds unless set. A workload's
   * tunnel asks every two thirds of this or of 15 seconds, whichever is
   * less, so a freeze or a revocation ends it within 15.
   */
  recheckSeconds?: number;
  /**
   * @deprecated Gone in 0.10, and refused: each key says who sees it now. A
   * person's app holds as they are the values they may read; mark sensitive
   * those it must use only through the proxy (`coffre mark <env> sensitive`).
   */
  expose?: 'gone in 0.10: a person\'s app holds the values they may read; mark the rest sensitive, coffre mark <env> sensitive';
  /**
   * The environments whose keys each person gets a value of their own for,
   * by exact path, and which keys: `{ 'backend/local': 'all' }`. A person's
   * use of one reads their personal config of it (`backend/local@me`, or
   * the environment while they have none), and a key their app would go
   * without, which its current value's recipe made (`coffre set …
   * --generate`), `coffre run` generates into that personal config, by the
   * same recipe, once: their app's own encryption or webhook key, kept for
   * their next runs. For a local environment, never a real one: a value
   * made this way protects nothing but the person's own data.
   */
  generate?: Record<string, 'all' | readonly string[]>;
  /** Upstreams over plain HTTP, and at private, loopback or link-local addresses: for local fakes in development, never in production. */
  insecureUpstreams?: boolean;
  /**
   * @deprecated Read and ignored through 0.16: the proxy keeps no value, and each request asks the vault,
   * whose memory (`memorySeconds`) is the only one. What a deployment set it
   * to for outages is the vault's `outageSeconds` now.
   */
  cacheSeconds?: number;
};

const NAME = /^[a-z][a-z0-9-]{0,31}$/;
const KEY = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
/** A key a rule's template names, `{SCHUMANN_API_KEY}`. */
const TEMPLATE_KEY = /\{([A-Za-z_][A-Za-z0-9_]{0,127})\}/g;
/** A handle, wherever the app put it: alone, or inside a header the upstream's own scheme frames. */
const HANDLE = /coffre_use_[A-Za-z0-9_-]{43}/;
/** A request's body that declares no digest is read whole before it is sent on: an API call's, not an upload's. */
const MAX_BODY_BYTES = 16 * 1024 * 1024;
/** A body a form or JSON rule fills a field of is read whole, and parsed: a token refresh's or a siteverify's, never an upload's. */
const MAX_FIELD_BODY = 64 * 1024;
/**
 * And it holds a few fields, a siteverify's four: past this many, or nested
 * this deep, it is refused before it is parsed, so a body made to cost the
 * most, 65,000 empty pairs, costs no more than a real one, unauthenticated.
 */
const MAX_FIELDS = 256;
const MAX_DEPTH = 32;
/** An AWS-signed upload streams through, up to S3's own limit for one request; past it, a multipart upload's parts each pass. */
const MAX_STREAM_BYTES = 5 * 1024 ** 3;
const HANDLE_LENGTH = 'coffre_use_'.length + 43;
/**
 * The longest message `sign` and `verify` take, raw, unless an `hmac()`
 * says `maxBytes`: an inbound webhook's body. Equisafe's largest in 90 days
 * of production was DFNS's, 5,234 bytes, and this is twelve times that. What asks carries the
 * message as base64url, in JSON beside the rest.
 */
const MESSAGE_BYTES = 64 * 1024;
/**
 * The most an `hmac()`'s `maxBytes` may say: the body read before anyone is
 * authenticated (the proxy reads a request to compute up to what the
 * longest message takes) stays a fraction of a request through a
 * credential's, and the CPU within a Worker's Free plan.
 */
const MAX_MESSAGE_BYTES = 1024 * 1024;
const MAX_BATCH_ITEMS = 256;
/**
 * The longest message an `hmac()` signer's `maxBytes` may take, raw (`signRaw`): what 20 ms of a request's CPU holds of
 * the signing's own work, two passes of SHA-256 over the message (the HMAC's and a workload's `Content-Digest` check),
 * 1.2 ms per MiB, past about 4 ms of every request's: (20 − 4) ÷ 1.2, about 13 MiB, rounded down. SumSub's document
 * upload is 10.1 MiB at most.
 */
const MAX_RAW_MESSAGE_BYTES = 12 * 1024 * 1024;
/**
 * What a raw message is read in, into one buffer used again: workerd hands a body in parts of 4 KiB, each read a turn of
 * the isolate's, and its own `readAtLeast` into 64 KiB cost the isolate 35 ms at 10 MiB against 53 ms part by part.
 */
const RAW_PART_BYTES = 64 * 1024;
/** What `binary` decodes bytes widened to UTF-16 units with: before anything below calls it. */
const UTF16 = new TextDecoder('utf-16le');
/** What heads a JWT placeholder: no signature, which the third part, the handle, takes the place of. */
const UNSIGNED = base64url(new TextEncoder().encode('{"alg":"none","typ":"JWT"}'));
/** Values shorter than this are not redacted from answers: too short to tell from the text around them. */
const MIN_REDACTED = 8;
const REDACTED = '[redacted by coffre]';
/** Headers about one hop, and those that would tell the upstream about coffre's caller, its cookies or its handle. */
const DROPPED = new Set([
  'host', 'connection', 'keep-alive', 'proxy-connection', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade',
  'cookie', 'content-length', 'expect', 'x-coffre-handle', 'forwarded', 'x-real-ip', 'cdn-loop', 'true-client-ip',
]);
const DROPPED_ANSWER = new Set(['connection', 'keep-alive', 'transfer-encoding', 'upgrade', 'set-cookie', 'content-length', 'content-encoding', 'trailer']);

/**
 * `shape`: what a shaped placeholder's slot must be, the handle its one group; a path rule's is always one, the bare
 * handle in the key's place without a placeholder. `framed`: a path rule's template, the text around its key.
 */
/** The options accepted by the original plugin API. */
export type CredentialProxyOptions = ProxyOptions & { credentials: Record<string, Credential> };

type Resolved = Credential & { name: string; base: URL | Map<string, URL>; keys: string[]; shape?: RegExp; framed?: { before: string; after: string }; ruled?: readonly Ruled[] };

/**
 * A `path()` rule's template: one segment, its key once, `bot{TELEGRAM_BOT_TOKEN}`. The text around the key goes out as
 * written, so it is a segment's own characters (RFC 3986's pchar) but `%` and `;`, which a server behind may read as
 * another: letters, digits and -._~!$&'()*+,=:@.
 */
const PATH_TEMPLATE = /^([A-Za-z0-9._~!$&'()*+,=:@-]*)\{([A-Za-z_][A-Za-z0-9_]{0,127})\}([A-Za-z0-9._~!$&'()*+,=:@-]*)$/;

/**
 * Where a `path()` rule's key goes in a path under the upstream, as the app sent it (`/botcoffre_use_…/sendMessage`):
 * the index, in its segments split at `/`, of the first that the template frames, decoded once, at least one character
 * between; -1 for none. What the app sent, never the value, decides it.
 *
 *   bot{T}, /botcoffre_use_…/sendMessage             1
 *   bot{T}, /file/botcoffre_use_…/photos/file_0.jpg  2
 *   bot{T}, /getMe                                   -1
 */
function pathSlot({ before, after }: { before: string; after: string }, relative: string): number {
  const segments = relative.split('/');
  for (let at = 1; at < segments.length; at++) {
    const decoded = bytesOf(segments[at]!);
    if (decoded.length > before.length + after.length && decoded.startsWith(before) && decoded.endsWith(after)) return at;
  }
  return -1;
}

/**
 * A value as the part of a path segment a `path()` rule puts it in: percent-encoded, but letters, digits, -._~ and `:`
 * (Telegram's `123456789:AAE…` goes as it is). Null for one a server behind might read as another path however it is
 * encoded: empty, or holding `/`, `\`, `?`, `#`, `%`, `;`, `..`, whitespace or a control character.
 */
function pathValue(value: string): string | null {
  if (value === '' || /[/\\?#%;\s\u0000-\u001f\u007f]/.test(value) || value.includes('..')) return null;
  try {
    return encodeURIComponent(value).replace(/[!'()*]/g, (char) => `%${char.charCodeAt(0).toString(16).toUpperCase()}`).replaceAll('%3A', ':');
  } catch {
    // A lone surrogate, which no UTF-8 holds.
    return null;
  }
}

type CodeOnly = { egress?: Egress; connect?: Network; limit?: Exclude<Limits, Limit>; bodies?: readonly (BodyCheck | undefined)[] };

type Compiled = { definition: Definition } & (
  | { kind: 'credential'; value: Resolved }
  | { kind: 'tunnel'; value: Tunnel }
  | { kind: 'signer'; value: Signer }
  | { kind: 'verifier'; value: Hmac }
  | { kind: 'cipher'; value: Cipher }
);

export function definitionOf(input: unknown, options: Pick<ProxyOptions, 'insecureUpstreams'>, codeOnly?: CodeOnly): Compiled {
  const definition = parseDefinition(input);
  const { name } = definition;
  const insecure = options.insecureUpstreams === true;
  const limit = codeOnly?.limit ? { limit: codeOnly.limit } : {};
  switch (definition.kind) {
    case 'credential': {
      const { inject } = definition;
      if (!codeOnly) {
        if (inject.kind === 'basic' && !keyReference.test(inject.password)) throw new Error('a stored Basic password must be a {KEY} placeholder');
        if (inject.kind === 'sigv4' && !keyReference.test(inject.secretAccessKey)) throw new Error('a stored SigV4 secretAccessKey must be a {KEY} placeholder');
        if (inject.kind === 'sigv4' && inject.sessionToken !== undefined && !keyReference.test(inject.sessionToken)) throw new Error('a stored SigV4 sessionToken must be a {KEY} placeholder');
      }
      const credential: Credential = { ...definition, ...limit };
      if (codeOnly && 'egress' in codeOnly) credential.egress = codeOnly.egress;
      if (codeOnly?.bodies) credential.rules = definition.rules?.map((rule, i) => ({ ...rule, body: codeOnly.bodies?.[i] }));
      return { definition, kind: 'credential', value: resolve(name, credential, insecure) };
    }
    case 'tunnel': {
      const tunnel: Tunnel = { ...definition, kind: 'postgres' };
      if (codeOnly && 'connect' in codeOnly) tunnel.connect = codeOnly.connect;
      return { definition, kind: 'tunnel', value: checkTunnel(name, tunnel, insecure) };
    }
    case 'signer': return { definition, kind: 'signer', value: checkSigner(name, { ...definition.signer, ...limit }, definition.kind) };
    case 'verifier': return { definition, kind: 'verifier', value: checkSigner(name, { ...definition.verifier, ...limit }, definition.kind) };
    case 'cipher': return { definition, kind: 'cipher', value: checkSigner(name, { ...definition.cipher, ...limit }, definition.kind) };
  }
}

/** Adapt deployment maps, separating executable fields before parsing their data. */
function codeDefinitions(options: ProxyOptions): Compiled[] {
  const definitions: Compiled[] = [];
  for (const [name, credential] of Object.entries(options.credentials ?? {})) {
    if (credential.baseUrl !== undefined) {
      throw new Error(`credentialProxy: ${name}'s baseUrl is gone in 0.9, and \`coffre run\` no longer sets ${String(credential.baseUrl)}: point the app's own config at the proxy's stable URL for ${name}, <publicUrl>/use/${name}, the same for every environment`);
    }
    if (credential.standIn !== undefined) throw new Error(`credentialProxy: ${name}'s standIn is called placeholder in 0.10: rename it`);
    if (credential.identifiers !== undefined) {
      throw new Error(`credentialProxy: ${name}'s identifiers are gone in 0.10: mark each key plain instead, coffre set <env>/<KEY> <value> --plain, and remove identifiers`);
    }
    const { egress, rules, limit, ...data } = credential;
    if ('name' in data || 'kind' in data) throw new Error(`credentialProxy: credentials.${name} specifies its name and kind in the deployment map`);
    const code: CodeOnly = 'egress' in credential ? { egress } : {};
    if (typeof limit === 'function') code.limit = limit;
    if (Array.isArray(rules)) code.bodies = rules.map((rule) => rule?.body);
    const serialRules = Array.isArray(rules) ? rules.map((rule) => {
      if (!rule || typeof rule !== 'object' || !('body' in rule)) return rule;
      const { body: _body, ...data } = rule;
      return data;
    }) : rules;
    definitions.push(definitionOf({ ...data, name, kind: 'credential', rules: serialRules, limit: code.limit ? undefined : limit }, options, code));
  }
  for (const [name, tunnel] of Object.entries(options.tunnels ?? {})) {
    const { kind, connect, ...data } = tunnel;
    if ('name' in data) throw new Error(`credentialProxy: tunnels.${name} specifies its name in the deployment map`);
    if (kind !== 'postgres') throw new Error(`credentialProxy: tunnel ${name} is postgres(…), the only kind there is`);
    definitions.push(definitionOf({ ...data, kind: 'tunnel', name }, options, 'connect' in tunnel ? { connect } : {}));
  }
  for (const kind of ['signer', 'verifier', 'cipher'] as const) {
    for (const [name, value] of Object.entries(options[`${kind}s`] ?? {})) {
      const { limit, ...data } = value;
      const code = typeof limit === 'function' ? { limit } : {};
      definitions.push(definitionOf({ kind, name, [kind]: { ...data, limit: code.limit ? undefined : limit } }, options, code));
    }
  }
  return definitions;
}

function collecting() {
  const credentials = new Map<string, Resolved>();
  const tunnels = new Map<string, Tunnel>();
  const signers = new Map<string, Signer>();
  const verifiers = new Map<string, Hmac>();
  const ciphers = new Map<string, Cipher>();
  const names = new Map<string, string>();
  const placeholders = new Map<string, { name: string; shape?: string }>();
  function add(entry: Compiled) {
    const { name } = entry.definition;
    const previous = names.get(name);
    if (previous !== undefined) throw new Error(`credentialProxy: ${name} names a ${previous} and a ${entry.kind}`);
    const keys = entry.kind === 'credential' ? entry.value.keys : entry.kind === 'tunnel' ? [] : [entry.value.key];
    const shape = entry.kind === 'credential' ? JSON.stringify(entry.value.placeholder) : undefined;
    for (const key of keys) {
      const other = placeholders.get(key);
      if (other && other.shape !== shape) throw new Error(`credentialProxy: ${other.name} and ${name} read ${key} with different placeholders, and the app holds one value for it`);
    }
    names.set(name, entry.kind);
    for (const key of keys) placeholders.set(key, { name, shape });
    switch (entry.kind) {
      case 'credential': credentials.set(name, entry.value); break;
      case 'tunnel': tunnels.set(name, entry.value); break;
      case 'signer': signers.set(name, entry.value); break;
      case 'verifier': verifiers.set(name, entry.value); break;
      case 'cipher': ciphers.set(name, entry.value); break;
    }
  }
  function maps() {
    const messageBytes = Math.min(Math.max(...[...signers.values(), ...verifiers.values(), ...ciphers.values()].map(longest), MESSAGE_BYTES), MAX_MESSAGE_BYTES);
    return { credentials, tunnels, signers, verifiers, ciphers, messageBytes };
  }
  return { add, maps };
}

export function proxyOf(definitions: readonly Compiled[]) {
  const set = collecting();
  definitions.forEach(set.add);
  return set.maps();
}

// Shared across copies of the package (a deployment may bundle a plugin separately).
const proxyPlugin = Symbol.for('@coffre/server/credential-proxy');
type ProxyConfig = {
  code: readonly Compiled[];
  compile(input: unknown): Compiled;
  invalidate(scope: readonly CoffrePlugin[]): void;
};

export function proxyConfig(plugins: readonly CoffrePlugin[]): ProxyConfig {
  const plugin = plugins.find(isCredentialProxy);
  if (!plugin) throw new Error('the deployment has no credential proxy');
  return (plugin as CoffrePlugin & { [proxyPlugin]: ProxyConfig })[proxyPlugin];
}

export function mergeProxyRows(config: ProxyConfig, rows: readonly ProxyRow[]) {
  const set = collecting();
  config.code.forEach(set.add);
  const entries = [...config.code];
  const stored = new Map<string, ProxyRow>();
  for (const row of rows) {
    try {
      if (createHash('sha256').update(row.definition).digest('hex') !== row.digest) throw new Error('digest mismatch');
      const entry = config.compile(JSON.parse(row.definition));
      if (entry.definition.name !== row.name) throw new Error('name mismatch');
      set.add(entry);
      entries.push(entry);
      stored.set(row.name, row);
    } catch {
      console.warn('skipping invalid or conflicting stored proxy route', row.name);
    }
  }
  return { entries, stored, maps: set.maps() };
}

export function isCredentialProxy(plugin: CoffrePlugin): boolean {
  return Object.hasOwn(plugin, proxyPlugin);
}

export function credentialProxy(options: CredentialProxyOptions): CoffrePlugin {
  return proxyRoutes(options);
}

/** Construct routes from the deployment and an optional snapshot of stored definitions. */
export function proxyRoutes(options: ProxyOptions, rows: readonly unknown[] = []): CoffrePlugin {
  const code = [...codeDefinitions(options), ...rows.map((row) => definitionOf(row, options))];
  const maps = proxyOf(code);
  if (options.expose !== undefined) {
    throw new Error("credentialProxy: expose is gone in 0.10, as each key says who sees it: a person's app holds as they are the values they may read. Remove expose, and mark sensitive the keys no person may read (coffre mark <env> sensitive)");
  }
  const generate = checkListed('generate', options.generate ?? {});
  const recheckMs = (options.recheckSeconds ?? 60) * 1000;
  if (!(recheckMs > 0 && recheckMs <= 3_600_000)) throw new Error('credentialProxy: recheckSeconds is above 0, an hour at most');
  // Read and ignored through 0.16: the vault's memory is the only one.
  const cacheMs = (options.cacheSeconds ?? 60) * 1000;
  if (!Number.isFinite(cacheMs) || cacheMs < 0 || cacheMs > 3_600_000) throw new Error('credentialProxy: cacheSeconds is between 0 and 3600');
  const proxy: Proxy = { ...maps, insecure: options.insecureUpstreams === true, generate, recheckMs, groups: new Map() };
  type Snapshot = { at: number; proxy: Proxy; stored: Map<string, ProxyRow>; digest: string };
  const snapshots = new WeakMap<readonly CoffrePlugin[], { value?: Snapshot; refreshAt: number }>();
  const config: ProxyConfig = { code, compile: (row) => definitionOf(row, options), invalidate: (scope) => snapshots.delete(scope) };
  async function current(coffre: PluginContext) {
    const reader = coffre[proxyReader];
    if (!reader) return { proxy, coffre };
    const { scope } = reader;
    let cache = snapshots.get(scope);
    if (!cache) snapshots.set(scope, cache = { refreshAt: 0 });
    const cached = cache.value;
    const slot = cache;
    const read = async () => {
      const rows = await reader.read();
      const { maps, stored } = mergeProxyRows(config, rows);
      const next = { at: Date.now(), proxy: { ...proxy, ...maps, stored }, stored, digest: proxyRoutesDigest(rows) };
      // An invalidation detaches this slot. A slower concurrent read cannot overwrite its successor.
      if (slot.value === cached) slot.value = next;
      return next;
    };
    const now = Date.now();
    if (cached && now - Math.max(cached.at, slot.refreshAt) >= 5000) {
      slot.refreshAt = now;
      reader.track(read().catch(() => { console.warn('proxy route refresh failed'); }));
    }
    const snapshot = cached ?? await read();
    function confirm(routes: string | undefined) {
      if (routes !== snapshot.digest) {
        config.invalidate(scope);
        throw new CoffreError(503, 'unavailable', 'the proxy routes changed; retry the request', 'route_changed');
      }
    }
    async function checked<T>(answer: Promise<T>) {
      try { return await answer; } catch (error) {
        if (error instanceof CoffreError && error.reason === 'route_changed') config.invalidate(scope);
        throw error;
      }
    }
    const confirmed: PluginContext = {
      ...coffre,
      use: (caller, ask) => checked(coffre.use(caller, { ...ask, route: snapshot.stored.get(ask.upstream.credential)?.digest })),
      stands: (caller, ask) => checked(coffre.stands(caller, { ...ask, route: snapshot.stored.get(ask.upstream)?.digest })),
      held: async (caller, path) => { const held = await checked(coffre.held(caller, path)); confirm(held.routes); return held; },
      expose: async (caller, ask) => { const exposed = await checked(coffre.expose(caller, ask)); confirm(exposed.routes); return exposed; },
    };
    return { proxy: snapshot.proxy, coffre: confirmed };
  }
  const plugin: CoffrePlugin = {
    name: 'credential-proxy',
    reservedProjectSlugs: new Set(maps.credentials.keys()),
    routes: {
      prefix: ['/use', '/compute'],
      fetch: async (request, coffre) => {
        try {
          const snapshot = await current(coffre);
          return await serve(request, snapshot.coffre, snapshot.proxy);
        } catch (error) {
          if (error instanceof CoffreError) return relayed(error);
          throw error;
        }
      },
      socket: async (request, coffre) => {
        try {
          const snapshot = await current(coffre);
          return await open(request, snapshot.coffre, snapshot.proxy);
        } catch (error) {
          if (error instanceof CoffreError) return relayed(error);
          throw error;
        }
      },
    },
  };
  return Object.assign(plugin, { [proxyPlugin]: config });
}

type Proxy = ReturnType<typeof proxyOf> & {
  stored?: Map<string, ProxyRow>;
  insecure: boolean;
  generate: Map<string, 'all' | readonly string[]>;
  recheckMs: number;
  /**
   * The open tunnel sessions, by handle or workload session, environment
   * and tunnel, each group checked as one (`watch`): the plugin's, so an
   * object's or a process's. Settled values and timers only.
   */
  groups: Map<string, Group>;
};

/** A credential's values, opened, and which keys of it are plain, no secret: what the answer's redaction leaves as it is. */
type Opened = { values: Record<string, string>; plain: readonly string[] };

async function serve(request: Request, coffre: PluginContext, proxy: Proxy): Promise<Response> {
  const url = new URL(request.url);
  // The raw segments after `/use`: the place and credential decoded, the rest sent on as the app wrote it.
  const [, prefix, ...raw] = url.pathname.split('/');
  if (prefix === 'compute' && request.method !== 'POST') return failure(405, 'POST only');
  if (raw.length === 0 || (raw.length === 1 && raw[0] === '')) {
    // What `coffre run` asks first: whether this instance has the proxy. It holds no secret.
    if (request.method === 'GET') return answer({ proxy: 'coffre', credentials: [...proxy.credentials.keys()] });
    // A workload that reaches one environment presigns and signs without naming it.
    return request.method === 'POST' ? compute(request, coffre, proxy, null) : failure(405, 'GET only');
  }
  let place: string[];
  try {
    place = raw.slice(0, 3).map(decodeURIComponent);
  } catch {
    return failure(400, 'the path is not valid percent-encoding');
  }
  if (prefix === 'compute') {
    if (place.length !== 2 || place.some((part) => !part || part.includes('/'))) return failure(404, 'name /compute or /compute/<project>/<environment>');
    return compute(request, coffre, proxy, place.join('/'));
  }
  const stable = proxy.credentials.get(place[0]!);
  // A raw sign, `POST /use/<a>/<b>` whose body is the message (octet-stream): no handle is ever looked for in that body,
  // and `signRaw` refuses before a byte of it is read.
  const rawSign = raw.length === 2 && request.method === 'POST' && isRaw(request);
  // A workload's: `/use/<credential>/<path>` whenever `<credential>` is one, for the one environment it reaches, and
  // `/use/<project>/<env>/<credential>/<path>` otherwise. Nothing tells a session's environments by name before its
  // one statement, so the URL alone decides; a handle's are below.
  const named = stable === undefined && raw.length >= 3 ? proxy.credentials.get(place[2]!) : undefined;
  if (stable !== undefined || named !== undefined) {
    const used = await workloadForward(request, coffre, proxy, stable !== undefined ? null : `${place[0]}/${place[1]}`, (stable ?? named)!, raw.slice(stable !== undefined ? 1 : 3), url.search);
    if (used !== null) return used;
  }
  // A form or JSON rule's body, as the stable URL read it to find the handle: what the route then sends, read once.
  const peeked = new Map<Resolved, Fillable>();
  // `/use/<credential>/<path>`, the stable URL, for the environment the handle was made for; unless `<a>/<b>` is an
  // environment the handle was made for, which `/use/<project>/<env>/…` names below. Never a guess: the URL and the handle decide.
  if (stable !== undefined) {
    const named = place[2] === undefined ? undefined : proxy.credentials.get(place[2]);
    // A form or JSON rule's refusal of the body, which says more than that no handle came: the named credential's, if both refuse.
    let refused: Response | null = null;
    // Each by its own path under its upstream, `rest`: `/use/bots/bot<handle>/getMe` is `/bot<handle>/getMe` to `bots`.
    const found = async (credential: Resolved, rest: string[]) => {
      // Never a raw sign's body: the handle it needs is its Bearer, outside the body.
      const read = rawSign ? null : await peekField(request, credential);
      if (read instanceof Response) refused = read;
      else if (read !== null) peeked.set(credential, read);
      return handleIn(request, credential, url, `/${rest.join('/')}`, read instanceof Response ? null : (read?.field.value ?? null));
    };
    const handle = (await found(stable, raw.slice(1))) ?? (named === undefined ? null : await found(named, raw.slice(3))) ?? HANDLE.exec(bearer(request) ?? '')?.[0] ?? null;
    if (handle === null) return refused ?? failure(401, `send the handle \`coffre run\` gave your app where ${stable.name} takes its key, or as x-coffre-handle`);
    // The row's places, unchecked: where to ask. Whether the handle reaches the one asked about is the vault's to say.
    const { paths } = await coffre.handle(handle);
    if (raw.length === 1 || !paths.includes(`${place[0]}/${place[1]}`)) {
      // As many as it was made for, a deleted one too: what the handle names decides, never what is left of it.
      const live = paths.filter((path) => path !== null);
      if (paths.length > 1) {
        const urls = live.map((path) => `${coffre.publicUrl}/use/${path}/${stable.name}`).join(' or ');
        return failure(409, `this handle stands in for ${paths.length} environments, and the stable URL is for a run of one: name it${live.length === 0 ? '' : `, ${urls}`}`);
      }
      if (live.length === 0) return failure(409, 'the environment this handle was made for is gone');
      return forward(request, coffre, proxy, live[0]!, stable, raw.slice(1), url.search, peeked.get(stable));
    }
  }
  if (raw.length === 2) {
    if (request.method === 'POST') return compute(request, coffre, proxy, `${place[0]}/${place[1]}`);
    if (request.method !== 'GET') return failure(405, 'GET for the plan, POST to presign or sign');
    return plan(request, coffre, proxy, `${place[0]}/${place[1]}`);
  }
  if (raw.length < 3) return failure(404, 'name /use/<credential>/<path>, or /use/<project>/<environment>/<credential>/<path>');
  const credential = proxy.credentials.get(place[2]!);
  if (credential === undefined && proxy.tunnels.has(place[2]!)) return failure(426, `${place[2]} is a tunnel, a WebSocket \`coffre run\` opens for the app's database driver`);
  if (credential === undefined && proxy.signers.has(place[2]!)) return failure(404, `${place[2]} is a signer, which reaches no upstream: credential(${JSON.stringify(place[2])}).sign(message)`);
  if (credential === undefined && proxy.verifiers.has(place[2]!)) return failure(404, `${place[2]} is a verifier, which reaches no upstream: credential(${JSON.stringify(place[2])}).verify(message, signature)`);
  if (credential === undefined && proxy.ciphers.has(place[2]!)) return failure(404, `${place[2]} is a cipher, which reaches no upstream: credential(${JSON.stringify(place[2])}).encrypt(plaintext)`);
  if (credential === undefined) return failure(404, `this instance has no credential ${JSON.stringify(place[2])}: its deployment's credentialProxy names them`);
  return forward(request, coffre, proxy, `${place[0]}/${place[1]}`, credential, raw.slice(3), url.search, peeked.get(credential));
}

/** A plan's bearer, a handle whole: a person's session or token reads its own values through the API, never here. */
const WHOLE_HANDLE = new RegExp(`^${HANDLE.source}$`);

/**
 * What `coffre run` gives the app for an environment: each credential whose keys the environment holds, its keys as
 * the handle, or the placeholder its client checks; the values its person
 * reads, plain ones and secrets as they are, never a sensitive one, and
 * never one a credential covers but a plain one its rule leaves no slot of
 * the handle in; each signer's, verifier's and cipher's key as the handle,
 * and its name where `credential(name)` finds it; each tunnel, for its key,
 * the URL `coffre run`'s listener stands in for; and every key the
 * environment holds that none of these covers, a sensitive one, or one its
 * person only uses, in `left`, for `coffre run` to say.
 *
 * Two calls to the vault and no statement: `held`, a peek, which says each key the handle may use and its
 * nature and opens nothing; then one `expose` of the keys the app is
 * handed, which opens and logs them alone, so a covered secret is never
 * opened. Each value is placed by the nature the use opened it under, not
 * the peek's: a key the peek saw plain that opens a secret, under a
 * credential, stays its placeholder, its value dropped. A credential with a
 * JWT placeholder adds its own use and the handle's row (`shaped`).
 *
 * In an environment the deployment generates values for (`generate`), the
 * plan reads the person's personal config of it (`readOf`), and names in
 * `generate` each key the app goes without whose value a recipe made, for
 * `coffre run` to write a value of the person's own by it, into that
 * config, over the version the peek saw (`replaces`), so that of two runs
 * at once one writes and the other is refused (409 `stale`). The peek says
 * all of it, so the map costs nothing more. Never a key held in the
 * person's own config sensitive: theirs, which the app goes without (R18).
 */
async function plan(request: Request, coffre: PluginContext, proxy: Proxy, path: string): Promise<Response> {
  // A workload's proof signs the request's content as every request under /use does: here, no body.
  const caller = await workloadOf(request, coffre, { place: path, body: await bodyDigest(new Uint8Array(0)) });
  if (caller instanceof Response) return caller;
  // A Worker over a service binding uses credentials through coffre, and is handed no value, a plain one included.
  if (caller !== null && coffre.bound) return failure(403, 'a call over a service binding uses credentials through coffre and is handed no values: it has no plan', 'bound');
  if (caller !== null) return answering(caller, () => workloadPlan(coffre, proxy, caller, caller.path ?? path));
  const handle = bearer(request);
  if (handle === null || !WHOLE_HANDLE.test(handle)) return failure(401, 'send the handle `coffre run` made as a bearer token');
  // A person's personal config of an environment the deployment generates for, or the environment while they have none.
  const read = readOf(proxy, path);
  const { personal, items: held } = await coffre.held(handle, read);
  // What the handle may use, by the nature its rows say: what chooses which keys to open, and nothing more.
  const usable = new Map(held.flatMap((item) => ('refused' in item ? [] : [[item.key, item.nature] as const])));
  const holds = (key: string) => usable.has(key);
  const using = [...proxy.credentials.values()].filter((credential) => credential.keys.every(holds));
  const signers = keyed(proxy).filter(([, signer]) => holds(signer.key));
  const tunnels = [...proxy.tunnels].filter(([, tunnel]) => holds(tunnel.key));
  const covered = new Set([...using.flatMap((credential) => credential.keys), ...signers.map(([, signer]) => signer.key), ...tunnels.map(([, tunnel]) => tunnel.key)]);
  // What the proxy fills in itself, never the value the environment holds: a tunnel's URL, a signer's handle, and a
  // credential's plain keys where giving them would leave the handle nowhere the proxy finds it (S3's access key id, which
  // the SDK sends as `Credential=`, or every key of a header's). Those stay placeholders, as secrets do.
  const plain = new Set([...usable].filter(([, nature]) => nature === 'plain').map(([key]) => key));
  const filled = new Set([...signers.map(([, signer]) => signer.key), ...tunnels.map(([, tunnel]) => tunnel.key), ...using.filter((credential) => !carriesHandle(credential.inject, plain)).flatMap((credential) => credential.keys)]);
  // A plain value is no secret, wherever it is held; a secret no credential covers, its person reads where it is held.
  const asked = [...usable].filter(([key, nature]) => (nature === 'plain' && !filled.has(key)) || (nature !== 'sensitive' && !covered.has(key))).map(([key]) => key);
  // A person who only uses the environment, a Developer's protected prod, is handed its plain values alone: each secret is `use_only`, left.
  const exposed = asked.length === 0 ? null : await coffre.expose(handle, { path: read, keys: asked });
  const env: Record<string, string> = Object.create(null);
  const credentials: Record<string, string> = {};
  const placed = new Set<string>();
  for (const credential of using) {
    // The environment's URL, which a run of several environments tells apart.
    credentials[credential.name] = `${coffre.publicUrl}/use/${path}/${credential.name}`;
    const placeholder = credential.placeholder === undefined ? handle : await shaped(coffre, credential, handle, read);
    // A credential with no upstream for the environment never takes a key's placeholder from one that has: whatever their order.
    const reaches = !(forEnvironment(credential, read) instanceof Response);
    for (const key of credential.keys) {
      if (!reaches && placed.has(key)) continue;
      env[key] = placeholder;
      placed.add(key);
    }
  }
  for (const [key, value] of Object.entries(exposed?.values ?? {})) {
    // As the use opened it: a covered key is given only plain, and never one the proxy fills in.
    if (filled.has(key) || (covered.has(key) && !exposed!.plain.includes(key))) continue;
    env[key] = value;
    placed.add(key);
  }
  // A signer's, verifier's or cipher's key the handle, and its name where `credential(name)` finds it: the key never leaves coffre.
  for (const [name, signer] of signers) {
    credentials[name] = `${coffre.publicUrl}/use/${path}/${name}`;
    env[signer.key] = handle;
    placed.add(signer.key);
  }
  // A database's URL is `coffre run`'s to make, its listener's, with the handle as the password: never the real one.
  const listeners: Record<string, { key: string; url: string }> = {};
  for (const [name, tunnel] of tunnels) {
    listeners[name] = { key: tunnel.key, url: `${coffre.publicUrl.replace(/^http/, 'ws')}/use/${path}/${name}` };
    delete env[tunnel.key];
    placed.add(tunnel.key);
  }
  // What the app goes without and a recipe made, in an environment the deployment generates for: each is written a
  // secret, which the app is given, since saying nothing an override takes the level of the key it overrides,
  // sensitive here (decision 27). A key whose parent the person does not read is refused by the peek: neither its
  // version nor its recipe is told.
  const making = proxy.generate.get(path.replace(/@me$/, ''));
  const generate: Record<string, { recipe: string; replaces: string; sensitivity: 'secret' }> = {};
  const generates = (key: string) => making === 'all' || making?.includes(key) === true;
  for (const item of held) {
    if ('refused' in item || !generates(item.key) || placed.has(item.key) || item.recipe === null || !makesOne(item.recipe)) continue;
    // The person's own value, made sensitive: theirs, which the app goes without, never made again over it (R18).
    if (item.own && item.nature === 'sensitive') continue;
    generate[item.key] = { recipe: item.recipe, replaces: item.versionId, sensitivity: 'secret' };
  }
  return answer({
    environment: personal ? `${path.replace(/@me$/, '')}@me` : path,
    env: { ...env },
    credentials,
    tunnels: listeners,
    left: held.map((item) => item.key).filter((key) => !placed.has(key)),
    ...(making === undefined ? {} : { generate }),
  });
}

/**
 * Whether a recipe is one the plan may hand `coffre run` to make a value by:
 * one this server knows, of one value. A key pair's half is made only with
 * its other half, named, which a plan does not say: 0.14.7 left both to the
 * person, as here (`coffre generate --public-key`).
 */
function makesOne(recipe: string): boolean {
  try {
    return parseRecipe(recipe).kind !== 'pair';
  } catch {
    return false;
  }
}

/**
 * What a workload's environment holds for it: the values it reads, plain ones and those its binding lists
 * in `reads`, as the vault hands them; the names of the credentials and
 * signers it uses through coffre, and its tunnels, each with the key whose
 * URL the local listener stands in for, as a handle's plan has them; and
 * every key it holds but is not handed, `useOnly`. No placeholder: its
 * requests carry its proof, never a value in a slot. One `expose` of every
 * key, after its gate.
 */
async function workloadPlan(coffre: PluginContext, proxy: Proxy, caller: WorkloadUse, path: string): Promise<Response> {
  const exposed: Exposed = await coffre.expose(caller, { path, keys: null });
  const keys = [...Object.keys(exposed.values), ...Object.keys(exposed.refused)].sort();
  const holds = (wanted: readonly string[]) => wanted.every((key) => keys.includes(key));
  return answer({
    environment: path,
    values: { ...exposed.values },
    credentials: [...[...proxy.credentials.values()].filter((credential) => holds(credential.keys)).map((credential) => credential.name), ...keyed(proxy).filter(([, signer]) => holds([signer.key])).map(([name]) => name)],
    tunnels: Object.fromEntries([...proxy.tunnels].filter(([, tunnel]) => holds([tunnel.key])).map(([name, tunnel]) => [name, { key: tunnel.key, url: `${coffre.publicUrl.replace(/^http/, 'ws')}/use/${path}/${name}` }])),
    useOnly: keys.filter((key) => !Object.hasOwn(exposed.values, key)),
  });
}

/**
 * A credential's placeholder in the shape its client checks: the handle behind
 * a prefix, or a JWT of the real token's named claims, which are opened for
 * it as a use of the credential, logged under its name, and go no further
 * than those; it ends when the handle does, which its row says.
 */
async function shaped(coffre: PluginContext, credential: Resolved, handle: string, path: string): Promise<string> {
  const placeholder = credential.placeholder!;
  if (placeholder.kind === 'prefix') return `${placeholder.prefix}${handle}`;
  // An environment the credential names no upstream for opens nothing, a JWT's claims included: the bare handle, which reaches nowhere.
  if (forEnvironment(credential, path) instanceof Response) return handle;
  const key = credential.keys[0]!;
  const used = await coffre.use(handle, { path, keys: [key], purpose: 'use', upstream: { credential: credential.name } });
  const real = claimsOf(used.values[key]);
  if (real === null) throw new CoffreError(409, 'conflict', `${path}'s ${key} is no JWT, which ${credential.name}'s placeholder copies its claims from`);
  const { expiresAt } = await coffre.handle(handle);
  const claims = Object.fromEntries(placeholder.claims.filter((claim) => Object.hasOwn(real, claim)).map((claim) => [claim, real[claim]]));
  return `${UNSIGNED}.${base64url(new TextEncoder().encode(JSON.stringify({ ...claims, exp: Math.floor(Date.parse(expiresAt) / 1000) })))}.${handle}`;
}

/** A JWT's claims, its middle part read as base64url JSON: null if it is no JWT. */
function claimsOf(token: string | undefined): Record<string, unknown> | null {
  const parts = token?.split('.') ?? [];
  if (parts.length !== 3) return null;
  try {
    const claims: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Uint8Array.from(atob(parts[1]!.replace(/-/g, '+').replace(/_/g, '/')), (char) => char.charCodeAt(0))));
    return typeof claims === 'object' && claims !== null && !Array.isArray(claims) ? (claims as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/** The signers, verifiers and ciphers, by name: each a key the app holds the handle for, which coffre computes with. */
function keyed(proxy: Proxy): [string, Signer | Cipher][] {
  return [...proxy.signers, ...proxy.verifiers, ...proxy.ciphers];
}

/** Whether a credential's rule still has a slot for the handle once its plain keys are given as they are: a key in it that is not plain. */
function carriesHandle(inject: Inject, plain: ReadonlySet<string>): boolean {
  const slots = inject.kind === 'basic' ? [inject.user, inject.password] : inject.kind === 'sigv4' ? [inject.accessKeyId] : [inject.template];
  return slots.some((slot) => [...slot.matchAll(TEMPLATE_KEY)].some((match) => !plain.has(match[1]!)));
}

function base64url(bytes: Uint8Array): string {
  return btoa(binary(bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * What a person's use of `path` reads: their personal config of it, or the
 * environment while they have none, where the deployment generates values
 * for it; the environment itself anywhere else.
 */
function readOf(proxy: Proxy, path: string): string {
  return proxy.generate.has(path) ? `${path}@me` : path;
}

/** The longest message a signer, verifier or cipher takes. */
function longest(signer: Signer | Cipher): number {
  return signer.kind === 'private-key' ? MESSAGE_BYTES : (signer.maxBytes ?? MESSAGE_BYTES);
}

const sized = (bytes: number) => (bytes % 1024 ** 2 === 0 ? `${bytes / 1024 ** 2} MiB` : bytes % 1024 === 0 ? `${bytes / 1024} KiB` : `${bytes} bytes`);

/**
 * Where a request through a credential goes, under its upstream, once its path is checked: the URL, the upstream's own
 * path, the request's within it as the app sent it, and, through a `path()` rule, the index of its segment there (`pathSlot`).
 */
/** `checks`: the body check of the allow that let the request in, which its body is held to before anything opens; null for none. */
type Located = Resolved & { base: URL };
type Aim = { target: URL; under: string; relative: string; slot: number; checks: BodyCheck | null };

/**
 * Nothing the app writes leaves the credential's upstream: no slash or backslash smuggled in a segment, and no dot
 * segment as a server reads one, decoded, with its `;` parameters dropped as Tomcat and Spring drop them (`..;`).
 * Decoded as often as it changes, since a server behind another decodes twice: `%252e%252e` is `..` to it. No control
 * byte either, which a server may cut a segment at (`..%00`), nor an overlong lead byte, which an old one decodes to a
 * dot (`%c0%ae`); and a dot segment is one with trailing blanks too (`..%20`).
 */
function climbs(segment: string): boolean {
  const read = bytesOf(segment);
  return /[/\\\x00-\x1f\x7f\xc0\xc1]/.test(read) || /^\.{1,2}[ \t]*$/.test(read.split(';')[0]!) || (read !== segment && climbs(read));
}

/**
 * Append the authorized path to the environment's upstream. With no suffix at all, keep the configured
 * pathname: `/use/name` reaches the base itself and `/use/name/` adds a trailing slash.
 */
function targetOf(base: URL, checked: Omit<Aim, 'target' | 'under'>, hasPath: boolean, search: string): Aim | Response {
  const under = base.pathname.replace(/\/$/, '');
  const pathname = hasPath ? under + checked.relative : base.pathname;
  const target = new URL(base);
  target.pathname = pathname;
  target.search = search;
  if (target.pathname !== pathname) return failure(400, 'the request path changes when appended to the upstream');
  return { ...checked, target, under };
}

/**
 * The credential as a request from the environment at `path` sends it: as it is, or a per-environment one with that
 * environment's upstream, a personal config's (`market/dev@me`) its environment's. Refused where the map names none,
 * before anything opens: a fork of prod, or an environment added since, reaches no host until the deployment names one.
 */
function forEnvironment(credential: Resolved, path: string): Located | Response {
  if (credential.base instanceof URL) return { ...credential, base: credential.base };
  const { environment } = placeOf(path);
  const base = credential.base.get(environment);
  if (base === undefined) return failure(403, `${credential.name} has no upstream for ${environment}, only for ${[...credential.base.keys()].join(', ')}: the deployment's credentialProxy names each environment's`, 'no_upstream');
  return { ...credential, base };
}

/** One of a credential's rules, compiled: its methods (null for any), its pattern's segments, whether a last `**` ends it, and the rule as written, for a refusal to quote. */
type Ruled = { verdict: 'allow' | 'deny'; methods: ReadonlySet<string> | null; segments: readonly string[]; rest: boolean; said: string; body?: BodyCheck };

/** A UUID as servers write one: lowercase, dashed. */
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** Whether a rule's segment matches the path's: `*` any but an empty one, `{uuid}` a UUID, any other itself exactly. */
const segmentMatches = (pattern: string, segment: string) => (pattern === '*' ? segment !== '' : pattern === '{uuid}' ? UUID.test(segment) : pattern === segment);

/**
 * The refusal of a request its credential's rules do not let go on, or the allow that lets it (null where it has
 * none): the first rule that matches its method and path decides, and a request none matches is refused. The method
 * is read in capitals, as a server reads `patch` (fetch leaves it as written), so a rule for PATCH holds it.
 */
function ruledOut(credential: Resolved, method: string, relative: string): Response | Ruled | null {
  if (credential.ruled === undefined) return null;
  const rule = deciding(credential.ruled, method, relative);
  if (rule?.verdict === 'allow') return rule;
  const asked = `${method.toUpperCase()} ${relative}`;
  return failure(403, rule === undefined ? `${credential.name} has no rule that allows ${asked}` : `${credential.name} refuses ${asked}: ${rule.said}`, 'rule');
}

/**
 * The body that goes upstream of a request from `path` an allow with `body` let in: the app's JSON, parsed and written
 * again, once `checks` accepts its value; or the refusal, 403 `rule`, before anything opens. It goes as
 * `Content-Type: application/json` (`JSON_TYPE`), whatever parameter the app's had. Nothing of the body is quoted: a
 * secret may be in it.
 */
function checkedBody(request: Request, credential: Resolved, relative: string, checks: BodyCheck, body: Uint8Array | undefined, path: string): Uint8Array<ArrayBuffer> | Response {
  const asked = `${request.method.toUpperCase()} ${relative}`;
  if (body === undefined || body.length === 0 || parseContentType(request) !== JSON_TYPE) {
    return failure(403, `${credential.name} allows ${asked} with a JSON body it checks: application/json, UTF-8 and not compressed`, 'rule');
  }
  let value: unknown;
  let text: string;
  try {
    value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body));
    // Snapshot before calling deployment code: its body check may mutate the value.
    text = JSON.stringify(value);
  } catch {
    return failure(403, `${credential.name} allows ${asked} with a JSON body it checks, and this one is no JSON`, 'rule');
  }
  // JSON.stringify writes -0 as 0 and overflow as null. Normalize the callback's numbers
  // without a recursive parse reviver, which fails on deeply nested valid JSON.
  const normalize = (n: number) => Number.isFinite(n) ? n || 0 : null;
  if (typeof value === 'number') value = normalize(value);
  else if (value !== null && typeof value === 'object') {
    const pending = [value as Record<string, unknown>];
    while (pending.length > 0) {
      const parent = pending.pop()!;
      for (const [key, child] of Object.entries(parent)) {
        if (typeof child === 'number') parent[key] = normalize(child);
        else if (child !== null && typeof child === 'object') pending.push(child as Record<string, unknown>);
      }
    }
  }
  return passes(checks, value, placeOf(path)) ? new TextEncoder().encode(text) : failure(403, `${credential.name} refuses ${asked}: its body is none its allow takes`, 'rule');
}

/** The media type of an uncompressed UTF-8 body, or null for an unsupported encoding. */
function parseContentType(request: Request): string | null {
  if (!/^(identity)?$/i.test(request.headers.get('content-encoding') ?? '')) return null;
  const type = request.headers.get('content-type') ?? '';
  const end = type.indexOf(';');
  if (end === -1) return type.trim().toLowerCase();
  // Read each whole parameter, including semicolons and escaped quotes inside quoted values.
  const parameter = /;((?:[^";]|"(?:[^"\\]|\\.)*")*)(?=;|$)/y;
  parameter.lastIndex = end;
  while (parameter.lastIndex < type.length) {
    const match = parameter.exec(type);
    if (!match) return null;
    const part = match[1]!;
    if (/^\s*charset\s*(?:=|$)/i.test(part) && !/^\s*charset\s*=\s*(?:utf-8|"utf-8")\s*$/i.test(part)) return null;
  }
  return type.slice(0, end).trim().toLowerCase();
}

/** The type a body a rule checked goes upstream as: JSON is UTF-8, and no parameter can say otherwise. */
const JSON_TYPE = 'application/json';

/** Whether `checks` lets the JSON value go on from `place`: `true`, and nothing else, a throw included. */
function passes(checks: BodyCheck, value: unknown, place: Place): boolean {
  try {
    return checks(value, place) === true;
  } catch {
    return false;
  }
}

/** The first of `ruled` that matches a request's method, in capitals, and its path under the upstream; undefined for none. */
function deciding(ruled: readonly Ruled[], method: string, relative: string): Ruled | undefined {
  const asked = method.toUpperCase();
  const segments = relative.split('/').slice(1);
  return ruled.find((each) => (each.methods === null || each.methods.has(asked))
    && (each.rest ? segments.length >= each.segments.length : segments.length === each.segments.length)
    && each.segments.every((pattern, at) => segmentMatches(pattern, segments[at]!)));
}

/**
 * What `rules` decide for a request of `method` to `path`, the path under the upstream as the app sends it, as the
 * proxy decides: whether it goes on, and the rule that said so, as written (`deny(*, /instances/…/**)`), or null where
 * none matches and it is refused. `sent`, for an allow with `body` to check: the request's JSON body as a value, which
 * it checks written and read again, as the proxy does, and the place it comes from (`ops/prod`); none, and such an
 * allow refuses. For a deployment's own tests of its rules, one request at a time:
 * `assert.equal(decide(rules, 'DELETE', '/instances/0d6f…').allowed, false)`.
 */
export function decide(rules: readonly Rule[], method: string, path: string, sent?: { body: unknown; place: string }): { allowed: boolean; rule: string | null } {
  const rule = deciding(rulesOf('rules', rules), method, path);
  const text = sent === undefined ? undefined : JSON.stringify(sent.body);
  const allowed = rule?.verdict === 'allow' && (rule.body === undefined || (text !== undefined && passes(rule.body, JSON.parse(text), placeOf(sent!.place))));
  return { allowed, rule: rule?.said ?? null };
}

/** A credential's rules, checked and compiled; a configuration error names the first that is none. */
function rulesOf(name: string, rules: unknown): Ruled[] {
  if (!Array.isArray(rules) || rules.length === 0) throw new Error(`credentialProxy: ${name}'s rules are a list of allow(…) and deny(…), at least one: with none it would be used for nothing`);
  return rules.map((rule: unknown) => {
    const { verdict, methods, path, body } = (typeof rule === 'object' && rule !== null ? rule : {}) as Partial<Rule>;
    const listed = methods === '*' ? null
      : Array.isArray(methods) && methods.length > 0 && methods.every((method) => typeof method === 'string' && /^[A-Za-z]+$/.test(method)) ? new Set(methods.map((method: string) => method.toUpperCase()))
      : undefined;
    if ((verdict !== 'allow' && verdict !== 'deny') || listed === undefined || typeof path !== 'string') {
      throw new Error(`credentialProxy: ${name}'s rules are each allow(methods, pattern) or deny(methods, pattern), methods 'GET', ['PATCH', 'DELETE'] or '*'; got ${JSON.stringify(rule)}`);
    }
    const said = `${verdict}(${listed === null ? '*' : [...listed].join(', ')}, ${path}${body === undefined ? '' : ', { body }'})`;
    if (body !== undefined && (verdict !== 'allow' || typeof body !== 'function')) throw new Error(`credentialProxy: ${name}'s ${said}: body is an allow's, a function of the parsed JSON body that answers true to let it go`);
    if (!path.startsWith('/')) throw new Error(`credentialProxy: ${name}'s ${said} is for a path under the upstream: it starts with /`);
    const segments = path.split('/').slice(1);
    const rest = segments.at(-1) === '**';
    if (rest) segments.pop();
    for (const segment of segments) {
      // A segment as the app sends it (RFC 3986's pchar), but `*`, `{` and `}`, which say a wildcard: `{id}` is no wildcard, and matching itself would match nothing.
      if (segment === '*' || segment === '{uuid}') continue;
      if (!/^[A-Za-z0-9._~!$&'()+,;=:@%-]*$/.test(segment) || /^\.{1,2}$/.test(segment)) {
        throw new Error(`credentialProxy: ${name}'s ${said}: a segment is one as the app sends it, *, {uuid}, or ** last; got ${JSON.stringify(segment)}`);
      }
    }
    return { verdict, methods: listed, segments, rest, said, ...(body === undefined ? {} : { body }) };
  });
}

/**
 * The upstream URL a request through `credential` goes to, or the refusal:
 * nothing the app writes leaves the credential's upstream, and its methods
 * and paths hold. Whoever sends it, a handle's holder or a workload.
 */
function aim(request: Request, credential: Resolved, rest: string[], search: string): Omit<Aim, 'target' | 'under'> | Response {
  if (rest.some(climbs)) return failure(400, 'the path may not climb out of the credential\'s upstream');
  const relative = `/${rest.join('/')}`;
  if (credential.methods !== undefined && !credential.methods.includes(request.method)) return failure(405, `${credential.name} takes ${credential.methods.join(', ')}`);
  if (credential.paths !== undefined && !credential.paths.some((prefix) => relative === prefix || relative.startsWith(prefix.endsWith('/') ? prefix : `${prefix}/`))) {
    return failure(403, `${credential.name} is not for ${relative}`);
  }
  const ruled = ruledOut(credential, request.method, relative);
  if (ruled instanceof Response) return ruled;
  // A path rule's segment, found in the path as the app sent it, before anything is opened: the value never decides it.
  const slot = credential.framed === undefined ? -1 : pathSlot(credential.framed, relative);
  if (credential.framed !== undefined && slot === -1) return failure(400, `${credential.name} takes its key in a segment of the path, and this path has none`);
  if (credential.inject.kind === 'sigv4') {
    const query = new URLSearchParams(search);
    if (query.has('X-Amz-Signature') || query.has('X-Amz-Credential')) return failure(400, `a presigned URL signs with the real key: ${credential.name} takes requests the SDK signs in their headers`);
    const hash = request.headers.get('x-amz-content-sha256') ?? '';
    if (hash.startsWith('STREAMING-') || /aws-chunked/i.test(request.headers.get('content-encoding') ?? '')) {
      return failure(400, `aws-chunked uploads chain their chunks' signatures from the real key: set requestChecksumCalculation: 'WHEN_REQUIRED' in the SDK, for UNSIGNED-PAYLOAD or a literal hash`);
    }
    if (hash !== '' && hash !== 'UNSIGNED-PAYLOAD' && !/^[0-9a-f]{64}$/.test(hash)) return failure(400, 'x-amz-content-sha256 is a SHA-256, hex, or UNSIGNED-PAYLOAD');
  }
  return { relative, slot, checks: ruled?.body ?? null };
}

/**
 * What a request through a credential carries: a body read whole, up to
 * 16 MiB, or, for one that says its length and declares its digest, the
 * length it streams with, never held whole: an AWS-signed upload's
 * `x-amz-content-sha256`, which S3 checks (an S3 object may be gigabytes,
 * and its signature needs no byte of it), or a `Content-Digest`'s SHA-256,
 * `digest`, which coffre checks as the bytes pass (`scanned`), up to
 * `MAX_DIGESTED_BODY`; or the refusal. A body read whole is what its
 * `Content-Digest` declares, too.
 */
type Carried = { body: Uint8Array<ArrayBuffer> | undefined; streamed: boolean; declared: string; digest: string | null };

async function carried(request: Request, credential: Resolved, checks: BodyCheck | null): Promise<Carried | Response> {
  const declared = request.headers.get('content-length') ?? '';
  // A body whose field coffre fills, or a rule checks, is read whole, and small: it is parsed, and changed.
  const field = inBody(credential.inject) || checks !== null;
  const amz = credential.inject.kind === 'sigv4' && request.headers.has('x-amz-content-sha256');
  let digest: string | null = null;
  try {
    digest = amz ? null : declaredDigest(request.headers.get('content-digest') ?? '');
  } catch (error) {
    return failure(400, (error as Error).message);
  }
  // An empty body is checked before anything goes: with no last byte to hold back, its request is whole once its headers are.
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
  // As a number writes it: `00` is the 0 it says, as it goes on and as the body's line reads it.
  return { body, streamed, declared: streamed ? String(Number(declared)) : declared, digest };
}

/**
 * One request through a credential, a handle's: the handle checked, its
 * values opened (or remembered), the request sent on with them. `peeked`,
 * a form or JSON rule's body as the stable URL already read it.
 */
async function forward(request: Request, coffre: PluginContext, proxy: Proxy, path: string, named: Resolved, rest: string[], search: string, peeked?: Fillable): Promise<Response> {
  // The environment's upstream, of a per-environment credential, or the refusal, before anything is read or opened.
  const credential = forEnvironment(named, path);
  if (credential instanceof Response) return credential;
  const checked = aim(request, credential, rest, search);
  if (checked instanceof Response) return checked;
  const aimed = targetOf(credential.base, checked, rest.length !== 0, search);
  if (aimed instanceof Response) return aimed;
  // A method override where the credential's methods are limited, before the body is read, or anything opened.
  const headers = outbound(request, null);
  const override = overrideRefused(methodLimit(credential), credential.name, headers, aimed.target.search);
  if (override !== null) return override;
  const { target, relative } = aimed;
  const inject = credential.inject;
  // A form or JSON rule's handle is in the body's field: the body read whole first, and the field found.
  const early = peeked ?? (inBody(inject) ? await fillable(request, credential, inject) : null);
  if (early instanceof Response) return early;
  const field = early?.field ?? null;
  const handle = handleIn(request, credential, target, relative, field?.value ?? null);
  if (handle === null) return failure(401, `send what \`coffre run\` gave your app for its key where ${credential.name} takes it, or the handle as x-coffre-handle`);
  // The field holds the handle the request is let in on, x-coffre-handle's too: the value goes nowhere the app did not put it.
  if (field !== null && handleOf(credential, field.value) !== handle) return failure(400, `the handle is not in the field where ${credential.name} takes its key`);
  // So does a path rule's segment.
  if (inject.kind === 'path' && handleOf(credential, appSegment(credential, relative) ?? '') !== handle) {
    return failure(400, `the handle is not in the segment of the path where ${credential.name} takes its key`);
  }
  // A query rule's parameter as the app sent it, if it stands in for this handle, its shape and all: what a redirect
  // under the upstream gives back. Otherwise the placeholder's shape around the handle, which the proxy reads as the app's own
  // (`e30` is `{}`: the proxy reads no claim).
  const given = inject.kind === 'query' ? target.searchParams.get(inject.name) : null;
  const back = inject.kind !== 'query' ? null : given !== null && handleOf(credential, given) === handle ? given
    : credential.placeholder === undefined ? handle : render(inject.template, { [credential.keys[0]!]: credential.placeholder.kind === 'prefix' ? `${credential.placeholder.prefix}${handle}` : `${UNSIGNED}.e30.${handle}` });
  // Read whole first, however long it takes to come, so the handle is checked, and the values opened, as the request goes out.
  const carrying = early?.content ?? (await carried(request, credential, aimed.checks));
  if (carrying instanceof Response) return carrying;
  // A body a rule checks, before anything opens: what goes is the JSON it read.
  const body = aimed.checks === null ? carrying.body : checkedBody(request, credential, relative, aimed.checks, carrying.body, path);
  if (body instanceof Response) return body;
  if (aimed.checks !== null) headers.set('content-type', JSON_TYPE);
  const content = { ...carrying, body };
  const opened = await valuesFor(coffre, proxy, handle, path, credential, target);
  // Where its redirects stay: the environment's URL, the stable one's included. Under the stable URL, a path that begins
  // with an environment of the handle's would name that environment, and another credential (`/use/schumann/dev/maps/…`).
  return send(request, credential, { ...aimed, ...content, opened, headers, proxied: `${coffre.publicUrl}/use/${path}/${credential.name}`, back, field, secret: { pattern: HANDLE, length: HANDLE_LENGTH, what: 'the handle' } });
}

/** Whether a header of the app's goes on upstream: none about one hop, nor any that would tell the upstream about coffre's caller. */
const sent = (name: string) => !DROPPED.has(name) && !name.startsWith('cf-') && !name.startsWith('x-forwarded-');

/** The app's headers that go on upstream (`sent`), and of a workload's, only those its proof signs, `signed`. */
function outbound(request: Request, signed: readonly string[] | null): Headers {
  const headers = new Headers();
  for (const [name, value] of request.headers) if ((signed === null || signed.includes(name)) && sent(name)) headers.set(name, value);
  return headers;
}

/**
 * The names an upstream reads a request's method from instead of its own, as `overrideIn` reads one: the headers
 * `X-HTTP-Method-Override` (Google, ASP.NET, Express's `method-override`), `X-HTTP-Method` (OData), `X-Method-Override`
 * and `X-DW-HTTP-Method-Override` (Salesforce Commerce Cloud), which ServiceStack and ASP.NET MVC read from the query
 * too; and in the query alone, `_method` (Rails, Laravel and Symfony, Spring, gorilla, Express, Hono), `_HttpMethod`
 * (Salesforce) and `$httpMethod` (Google).
 */
const OVERRIDE_HEADERS = new Set(['x-http-method-override', 'x-http-method', 'x-method-override', 'x-dw-http-method-override']);
const OVERRIDE_KEYS = new Set([...OVERRIDE_HEADERS, '-method', '-httpmethod', '$httpmethod']);

/** The first of `names` that is one of `overrides`: trimmed, in any case, `_` and `.` read as `-`, as Rack and PHP write `X_HTTP_METHOD_OVERRIDE` and read `.method` as `_method`. */
const overrideIn = (names: Iterable<string>, overrides: ReadonlySet<string>) => [...names].find((name) => overrides.has(name.trim().toLowerCase().replace(/[_.]/g, '-')));

/**
 * A request that carries a method override, refused where `methods` limit what it may do (a credential's, a 405; a
 * narrowed session's, a 403 `narrowed`), whatever method it names: in a header that goes upstream (`outbound`), or as a
 * key of the query, decoded once as a form's, its pairs split at `&` and at `;`, as Rack before 3.0 splits them. Null
 * for none, or no limit. A body is not read for one (D179).
 */
function overrideRefused(limit: string | undefined, who: string, headers: Headers, search: string, narrowed = false): Response | null {
  if (limit === undefined) return null;
  const named = overrideIn(headers.keys(), OVERRIDE_HEADERS) ?? overrideIn([...search.slice(1).matchAll(/[^&;]+/g)].map(([pair]) => bytesOf(pair.split('=', 1)[0]!.replace(/\+/g, ' '))), OVERRIDE_KEYS);
  if (named === undefined) return null;
  const said = `${who} ${limit}, and this request names a method in \`${named}\`, which an upstream may act on instead of its own`;
  return narrowed ? failure(403, said, 'narrowed') : failure(405, said);
}

/** What `methods` limit, for a refusal to say: `takes GET, POST alone`; undefined for no limit. */
const takes = (methods: readonly string[] | undefined) => (methods === undefined ? undefined : `takes ${methods.join(', ')} alone`);

/** What holds a credential's requests to their methods, which a method override would get past: its `methods`, or its `rules`. */
const methodLimit = (credential: Resolved) => takes(credential.methods) ?? (credential.ruled === undefined ? undefined : 'holds each method to its rules');

/** The session token a workload's request carries (`Authorization: DPoP coffre_wl_…`), which goes no further than coffre; null for none, a Cloudflare call's. */
function sessionToken(request: Request): string | null {
  return SESSION.exec(request.headers.get('authorization') ?? '')?.[1] ?? null;
}

const SESSION = /^DPoP\s+(coffre_wl_\S+)$/i;

/** The request's workload (`PluginContext.workload`), its refusal as the answer, or null for no workload. */
async function workloadOf(request: Request, coffre: PluginContext, at: WorkloadAt): Promise<WorkloadUse | Response | null> {
  return refused(coffre.workload(request, at));
}

/** The request's answer with the gate's newest nonce on it, which the workload signs its next proof with (`DPoP-Nonce`); as it is for any other caller. */
function nonced(response: Response, caller: WorkloadUse | null): Response {
  if (caller === null || caller.nonce === null) return response;
  const headers = new Headers(response.headers);
  headers.set('dpop-nonce', caller.nonce);
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

/** A workload's refusal (`WorkloadRefused`) is its answer, as coffre made it; anything else goes on. */
async function refused<T>(asking: Promise<T>): Promise<T | Response> {
  try {
    return await asking;
  } catch (error) {
    if (error instanceof WorkloadRefused) return error.response;
    throw error;
  }
}

/**
 * One request through a credential, a workload's session's, or null when it carries no
 * session, which a handle's path then takes, its body unread. The session
 * comes as `Authorization: DPoP` with a proof, which signs the request
 * whole (`req`): its path and query, the headers it names (`hdr`), which
 * alone go on, and its body, read whole and hashed, or, through a sigv4
 * credential, bound by the payload hash it declares, which coffre signs
 * again and the upstream checks against the bytes, so an upload streams;
 * `UNSIGNED-PAYLOAD` there binds nothing. The session's gate takes the
 * proof once, with the credential's `limit`, before the vault is asked.
 * Then one use, which the vault decides on its own rows, and on its answer
 * about the session what only the app can hold the request to: a narrowed
 * session's methods and paths, on the URL about to be sent, and an
 * unsigned upload, which only a binding that says `unsignedUploads` takes.
 *
 * A call another Worker made over a Cloudflare service binding
 * (`PluginContext.bound`) comes the same way with no session and no proof:
 * the platform carried the request as the Worker built it, with nobody in
 * between, so its headers go on as a handle's do, and no body line binds
 * anything. The credential's rules, a body rule's included, its limit and
 * the vault's one use hold it as they hold a session.
 */
async function workloadForward(request: Request, coffre: PluginContext, proxy: Proxy, path: string | null, credential: Resolved, rest: string[], search: string): Promise<Response | null> {
  if (!coffre.bound && sessionToken(request) === null) return null;
  // Checked before the body is read, on the credential's path; a per-environment one's host waits for the session's place.
  const checked = aim(request, credential, rest, search);
  if (checked instanceof Response) return checked;
  // A method override in the query where the credential's methods are limited, before the body is read; one in a header
  // waits for the proof, which says which headers go on.
  const queried = overrideRefused(methodLimit(credential), credential.name, new Headers(), search);
  if (queried !== null) return queried;
  const content = await carried(request, credential, checked.checks);
  if (content instanceof Response) return content;
  // The body's line in `req`, and the payload hash a sigv4 credential signs again: one value, so what goes out is what
  // the proof bound. A body of any bytes signs the SHA-256 its `Content-Digest` declares, which `carried` and `scanned`
  // hold the bytes to, streamed or not; through a sigv4 credential, the hash its `x-amz-content-sha256` declares, which
  // the upstream checks against them (any other value binds nothing); every other request, an empty body's included
  // whatever its header says, the bytes' own digest.
  // The header that chose the line must be one the proof signs, and a buffered body must be what it declares: neither is
  // left for a copier to pick.
  // The rule the SDK signs by (`bodyLine`), from the body's length as coffre holds it: a stream's declared content-length,
  // which `scanned` keeps it to, or the bytes read.
  const amz = content.digest === null && credential.inject.kind === 'sigv4' ? request.headers.get('x-amz-content-sha256') : null;
  const declared = content.digest ?? amz;
  const length = content.streamed ? Number(content.declared) : (content.body?.byteLength ?? 0);
  const declaring = declared === null || length === 0 ? null : content.digest !== null ? 'content-digest' : 'x-amz-content-sha256';
  const body = await bodyLine({ declared, length, bytes: content.body ?? null });
  if (amz !== null && length !== 0 && !content.streamed && body !== UNSIGNED_BODY && body !== (await bodyDigest(content.body!))) return failure(400, 'the body is not what its x-amz-content-sha256 says');
  const payload = body === UNSIGNED_BODY ? 'UNSIGNED-PAYLOAD' : body;
  const caller = await workloadOf(request, coffre, { place: path, body, ...countsOf(credential.name, credential.limit) });
  if (caller === null || caller instanceof Response) return caller;
  return answering(caller, async () => {
    if (declaring !== null && caller.hdr !== null && !caller.hdr.includes(declaring)) {
      return failure(400, `${declaring} says what binds the body, so the proof signs it: name it in hdr`);
    }
    if (caller.path === null) return failure(409, `name the environment, ${coffre.publicUrl}/use/<project>/<environment>/${credential.name}: this session was made for none, several, or one since deleted`);
    // The place's upstream, of a per-environment credential, or the refusal, before anything opens.
    const bound = forEnvironment(credential, caller.path);
    if (bound instanceof Response) return bound;
    const aimed = targetOf(bound.base, checked, rest.length !== 0, search);
    if (aimed instanceof Response) return aimed;
    // A body a rule checks, once the place is known and before anything opens: what goes is the JSON it read, the proof
    // binding the bytes the app sent.
    const going = aimed.checks === null ? content.body : checkedBody(request, credential, aimed.relative, aimed.checks, content.body, caller.path);
    if (going instanceof Response) return going;
    // A form or JSON rule's field, whatever the app put there, as a header rule's header: it holds no handle.
    const field = inBody(credential.inject) ? fieldIn(request, content.body, credential.name, credential.inject) : null;
    if (field instanceof Response) return field;
    // Only what the proof signs goes on, of what the app sent: a header added on the way, by a library or a proxy, is dropped.
    const headers = outbound(request, caller.hdr);
    if (aimed.checks !== null) headers.set('content-type', JSON_TYPE);
    // A method override in what goes on, where the credential's methods are limited, before the values open.
    const override = overrideRefused(methodLimit(credential), credential.name, headers, aimed.target.search);
    if (override !== null) return override;
    const used = await coffre.use(caller, { path: caller.path, keys: credential.keys, purpose: 'use', upstream: sentTo(bound, aimed.target) });
    const constraints = used.workload?.constraints ?? null;
    if (!constraintsAllow(constraints, { place: caller.path, credential: credential.name, request: { method: request.method, url: aimed.target } })) {
      return failure(403, `this narrowed session may not ${request.method} ${aimed.relative} through ${credential.name}`, 'narrowed');
    }
    // And where the narrowed session's are, where the request's own method is held to them.
    const narrowed = overrideRefused(takes(constraints?.methods), 'this narrowed session', headers, aimed.target.search, true);
    if (narrowed !== null) return narrowed;
    // A call over a service binding has no proof for a body to be bound to: what the Worker sent is what goes.
    if (!coffre.bound && body === UNSIGNED_BODY && used.workload?.policy.unsignedUploads !== true) {
      return failure(403, "an unsigned upload (UNSIGNED-PAYLOAD) binds no body to its proof, and this workload's binding does not say unsignedUploads: send x-amz-content-sha256 as the body's SHA-256", 'unsigned_upload');
    }
    const proxied = `${coffre.publicUrl}/use/${path === null ? '' : `${path}/`}${credential.name}`;
    // A session's token goes no further than coffre. A call over a service binding carries none of its own, but a
    // coffre token the Worker sent along, a handle or a session's, stops there too: each is a bearer of someone's access.
    const token = coffre.bound ? null : sessionToken(request)!;
    const secret = token === null
      ? { pattern: COFFRE_TOKEN, length: HANDLE_LENGTH, what: 'a coffre token' }
      : { pattern: new RegExp(token.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')), length: token.length, what: 'the session token' };
    return send(request, bound, { ...aimed, ...content, body: going, opened: { values: used.values, plain: used.plain }, headers, proxied, back: null, field, secret, payload });
  });
}

/** What a workload's request answers, a refusal of coffre's included, with the gate's newest nonce on it. */
async function answering(caller: WorkloadUse, work: () => Promise<Response>): Promise<Response> {
  try {
    return nonced(await work(), caller);
  } catch (error) {
    if (!(error instanceof CoffreError)) throw error;
    return nonced(relayed(error), caller);
  }
}

/**
 * What a caller asks coffre to make with an environment's values, which it
 * never hands back: `POST /use/<project>/<env>`, or `POST /use` for a
 * workload that reaches one environment, with `{ presign: {…} }`,
 * `{ sign: {…} }`, `{ verify: {…} }`, `{ encrypt: {…} }` or
 * `{ decrypt: {…} }`. A handle's holder sends it as a bearer token; a
 * workload's proof signs the body, so nobody on the way can change what is
 * signed or checked. Each is one `use` of the vault, purpose `use`, naming
 * the signer, verifier, cipher or credential as its upstream, and nothing
 * is kept past the request.
 */
async function compute(request: Request, coffre: PluginContext, proxy: Proxy, path: string | null): Promise<Response> {
  // A message sent raw, the body itself, which is never read whole: an hmac() signer's (`signRaw`).
  if (isRaw(request)) return signRaw(request, coffre, proxy, path);
  // Beyond the base64url messages, allow room per item for an escaped 128-character purpose,
  // a hex SHA-512 signature with its escaped prefix, the version and JSON framing.
  const raw = await boundedBody(request, Math.ceil(proxy.messageBytes / 3) * 4 + MAX_BATCH_ITEMS * 576);
  if (raw === null) return failure(413, `a message to sign or verify is at most ${sized(proxy.messageBytes)} here as JSON; a longer one to an hmac() signer whose maxBytes takes it goes raw, its bytes as the body: POST ?sign=<signer>, Content-Type: application/octet-stream, as @coffre/client sends it; a cipher's encrypt and decrypt have no raw form`);
  type Asked = Partial<Record<Operation, Record<string, unknown>>>;
  let asked: Asked | null = null;
  try {
    const parsed: unknown = JSON.parse(new TextDecoder().decode(raw ?? new Uint8Array(0)));
    if (typeof parsed === 'object' && parsed !== null) asked = parsed as Asked;
  } catch {
    asked = null;
  }
  const operation = OPERATIONS.find((one) => asked?.[one] !== undefined);
  if (asked === null || operation === undefined) {
    return failure(400, 'send { presign: { credential, path, method, expiresIn } }, { sign: { credential, message, purpose?, format? } }, { verify: { credential, message, signature, version?, purpose? } }, { encrypt: { credential, plaintext, aad?, purpose? } }, { decrypt: { credential, iv, ciphertext, tag, aad?, version?, purpose? } }, { rewrap: { credential, iv, ciphertext, tag, version, aad?, purpose? } } or { jwks: { credential } } as JSON');
  }
  if ((asked.sign?.items !== undefined || asked.verify?.items !== undefined) && Object.keys(asked).length !== 1) {
    return failure(400, 'send a single sign or verify operation in a batch request');
  }
  const given = asked[operation] ?? {};
  const name = typeof given.credential === 'string' ? given.credential : '';
  // A verifier verifies, and an HMAC signer too, which could check a signature by making it: a private key's is no HMAC.
  const signer = operation === 'sign' || operation === 'jwks' ? proxy.signers.get(name) : operation === 'verify' ? (proxy.verifiers.get(name) ?? proxy.signers.get(name)) : undefined;
  const credential = operation === 'presign' ? proxy.credentials.get(name) : undefined;
  const cipher = operation === 'encrypt' || operation === 'decrypt' || operation === 'rewrap' ? proxy.ciphers.get(name) : undefined;
  if (operation === 'sign' && signer === undefined) return failure(404, `sign names a signer of this instance's: its deployment's credentialProxy names them, signers: { … }${heldAs(proxy, name)}`);
  if (operation === 'jwks' && signer?.kind !== 'private-key') return failure(404, `jwks names a privateKey() signer of this instance's: its deployment's credentialProxy names them, signers: { … }${signer?.kind === 'hmac' ? `; ${name} is an hmac() signer, which has no public key` : heldAs(proxy, name)}`);
  if (operation === 'verify' && signer?.kind !== 'hmac') return failure(404, `verify names a verifier of this instance's, or a signer of its that is hmac(…): its deployment's credentialProxy names them, verifiers: { … }${proxy.ciphers.has(name) ? heldAs(proxy, name) : ''}`);
  if ((operation === 'encrypt' || operation === 'decrypt' || operation === 'rewrap') && cipher === undefined) return failure(404, `${operation} names a cipher of this instance's: its deployment's credentialProxy names them, ciphers: { … }${heldAs(proxy, name)}`);
  if (operation === 'presign' && credential?.inject.kind !== 'sigv4') return failure(404, 'presign names a credential of this instance\'s that signs with sigv4()');
  const run = (who: User, at: string) =>
    operation === 'presign' ? presign(coffre, proxy, at, who, credential!, given)
      : operation === 'sign' ? sign(coffre, proxy, at, who, name, signer!, given)
        : operation === 'jwks' ? jwks(coffre, proxy, at, who, name, signer as Extract<Signer, { kind: 'private-key' }>, given)
          : operation === 'verify' ? verify(coffre, proxy, at, who, name, signer as Hmac, given)
            : crypt(coffre, proxy, at, who, name, cipher!, operation, given);
  return asCaller(request, coffre, path, { place: path, body: await bodyDigest(raw ?? new Uint8Array(0)), ...countsOf(name, (signer ?? cipher ?? credential!).limit) }, run);
}

const OPERATIONS = ['presign', 'sign', 'verify', 'encrypt', 'decrypt', 'rewrap', 'jwks'] as const;
type Operation = (typeof OPERATIONS)[number];

/** A handle's holder, or a workload's session: who asks, and which place's values. */
type User = string | WorkloadUse;

/** `run` for the request's workload, held to its proof and gate first, or for the handle its bearer token is. */
async function asCaller(request: Request, coffre: PluginContext, path: string | null, at: WorkloadAt, run: (who: User, at: string) => Promise<Response>): Promise<Response> {
  const caller = await workloadOf(request, coffre, at);
  if (caller instanceof Response) return caller;
  if (caller !== null) return answering(caller, async () => (caller.path === null ? failure(409, 'name the environment, POST /compute/<project>/<environment>: this session reaches none, or several, or one gone') : run(caller, caller.path)));
  const handle = bearer(request);
  if (handle === null || !WHOLE_HANDLE.test(handle)) return failure(401, 'send the handle `coffre run` made as a bearer token');
  if (path !== null) return run(handle, path);
  const { paths } = await coffre.handle(handle);
  if (paths.length !== 1 || !paths[0]) return failure(409, 'name the environment, POST /compute/<project>/<environment>');
  return run(handle, paths[0]);
}

/**
 * The keys `name` uses, opened for `who` by one `use`: what the vault
 * decides and logs, naming `name` as the upstream, a narrowed session's
 * places and credentials included. Then what only the app can hold the ask
 * to, a narrowed session's methods and paths: with no `request`, one
 * limited to them makes nothing.
 */
async function used(coffre: PluginContext, proxy: Proxy, path: string, who: User, name: string, keys: string[], request?: { method: string; url: URL }, version?: number | 'live', includeVersions?: number[]): Promise<Used> {
  // A presigned URL's host is where the values' signature goes; a signer's, a verifier's or a cipher's go nowhere.
  const upstream = { credential: name, ...(request === undefined ? {} : { host: request.url.hostname }) };
  const opened = await coffre.use(who, { path: typeof who === 'string' ? readOf(proxy, path) : path, keys, purpose: 'use', upstream, ...(version === undefined ? {} : { version }), ...(includeVersions === undefined ? {} : { includeVersions }) });
  if (!constraintsAllow(opened.workload?.constraints ?? null, { place: path, credential: name, ...(request === undefined ? {} : { request }) })) {
    throw new CoffreError(403, 'forbidden', `this narrowed session may not ${request === undefined ? 'use' : `${request.method} ${request.url.pathname} through`} ${name}`, 'narrowed');
  }
  return opened;
}

/** Largest Postgres integer version number, matching `packages/vault/src/use.ts`. */
const MOST_VERSION = 2 ** 31 - 1;

/** Optional version parameter: undefined when omitted, positive integer when valid, null when malformed. */
function parseVersion(given: unknown): number | undefined | null {
  if (given === undefined) return undefined;
  return typeof given === 'number' && Number.isSafeInteger(given) && given >= 1 && given <= MOST_VERSION ? given : null;
}

/** Equivalent batches share the same vault cache key regardless of item order. */
function explicitVersions(items: readonly { version: number | undefined }[]): number[] {
  return [...new Set(items.flatMap(item => item.version === undefined ? [] : [item.version]))].sort((a, b) => a - b);
}

/** Validate `purpose` against whether HKDF is enabled on `name`: fail closed in both directions. */
function checkedPurpose(hkdf: boolean | undefined, given: unknown, name: string): { ok: true; purpose: string | undefined } | { ok: false; response: Response } {
  if (hkdf === true) {
    const purpose = parsePurpose(given);
    if (purpose === null) return { ok: false, response: failure(400, `${name} derives keys with HKDF: send a non-empty printable ASCII purpose (1 to 128 characters)`) };
    return { ok: true, purpose };
  }
  if (given !== undefined) return { ok: false, response: failure(400, `${name} does not derive keys with HKDF: omit purpose, or enable hkdf: true on ${name}`) };
  return { ok: true, purpose: undefined };
}

/** All non-pruned live versions for `key`, falling back to `values`/`versions` when a test double omits `live`. */
function liveEntries(opened: Used, key: string): UsedVersion[] {
  return opened.live?.[key] ?? [{
    value: opened.values[key]!,
    version: opened.versions?.[key]?.version ?? 1,
    currentVersion: opened.versions?.[key]?.currentVersion ?? 1,
    plain: opened.plain.includes(key),
  }];
}

/**
 * A signature by a signer's key: `{ sign: { credential, message, purpose?, format? } }`, the
 * message base64url. The key never leaves coffre. A private key signs as
 * Node's `crypto.sign(undefined, message, key)` does (`signWithInfo`) and
 * answers `{ signature, version, alg, kid }`, base64url (with optional
 * `format: 'p1363'` for raw 64-byte IEEE P1363 ECDSA P-256 signatures); an HMAC
 * secret answers `{ signature, version, alg: 'hs256' | 'hs512' }` as its scheme
 * writes it (`hmacSign`).
 */
async function sign(coffre: PluginContext, proxy: Proxy, path: string, who: User, name: string, signer: Signer, asked: Record<string, unknown>): Promise<Response> {
  if (asked.items !== undefined) {
    if (signer.kind !== 'hmac') return failure(400, 'batch sign is only available for HMAC signers');
    return hmacBatch(coffre, proxy, path, who, name, signer, 'sign', asked);
  }
  if (asked.version !== undefined) return failure(400, 'sign always uses the current version: omit version');
  if (asked.format !== undefined && asked.format !== 'der' && asked.format !== 'p1363') {
    return failure(400, "sign format must be 'der' or 'p1363'");
  }
  const format = asked.format as SignatureFormat | undefined;
  const message = messageOf(asked.message);
  if (message === null) return failure(400, 'sign a message given as base64url');
  if (message.byteLength > MAX_MESSAGE_BYTES) return failure(413, `a message to sign as JSON is ${sized(MAX_MESSAGE_BYTES)} at most; a longer one to an hmac() signer whose maxBytes takes it goes raw, its bytes as the body: POST ?sign=${name}, Content-Type: application/octet-stream`);
  if (message.byteLength > longest(signer)) return failure(413, `${name} signs a message of ${sized(longest(signer))} at most${signer.kind === 'hmac' ? ': its hmac()\'s maxBytes takes a longer one' : ''}`);
  if (signer.kind === 'hmac') {
    if (format !== undefined) return failure(400, `${name} signs with HMAC and does not take format`);
    const purpose = checkedPurpose(signer.hkdf, asked.purpose, name);
    if (!purpose.ok) return purpose.response;
    const { secret, version } = await hmacSecret(coffre, proxy, path, who, name, signer, purpose.purpose);
    return answer({
      signature: await hmacSign(await importHmacKey(secret, 'sign', signer.hash), message, { encoding: signer.encoding, prefix: signer.prefix ?? '', hash: signer.hash }),
      version,
      alg: signer.hash === 'sha512' ? 'hs512' : 'hs256',
    });
  }
  if (asked.purpose !== undefined) return failure(400, `${name} signs with a private key and does not take purpose`);
  const opened = await used(coffre, proxy, path, who, name, [signer.key]);
  const version = opened.versions?.[signer.key]?.version ?? 1;
  try {
    const { signature, alg, kid } = await signWithInfo(opened.values[signer.key]!, version, message, format);
    return answer({ signature: base64url(signature), version, alg, kid });
  } catch (error) {
    if (error instanceof SignatureFormatError) return failure(400, `${name}: ${error.message}`);
    // What is wrong with the key is said, never the key: neither the platform's error nor its message goes anywhere.
    return failure(409, `${opened.environment.path}'s ${signer.key} ${error instanceof SigningKeyError ? error.message : 'signs nothing'}`);
  }
}

/**
 * The public JWKS of all non-pruned live versions (`>= min_version`, newest first)
 * of a `privateKey` signer: `{ jwks: { credential } }`. Returns strictly public JWK
 * fields plus `{ alg, kid, use: 'sig', version, active }`.
 */
async function jwks(
  coffre: PluginContext,
  proxy: Proxy,
  path: string,
  who: User,
  name: string,
  signer: Extract<Signer, { kind: 'private-key' }>,
  asked: { version?: unknown; purpose?: unknown },
): Promise<Response> {
  if (asked.version !== undefined || asked.purpose !== undefined) return failure(400, 'jwks takes only { credential }');
  const opened = await used(coffre, proxy, path, who, name, [signer.key], undefined, 'live');
  const entries = liveEntries(opened, signer.key);
  const keys = [];
  for (const entry of entries) {
    try {
      const info = await publicKeyFrom(entry.value, entry.version);
      keys.push({ ...info.jwk, alg: info.alg, kid: info.kid, use: 'sig' as const, version: entry.version, active: entry.version === entry.currentVersion });
    } catch (error) {
      if (entry.version !== entry.currentVersion && error instanceof SigningKeyError) continue;
      return failure(409, `${opened.environment.path}'s ${signer.key} ${error instanceof SigningKeyError ? error.message : 'signs nothing'}`);
    }
  }
  return answer({ keys });
}

/**
 * Whether a signature is an HMAC secret's: `{ verify: { credential,
 * message, signature, version?, purpose? } }`, the message base64url, an inbound webhook's body
 * byte for byte, and the signature as its header carried it. When `version` is omitted:
 * by default checks `currentVersion` alone (so rotating a leaked secret invalidates old versions
 * immediately and opens only one version); when `verifier.multiVersion === true`, checks every
 * valid non-pruned live version in one vault call without short-circuiting so timing does not leak
 * which version matched (skipping malformed non-current historical versions and preferring the
 * newest version if identical key material existed across versions). Explicit `version` checks
 * that exact live version. Answers `{ valid: true, version, stale }` on match and
 * `{ valid: false }` on mismatch or unknown version, compared in constant time (`hmacVerify`),
 * and no more.
 */
async function verify(coffre: PluginContext, proxy: Proxy, path: string, who: User, name: string, verifier: Hmac, asked: Record<string, unknown>): Promise<Response> {
  if (asked.items !== undefined) return hmacBatch(coffre, proxy, path, who, name, verifier, 'verify', asked);
  const message = messageOf(asked.message);
  if (message === null) return failure(400, 'verify a message given as base64url: the body as it came, byte for byte');
  // A signer's maxBytes may take a raw message; a message to verify is JSON's, 1 MiB at most.
  const most = Math.min(longest(verifier), MAX_MESSAGE_BYTES);
  if (message.byteLength > most) return failure(413, `${name} checks a message of ${sized(most)} at most${most < MAX_MESSAGE_BYTES ? ": its hmac()'s maxBytes takes a longer one" : ''}`);
  if (typeof asked.signature !== 'string') return failure(400, 'verify a signature given as a string, as its header carried it');
  const version = parseVersion(asked.version);
  if (version === null) return failure(400, 'version must be a positive integer');
  const purpose = checkedPurpose(verifier.hkdf, asked.purpose, name);
  if (!purpose.ok) return purpose.response;
  let opened: Used;
  try {
    opened = await used(coffre, proxy, path, who, name, [verifier.key], undefined, version ?? (verifier.multiVersion ? 'live' : undefined));
  } catch (error) {
    if (version !== undefined && error instanceof CoffreError && error.reason === 'unknown_version') return answer({ valid: false });
    throw error;
  }
  const check = hmacChecker(opened, path, name, verifier);
  return answer(await check({ message, signature: asked.signature, version, purpose: purpose.purpose }));
}

type HmacMessage = { message: Uint8Array<ArrayBuffer>; purpose: string | undefined };
type HmacCheck = HmacMessage & { signature: string; version: number | undefined };

/** Keys, including a failed decode, belong to this vault use alone. A later explicit request for a malformed
 * historical version must report the same error even if an earlier multi-version check skipped it. */
function hmacKeys(opened: Used, path: string, name: string, hmac: Hmac, usage: 'sign' | 'verify') {
  const raw = new Map<number, Uint8Array<ArrayBuffer> | CoffreError>();
  const keys = new Map<string, CryptoKey>();
  return async (entry: UsedVersion, purpose: string | undefined) => {
    const id = `${entry.version}\0${purpose ?? ''}`;
    let key = keys.get(id);
    if (key !== undefined) return key;
    let bytes = raw.get(entry.version);
    if (bytes === undefined) {
      bytes = decodeHmacSecret(entry.value, path, name, hmac);
      raw.set(entry.version, bytes);
    }
    if (bytes instanceof CoffreError) throw bytes;
    const material = await hmacMaterial(bytes, opened.environment.path, name, hmac, purpose);
    key = await importHmacKey(material, usage, hmac.hash);
    keys.set(id, key);
    return key;
  };
}

function hmacChecker(opened: Used, path: string, name: string, verifier: Hmac) {
  const entries = liveEntries(opened, verifier.key);
  const byVersion = new Map(entries.map(entry => [entry.version, entry]));
  // An explicit pin can add an older version to this use. Unversioned items search
  // the same newest-first window as a single verify, independent of their neighbors.
  const newest = entries.slice(0, MAX_LIVE_VERSIONS);
  const current = entries.find(entry => entry.version === entry.currentVersion);
  const keyFor = hmacKeys(opened, path, name, verifier, 'verify');
  const scheme = { ...verifier, prefix: verifier.prefix ?? '' };
  return async ({ message, signature, version, purpose }: HmacCheck) => {
    const all = version === undefined && verifier.multiVersion === true;
    const selected = version === undefined ? current : byVersion.get(version);
    let matched: UsedVersion | undefined;
    for (const entry of all ? newest : selected ? [selected] : []) {
      let key: CryptoKey;
      try {
        key = await keyFor(entry, purpose);
      } catch (error) {
        if (all && entry.version !== entry.currentVersion && error instanceof CoffreError && error.status === 409) continue;
        throw error;
      }
      const valid = await hmacVerify(key, message, signature, scheme);
      if (valid && (!matched || entry.version > matched.version)) matched = entry;
    }
    return matched ? { valid: true, version: matched.version, stale: matched.version !== matched.currentVersion } : { valid: false };
  };
}

async function hmacBatch(coffre: PluginContext, proxy: Proxy, path: string, who: User, name: string, hmac: Hmac, operation: 'sign' | 'verify', asked: Record<string, unknown>): Promise<Response> {
  if (!Array.isArray(asked.items) || asked.items.length < 1 || asked.items.length > MAX_BATCH_ITEMS) {
    return failure(400, `${operation} items must be an array of 1 to ${MAX_BATCH_ITEMS} items`);
  }
  const signing = operation === 'sign';
  for (const field of Object.keys(asked)) {
    if (!['credential', 'items', 'purpose'].includes(field)) return failure(400, `${operation} with items must not include top-level ${JSON.stringify(field)}`);
  }
  if (asked.purpose !== undefined) {
    const top = checkedPurpose(hmac.hkdf, asked.purpose, name);
    if (!top.ok) return top.response;
  }
  const allowed = signing ? ['message', 'purpose'] : ['message', 'purpose', 'signature', 'version'];
  const messages: HmacMessage[] = [];
  const checks: HmacCheck[] = [];
  let totalBytes = 0;
  for (const [i, raw] of asked.items.entries()) {
    if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return failure(400, `${operation} items[${i}] must be an object`);
    const item = raw as Record<string, unknown>;
    for (const field of Object.keys(item)) {
      if (!allowed.includes(field)) return failure(400, `${operation} items[${i}] has unrecognized field ${JSON.stringify(field)}`);
    }
    const purpose = checkedPurpose(hmac.hkdf, item.purpose === undefined ? asked.purpose : item.purpose, name);
    if (!purpose.ok) return purpose.response;
    const message = messageOf(item.message);
    if (message === null) return failure(400, `${operation} items[${i}].message must be base64url`);
    totalBytes += message.byteLength;
    if (signing) {
      messages.push({ message, purpose: purpose.purpose });
    } else {
      const version = parseVersion(item.version);
      if (version === null) return failure(400, `verify items[${i}].version must be a positive integer`);
      if (typeof item.signature !== 'string') return failure(400, `verify items[${i}].signature must be a string`);
      checks.push({ message, purpose: purpose.purpose, signature: item.signature, version });
    }
  }
  const most = Math.min(longest(hmac), MAX_MESSAGE_BYTES);
  if (totalBytes > most) return failure(413, `${name} accepts at most ${sized(most)} of messages per batch`);
  const pins = explicitVersions(checks);
  const live = !signing && (hmac.multiVersion || pins.length > 0);
  const opened = await used(coffre, proxy, path, who, name, [hmac.key], undefined, live ? 'live' : undefined, pins.length ? pins : undefined);
  const items = [];
  if (signing) {
    const entry = liveEntries(opened, hmac.key)[0]!;
    const keyFor = hmacKeys(opened, path, name, hmac, 'sign');
    const scheme = { ...hmac, prefix: hmac.prefix ?? '' };
    for (const { message, purpose } of messages) {
      const signature = await hmacSign(await keyFor(entry, purpose), message, scheme);
      items.push({ signature, version: entry.version, alg: hmac.hash === 'sha512' ? 'hs512' : 'hs256' });
    }
  } else {
    const check = hmacChecker(opened, path, name, hmac);
    for (const item of checks) items.push(await check(item));
  }
  return answer({ items });
}

/** AES-GCM's IV and tag, the only lengths a cipher takes: a random 96-bit IV, the full 128-bit tag. */
const IV_BYTES = 12;
const TAG_BYTES = 16;
const SINGLE_CIPHER_FIELDS = ['plaintext', 'ciphertext', 'iv', 'tag', 'aad', 'version'] as const;
const BATCH_ITEM_FIELDS = {
  encrypt: new Set(['plaintext', 'aad', 'purpose']),
  decrypt: new Set(['iv', 'ciphertext', 'tag', 'version', 'aad', 'purpose']),
  rewrap: new Set(['iv', 'ciphertext', 'tag', 'version', 'aad', 'purpose']),
} as const;

/**
 * AES-256-GCM with a cipher's key, every byte string base64url:
 * `{ encrypt: { credential, plaintext, aad?, purpose? } }` answers `{ iv, ciphertext,
 * tag, version, alg: 'a256gcm' }`, under an IV coffre draws for each;
 * `{ decrypt: { credential, iv, ciphertext, tag, aad?, version?, purpose? } }` answers
 * `{ plaintext, version, stale }`, or `{ plaintext: null }`
 * whatever is wrong (including pruned/unknown versions), as verify answers `{ valid: false }`;
 * `{ rewrap: { credential, iv, ciphertext, tag, version, aad?, purpose? } }` re-encrypts
 * in memory under `current_version` with a fresh random IV, never returning plaintext,
 * and fails closed with `{ ciphertext: null }`.
 * All three accept `items` (1..256 items) for batched execution in a single vault `use` call.
 * Nothing that goes through is logged.
 */
async function crypt(
  coffre: PluginContext,
  proxy: Proxy,
  path: string,
  who: User,
  name: string,
  cipher: Cipher,
  operation: 'encrypt' | 'decrypt' | 'rewrap',
  asked: Record<string, unknown>,
): Promise<Response> {
  if (asked.items !== undefined) return cryptBatch(coffre, proxy, path, who, name, cipher, operation, asked);
  const sealing = operation === 'encrypt';
  const rewrapping = operation === 'rewrap';
  if (sealing && asked.iv !== undefined) return failure(400, 'encrypt draws its own IV for each plaintext: send none');
  if (sealing && asked.version !== undefined) return failure(400, 'encrypt always uses the current version: omit version');
  const version = sealing ? undefined : parseVersion(asked.version);
  if (version === null || (rewrapping && typeof version !== 'number')) {
    return failure(400, rewrapping ? 'rewrap requires a positive integer version' : 'version must be a positive integer');
  }
  const purpose = checkedPurpose(cipher.hkdf, asked.purpose, name);
  if (!purpose.ok) return purpose.response;
  const text = messageOf(sealing ? asked.plaintext : asked.ciphertext);
  const aad = asked.aad === undefined ? new Uint8Array(0) : messageOf(asked.aad);
  const iv = sealing ? crypto.getRandomValues(new Uint8Array(IV_BYTES)) : messageOf(asked.iv);
  const tag = sealing ? new Uint8Array(TAG_BYTES) : messageOf(asked.tag);
  if (text === null || aad === null || iv?.byteLength !== IV_BYTES || tag?.byteLength !== TAG_BYTES) {
    return failure(400, sealing ? 'encrypt a plaintext, and an aad if any, given as base64url' : `${operation} an iv of 12 bytes, a ciphertext and a tag of 16, and an aad if any, each base64url`);
  }
  if (text.byteLength + aad.byteLength > longest(cipher)) return failure(413, `${name} ${operation}s ${sized(longest(cipher))} at most, with its AAD: its aesGcm()'s maxBytes takes more`);
  if (rewrapping) {
    const opened = await used(coffre, proxy, path, who, name, [cipher.key], undefined, 'live', [version!]);
    const entries = liveEntries(opened, cipher.key);
    const byVersion = new Map(entries.map((entry) => [entry.version, entry]));
    const currentVersion = entries[0]?.currentVersion ?? opened.versions?.[cipher.key]?.currentVersion ?? 1;
    const currentEntry = byVersion.get(currentVersion);
    if (currentEntry === undefined) return invalidAesKey(path, cipher, name);
    const currentBytes = aesKeyBytes(currentEntry.value, cipher);
    if (currentBytes === null) return invalidAesKey(path, cipher, name);
    const oldEntry = byVersion.get(version!);
    if (oldEntry === undefined) return answer({ ciphertext: null });
    const oldBytes = oldEntry.version === currentEntry.version ? currentBytes : aesKeyBytes(oldEntry.value, cipher);
    if (oldBytes === null) return invalidAesKey(path, cipher, name);
    const place = placeOf(opened.environment.path);
    const oldMaterial = cipher.hkdf === true ? await deriveHkdfKey(oldBytes, place.project, place.environment, name, purpose.purpose!) : oldBytes;
    const oldKey = await crypto.subtle.importKey('raw', oldMaterial, 'AES-GCM', false, ['encrypt', 'decrypt']);
    let plain: ArrayBuffer;
    try {
      plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: TAG_BYTES * 8 }, oldKey, Buffer.concat([text, tag]));
    } catch {
      return answer({ ciphertext: null });
    }
    const currentKey = oldEntry.version === currentEntry.version
      ? oldKey
      : await crypto.subtle.importKey(
        'raw',
        cipher.hkdf === true ? await deriveHkdfKey(currentBytes, place.project, place.environment, name, purpose.purpose!) : currentBytes,
        'AES-GCM',
        false,
        ['encrypt'],
      );
    return answer(await sealAesGcm(currentKey, plain, aad, currentEntry.version));
  }
  let opened: Used;
  try {
    opened = await used(coffre, proxy, path, who, name, [cipher.key], undefined, version);
  } catch (error) {
    if (!sealing && error instanceof CoffreError && error.reason === 'unknown_version') return answer({ plaintext: null });
    throw error;
  }
  const bytes = aesKeyBytes(opened.values[cipher.key]!, cipher);
  // What is wrong with the value is said, never the value: no other length is AES-256's, and none is made one.
  if (bytes === null) return invalidAesKey(path, cipher, name);
  const place = placeOf(opened.environment.path);
  const material = cipher.hkdf === true ? await deriveHkdfKey(bytes, place.project, place.environment, name, purpose.purpose!) : bytes;
  const meta = opened.versions?.[cipher.key] ?? { version: 1, currentVersion: 1 };
  const key = await crypto.subtle.importKey('raw', material, 'AES-GCM', false, [operation]);
  // WebCrypto's ciphertext ends with its tag.
  if (sealing) {
    const sealed = Buffer.from(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: TAG_BYTES * 8 }, key, text));
    return answer({ iv: Buffer.from(iv).toString('base64url'), ciphertext: sealed.subarray(0, -TAG_BYTES).toString('base64url'), tag: sealed.subarray(-TAG_BYTES).toString('base64url'), version: meta.version, alg: 'a256gcm' });
  }
  try {
    return answer({ plaintext: Buffer.from(await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: TAG_BYTES * 8 }, key, Buffer.concat([text, tag]))).toString('base64url'), version: meta.version, stale: meta.version !== meta.currentVersion });
  } catch {
    // One answer for every failure, and nothing of WebCrypto's error: which part was wrong is no one's to learn.
    return answer({ plaintext: null });
  }
}

function aesKeyBytes(value: string, cipher: Cipher): Uint8Array<ArrayBuffer> | null {
  const bytes = keyBytes(value, cipher.keyEncoding);
  return bytes?.byteLength === 32 ? bytes : null;
}

function invalidAesKey(path: string, cipher: Cipher, name: string): Response {
  return failure(409, `${path}'s ${cipher.key} is no AES-256 key, which ${name} reads as exactly 32 bytes written in ${cipher.keyEncoding}`);
}

async function sealAesGcm(
  key: CryptoKey,
  plaintext: BufferSource,
  aad: Uint8Array<ArrayBuffer>,
  version: number,
): Promise<{ iv: string; ciphertext: string; tag: string; version: number; alg: 'a256gcm' }> {
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const sealed = Buffer.from(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: TAG_BYTES * 8 }, key, plaintext));
  return {
    iv: Buffer.from(iv).toString('base64url'),
    ciphertext: sealed.subarray(0, -TAG_BYTES).toString('base64url'),
    tag: sealed.subarray(-TAG_BYTES).toString('base64url'),
    version,
    alg: 'a256gcm',
  };
}

/** Batched AES-256-GCM encrypt, decrypt, or rewrap (1..256 items) in a single vault `use` call with per-(version, purpose) CryptoKey caching. */
async function cryptBatch(
  coffre: PluginContext,
  proxy: Proxy,
  path: string,
  who: User,
  name: string,
  cipher: Cipher,
  operation: 'encrypt' | 'decrypt' | 'rewrap',
  asked: Record<string, unknown>,
): Promise<Response> {
  if (!Array.isArray(asked.items) || asked.items.length < 1 || asked.items.length > MAX_BATCH_ITEMS) {
    return failure(400, `${operation} items must be an array of 1 to ${MAX_BATCH_ITEMS} items`);
  }
  if (SINGLE_CIPHER_FIELDS.some((field) => asked[field] !== undefined)) {
    return failure(400, `${operation} with items must not include top-level plaintext, ciphertext, iv, tag, aad, or version`);
  }
  if (asked.purpose !== undefined) {
    const topPurpose = checkedPurpose(cipher.hkdf, asked.purpose, name);
    if (!topPurpose.ok) return topPurpose.response;
  }
  const allowed = BATCH_ITEM_FIELDS[operation];
  const sealing = operation === 'encrypt';
  const rewrapping = operation === 'rewrap';
  type ParsedItem = {
    text: Uint8Array<ArrayBuffer>;
    aad: Uint8Array<ArrayBuffer>;
    iv: Uint8Array<ArrayBuffer>;
    tag: Uint8Array<ArrayBuffer>;
    version: number | undefined;
    purpose: string | undefined;
  };
  const items: ParsedItem[] = [];
  let totalBytes = 0;
  for (let i = 0; i < asked.items.length; i += 1) {
    const rawItem: unknown = asked.items[i];
    if (typeof rawItem !== 'object' || rawItem === null || Array.isArray(rawItem)) {
      return failure(400, `${operation} items[${i}] must be an object`);
    }
    const item = rawItem as Record<string, unknown>;
    for (const key of Object.keys(item)) {
      if (!allowed.has(key)) return failure(400, `${operation} items[${i}] has unrecognized field ${JSON.stringify(key)}`);
    }
    const version = sealing ? undefined : parseVersion(item.version);
    if (version === null || (rewrapping && typeof version !== 'number')) {
      return failure(400, rewrapping ? `${operation} items[${i}] requires a positive integer version` : `${operation} items[${i}].version must be a positive integer`);
    }
    const purpose = checkedPurpose(cipher.hkdf, item.purpose !== undefined ? item.purpose : asked.purpose, name);
    if (!purpose.ok) return purpose.response;
    const text = messageOf(sealing ? item.plaintext : item.ciphertext);
    const aad = item.aad === undefined ? new Uint8Array(0) : messageOf(item.aad);
    const iv = sealing ? new Uint8Array(IV_BYTES) : messageOf(item.iv);
    const tag = sealing ? new Uint8Array(TAG_BYTES) : messageOf(item.tag);
    if (text === null || aad === null || iv?.byteLength !== IV_BYTES || tag?.byteLength !== TAG_BYTES) {
      return failure(400, sealing ? `${operation} items[${i}] requires plaintext, and aad if any, as base64url` : `${operation} items[${i}] requires iv of 12 bytes, ciphertext, tag of 16 bytes, and aad if any, as base64url`);
    }
    totalBytes += text.byteLength + aad.byteLength;
    items.push({ text, aad, iv, tag, version, purpose: purpose.purpose });
  }
  if (totalBytes > longest(cipher)) {
    return failure(413, `${name} ${operation}s ${sized(longest(cipher))} at most, with its AAD: its aesGcm()'s maxBytes takes more`);
  }

  if (sealing) {
    const opened = await used(coffre, proxy, path, who, name, [cipher.key]);
    const bytes = aesKeyBytes(opened.values[cipher.key]!, cipher);
    if (bytes === null) return invalidAesKey(path, cipher, name);
    const place = placeOf(opened.environment.path);
    const meta = opened.versions?.[cipher.key] ?? { version: 1, currentVersion: 1 };
    const keyCache = new Map<string, CryptoKey>();
    const keyFor = async (purpose: string | undefined): Promise<CryptoKey> => {
      const cacheKey = purpose ?? '';
      let key = keyCache.get(cacheKey);
      if (key === undefined) {
        const material = cipher.hkdf === true ? await deriveHkdfKey(bytes, place.project, place.environment, name, purpose!) : bytes;
        key = await crypto.subtle.importKey('raw', material, 'AES-GCM', false, ['encrypt']);
        keyCache.set(cacheKey, key);
      }
      return key;
    };
    const results = [];
    for (const item of items) {
      const key = await keyFor(item.purpose);
      results.push(await sealAesGcm(key, item.text, item.aad, meta.version));
    }
    return answer({ items: results });
  }

  const pins = explicitVersions(items);
  const opened = await used(coffre, proxy, path, who, name, [cipher.key], undefined, 'live', pins.length ? pins : undefined);
  const entries = liveEntries(opened, cipher.key);
  const byVersion = new Map(entries.map((entry) => [entry.version, entry]));
  const currentVersion = entries[0]?.currentVersion ?? opened.versions?.[cipher.key]?.currentVersion ?? 1;
  const place = placeOf(opened.environment.path);
  const rawCache = new Map<number, Uint8Array<ArrayBuffer>>();
  const keyCache = new Map<string, CryptoKey>();
  const usages: KeyUsage[] = rewrapping ? ['encrypt', 'decrypt'] : ['decrypt'];
  const keyFor = async (entry: UsedVersion, purpose: string | undefined): Promise<CryptoKey | null> => {
    const cacheKey = `${entry.version}\0${purpose ?? ''}`;
    let key = keyCache.get(cacheKey);
    if (key !== undefined) return key;
    let raw = rawCache.get(entry.version);
    if (raw === undefined) {
      const decoded = aesKeyBytes(entry.value, cipher);
      if (decoded === null) return null;
      raw = decoded;
      rawCache.set(entry.version, raw);
    }
    const material = cipher.hkdf === true ? await deriveHkdfKey(raw, place.project, place.environment, name, purpose!) : raw;
    key = await crypto.subtle.importKey('raw', material, 'AES-GCM', false, usages);
    keyCache.set(cacheKey, key);
    return key;
  };

  if (rewrapping) {
    const currentEntry = byVersion.get(currentVersion);
    if (currentEntry === undefined) return invalidAesKey(path, cipher, name);
    const currentRaw = aesKeyBytes(currentEntry.value, cipher);
    if (currentRaw === null) return invalidAesKey(path, cipher, name);
    rawCache.set(currentEntry.version, currentRaw);
    const results = [];
    for (const item of items) {
      const oldEntry = byVersion.get(item.version!);
      if (oldEntry === undefined) {
        results.push({ ciphertext: null });
        continue;
      }
      const oldKey = await keyFor(oldEntry, item.purpose);
      if (oldKey === null) return invalidAesKey(path, cipher, name);
      let plain: ArrayBuffer;
      try {
        plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: item.iv, additionalData: item.aad, tagLength: TAG_BYTES * 8 }, oldKey, Buffer.concat([item.text, item.tag]));
      } catch {
        results.push({ ciphertext: null });
        continue;
      }
      const currentKey = await keyFor(currentEntry, item.purpose);
      if (currentKey === null) return invalidAesKey(path, cipher, name);
      results.push(await sealAesGcm(currentKey, plain, item.aad, currentEntry.version));
    }
    return answer({ items: results });
  }

  const results = [];
  for (const item of items) {
    const entry = byVersion.get(item.version ?? currentVersion);
    if (entry === undefined) {
      results.push({ plaintext: null });
      continue;
    }
    const key = await keyFor(entry, item.purpose);
    if (key === null) return invalidAesKey(path, cipher, name);
    try {
      const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: item.iv, additionalData: item.aad, tagLength: TAG_BYTES * 8 }, key, Buffer.concat([item.text, item.tag]));
      results.push({ plaintext: Buffer.from(plain).toString('base64url'), version: entry.version, stale: entry.version !== entry.currentVersion });
    } catch {
      results.push({ plaintext: null });
    }
  }
  return answer({ items: results });
}

/** How long a raw message's body may take to come once its secret is opened: a handle revoked while it uploads signs nothing past it, and nothing signs past the credential's end. */
const RAW_LATE_MS = 60_000;

/**
 * A signature of the request's body, raw (`Content-Type:
 * application/octet-stream`), by the `hmac()` signer `?sign=` names: the
 * body fed to the HMAC as it comes and never held, up to the signer's
 * `maxBytes`. Everything is refused before a byte of it is read: the signer
 * and its kind, the length it says, the caller and its proof, the place, the
 * secret. A workload's proof signs the SHA-256 its `Content-Digest`
 * declares, which the bytes are held to as they pass (`declaredBody`). The
 * signature answers once the body ended at its length and matched its
 * digest, within `RAW_LATE_MS` of the use and before the caller's
 * credential ends (the use's `expiresAt`): later is 503 `late`.
 */
async function signRaw(request: Request, coffre: PluginContext, proxy: Proxy, path: string | null): Promise<Response> {
  const url = new URL(request.url);
  const name = url.searchParams.get('sign') ?? '';
  const signer = proxy.signers.get(name);
  if (signer?.kind === 'private-key') return failure(415, `${name} signs with a private key, whose message goes as JSON, ${sized(MESSAGE_BYTES)} at most: { sign: { credential, message } }`);
  if (signer === undefined) return failure(404, `?sign= names the hmac() signer of a raw message: its deployment's credentialProxy names them, signers: { … }${heldAs(proxy, name)}`);
  if (url.searchParams.has('version')) return failure(400, 'sign always uses the current version: omit version');
  if (url.searchParams.has('format')) return failure(400, `${name} signs with HMAC and does not take format`);
  const purposes = url.searchParams.getAll('purpose');
  if (purposes.length > 1) return failure(400, 'send at most one purpose query parameter');
  const purpose = checkedPurpose(signer.hkdf, purposes.length === 1 ? purposes[0] : undefined, name);
  if (!purpose.ok) return purpose.response;
  const said = request.headers.get('content-length');
  if (said === null || !/^\d+$/.test(said)) return failure(411, 'a raw message says its length before a byte of it is read: send its Content-Length');
  const length = Number(said);
  if (length > longest(signer)) return failure(413, `${name} signs a message of ${sized(longest(signer))} at most: its hmac()'s maxBytes takes a longer one, up to ${sized(MAX_RAW_MESSAGE_BYTES)}`);
  let digest: string | null;
  try {
    digest = declaredDigest(request.headers.get('content-digest') ?? '');
  } catch (error) {
    return failure(400, (error as Error).message);
  }
  // A session's proof signs the body's line before its first byte is read: the SHA-256 its Content-Digest declares.
  const session = sessionToken(request) !== null;
  if (session && digest === null && length > 0) {
    return failure(400, "a workload's raw message declares its SHA-256, which its proof signs: Content-Digest: sha-256=:<base64>:, as @coffre/client/workload and coffre serve send it");
  }
  const body = session ? { body: await bodyLine({ declared: digest, length }) } : {};
  return asCaller(request, coffre, path, { place: path, ...body, ...countsOf(name, signer.limit) }, async (who, at) => {
    // The header that binds the body is one the proof signs, as through a credential (`workloadForward`).
    if (typeof who !== 'string' && digest !== null && length > 0 && who.hdr !== null && !who.hdr.includes('content-digest')) return failure(400, 'content-digest says what binds the body, so the proof signs it: name it in hdr');
    const { secret, expiresAt, version } = await hmacSecret(coffre, proxy, at, who, name, signer, purpose.purpose);
    // The credential's end bounds the upload as the minute does: a handle that expires mid-body signs nothing.
    const by = Math.min(Date.now() + RAW_LATE_MS, Date.parse(expiresAt));
    const mac = hmacParts(secret, { encoding: signer.encoding, prefix: signer.prefix ?? '', hash: signer.hash });
    const refused = await fed(request.body, length, digest, (part) => mac.update(part));
    if (refused !== null) return failure(400, refused);
    if (Date.now() >= by) return failure(503, `${name}: the message came after its values may be used; send it again`, 'late');
    return answer({ signature: mac.signature(), version, alg: signer.hash === 'sha512' ? 'hs512' : 'hs256' });
  });
}

/** Whether a request to `compute` sends its message raw, the body itself (`Content-Type: application/octet-stream`). */
function isRaw(request: Request): boolean {
  return (request.headers.get('content-type') ?? '').split(';')[0]!.trim().toLowerCase() === 'application/octet-stream';
}

/** A raw message, each part given to `feed` once `declaredBody` takes it, and let go: why it stopped, or null once whole. */
async function fed(body: ReadableStream<Uint8Array> | null, length: number, digest: string | null, feed: (part: Uint8Array) => void): Promise<string | null> {
  const declared = declaredBody(length, digest);
  if (body === null) return declared.end();
  const parts = partsOf(body);
  for (;;) {
    let read: ReadableStreamReadResult<Uint8Array>;
    // Only the read is the caller's to break: a throw past it is coffre's, a 500.
    try {
      read = await parts.read();
    } catch {
      parts.cancel();
      return 'the body broke off before its end';
    }
    const { done, value } = read;
    const refused = value === undefined || value.length === 0 ? null : declared.take(value);
    if (refused !== null) {
      parts.cancel();
      return refused;
    }
    if (value !== undefined && value.length > 0) feed(value);
    if (done) return declared.end();
  }
}

type AtLeast = ReadableStreamBYOBReader & { readAtLeast?(min: number, view: Uint8Array<ArrayBuffer>): Promise<ReadableStreamReadResult<Uint8Array<ArrayBuffer>>> };

/** A body's reader: in workerd, `RAW_PART_BYTES` at a time into one buffer (`readAtLeast`, workerd's own); elsewhere, its parts as they come. */
function partsOf(body: ReadableStream<Uint8Array>): { read(): Promise<ReadableStreamReadResult<Uint8Array>>; cancel(): void } {
  let byob: AtLeast | null = null;
  try {
    byob = body.getReader({ mode: 'byob' }) as AtLeast;
  } catch {
    // Not a byte stream.
  }
  const fill = byob?.readAtLeast?.bind(byob);
  if (byob === null || fill === undefined) {
    byob?.releaseLock();
    const reader = body.getReader();
    return { read: () => reader.read(), cancel: () => void reader.cancel().catch(() => undefined) };
  }
  const own = byob;
  let buffer = new ArrayBuffer(RAW_PART_BYTES);
  return {
    read: async () => {
      const read = await fill(RAW_PART_BYTES, new Uint8Array(buffer));
      if (read.value !== undefined) buffer = read.value.buffer;
      return read;
    },
    cancel: () => void own.cancel().catch(() => undefined),
  };
}

/** A message given as base64url, as its bytes: null for anything else. */
function messageOf(given: unknown): Uint8Array<ArrayBuffer> | null {
  if (typeof given !== 'string' || !/^[A-Za-z0-9_-]*$/.test(given) || given.length % 4 === 1) return null;
  return Buffer.from(given, 'base64url');
}

function decodeHmacSecret(value: string, path: string, name: string, hmac: Hmac): Uint8Array<ArrayBuffer> | CoffreError {
  // WebCrypto takes no empty HMAC key: said as what is wrong with the value, not the platform's error.
  if (value === '') return new CoffreError(409, 'conflict', `${path}'s ${hmac.key} is empty, and ${name} signs and checks nothing with an empty secret`);
  const secret = keyBytes(value, hmac.keyEncoding);
  // What is wrong with the value is said, never the value: no key half read from it signs anything.
  if (secret === null) return new CoffreError(409, 'conflict', `${path}'s ${hmac.key} is no ${hmac.keyEncoding} key, which ${name} reads it as: ${hmac.keyEncoding === 'hex' ? 'an even number of hex digits' : `${hmac.keyEncoding}'s alphabet alone, its padding right, no prefix or space`}`);
  return secret;
}

async function hmacMaterial(secret: Uint8Array<ArrayBuffer>, openedPath: string, name: string, hmac: Hmac, purpose?: string): Promise<Uint8Array<ArrayBuffer>> {
  const place = placeOf(openedPath);
  return hmac.hkdf === true ? deriveHkdfKey(secret, place.project, place.environment, name, purpose!) : secret;
}

/** The current signing key, with the credential end that bounds a streamed signature. */
async function hmacSecret(
  coffre: PluginContext,
  proxy: Proxy,
  path: string,
  who: User,
  name: string,
  hmac: Hmac,
  purpose?: string,
): Promise<{ secret: Uint8Array<ArrayBuffer>; expiresAt: string; version: number }> {
  const opened = await used(coffre, proxy, path, who, name, [hmac.key]);
  const raw = decodeHmacSecret(opened.values[hmac.key]!, path, name, hmac);
  if (raw instanceof CoffreError) throw raw;
  const secret = await hmacMaterial(raw, opened.environment.path, name, hmac, purpose);
  return { secret, expiresAt: opened.expiresAt, version: opened.versions?.[hmac.key]?.version ?? 1 };
}

/**
 * A presigned URL, for an AWS-signed credential: `{ presign: { credential,
 * path, method?, query?, expiresIn? } }`. coffre signs a GET (or HEAD) of
 * `path` under the credential's upstream with the real key pair, for at most
 * an hour and never past the handle or session, and answers `{ url,
 * expiresAt }`: a URL whoever holds it may use until then, with the access
 * key's id and a signature, never the secret. A narrowed session's methods
 * and paths are held to the presigned request's.
 */
async function presign(coffre: PluginContext, proxy: Proxy, path: string, who: User, named: Resolved, asked: { path?: unknown; method?: unknown; query?: unknown; expiresIn?: unknown }): Promise<Response> {
  // The URL is for the environment's upstream, of a per-environment credential, or none.
  const credential = forEnvironment(named, path);
  if (credential instanceof Response) return credential;
  const inject = credential.inject as { kind: 'sigv4' } & SigV4;
  const method = asked.method ?? 'GET';
  if (method !== 'GET' && method !== 'HEAD') return failure(400, 'a presigned URL is for GET or HEAD: an upload goes through the proxy');
  if (credential.methods !== undefined && !credential.methods.includes(method)) return failure(405, `${credential.name} takes ${credential.methods.join(', ')}`);
  const expiresIn = asked.expiresIn ?? 900;
  if (typeof expiresIn !== 'number' || !Number.isInteger(expiresIn) || expiresIn < 1 || expiresIn > 3600) return failure(400, 'a presigned URL lasts between a second and an hour: expiresIn, in seconds');
  // No control character either: a URL drops a tab or a line break, which could join what the checks below saw apart.
  if (typeof asked.path !== 'string' || !asked.path.startsWith('/') || /[?#\u0000-\u001F\u007F]/.test(asked.path)) return failure(400, 'presign a path under the credential as a URL has it, /bucket/key, each segment encoded: the query goes in query');
  const query = asked.query ?? {};
  if (typeof query !== 'object' || query === null || Object.values(query).some((value) => typeof value !== 'string')) return failure(400, 'query is a map of strings, response-content-disposition and the like');
  // The same rule as a request through it, `climbs`, on the path asked and again on the path the URL made, the one signed.
  if (asked.path.split('/').some(climbs)) return failure(400, 'the path may not climb out of the credential\'s upstream');
  const target = new URL(`${credential.base.href.replace(/\/$/, '')}${asked.path}`);
  for (const [name, value] of Object.entries(query as Record<string, string>)) {
    if (name.toLowerCase().startsWith('x-amz-')) return failure(400, 'the X-Amz- parameters are the signature\'s own');
    target.searchParams.set(name, value);
  }
  const under = credential.base.pathname.replace(/\/$/, '');
  if (target.origin !== credential.base.origin || (target.pathname !== under && !target.pathname.startsWith(`${under}/`))) return failure(400, `${credential.name} reaches ${credential.base.href} only`);
  if (target.pathname.split('/').some(climbs)) return failure(400, 'the path may not climb out of the credential\'s upstream');
  const relative = target.pathname.slice(under.length) || '/';
  if (credential.paths !== undefined && !credential.paths.some((prefix) => relative === prefix || relative.startsWith(prefix.endsWith('/') ? prefix : `${prefix}/`))) {
    return failure(403, `${credential.name} is not for ${relative}`);
  }
  // A sigv4 credential's rules check no body (`resolve`), so none of its allows waits for one.
  const ruled = ruledOut(credential, method, relative);
  if (ruled instanceof Response) return ruled;
  // A URL is for sharing: the handle goes in none, its path or its query, encoded or not.
  if (HANDLE.test(bytesOf(target.href)) || HANDLE.test(target.href)) return failure(400, 'the handle goes in no presigned URL');
  // A method override in the URL's query, as in a request's through the credential: its methods first, before anything opens.
  const override = overrideRefused(methodLimit(credential), credential.name, new Headers(), target.search);
  if (override !== null) return override;
  const { values, expiresAt, workload } = await used(coffre, proxy, path, who, credential.name, credential.keys, { method, url: target });
  const narrowed = overrideRefused(takes(workload?.constraints?.methods), 'this narrowed session', new Headers(), target.search, true);
  if (narrowed !== null) return narrowed;
  // Never past the handle's or the session's end, the vault's word: a revoke or a freeze since stops none already made.
  // One moment counts its life, and its second, the URL's X-Amz-Date, signs it and says when it ends, however long signing takes.
  const now = Date.now();
  const signedAt = new Date(Math.floor(now / 1000) * 1000);
  const lasts = Math.min(expiresIn, Math.floor((Date.parse(expiresAt) - now) / 1000));
  if (lasts < 1) return failure(401, typeof who === 'string' ? 'the handle ends now: run the app with `coffre run` again' : 'the session ends now: renew it');
  let url: URL;
  try {
    url = await presignV4(method, target, {
      accessKeyId: render(inject.accessKeyId, values),
      secretAccessKey: render(inject.secretAccessKey, values),
      ...(inject.sessionToken === undefined ? {} : { sessionToken: render(inject.sessionToken, values) }),
    }, inject, lasts, signedAt);
  } catch {
    return failure(409, `${credential.name}'s values sign no URL`);
  }
  return answer({ url: url.href, expiresAt: new Date(signedAt.getTime() + lasts * 1000).toISOString() });
}

/** Which of the deployment's maps holds `name`, said to a request that asks it for what another kind does. */
function heldAs(proxy: Proxy, name: string): string {
  if (proxy.verifiers.has(name)) return `; ${name} is a verifier, which checks signatures and makes none`;
  if (proxy.ciphers.has(name)) return `; ${name} is a cipher, which encrypts and decrypts: credential(${JSON.stringify(name)}).encrypt(plaintext)`;
  return proxy.signers.has(name) ? `; ${name} is a signer: credential(${JSON.stringify(name)}).sign(message)` : '';
}

/** What `send` takes: where to, what is carried, the values, the headers going on, and what must not leak. */
type Sending = Aim & Carried & {
  opened: Opened;
  headers: Headers;
  /** The proxy's URL for the credential, which a redirect under the upstream is made into. */
  proxied: string;
  /** A query rule's parameter, the app's placeholder, put back on a redirect to the proxy. */
  back: string | null;
  /** A form or JSON rule's field, which the body goes out with the value in. */
  field: Field | null;
  /** What authenticated the request to coffre and goes no further: the handle, a workload's session token; null for a Cloudflare call. */
  secret: { pattern: RegExp; length: number; what: string } | null;
  /** The payload hash a sigv4 credential signs, as a session's proof bound it (its body line); else the request's own, or its bytes'. */
  payload?: string;
};

/**
 * The request as it goes out, with the values injected, then the
 * upstream's answer, redacted: a redirect stays on the proxy, and what
 * authenticated the request to coffre goes nowhere upstream.
 */
async function send(request: Request, credential: Located, out: Sending): Promise<Response> {
  const { target, under, slot, streamed, declared, digest, headers, opened: { values, plain }, secret } = out;
  let { body } = out;
  const inject = credential.inject;
  // The URL as the app sent it, before a path rule put a value in it: what a relative redirect resolves against (`""`,
  // `getMe`, `?offset=1`), so it inherits the app's placeholder, never the value.
  const asSent = new URL(target.href);
  // A path rule's segment as it went out, the value's part of it, and the segment as the app sent it: a redirect that
  // quotes the one gets the other back.
  let swap: { sent: string; encoded: string; app: string } | null = null;
  if (inject.kind === 'path') {
    // The value as a segment's part, or nothing goes: a value a server might read as another path, encoded or not.
    const key = credential.keys[0]!;
    const encoded = pathValue(values[key]!);
    const segment = encoded === null ? null : `${credential.framed!.before}${encoded}${credential.framed!.after}`;
    // Whole, as a server behind reads it: no dot segment, and none that goes as no segment (`..{T}` with `.` is `...`).
    if (segment === null || climbs(segment) || /^\.+$/.test(segment)) return failure(409, `${credential.name}'s ${key} is no segment of a path: empty, or with a /, \\, ?, #, %, ;, .., a space or a control character in it`);
    // The path as the app sent it, that one segment changed, and nothing else: the URL setter encodes nothing more of it.
    const segments = target.pathname.slice(under.length).split('/');
    const app = segments[slot]!;
    segments[slot] = segment;
    const pathname = `${under}${segments.join('/')}`;
    target.pathname = pathname;
    if (target.pathname !== pathname) return failure(409, `${credential.name}'s ${key} is no segment of a path`);
    swap = { sent: segment, encoded: encoded!, app };
  }
  // A streamed body says its length itself, which S3 requires of a PutObject.
  if (streamed) headers.set('content-length', declared);
  try {
    if (inject.kind === 'header') headers.set(inject.name, render(inject.template, values));
    if (inject.kind === 'basic') headers.set('authorization', `Basic ${btoa(binary(new TextEncoder().encode(`${render(inject.user, values)}:${render(inject.password, values)}`)))}`);
    if (inject.kind === 'query') target.searchParams.set(inject.name, render(inject.template, values));
    if (inject.kind === 'form' || inject.kind === 'json') body = out.field!.fill(render(inject.template, values));
    if (inject.kind === 'sigv4') {
      // The app's own signature and the headers it signed are its handle's: signed again, for the upstream's host and path.
      for (const name of ['authorization', 'x-amz-date', 'x-amz-security-token']) headers.delete(name);
      // The hash the session's proof bound; else the client's own, as a streamed upload declared it or as sent on, or as its
      // Content-Digest declares it; or the body's, an empty one's included, as SigV4 has it when no header says otherwise.
      const given = out.payload ?? (streamed ? request.headers.get('x-amz-content-sha256') : headers.get('x-amz-content-sha256')) ?? digest;
      const payload = given ?? hex(await crypto.subtle.digest('SHA-256', body ?? new Uint8Array(0)));
      await signV4(request.method, target, headers, payload, {
        accessKeyId: render(inject.accessKeyId, values),
        secretAccessKey: render(inject.secretAccessKey, values),
        ...(inject.sessionToken === undefined ? {} : { sessionToken: render(inject.sessionToken, values) }),
      }, inject);
    }
  } catch {
    // The platform's error quotes the value it refused: neither it nor its message goes anywhere, a log included.
    return failure(409, `${credential.name}'s value is no valid ${inject.kind === 'query' ? 'query parameter' : 'header value'}: a line break in it, say`);
  }
  // The body changed, a field filled or a checked body written again: a digest of it is made again, of what goes out, and
  // Content-Length is fetch's.
  if (out.field !== null || out.checks !== null) {
    for (const name of ['repr-digest', 'digest', 'content-md5']) headers.delete(name);
    if (headers.has('content-digest')) headers.set('content-digest', contentDigest(await bodyDigest(body!)));
  }
  // What authenticated the request goes no further than coffre: anywhere else the app put it, the request stops, as it is or in Basic's base64,
  // or, in a form or JSON body, decoded.
  if (secret !== null) {
    const leaked = [...headers].find(([, value]) => carries(value, secret.pattern)) ?? (carries(bytesOf(target.href), secret.pattern) ? ['URL'] : undefined)
      ?? ((body !== undefined && secret.pattern.test(LATIN1.decode(body))) || (out.field !== null && secret.pattern.test(out.field.rest)) ? ['body'] : undefined);
    if (leaked !== undefined) {
      return failure(400, `${secret.what} is somewhere ${credential.name} does not take its key: ${leaked[0] === 'URL' || leaked[0] === 'body' ? `the ${leaked[0]}` : `the ${leaked[0]} header`}`);
    }
  }

  // What the request carried: each secret value, and what the rule made of them, Basic's base64, as stored and as they went
  // out (`Headers` trims a value's surrounding whitespace), in each form an honest upstream may echo it in (`echoed`). A plain
  // value is no secret, and an upstream quotes an account's id back as a matter of course: it stays.
  // A path rule's, its segment and the value's encoded form, which the segment alone would not catch quoted apart from the text around it.
  const injected = inject.kind === 'header' ? [headers.get(inject.name)!] : inject.kind === 'form' || inject.kind === 'json' ? [render(inject.template, values)]
    : inject.kind === 'basic' ? [headers.get('authorization')!.slice('Basic '.length)]
    : inject.kind === 'sigv4' ? [headers.get('authorization')!] : inject.kind === 'path' ? [swap!.sent, swap!.encoded] : [target.searchParams.get(inject.name)!];
  const secrets = Object.entries(values).filter(([key]) => !plain.includes(key)).map(([, value]) => value);
  // What the rule made of them too, unless it is made of plain values alone: an account's id in a header is quoted back.
  const made = credential.keys.some((key) => !plain.includes(key)) ? injected : [];
  const known = [...secrets.flatMap((value) => [value, value.trim()]), ...made];
  const redact = redactor(known.flatMap(echoed));

  // A streamed body's refusal, once `scanned` stops it: the answer, whatever the upstream made of the broken request.
  const upload = streamed ? scanned(request.body!, Number(declared), secret, digest) : null;
  let upstream: Response;
  try {
    upstream = await (credential.egress ?? globalThis).fetch(target, {
      method: request.method,
      headers,
      body: upload?.body ?? body,
      redirect: 'manual',
      ...(streamed ? { duplex: 'half' } : {}),
    } as RequestInit);
  } catch (error) {
    const refused = upload?.refused() ?? null;
    if (refused !== null) return failure(400, refused);
    // The error may quote the request, its URL a query rule's value and all, an egress's more so: redacted, as its UTF-8 bytes.
    const said = binary(new TextEncoder().encode(error instanceof Error ? error.message : String(error)));
    const message = new TextDecoder().decode(Uint8Array.from(redact.whole(said), (char) => char.charCodeAt(0)));
    return failure(502, `${target.host} did not answer${credential.egress === undefined ? '' : ` through ${credential.name}'s egress`}: ${message}`);
  }
  // A redirect stays on the proxy: under the upstream, it is the proxy's URL for it; anywhere else, the app never learns of it.
  // Redacted as the bytes it came in, before a URL encodes them again; through a path rule, read as a URL first, so its
  // segment gets the app's back (`swappedBack`) and a swap never makes a scheme or a host of it, then redacted. Each byte
  // beyond ASCII as its `%XX` then, the same bytes to a URL, which would encode the character instead.
  const raw = upstream.headers.get('location');
  const location = raw === null ? null : swap === null ? redact.whole(raw) : raw.replace(/[\u0080-\u00ff]/g, (char) => `%${char.charCodeAt(0).toString(16).toUpperCase()}`);
  let at: string | null = null;
  if (location !== null) {
    // A `Location` no URL reads, `//` say, is nowhere under the upstream. A relative one is the app's URL's, not the
    // target's; one whose first segment has a raw colon (`bot123:AAE/getMe`) parses as a scheme, so it is not under the upstream.
    const to = URL.canParse(location, asSent) ? new URL(location, asSent) : null;
    const inside = to !== null && to.origin === credential.base.origin && (to.pathname === under || to.pathname.startsWith(`${under}/`));
    if (inside) {
      // The proxy's URL for it, a path rule's segment and a query rule's parameter, kept or not, the app's placeholder, for
      // it to follow and be let in.
      const moved = new URL(`${out.proxied}${swap === null ? to.pathname.slice(under.length) : swappedBack(to.pathname.slice(under.length), swap)}${to.search}`);
      if (inject.kind === 'query' && out.back !== null) moved.searchParams.set(inject.name, out.back);
      at = swap === null ? moved.href : redact.whole(moved.href);
    } else if (upstream.status >= 300 && upstream.status < 400) {
      await upstream.body?.cancel();
      // Where to is the upstream's to say, and may hold anything: the refusal names only the credential.
      return failure(502, `the upstream redirected outside ${credential.name}'s, where its key does not go`);
    } else at = redact.whole(raw!);
    // Read as the app's HTTP client reads it, a path rule's Location holds no value either: a form no list above names
    // (`%3a` for `%3A`, `%41` for `A`, `%253A`), or an echo whose backslashes a parse made `/` (Go's `foo\u003cbar`), is a 502.
    if (swap !== null && at !== null) {
      const read = readAsURL(at);
      if (redactor(known.flatMap(echoed).flatMap((form) => [form, readAsURL(form)])).whole(read) !== read) {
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

/**
 * A URL as an HTTP client reads what it holds: decoded once, without the tabs and newlines a parser drops, and each
 * backslash a `/`, as a URL with a scheme like `https` reads it.
 */
function readAsURL(text: string): string {
  return bytesOf(text).replace(/[\t\n\r]/g, '').replaceAll('\\', '/');
}

/**
 * A redirect's path, under the upstream and parsed, with each segment that is the one a path rule sent, decoded once,
 * the app's again, so a redirect it follows goes through the proxy with its placeholder: `/bot123:AAE…/getMe`, or
 * `/bot123%3aAAE…/getMe` and `/bot%31%323:AAE…/getMe`, which decode to the same, is `/botcoffre_use_…/getMe`. Only the
 * path: a host or a scheme that happens to spell the value stays as it is. Any other copy of the value is then redacted.
 */
function swappedBack(path: string, { sent, app }: { sent: string; app: string }): string {
  const value = bytesOf(sent);
  return path
    .split('/')
    .map((segment) => (bytesOf(segment) === value ? app : segment))
    .join('/');
}

/**
 * The forms a string takes when an honest upstream quotes it back, in an
 * echo or an error message: as it is; URL-encoded both ways; HTML's and
 * XML's entities; and as a JSON string, as JavaScript writes one, as Go's
 * does (escaping <, > and &), as PHP's does (escaping /), and as Python's
 * does (every non-ASCII character as \uXXXX). This is the whole list: a hostile upstream holds
 * the key anyway, and could encode it in any way at all.
 */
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

/**
 * Bytes as a string of one character each, U+0000 to U+00FF: what the
 * redaction scans, in any charset. Each byte widened to a UTF-16 unit and
 * decoded natively, a twentieth of the CPU `String.fromCharCode` takes;
 * never `latin1`, which WHATWG decodes as windows-1252 (0x80 is €).
 */
function binary(bytes: Uint8Array): string {
  return UTF16.decode(Uint16Array.from(bytes));
}

const LATIN1 = new TextDecoder('latin1');

/** A string of one character a byte, U+0000 to U+00FF, as its bytes: `binary`'s inverse. */
function binaryBytes(text: string): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(text.length);
  for (let at = 0; at < text.length; at++) bytes[at] = text.charCodeAt(at);
  return bytes;
}

const hex = (bytes: ArrayBuffer) => [...new Uint8Array(bytes)].map((byte) => byte.toString(16).padStart(2, '0')).join('');

/**
 * A streamed upload, as it passes: a handle anywhere in it, a chunk
 * boundary included, a length other than the one it declared, or, with
 * `digest`, bytes whose SHA-256 is not that one, and it stops, so the
 * upstream gets a broken request and stores nothing: the length goes with
 * it, and it never gets all of it. What a handle could still begin, and the
 * last byte at least, wait until that is known. On Workers, its declared
 * length goes with it (`FixedLengthStream`); Node's fetch sends the header
 * as given. `refused` says why it stopped, once it has.
 */
function scanned(body: ReadableStream<Uint8Array>, length: number, secret: Sending['secret'], digest: string | null): { body: ReadableStream<Uint8Array>; refused: () => string | null } {
  // The last bytes seen, held back: what a handle (or session token) could still be the start of, and the end, sent only once it is the length declared, and its digest.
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
        // Decoded natively, a tenth of the CPU `binary` takes: no byte past ASCII decodes to an ASCII character a secret holds.
        if (secret?.pattern.test(LATIN1.decode(window))) refuse(`${secret.what} is in the body`);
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
  const Fixed = (globalThis as { FixedLengthStream?: new (length: number) => TransformStream<Uint8Array, Uint8Array> }).FixedLengthStream;
  return { body: Fixed === undefined ? checked : checked.pipeThrough(new Fixed(length)), refused: () => refusal };
}

/**
 * A body held to the length it declared and, with `digest`, to the SHA-256 its `Content-Digest` declares, as its parts
 * pass: `take` each, then `end`; each says why the body stops there, or null. A streamed body's through a credential
 * (`scanned`), and a raw message's (`fed`).
 */
function declaredBody(length: number, digest: string | null): { take(part: Uint8Array): string | null; end(): string | null } {
  let seen = 0;
  const hash = digest === null ? null : createHash('sha256');
  return {
    take: (part) => {
      seen += part.length;
      if (seen > length) return 'the body ran past the length it declared';
      hash?.update(part);
      return null;
    },
    end: () => (seen !== length ? 'the body ended short of the length it declared' : hash !== null && hash.digest('hex') !== digest ? 'the body is not what its Content-Digest says' : null),
  };
}

/** Whether a header's value carries what `pattern` finds, a handle say: as it is, or inside Basic authentication's base64. */
function carries(value: string, pattern: RegExp = HANDLE): boolean {
  if (pattern.test(value)) return true;
  const basic = /^Basic\s+(\S+)$/i.exec(value);
  if (basic === null) return false;
  try {
    return pattern.test(atob(basic[1]!));
  } catch {
    return false;
  }
}

/**
 * A URL with each `%XX` as its byte, one character each: what the handle,
 * which is ASCII, is looked for in. It never fails, as decoding the whole
 * as UTF-8 does on a `%FF`, which would leave `coffre%5Fuse_…` unseen.
 */
function bytesOf(text: string): string {
  return text.replace(/%([0-9a-f]{2})/gi, (_, byte: string) => String.fromCharCode(parseInt(byte, 16)));
}

/** A proxied request's upstream as its use's entry names it: the credential, the host it goes to, and whether through the deployment's egress. */
function sentTo(credential: Resolved, target: URL): Upstream {
  return { credential: credential.name, host: target.hostname, ...(credential.egress === undefined ? {} : { egress: true }) };
}

/**
 * The credential's values for a handle, opened now: one use, which the
 * vault decides and logs, naming the credential. Nothing is kept here; the
 * vault's memory (`memorySeconds`) is the only one, and through an outage
 * of the database, the rows it last answered this same ask from
 * (`outageSeconds`, D238).
 */
async function valuesFor(coffre: PluginContext, proxy: Proxy, handle: string, path: string, credential: Resolved, target: URL): Promise<Opened> {
  const used = await coffre.use(handle, { path: readOf(proxy, path), keys: credential.keys, purpose: 'use', upstream: sentTo(credential, target) });
  return { values: used.values, plain: used.plain };
}

/**
 * The handle, where the app sends it: `x-coffre-handle` (the `credential(name)` helper), or where the credential takes
 * its key, a form or JSON rule's `field`, a path rule's segment in `relative`, the path under the upstream (null for none).
 */
function handleIn(request: Request, credential: Resolved, target: URL, relative: string | null, field: string | null = null): string | null {
  const explicit = request.headers.get('x-coffre-handle');
  if (explicit !== null) return HANDLE.exec(explicit)?.[0] ?? null;
  const inject = credential.inject;
  let slot: string | null = null;
  if (inject.kind === 'header') slot = request.headers.get(inject.name);
  if (inject.kind === 'query') slot = target.searchParams.get(inject.name);
  if (inject.kind === 'form' || inject.kind === 'json') slot = field;
  if (inject.kind === 'path') slot = relative === null ? null : appSegment(credential, relative);
  // The SDK's `Credential=<access key id>/…`: the handle, as the access key it signed with.
  if (inject.kind === 'sigv4') slot = /Credential=([^/,\s]+)\//.exec(request.headers.get('authorization') ?? '')?.[1] ?? null;
  if (inject.kind === 'basic') {
    const basic = /^Basic\s+(\S+)$/i.exec(request.headers.get('authorization') ?? '');
    try {
      slot = basic === null ? null : atob(basic[1]!);
    } catch {
      slot = null;
    }
  }
  return slot === null ? null : handleOf(credential, slot);
}

/** The handle in what the app put where the credential takes its key: a shaped placeholder's slot is that shape exactly; the handle alone is found wherever the rule frames it. */
function handleOf(credential: Resolved, slot: string): string | null {
  return credential.shape === undefined ? (HANDLE.exec(slot)?.[0] ?? null) : (credential.shape.exec(slot)?.[1] ?? null);
}

/** The segment a credential's `path()` rule takes its key in, as the app sent it under the upstream (`relative`), decoded once: `botcoffre_use_…`; null for none. */
function appSegment(credential: Resolved, relative: string): string | null {
  const at = credential.framed === undefined ? -1 : pathSlot(credential.framed, relative);
  return at === -1 ? null : bytesOf(relative.split('/')[at]!);
}

function bearer(request: Request): string | null {
  return /^Bearer\s+(\S+)$/i.exec(request.headers.get('authorization') ?? '')?.[1] ?? null;
}

/** A rule that fills a field of the body, a form's or a JSON object's. */
type BodyRule = Extract<Inject, { kind: 'form' | 'json' }>;

function inBody(inject: Inject): inject is BodyRule {
  return inject.kind === 'form' || inject.kind === 'json';
}

/**
 * A form or JSON rule's field in the request's body: what the app put there,
 * decoded; every other name and value in the body, decoded, a line each,
 * which nothing that authenticated the request may be in; and the body with
 * a value in the field's place, every other byte as it was.
 */
type Field = { value: string; rest: string; fill: (value: string) => Uint8Array<ArrayBuffer> };

/**
 * The field a form or JSON rule fills, in a body of the type it names, in
 * UTF-8 and not compressed, or the refusal: no field, the field twice,
 * which upstreams read differently, or a JSON field that holds no string.
 * Nothing of the body is quoted: the handle, or another secret, may be in it.
 */
function fieldIn(request: Request, body: Uint8Array | undefined, name: string, inject: BodyRule): Field | Response {
  const type = inject.kind === 'form' ? 'application/x-www-form-urlencoded' : 'application/json';
  if (body === undefined || body.length === 0) return failure(400, `${name} takes its key in the ${inject.name} field of the body: send one, ${type}, with a POST or the like`);
  if (parseContentType(request) !== type) {
    return failure(415, `${name} takes its key in the ${inject.name} field of an ${type} body, UTF-8 and not compressed`);
  }
  const found = (inject.kind === 'form' ? formField : jsonField)(body, inject.name);
  return typeof found === 'string' ? failure(400, `the body ${found}, where ${name} takes its key`) : found;
}

/**
 * A field's name as some upstream's parser may read it, the same as
 * another's: up to a `[` (PHP's and qs's arrays, `refresh_token[0]`),
 * case folded (Go's JSON, `SECRET` and `ſecret`), and its letters and
 * digits alone (PHP's `.` and space, `refresh.token`). Another name alike
 * the field's is the field twice, which upstreams read differently.
 */
function alike(name: string): string {
  return name.split('[', 1)[0]!.toUpperCase().toLowerCase().replace(/[^a-z0-9]/g, '');
}

/**
 * A form's field, as WHATWG's parser reads one: `&`-separated pairs, the
 * name up to the first `=`, `+` a space and `%XX` a byte. Filled, the pair
 * keeps its name as written and takes the value form-encoded. Scanned as
 * bytes, one character each, so every other byte goes on as it came.
 */
function formField(bytes: Uint8Array, name: string): Field | string {
  const pairs = binary(bytes).split('&', MAX_FIELDS + 1);
  if (pairs.length > MAX_FIELDS) return `has more than ${MAX_FIELDS} fields`;
  const decoded = (part: string) => bytesOf(part.replace(/\+/g, ' '));
  // A name is the field's as written, or once decoded, where it has anything to decode; one `alike` it makes it twice.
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
  const index = at[0]!;
  const pair = pairs[index]!;
  const equals = pair.indexOf('=');
  const written = equals === -1 ? pair : pair.slice(0, equals);
  const value = new TextDecoder().decode(binaryBytes(decoded(equals === -1 ? '' : pair.slice(equals + 1))));
  return {
    value,
    rest: decoded(pairs.filter((_, other) => other !== index).join('\n')),
    fill: (filled) => binaryBytes(pairs.map((other, at) => (at === index ? `${written}=${new URLSearchParams([['', filled]]).toString().slice(1)}` : other)).join('&')),
  };
}

/**
 * A JSON object's field, at its top, whose value is a string. Each string
 * in the document is found in order, keys included, with how deep it lies:
 * in valid JSON, a quote outside a string opens one. The scan stops at
 * `MAX_FIELDS` and `MAX_DEPTH`, before `JSON.parse` holds it to JSON at
 * all. Filled, the value's string is replaced, and nothing else is written
 * again: a number too long for a double keeps every digit.
 */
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
  // Whether the last string was the field's name, its value next; and where that value lies.
  let named = false;
  let found: { start: number; end: number; value: string } | null = null;
  const rest: string[] = [];
  const as = alike(name);
  const colon = /\s*:/y;
  /** Whether what lies between two strings takes the document past `MAX_DEPTH`. */
  const deeper = (gap: string): boolean => {
    for (const char of gap) {
      depth += char === '{' || char === '[' ? 1 : char === '}' || char === ']' ? -1 : 0;
      if (depth > MAX_DEPTH) return true;
    }
    return false;
  };
  let parsed: unknown;
  try {
    for (const match of text.matchAll(/"[^"\\]*(?:\\.[^"\\]*)*"/g)) {
      const gap = text.slice(from, match.index);
      if (deeper(gap)) return `nests deeper than ${MAX_DEPTH}`;
      from = match.index + match[0].length;
      const string = match[0].includes('\\') ? (JSON.parse(match[0]) as string) : match[0].slice(1, -1);
      if (named) {
        if (!/^\s*:\s*$/.test(gap)) return `gives ${name} as no string`;
        found = { start: match.index, end: from, value: string };
        named = false;
      } else if (depth === 1 && ((colon.lastIndex = from), colon.test(text))) {
        if (++fields > MAX_FIELDS) return `has more than ${MAX_FIELDS} fields`;
        // A name at the top: the field's, once; any other `alike` it makes it twice.
        if (string === name && found === null) named = true;
        else if (alike(string) === as) return string === name ? `has the ${name} field more than once` : `has a name alike ${name}, which some upstreams read as it`;
        else rest.push(string);
      } else rest.push(string);
    }
    if (deeper(text.slice(from))) return `nests deeper than ${MAX_DEPTH}`;
    // A byte order mark, which JSON.parse refuses and a parser of the web skips, kept where it is.
    parsed = JSON.parse(text.replace(/^\uFEFF/, ''));
  } catch {
    return 'is no JSON';
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return 'is no JSON object';
  if (named) return `gives ${name} as no string`;
  if (found === null) return `has no ${name} field at its top`;
  const { start, end, value } = found;
  return { value, rest: rest.join('\n'), fill: (filled) => new TextEncoder().encode(`${text.slice(0, start)}${JSON.stringify(filled)}${text.slice(end)}`) };
}

/** A form or JSON rule's body, read whole, and its field in it. */
type Fillable = { content: Carried; field: Field };

async function fillable(request: Request, credential: Resolved, inject: BodyRule): Promise<Fillable | Response> {
  const content = await carried(request, credential, null);
  if (content instanceof Response) return content;
  const field = fieldIn(request, content.body, credential.name, inject);
  return field instanceof Response ? field : { content, field };
}

/**
 * A form or JSON rule's body and field, or its refusal of the body, for the
 * stable URL, which needs the handle before it knows the route: read from a
 * copy, which the route sends if it goes through this credential. A route
 * through one that was not peeked, a header rule's, reads the request itself.
 * Null for any other rule.
 */
async function peekField(request: Request, credential: Resolved): Promise<Fillable | Response | null> {
  const inject = credential.inject;
  if (!inBody(inject)) return null;
  const copy = request.clone();
  try {
    return await fillable(copy, credential, inject);
  } finally {
    // A copy left unread would keep every byte the request's own body is read for: cancelled, and not waited for, as `boundedBody` does.
    if (!copy.bodyUsed) void copy.body?.cancel().catch(() => undefined);
  }
}

/** The body, read whole up to `max` bytes, and no further: null past it, the rest left unread. */
async function boundedBody(request: Request, max = MAX_BODY_BYTES): Promise<Uint8Array<ArrayBuffer> | undefined | null> {
  if (Number(request.headers.get('content-length') ?? '0') > max) return null;
  if (request.body === null) return undefined;
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) {
      // Not waited for: a copy's (`peekField`) settles only once the request's own body is done with too.
      void reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
  const body = new Uint8Array(size);
  let at = 0;
  for (const chunk of chunks) {
    body.set(chunk, at);
    at += chunk.byteLength;
  }
  return body;
}

/** `{KEY}` in a template, each the environment's value. */
function render(template: string, values: Record<string, string>): string {
  return template.replace(TEMPLATE_KEY, (_, key: string) => values[key]!);
}

/**
 * The upstream's answer, with each value the request carried replaced
 * wherever it shows: in headers, the reason phrase and a text body,
 * streamed, as bytes, holding back what a longer value could still
 * complete, so that one split across chunks, or one that begins another,
 * is caught too. A binary body passes as it is. Cookies stay with the upstream: one
 * set on coffre's origin could stand in for coffre's own. `location`, a
 * redirect's, is already the proxy's own URL for it.
 */
/** What redacts the forms of what a request carried (`echoed`): a whole string, or part of a stream (`scrub`). */
type Redactor = { scrub: (text: string, final: boolean) => { done: string; rest: string }; whole: (text: string) => string; any: boolean };

function redactor(values: string[]): Redactor {
  // Each form as the bytes an answer carries it in, UTF-8 or Latin-1, scanned as binary strings: lossless in any charset.
  const forms = values.filter((value) => value.length >= MIN_REDACTED).flatMap((value) => {
    const utf8 = binary(new TextEncoder().encode(value));
    return /^[\u0000-\u00ff]*$/.test(value) && value !== utf8 ? [utf8, value] : [utf8];
  });
  const secrets = [...new Set(forms)].sort((a, b) => b.length - a.length);
  // Leftmost, then longest: a value that begins another is replaced only once the longer one cannot match there.
  const pattern = secrets.length === 0 ? null : new RegExp(secrets.map((secret) => secret.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|'), 'g');
  const longest = secrets[0]?.length ?? 0;
  /**
   * `text` with each value replaced, up to where the next part could still
   * change what matches: a match must start where the longest value, from
   * there, would lie whole in `text`, unless `final`. What follows is
   * returned unread, for the next part to complete.
   */
  const scrub = (text: string, final: boolean): { done: string; rest: string } => {
    if (pattern === null) return { done: text, rest: '' };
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
    // Of the rest, hold back only from where a value could still begin: a partial match, or a whole one a longer could extend.
    let hold = cut;
    while (hold < text.length && !secrets.some((secret) => secret.startsWith(text.slice(hold)) || text.startsWith(secret, hold))) hold += 1;
    return { done: done + text.slice(from, hold), rest: text.slice(hold) };
  };
  // A header's value and the reason phrase are already bytes, one character each, as fetch gives them.
  return { scrub, whole: (text) => scrub(text, true).done, any: pattern !== null };
}

function redacted(upstream: Response, { scrub, whole, any }: Redactor, location: string | null): Response {
  const headers = new Headers();
  for (const [name, value] of upstream.headers) if (!DROPPED_ANSWER.has(name)) headers.set(name, whole(value));
  if (location !== null) headers.set('location', location);
  // Never kept by a cache on the way: the next caller, with another handle or none, would get it without coffre's checks.
  for (const name of ['expires', 'pragma', 'age', 'surrogate-control', 'cdn-cache-control', 'cloudflare-cdn-cache-control']) headers.delete(name);
  headers.set('cache-control', 'no-store');
  // The upstream's document, on coffre's origin, runs nothing and reaches nothing: a sandbox is an origin of its own,
  // with no cookie of coffre's, and `setSecurityHeaders` keeps a policy that only narrows.
  headers.set('content-security-policy', "sandbox; default-src 'none'; frame-ancestors 'none'");
  headers.set('x-content-type-options', 'nosniff');
  const init = { status: upstream.status, statusText: whole(upstream.statusText), headers };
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

function resolve(name: string, credential: Credential, insecure: boolean): Resolved {
  if (!NAME.test(name)) throw new Error(`credentialProxy: a credential's name is lowercase letters, digits and dashes; got ${JSON.stringify(name)}`);
  let base: Resolved['base'];
  if (typeof credential.upstream === 'string') base = upstreamOf(`${name}'s`, credential.upstream, insecure);
  else {
    const listed = typeof credential.upstream === 'object' && credential.upstream !== null ? Object.entries(credential.upstream) : [];
    if (listed.length === 0) throw new Error(`credentialProxy: ${name}'s upstream is a URL, or one for each environment, { prod: 'https://api.example.com/v1', dev: 'https://sandbox.example.com/v1' }`);
    base = new Map(listed.map(([environment, url]) => {
      if (!ENVIRONMENT.test(environment)) throw new Error(`credentialProxy: ${name}'s upstreams are each for an environment by its name, prod or dev; got ${JSON.stringify(environment)}`);
      return [environment, upstreamOf(`${name}'s ${environment}`, url, insecure)];
    }));
  }
  const inject = credential.inject;
  const templates = inject.kind === 'basic' ? [inject.user, inject.password]
    : inject.kind === 'sigv4' ? [inject.accessKeyId, inject.secretAccessKey, ...(inject.sessionToken === undefined ? [] : [inject.sessionToken])]
    : [inject.template];
  if ((inject.kind === 'header' || inject.kind === 'query') && !/^[!#$%&'*+.^_`|~0-9a-z-]+$/i.test(inject.name)) throw new Error(`credentialProxy: ${name} injects into ${JSON.stringify(inject.name)}, which is no header or parameter name`);
  if (inBody(inject) && !/^(?=.*[A-Za-z0-9])[A-Za-z0-9_.-]{1,128}$/.test(inject.name)) throw new Error(`credentialProxy: ${name} fills the field ${JSON.stringify(inject.name)}, which is no field name: letters, digits and _.-, a letter or digit among them, at the top of the body`);
  const framed = inject.kind === 'path' ? (typeof inject.template === 'string' ? PATH_TEMPLATE.exec(inject.template) : null) : undefined;
  if (framed === null) throw new Error(`credentialProxy: ${name}'s path() is one segment naming one key once, path('bot{TELEGRAM_BOT_TOKEN}'), the text around it letters, digits and -._~!$&'()*+,=:@; got ${JSON.stringify((inject as { template: unknown }).template)}`);
  // It may shape the path's one segment, which a slash would make two.
  if (framed !== undefined && credential.placeholder?.kind === 'prefix' && credential.placeholder.prefix.includes('/')) throw new Error(`credentialProxy: ${name}'s prefix() has a /, and its path() rule takes the placeholder in one segment`);
  if (inject.kind === 'sigv4' && (!/^[a-z0-9-]{1,32}$/.test(inject.region) || !/^[a-z0-9-]{1,32}$/.test(inject.service))) throw new Error(`credentialProxy: ${name} signs for a region and a service, eu-west-3 and s3`);
  const keys = [...new Set(templates.flatMap((template) => [...template.matchAll(TEMPLATE_KEY)].map((match) => match[1]!)))];
  if (keys.length === 0) throw new Error(`credentialProxy: ${name}'s rule names no key: write it as {KEY}, as header('x-api-key', '{SCHUMANN_API_KEY}')`);
  // A binding the Worker lacks is `undefined`, the key still there: refused, never the global fetch in its place.
  if ('egress' in credential && typeof credential.egress?.fetch !== 'function') {
    throw new Error(credential.egress === undefined
      ? `credentialProxy: ${name}'s egress is undefined, as a Worker's binding is when wrangler.jsonc lacks it: add the binding, or remove egress. ${name}'s requests never leave without it`
      : `credentialProxy: ${name}'s egress has no fetch method: give it a VPC Service binding, a service binding, or { fetch(url, init) }`);
  }
  if (credential.paths !== undefined && credential.paths.some((path) => !path.startsWith('/'))) throw new Error(`credentialProxy: ${name}'s paths start with /`);
  const ruled = credential.rules === undefined ? undefined : rulesOf(name, credential.rules);
  // A checked body goes out as checked: a body rule's field would change it after, and SigV4 signs the bytes the app hashed.
  if (ruled?.some((rule) => rule.body !== undefined) && (inBody(inject) || inject.kind === 'sigv4')) {
    throw new Error(`credentialProxy: ${name}'s rules check a body, which a ${inject.kind} rule's key would change or sign as the app sent it: check bodies on a credential whose key goes in a header, the query, the path or Basic`);
  }
  const shape = credential.placeholder === undefined && framed === undefined ? undefined : placeholderShape(name, credential.placeholder, inject);
  limited(name, credential.limit);
  return { ...credential, ...(ruled === undefined ? {} : { ruled }), ...(shape === undefined ? {} : { shape }), ...(framed === undefined ? {} : { framed: { before: framed[1]!, after: framed[3]! } }), name, base, keys };
}

/** An environment's name, as a per-environment upstream is listed by: `prod`, `dev`, never a personal config's `@me`. */
const ENVIRONMENT = /^[a-z0-9][a-z0-9-]{0,62}$/;

/** One upstream's URL, `what` upstream's, checked: an origin and a path, over HTTPS, at a public address, unless `insecure`. */
function upstreamOf(what: string, upstream: unknown, insecure: boolean): URL {
  let base: URL;
  try {
    if (typeof upstream !== 'string') throw new TypeError('no string');
    base = new URL(upstream);
  } catch {
    throw new Error(`credentialProxy: ${what} upstream is a URL, https://api.example.com/v1; got ${JSON.stringify(upstream)}`);
  }
  if (/[?#]/.test(base.href) || base.username !== '' || base.password !== '') throw new Error(`credentialProxy: ${what} upstream is an origin and a path, with no query, fragment or user`);
  if (base.protocol !== 'https:' && !(insecure && base.protocol === 'http:')) {
    throw new Error(`credentialProxy: ${what} upstream is HTTPS${insecure ? ' or HTTP' : ': plain HTTP only with insecureUpstreams, for a local fake'}`);
  }
  if (!insecure && !isPublicHost(base.hostname)) throw new Error(`credentialProxy: ${what} upstream ${base.hostname} is a private address, which only insecureUpstreams, for a local fake, reaches`);
  return base;
}

/**
 * The slot a shaped placeholder fills, as a pattern: the rule's template, the
 * placeholder where its key goes, the handle its one group. Only a header, a
 * query parameter, a body's field or a path's segment that carries one key, once, takes a shaped placeholder:
 * Basic's pair, and an AWS key pair, are no one token to shape. A path rule's slot is always one exactly, the bare
 * handle where no placeholder shapes it (`undefined`).
 */
function placeholderShape(name: string, placeholder: Placeholder | undefined, inject: Inject): RegExp {
  if (inject.kind === 'basic' || inject.kind === 'sigv4' || [...inject.template.matchAll(TEMPLATE_KEY)].length !== 1) {
    throw new Error(`credentialProxy: ${name}'s placeholder shapes the one key a header, query, form, JSON or path rule carries, header('authorization', 'Bearer {TOKEN}'), not a ${inject.kind === 'basic' || inject.kind === 'sigv4' ? `${inject.kind}() rule` : 'template with several keys, or one twice'}`);
  }
  if (placeholder?.kind === 'jwt' && (!Array.isArray(placeholder.claims) || placeholder.claims.some((claim) => typeof claim !== 'string' || claim === '' || claim === 'exp'))) {
    throw new Error(`credentialProxy: ${name}'s jwt() names the claims it copies from the real token, each a string; exp is the handle's end, never copied`);
  }
  if (placeholder?.kind === 'prefix' && !/^[A-Za-z0-9._~+/:=-]{1,64}$/.test(placeholder.prefix)) throw new Error(`credentialProxy: ${name}'s prefix() is up to 64 letters, digits and ._~+/:=-, sk_test_; got ${JSON.stringify(placeholder.prefix)}`);
  const escape = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const handle = `(${HANDLE.source})`;
  const token = placeholder === undefined ? handle : placeholder.kind === 'jwt' ? `[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.${handle}` : `${escape(placeholder.prefix)}${handle}`;
  const [before, after] = inject.template.split(TEMPLATE_KEY).filter((_, at) => at % 2 === 0);
  return new RegExp(`^${escape(before!)}${token}${escape(after!)}$`);
}

/**
 * A tunnel asked for, `/use/<project>/<env>/<name>` as a WebSocket, by
 * `coffre run`'s listener with the handle as its bearer token, or by a
 * workload with its session and a proof (`htm` GET, `htu` the URL's https
 * form), its gate taking the proof once: then one `use` of the vault, which
 * decides on its own rows, opens the database's URL and logs it; the URL
 * checked against the tunnel's hosts; and the session that logs in with it.
 * Each connection asks again, a cancel request's own included. The URL lives
 * in the session, and goes with it.
 */
async function open(request: Request, coffre: PluginContext, proxy: Proxy): Promise<Response | SocketSession> {
  const [, prefix, ...raw] = new URL(request.url).pathname.split('/');
  if (prefix !== 'use' || raw.length !== 3) return failure(404, 'a tunnel is /use/<project>/<environment>/<name>');
  let place: string[];
  try {
    place = raw.map(decodeURIComponent);
  } catch {
    return failure(400, 'the path is not valid percent-encoding');
  }
  const name = place[2]!;
  const tunnel = proxy.tunnels.get(name);
  if (tunnel === undefined) return failure(404, `this instance has no tunnel ${JSON.stringify(name)}: its deployment's credentialProxy names them`);
  const path = `${place[0]}/${place[1]}`;
  const caller = await workloadOf(request, coffre, { place: path });
  if (caller instanceof Response) return caller;
  if (caller !== null) return workloadTunnel(request, coffre, proxy, caller, name, tunnel);
  const handle = bearer(request);
  if (handle === null || !WHOLE_HANDLE.test(handle)) return failure(401, 'send the handle `coffre run` made as a bearer token');
  // The row, unchecked: where the handle's run ends, and which of its environments `@me` reads. The vault decides the rest.
  const { expiresAt } = await coffre.handle(handle);
  const read = readOf(proxy, path);
  const used = await coffre.use(handle, { path: read, keys: [tunnel.key], purpose: 'use', upstream: { credential: name } });
  const db = dialled(proxy, path, name, tunnel, used.values[tunnel.key]!);
  if (db instanceof Response) return db;
  const key = groupKey(handle, path, name);
  const stands = () => coffre.stands(handle, { path: read, keys: [tunnel.key], upstream: name });
  return session(tunnel, {
    handle,
    group: key,
    database: db,
    // Just before a login: the vault's word afresh, opening nothing, and the group's last.
    stands: async () => (proxy.groups.get(key)?.stands ?? true) && (await stands().catch(() => false)),
    watch: (end) => watch(proxy, key, { route: proxy.stored?.get(name)?.digest, check: { every: proxy.recheckMs, run: stands }, bound: proxy.recheckMs + Math.min(proxy.recheckMs, RECHECK_DEADLINE_MS), until: Date.parse(expiresAt) }, end),
  });
}

/**
 * A workload's tunnel: its
 * Durable Object named by its session (`forwardSocket`), the database's URL
 * opened for the session as a credential's values are, and the app's login
 * asked for no password: the signed upgrade authenticated it (section 9.3).
 * It carries bytes while its last good check is less than `recheckSeconds`
 * old, 15 at most (section 8.2): every two thirds of that, the vault's
 * decision again, its freezes, its revocations and its grants, with a third
 * of it to answer; so a freeze or a revocation ends it within one.
 */
async function workloadTunnel(request: Request, coffre: PluginContext, proxy: Proxy, caller: WorkloadUse, name: string, tunnel: Tunnel): Promise<Response | SocketSession> {
  const token = sessionToken(request);
  if (token === null || caller.path === null) return nonced(failure(403, "a tunnel is a session's, which names its environment"), caller);
  const path = caller.path;
  let used;
  try {
    used = await coffre.use(caller, { path, keys: [tunnel.key], purpose: 'use', upstream: { credential: name } });
  } catch (error) {
    if (!(error instanceof CoffreError)) throw error;
    return nonced(relayed(error), caller);
  }
  if (!constraintsAllow(used.workload?.constraints ?? null, { place: path, credential: name })) return nonced(failure(403, `this narrowed session may not open ${name}`, 'narrowed'), caller);
  const db = dialled(proxy, path, name, tunnel, used.values[tunnel.key]!);
  if (db instanceof Response) return nonced(db, caller);
  const key = groupKey(`dpop\n${token}`, path, name);
  const bound = Math.min(proxy.recheckMs, WORKLOAD_RECHECK_MS);
  const stands = () => coffre.stands(caller, { path, keys: [tunnel.key], upstream: name });
  return session(tunnel, {
    handle: null,
    group: key,
    database: db,
    stands: async () => (proxy.groups.get(key)?.stands ?? true) && (await stands().catch(() => false)),
    watch: (end) => watch(proxy, key, { route: proxy.stored?.get(name)?.digest, check: { every: (bound * 2) / 3, run: stands }, bound, until: null }, end),
  });
}

/** What a tunnel group is kept under: the handle, or the workload's session, with the environment and the tunnel. */
const groupKey = (credential: string, path: string, name: string) => `${credential}\0${path}\0${name}`;

/** How long a handle's group has, past its check's interval, for the vault to answer before its bytes stop: the bound is the two together. */
const RECHECK_DEADLINE_MS = 10_000;
/** How long a workload's tunnel runs past a freeze or a revocation at most (section 8.2): the vault is asked again within it. */
const WORKLOAD_RECHECK_MS = 15_000;

/** The database a tunnel's URL names, as it is dialled, or why it is not: its hosts, TLS and private addresses as the tunnel allows. */
function dialled(proxy: Proxy, path: string, name: string, tunnel: Tunnel, url: string): Database | Response {
  let db: Database;
  try {
    db = database(url);
  } catch {
    // The value is a secret: what is wrong with it is said, never what it is.
    return failure(409, `${path}'s ${tunnel.key} is no postgres:// URL`);
  }
  if (tunnel.hosts !== undefined && !tunnel.hosts.includes(canonicalHost(db.host))) return failure(403, `${path}'s ${tunnel.key} names a host the tunnel ${name} does not reach`);
  if (tunnel.connect !== undefined) {
    // Inside the binding's private network, plaintext: TLS through it is no option yet.
    if (db.tls !== 'disable') return failure(409, `${path}'s ${tunnel.key} asks for TLS, which the tunnel ${name}'s network binding does not carry: sslmode=disable, for a database inside that network`);
  } else if (!proxy.insecure && (!isPublicHost(db.host) || db.tls === 'disable')) {
    return failure(403, `${path}'s ${tunnel.key} names a private address or turns TLS off, which only insecureUpstreams, for a local database, or the tunnel's network binding (connect), allows`);
  } else if (!proxy.insecure && tunnel.hosts === undefined && !isPublicAddress(canonicalHost(db.host))) {
    // Whoever writes the value picks the name, and a name may resolve to a private address: only the deployment's are dialled by name.
    return failure(403, `${path}'s ${tunnel.key} names its host by name, which the tunnel ${name} dials only when its hosts list it: a name may resolve to a private address`);
  }
  return db;
}

/** The session a tunnel's connection runs: through its network binding, if it has one, or the platform's TCP. */
function session(tunnel: Tunnel, given: Omit<Parameters<typeof tunnelPostgres>[1], 'connect'>): SocketSession {
  const network = tunnel.connect;
  return (client, connect) => tunnelPostgres(client, { ...given, connect: network === undefined ? connect : through(network) });
}

/** TCP out through a network binding: `host:port`, a v6 address in brackets. */
function through(network: Network): Connect {
  return async (host, port, signal) => {
    if (signal?.aborted) throw new Error('the session ended');
    // Not awaited here: a dial the binding has not answered when the session ends is given up, and closed if it comes.
    return workersSocket(network.connect(`${host.includes(':') ? `[${host}]` : host}:${port}`), signal);
  };
}

/** A group of tunnel sessions: how to end each, its last answer (settled, never pending), and its timers: its check's, the one its bytes stop by, and its end's. */
type Group = {
  revisionChanged(): void;
  route?: string;
  ends: Set<() => void>;
  stands: boolean;
  timer: ReturnType<typeof setInterval> | undefined;
  watchdog: ReturnType<typeof setTimeout> | undefined;
  expiry: ReturnType<typeof setTimeout> | undefined;
};

/** A tunnel group's check: how often it runs, and what it asks. */
type Check = { every: number; run: () => Promise<boolean> };

/**
 * A tunnel's sessions of one caller, environment and tunnel, as one: its
 * check on its timer, and the first answer that is no ends every session
 * at once, as does `until`, the handle's end. The group's bytes flow only
 * while its last good check is under `bound` old, even if no check ran
 * since (formal/Workload.tla, `TunnelByte`): a check that never comes back
 * keeps nothing open. It lives as long as its sessions, and goes with the
 * last.
 */
function watch(proxy: Proxy, key: string, tunnel: { route?: string; check: Check; bound: number; until: number | null }, end: () => void): () => void {
  let group = proxy.groups.get(key);
  if (group && group.route !== tunnel.route) {
    // Either admission may be the older one. Ask the vault about the existing group now.
    group.revisionChanged();
    queueMicrotask(end);
    return () => {};
  }
  if (group === undefined) {
    const made: Group = { revisionChanged, route: tunnel.route, ends: new Set(), stands: true, timer: undefined, watchdog: undefined, expiry: undefined };
    const close = () => {
      made.stands = false;
      for (const ending of [...made.ends]) ending();
    };
    const arm = (from: number) => {
      clearTimeout(made.watchdog);
      made.watchdog = setTimeout(close, Math.max(0, from + tunnel.bound - Date.now()));
    };
    const { check } = tunnel;
    // One at a time for the group, however many sessions it holds. One that has not answered by the bound has the
    // watchdog end the group: the bound is its deadline, and a late yes, after that, opens nothing again.
    let checking = false;
    let changedDuringCheck = false;
    function revisionChanged() {
      if (checking) changedDuringCheck = true;
      else void recheck();
    }
    async function recheck() {
      if (checking || !made.stands) return;
      checking = true;
      const started = Date.now();
      const stands = await check.run().catch(() => false);
      checking = false;
      if (!made.stands) return;
      if (!stands) return close();
      arm(started);
      if (changedDuringCheck) {
        changedDuringCheck = false;
        void recheck();
      }
    }
    made.timer = setInterval(() => void recheck(), check.every);
    // Let in just now, on the admission's own use.
    arm(Date.now());
    if (tunnel.until !== null) made.expiry = setTimeout(close, Math.max(0, tunnel.until - Date.now()));
    group = made;
    proxy.groups.set(key, group);
  }
  const mine = group;
  mine.ends.add(end);
  return () => {
    mine.ends.delete(end);
    if (mine.ends.size > 0) return;
    // Retired before its timers go: a check still out when the last session left, answering yes, arms nothing again.
    mine.stands = false;
    clearInterval(mine.timer);
    clearTimeout(mine.watchdog);
    clearTimeout(mine.expiry);
    if (proxy.groups.get(key) === mine) proxy.groups.delete(key);
  };
}

function checkTunnel(name: string, tunnel: Tunnel, insecure: boolean): Tunnel {
  if (!NAME.test(name)) throw new Error(`credentialProxy: a tunnel's name is lowercase letters, digits and dashes; got ${JSON.stringify(name)}`);
  if (!KEY.test(tunnel.key)) throw new Error(`credentialProxy: tunnel ${name} names the key that holds its URL, DATABASE_URL`);
  // A binding the Worker lacks is `undefined`, the key still there: refused, never the platform's TCP in its place.
  if ('connect' in tunnel && typeof tunnel.connect?.connect !== 'function') {
    throw new Error(tunnel.connect === undefined
      ? `credentialProxy: tunnel ${name}'s connect is undefined, as a Worker's binding is when wrangler.jsonc lacks it: add the binding, or remove connect. ${name} never dials without it`
      : `credentialProxy: tunnel ${name}'s connect has no connect method: give it a VPC Network binding`);
  }
  // A network binding reaches a whole private network: the tunnel names the hosts in it the URL may name.
  if (tunnel.connect !== undefined && (tunnel.hosts ?? []).length === 0) throw new Error(`credentialProxy: tunnel ${name} dials through a network binding, and names the hosts it reaches there: hosts: ['10.0.1.5']`);
  // Each as it is dialled, 127.1 as 127.0.0.1, db.acme.example. as db.acme.example: what the URL's host is held to.
  const hosts = tunnel.hosts?.map((host) => canonicalHost(new URL(`http://${host.includes(':') && !host.startsWith('[') ? `[${host}]` : host}`).hostname));
  if (!insecure && tunnel.connect === undefined && hosts?.some((host) => !isPublicHost(host))) throw new Error(`credentialProxy: tunnel ${name} names a private host, which only insecureUpstreams, or a network binding (connect), reaches`);
  return { ...tunnel, ...(hosts === undefined ? {} : { hosts }) };
}

function checkSigner<T extends Signer | Cipher>(name: string, signer: T, what: 'signer' | 'verifier' | 'cipher'): T {
  if (!NAME.test(name)) throw new Error(`credentialProxy: a ${what}'s name is lowercase letters, digits and dashes; got ${JSON.stringify(name)}`);
  if (!KEY.test(signer.key)) throw new Error(`credentialProxy: ${what} ${name} names the key that holds its ${{ hmac: 'secret, YOUSIGN_WEBHOOK_SECRET', 'private-key': 'private key, DFNS_PRIVATE_KEY', 'aes-gcm': 'key, BILLING_TOKEN_KEY' }[signer.kind]}`);
  if (signer.kind === 'aes-gcm') {
    if (signer.maxBytes !== undefined && !(Number.isInteger(signer.maxBytes) && signer.maxBytes >= 1 && signer.maxBytes <= MAX_MESSAGE_BYTES)) throw new Error(`credentialProxy: cipher ${name}'s maxBytes is a whole number of bytes, ${sized(MAX_MESSAGE_BYTES)} at most`);
  }
  if (signer.kind === 'hmac') {
    // A signer's message past 1 MiB goes raw; a verifier's is JSON alone.
    const most = what === 'signer' ? MAX_RAW_MESSAGE_BYTES : MAX_MESSAGE_BYTES;
    if (signer.maxBytes !== undefined && !(Number.isInteger(signer.maxBytes) && signer.maxBytes >= 1 && signer.maxBytes <= most)) throw new Error(`credentialProxy: ${what} ${name}'s maxBytes is a whole number of bytes, ${sized(most)} at most`);
    if (signer.prefix !== undefined && (typeof signer.prefix !== 'string' || !/^[\x21-\x7e]{1,32}$/.test(signer.prefix))) throw new Error(`credentialProxy: ${what} ${name}'s prefix is up to 32 printable characters, sha256=`);
  }
  limited(name, signer.limit);
  return signer;
}

function checkListed(option: 'generate', listed: Record<string, 'all' | readonly string[]>): Map<string, 'all' | readonly string[]> {
  for (const [path, keys] of Object.entries(listed)) {
    if (!/^[a-z0-9][a-z0-9-]*\/[a-z0-9][a-z0-9-]*$/.test(path)) throw new Error(`credentialProxy: ${option} names environments by path, market/local; got ${JSON.stringify(path)}`);
    if (keys !== 'all' && (!Array.isArray(keys) || keys.some((key) => !KEY.test(key)))) throw new Error(`credentialProxy: ${option}['${path}'] is 'all' or a list of keys`);
  }
  return new Map(Object.entries(listed));
}

function answer(body: unknown): Response {
  return new Response(JSON.stringify(body), { headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });
}

/** Why the proxy refuses in its own words, beside those it relays: a workload's reads keep each (`REFUSAL_REASONS` in @coffre/client, test/refusal-codes.test.ts). */
export type ProxyReason = 'bound' | 'late' | 'narrowed' | 'no_upstream' | 'rule' | 'unsigned_upload';

/** coffre's own refusal, told apart from the upstream's by its header. */
function failure(status: number, message: string, reason?: ProxyReason): Response {
  return proxyRefusal(status, message, reason);
}

/** A refusal coffre's API or vault answered, by its reason, or its code. */
function relayed(error: CoffreError): Response {
  return proxyRefusal(error.status, error.message, error.reason ?? error.code);
}

function proxyRefusal(status: number, message: string, reason?: string): Response {
  return new Response(JSON.stringify({ error: 'credential_proxy', message, ...(reason === undefined ? {} : { reason }) }), {
    status,
    headers: {
      'content-type': 'application/json', 'cache-control': 'no-store', 'coffre-proxy': 'refused',
      // coffre could not answer for a moment (`errorResponse`): the app's client hears when to ask again.
      ...(status === 503 && (reason === 'unavailable' || reason === 'route_changed') ? { 'retry-after': UNAVAILABLE_RETRY_AFTER } : {}),
    },
  });
}

/**
 * A credential's or signer's limit as the gate counts it, per workload
 * (section 8.1): `stripe per minute` and `stripe per day`, made for the
 * service once authentication says which, when the limit is a function.
 */
function countsOf(name: string, limit: Limits | undefined): Pick<WorkloadAt, 'counts'> {
  if (limit === undefined) return {};
  const counts = (given: Limit | undefined) => {
    const checked = checkLimit(name, given);
    return [
      ...(checked.perMinute === undefined ? [] : [{ key: `${name} per minute`, windowMs: 60_000, most: checked.perMinute }]),
      ...(checked.perDay === undefined ? [] : [{ key: `${name} per day`, windowMs: 86_400_000, most: checked.perDay }]),
    ];
  };
  return { counts: typeof limit === 'function' ? (service: string) => counts(limit(service)) : counts(limit) };
}

/** A limit as configured, or as its function gave it for a service: whole numbers of uses, at least 1, or none. */
function checkLimit(name: string, limit: Limit | undefined): Limit {
  if (limit === undefined) return {};
  const whole = (value: unknown) => value === undefined || (typeof value === 'number' && Number.isInteger(value) && value >= 1);
  if (typeof limit !== 'object' || limit === null || Object.keys(limit).some((key) => key !== 'perMinute' && key !== 'perDay') || !whole(limit.perMinute) || !whole(limit.perDay)) {
    throw new Error(`credentialProxy: ${name}'s limit is { perMinute?, perDay? }, each a whole number of uses, at least 1`);
  }
  return limit;
}

/** A limit as configured: one checked now, or a function, whose answers are checked as it gives them. */
function limited(name: string, limit: Limits | undefined): void {
  if (typeof limit !== 'function') checkLimit(name, limit);
}
