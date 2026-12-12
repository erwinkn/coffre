import { CoffreError, type JsonObject } from '@coffre/client';
import { isServiceMember, slug } from '@coffre/core/schemas';
import { fromBase64url, JSON_MESSAGE_BYTES } from '@coffre/client/dpop';
import type {
  BatchOptions,
  CoffreBinding,
  DecryptBatchItem,
  Decrypted,
  DecryptOptions,
  EncryptBatchItem,
  EncryptOptions,
  Jwks,
  JwksKey,
  PresignOptions,
  RewrapBatchItem,
  Rewrapped,
  RewrapOptions,
  Sealed,
  SignBatchItem,
  SignatureFormat,
  Signed,
  VerifyBatchItem,
  Verified,
} from '@coffre/client/workload';
import { WorkerEntrypoint } from 'cloudflare:workers';

import { migrating, schemaReady } from './app.ts';
import { errorResponse } from './http.ts';
import type { ByteCall, Computed } from './proxy.ts';
import { bindingCompute, bindingRoute } from './plugins.ts';
import type { CoffreRuntime } from './runtime.ts';

export type BoundContext = { readonly props?: unknown; waitUntil(promise: Promise<unknown>): void };

export function boundService(props: unknown): string | null {
  if (typeof props !== 'object' || props === null || Array.isArray(props)) return null;
  const { service } = props as { service?: unknown };
  if (typeof service !== 'string') return null;
  const member = service.startsWith('token:') ? service : `token:${service}`;
  return isServiceMember(member) ? member : null;
}

const refusal = (status: number, message: string, reason: string) =>
  Response.json({ error: status === 404 ? 'not_found' : 'forbidden', reason, message }, { status, headers: { 'coffre-proxy': 'refused' } });

export type WorkloadEntrypoint<Env> = new (ctx: BoundContext, env: Env) => Omit<CoffreBinding, 'fetch'> & { fetch(request: Request): Promise<Response> };

type Open<Env> = (env: Env) => { runtime: CoffreRuntime; end(): Promise<void> };

export function workloadEntrypoint<Env>(open: Open<Env>): WorkloadEntrypoint<Env> {
  return class CoffreWorkload extends WorkerEntrypoint<Env> implements Omit<CoffreBinding, 'fetch'> {
    fetch(request: Request): Promise<Response> {
      return served(request, this.env, this.ctx, open, bindingRoute);
    }

    async sign(signer: string, message: string | Uint8Array, options: { place?: string; purpose?: string; format?: SignatureFormat } = {}): Promise<string> {
      const bytes = bytesOf(message, 'sign');
      const { purpose, format } = plain(options, 'sign');
      if (purpose !== undefined && typeof purpose !== 'string') throw argument('sign takes purpose as a string');
      if (format !== undefined && format !== 'der' && format !== 'p1363') throw argument("sign takes format as 'der' or 'p1363'");
      const credential = named(signer, 'sign');
      const path = placed(options);
      const made = bytes.byteLength > JSON_MESSAGE_BYTES
        ? await this.#made(rawSign(path, credential, bytes, purpose, format))
        : await this.#made({ path, operation: 'sign', given: { credential, message: bytes, purpose, format } });
      if (!('signature' in made) || typeof made.signature !== 'string') throw new Error('coffre signed nothing');
      return made.signature;
    }

    async verify(verifier: string, message: string | Uint8Array, signature: string, options: { place?: string; purpose?: string; version?: number } = {}): Promise<boolean> {
      if (typeof signature !== 'string') throw argument('verify takes the signature as a string, as its header carried it');
      const { purpose, version } = plain(options, 'verify');
      if (purpose !== undefined && typeof purpose !== 'string') throw argument('verify takes purpose as a string');
      if (version !== undefined && !isVersion(version)) throw argument('verify takes version as a positive integer');
      const given = { credential: named(verifier, 'verify'), message: bytesOf(message, 'verify'), signature, purpose, version };
      const made = await this.#made({ path: placed(options), operation: 'verify', given });
      if (!('valid' in made) || typeof made.valid !== 'boolean') throw new Error('coffre verified nothing');
      return made.valid;
    }

    async signBatch(signer: string, items: readonly SignBatchItem[], options: BatchOptions & { place?: string } = {}): Promise<Signed[]> {
      return (await this.#batch('sign', signer, items, options)).items as Signed[];
    }

    async verifyBatch(verifier: string, items: readonly VerifyBatchItem[], options: BatchOptions & { place?: string } = {}): Promise<Verified[]> {
      return (await this.#batch('verify', verifier, items, options)).items as Verified[];
    }

    async jwks(signer: string, options: { place?: string } = {}): Promise<Jwks> {
      const made = await this.#made({ path: placed(options), operation: 'jwks', given: { credential: named(signer, 'jwks') } });
      if (!('keys' in made) || !Array.isArray(made.keys)) throw new Error('coffre answered no jwks');
      return { keys: made.keys as JwksKey[] };
    }

    async presign(credential: string, path: string, options: PresignOptions & { place?: string } = {}): Promise<{ url: string; expiresAt: string }> {
      if (typeof path !== 'string') throw argument('presign takes the path under the credential as a string, /bucket/key');
      const { expiresIn, method, query } = plain(options, 'presign') as PresignOptions;
      if (expiresIn !== undefined && !Number.isFinite(expiresIn)) throw argument('presign takes expiresIn as a number of seconds');
      if (method !== undefined && typeof method !== 'string') throw argument('presign takes method as a string, GET or HEAD');
      if (query !== undefined && Object.values(plain(query, 'presign\'s query')).some((value) => typeof value !== 'string')) throw argument('presign takes query as an object of strings');
      const given = { credential: named(credential, 'presign'), path, method, expiresIn, query: query && { ...query } };
      const made = await this.#made({ path: placed(options), operation: 'presign', given });
      if (!('url' in made) || typeof made.url !== 'string' || typeof made.expiresAt !== 'string') throw new Error('coffre presigned nothing');
      return { url: made.url, expiresAt: made.expiresAt };
    }

    async encrypt(cipher: string, plaintext: string | Uint8Array, options: EncryptOptions & { place?: string } = {}): Promise<Sealed> {
      const { aad, purpose } = plain(options, 'encrypt');
      const given = { credential: named(cipher, 'encrypt'), ...aesInput('encrypt', { plaintext, aad, purpose }) };
      return decodeRewrapped(await this.#made({ path: placed(options), operation: 'encrypt', given }), 'encrypted');
    }

    decrypt(cipher: string, sealed: Sealed, options?: DecryptOptions & { place?: string; details?: false }): Promise<Uint8Array | null>;
    decrypt(cipher: string, sealed: Sealed, options: DecryptOptions & { place?: string; details: true }): Promise<Decrypted | null>;
    async decrypt(cipher: string, sealed: Sealed, options: DecryptOptions & { place?: string; details?: boolean } = {}): Promise<Uint8Array | Decrypted | null> {
      const { given, details } = sealedInput('decrypt', cipher, sealed, options);
      return decodeDecrypted(await this.#made({ path: placed(options), operation: 'decrypt', given }), details);
    }

    async rewrap(cipher: string, sealed: Sealed, options: RewrapOptions & { place?: string } = {}): Promise<Rewrapped | null> {
      const { given } = sealedInput('rewrap', cipher, sealed, options);
      const made = await this.#made({ path: placed(options), operation: 'rewrap', given });
      return 'ciphertext' in made && made.ciphertext === null ? null : decodeRewrapped(made, 'rewrapped');
    }

    async encryptBatch(cipher: string, items: readonly EncryptBatchItem[], options: BatchOptions & { place?: string } = {}): Promise<Rewrapped[]> {
      const batch = await this.#batch('encrypt', cipher, items, options);
      return batch.items.map(item => decodeRewrapped(item, 'encrypted'));
    }

    decryptBatch(cipher: string, items: readonly DecryptBatchItem[], options?: BatchOptions & { place?: string; details?: false }): Promise<(Uint8Array | null)[]>;
    decryptBatch(cipher: string, items: readonly DecryptBatchItem[], options: BatchOptions & { place?: string; details: true }): Promise<(Decrypted | null)[]>;
    async decryptBatch(cipher: string, items: readonly DecryptBatchItem[], options: BatchOptions & { place?: string; details?: boolean } = {}): Promise<(Uint8Array | Decrypted | null)[]> {
      const batch = await this.#batch('decrypt', cipher, items, options);
      return batch.items.map(item => decodeDecrypted(item, batch.details));
    }

    async rewrapBatch(cipher: string, items: readonly RewrapBatchItem[], options: BatchOptions & { place?: string } = {}): Promise<(Rewrapped | null)[]> {
      const batch = await this.#batch('rewrap', cipher, items, options);
      return batch.items.map(item => 'ciphertext' in item && item.ciphertext === null ? null : decodeRewrapped(item, 'rewrapped'));
    }

    async #batch(operation: 'sign' | 'verify' | Aes, name: string, items: readonly unknown[], options: BatchOptions & { place?: string }): Promise<{ items: Fields[]; details: boolean }> {
      const method = `${operation}Batch`;
      if (!Array.isArray(items) || items.length < 1 || items.length > 256) throw argument(`${method} takes an array of 1 to 256 items`);
      const opts = plain(options, method);
      const mac = operation === 'sign' || operation === 'verify';
      if (mac && Object.keys(opts).some(field => field !== 'purpose' && field !== 'place')) throw argument(`${method} options accept only purpose and place`);
      const { purpose, details } = opts;
      if (purpose !== undefined && typeof purpose !== 'string') throw argument(`${method} takes purpose as a string`);
      if (operation === 'decrypt' && details !== undefined && typeof details !== 'boolean') throw argument('decryptBatch takes details as a boolean');
      let totalBytes = 0;
      const fields = operation === 'sign' ? ['message', 'purpose'] : ['message', 'signature', 'version', 'purpose'];
      const inputs = items.map(raw => {
        const item = plain(raw, `${method} item`);
        if (!mac) return aesInput(operation, item, true);
        if (Object.keys(item).some(field => !fields.includes(field))) throw argument(`${method} item has an unrecognized field`);
        if (item.purpose !== undefined && typeof item.purpose !== 'string') throw argument(`${method} takes item purpose as a string`);
        if (typeof item.message !== 'string' && !(item.message instanceof Uint8Array)) throw argument(`${method} takes the message as a string or a Uint8Array`);
        totalBytes += typeof item.message === 'string' ? Buffer.byteLength(item.message) : item.message.byteLength;
        if (totalBytes > JSON_MESSAGE_BYTES) throw new CoffreError(413, 'credential_proxy', `${method} accepts at most 1 MiB of messages per batch`);
        const message = bytesOf(item.message, method);
        if (operation === 'sign') return { message, purpose: item.purpose };
        if (typeof item.signature !== 'string') throw argument(`${method} takes item signature as a string`);
        if (item.version !== undefined && !isVersion(item.version)) throw argument(`${method} takes item version as a positive integer`);
        return { message, purpose: item.purpose, signature: item.signature, version: item.version };
      });
      const given = { credential: named(name, mac ? operation : method), purpose, items: inputs };
      const made = await this.#made({ path: placed(options), operation, given });
      if (!('items' in made) || !Array.isArray(made.items) || made.items.length !== inputs.length) throw new Error(`coffre returned no ${operation} batch`);
      const result = made.items.map(item => typeof item === 'object' && item !== null && !Array.isArray(item) ? item : {});
      return { items: result, details: details === true };
    }

    async #made(call: Request | ByteCall): Promise<Fields> {
      const response = call instanceof Request ? await this.fetch(call) : await served(call, this.env, this.ctx, open, compute);
      if (!(response instanceof Response)) return response;
      const answer = (await response.json().catch(() => null)) as JsonObject | null;
      if (response.ok && typeof answer === 'object' && answer !== null) return answer;
      const said = (key: string) => (typeof answer?.[key] === 'string' ? (answer[key] as string) : undefined);
      throw new CoffreError(response.ok ? 502 : response.status, said('error') ?? 'refused', said('message') ?? `coffre answered ${response.status}`, said('reason'));
    }
  };
}

type Fields = JsonObject | Computed;
type Aes = 'encrypt' | 'decrypt' | 'rewrap';

function sealedInput(operation: 'decrypt' | 'rewrap', name: string, sealed: Sealed, options: unknown) {
  const box = plain(sealed, operation);
  const { aad, purpose, version, details } = plain(options, operation);
  if (purpose !== undefined && typeof purpose !== 'string') throw argument(`${operation} takes purpose as a string`);
  if (operation === 'decrypt' && details !== undefined && typeof details !== 'boolean') throw argument('decrypt takes details as a boolean');
  const input = aesInput(operation, { iv: box.iv, ciphertext: box.ciphertext, tag: box.tag, aad, purpose, version: version ?? box.version });
  return { given: { credential: named(name, operation), ...input }, details: details === true };
}

function aesInput(operation: Aes, item: { purpose?: unknown; aad?: unknown; plaintext?: unknown; version?: unknown; iv?: unknown; tag?: unknown; ciphertext?: unknown }, batch = false) {
  const method = batch ? `${operation}Batch` : operation;
  const what = batch ? 'item ' : '';
  const { purpose, version } = item;
  if (purpose !== undefined && typeof purpose !== 'string') throw argument(`${method} takes ${what}purpose as a string`);
  if (operation === 'rewrap' && !isVersion(version)) throw argument(`${method} requires ${what}version as a positive integer`);
  const aad = () => item.aad === undefined ? undefined : bytesOf(item.aad, method);
  if (operation === 'encrypt') return { plaintext: bytesOf(item.plaintext, method), aad: aad(), purpose };
  if (version !== undefined && !isVersion(version)) throw argument(`${method} takes ${what}version as a positive integer`);
  return {
    iv: uint8Of(item.iv, method, 'iv'), ciphertext: uint8Of(item.ciphertext, method, 'ciphertext'), tag: uint8Of(item.tag, method, 'tag'),
    version, aad: aad(), purpose,
  };
}

function rawSign(path: string | null, credential: string, body: Uint8Array<ArrayBuffer>, purpose?: string, format?: SignatureFormat) {
  const query = `?sign=${encodeURIComponent(credential)}${purpose === undefined ? '' : `&purpose=${encodeURIComponent(purpose)}`}${format === undefined ? '' : `&format=${encodeURIComponent(format)}`}`;
  return new Request(computeUrl(path) + query, {
    method: 'POST', headers: { 'content-type': 'application/octet-stream', 'content-length': String(body.byteLength), accept: 'application/json' }, body,
  });
}

const computeUrl = (path: string | null) => `https://coffre/compute${path ? `/${path}` : ''}`;

function customRequest({ path, operation, given }: ByteCall) {
  const body = JSON.stringify({ [operation]: given }, (_, field: unknown) => field instanceof Uint8Array ? Buffer.from(field.buffer, field.byteOffset, field.byteLength).toString('base64url') : field);
  return new Request(computeUrl(path), { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json' }, body });
}

type Track = (work: Promise<unknown>) => void;

function compute(call: ByteCall, runtime: CoffreRuntime, service: string, track: Track) {
  return bindingCompute(call, runtime, service, track) ?? bindingRoute(customRequest(call), runtime, service, track);
}

async function served<Env, Call extends Request | ByteCall, Result>(
  call: Call, env: Env, ctx: BoundContext, open: Open<Env>,
  run: (call: Call, runtime: CoffreRuntime, service: string, track: Track) => Promise<Result> | null,
): Promise<Response | Result> {
  const service = boundService(ctx.props);
  if (service === null) return refusal(403, 'this binding names no service: its props say { "service": "<name>" }, the service account coffre holds it to', 'props');
  if (call instanceof Request && call.headers.get('upgrade') !== null) return refusal(403, 'a call over a service binding opens no WebSocket', 'bound');
  const { runtime, end } = open(env);
  const left: Promise<unknown>[] = [];
  const track = (work: Promise<unknown>) => void left.push(work);
  try {
    if (!(await schemaReady(runtime))) return migrating(call instanceof Request ? call : new Request(computeUrl(call.path)));
    const answer = run(call, runtime, service, track);
    if (answer === null) return refusal(404, 'a Worker bound to coffre reaches its plugins alone: /use/<credential>/<path>', 'not_found');
    return await answer;
  } catch (error) {
    if (error instanceof CoffreError) return Response.json({ error: error.code, reason: error.reason ?? error.code, message: error.message }, { status: error.status, headers: { 'coffre-proxy': 'refused' } });
    return errorResponse(error);
  } finally {
    ctx.waitUntil((async () => {
      while (left.length > 0) await Promise.allSettled(left.splice(0));
      await end();
    })());
  }
}

const argument = (message: string) => new CoffreError(400, 'bad_request', message);

function isVersion(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 1 && value <= 2 ** 31 - 1;
}

function placed(options: unknown): string | null {
  const { place } = plain(options, 'a call');
  if (place === undefined) return null;
  const [project, environment, ...more] = typeof place === 'string' ? place.split('/') : [];
  if (!slug.safeParse(project).success || !slug.safeParse(environment).success || more.length > 0) throw argument('place names an environment as project/environment, market/prod');
  return `${project}/${environment}`;
}

function named(name: unknown, what: string): string {
  if (typeof name !== 'string') {
    const kind = what === 'presign' ? 'credential' : what === 'sign' || what === 'jwks' ? 'signer' : what === 'verify' ? 'verifier' : 'cipher';
    throw argument(`${what} names its ${kind} as a string`);
  }
  return name;
}

function plain(value: unknown, what: string): JsonObject {
  if (typeof value !== 'object' || value === null || Object.getPrototypeOf(value) !== Object.prototype) throw argument(`${what} takes its options as a plain object`);
  return value as JsonObject;
}

function bytesOf(message: unknown, what: string): Uint8Array<ArrayBuffer> {
  if (typeof message === 'string') return new TextEncoder().encode(message);
  if (message instanceof Uint8Array) return new Uint8Array(message);
  throw argument(`${what} takes the message as a string or a Uint8Array`);
}

function uint8Of(value: unknown, what: string, field: string): Uint8Array<ArrayBuffer> {
  if (value instanceof Uint8Array) return new Uint8Array(value);
  throw argument(`${what} takes ${field} as a Uint8Array`);
}

function decodeRewrapped(made: Fields, what: string): Rewrapped {
  if (!('iv' in made)) throw new Error(`coffre ${what} nothing`);
  const [iv, ciphertext, tag] = [made.iv, made.ciphertext, made.tag].map(decoded);
  if (!iv || !ciphertext || !tag || typeof made.version !== 'number' || made.alg !== 'a256gcm') throw new Error(`coffre ${what} nothing`);
  return { iv, ciphertext, tag, version: made.version, alg: 'a256gcm' };
}

function decodeDecrypted(made: Fields, details: boolean): Uint8Array | Decrypted | null {
  if (!('plaintext' in made)) throw new Error('coffre decrypted nothing');
  if (made.plaintext === null) return null;
  const plaintext = decoded(made.plaintext);
  if (plaintext === null) throw new Error('coffre decrypted nothing');
  if (!details) return plaintext;
  if (typeof made.version !== 'number' || typeof made.stale !== 'boolean') throw new Error('coffre decrypted nothing');
  return { plaintext, version: made.version, stale: made.stale };
}

const decoded = (part: unknown) => part instanceof Uint8Array ? part : typeof part === 'string' ? fromBase64url(part) : null;
