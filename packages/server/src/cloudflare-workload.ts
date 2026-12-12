import { CoffreError } from '@coffre/client';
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
import { bindingRoute } from './plugins.ts';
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
      return served(request, this.env, this.ctx, open);
    }

    async sign(signer: string, message: string | Uint8Array, options: { place?: string; purpose?: string; format?: SignatureFormat } = {}): Promise<string> {
      const bytes = bytesOf(message, 'sign');
      const { purpose, format } = plain(options, 'sign') as { purpose?: unknown; format?: unknown };
      if (purpose !== undefined && typeof purpose !== 'string') throw argument('sign takes purpose as a string');
      if (format !== undefined && format !== 'der' && format !== 'p1363') throw argument("sign takes format as 'der' or 'p1363'");
      const query = `?sign=${encodeURIComponent(named(signer, 'sign'))}${purpose === undefined ? '' : `&purpose=${encodeURIComponent(purpose)}`}${format === undefined ? '' : `&format=${encodeURIComponent(format)}`}`;
      const made = bytes.byteLength > JSON_MESSAGE_BYTES
        ? await this.#made(placed(options), { 'content-type': 'application/octet-stream', 'content-length': String(bytes.byteLength) }, bytes, query)
        : await this.#made(placed(options), JSON_HEADERS, JSON.stringify({
          sign: {
            credential: named(signer, 'sign'),
            message: base64url(bytes),
            ...(purpose === undefined ? {} : { purpose }),
            ...(format === undefined ? {} : { format }),
          },
        }));
      if (typeof made.signature !== 'string') throw new Error('coffre signed nothing');
      return made.signature;
    }

    async verify(verifier: string, message: string | Uint8Array, signature: string, options: { place?: string; purpose?: string; version?: number } = {}): Promise<boolean> {
      if (typeof signature !== 'string') throw argument('verify takes the signature as a string, as its header carried it');
      const { purpose, version } = plain(options, 'verify') as { purpose?: unknown; version?: unknown };
      if (purpose !== undefined && typeof purpose !== 'string') throw argument('verify takes purpose as a string');
      if (version !== undefined && !isVersion(version)) throw argument('verify takes version as a positive integer');
      const asked = {
        verify: {
          credential: named(verifier, 'verify'),
          message: base64url(bytesOf(message, 'verify')),
          signature,
          ...(purpose === undefined ? {} : { purpose }),
          ...(version === undefined ? {} : { version }),
        },
      };
      const made = await this.#made(placed(options), JSON_HEADERS, JSON.stringify(asked));
      if (typeof made.valid !== 'boolean') throw new Error('coffre verified nothing');
      return made.valid;
    }

    async signBatch(signer: string, items: readonly SignBatchItem[], options: BatchOptions & { place?: string } = {}): Promise<Signed[]> {
      return await this.#hmacBatch('sign', signer, items, options) as Signed[];
    }

    async verifyBatch(verifier: string, items: readonly VerifyBatchItem[], options: BatchOptions & { place?: string } = {}): Promise<Verified[]> {
      return await this.#hmacBatch('verify', verifier, items, options) as Verified[];
    }

    async #hmacBatch(operation: 'sign' | 'verify', name: string, items: readonly SignBatchItem[], options: BatchOptions & { place?: string }): Promise<unknown[]> {
      const method = `${operation}Batch`;
      if (!Array.isArray(items) || items.length < 1 || items.length > 256) throw argument(`${method} takes an array of 1 to 256 items`);
      const given = plain(options, method);
      if (Object.keys(given).some(field => field !== 'purpose' && field !== 'place')) throw argument(`${method} options accept only purpose and place`);
      const { purpose } = given;
      if (purpose !== undefined && typeof purpose !== 'string') throw argument(`${method} takes purpose as a string`);
      let totalBytes = 0;
      const fields = operation === 'sign' ? ['message', 'purpose'] : ['message', 'signature', 'version', 'purpose'];
      const wireItems = items.map(raw => {
        const item = plain(raw, `${method} item`);
        if (Object.keys(item).some(field => !fields.includes(field))) throw argument(`${method} item has an unrecognized field`);
        if (item.purpose !== undefined && typeof item.purpose !== 'string') throw argument(`${method} takes item purpose as a string`);
        if (typeof item.message !== 'string' && !(item.message instanceof Uint8Array)) throw argument(`${method} takes the message as a string or a Uint8Array`);
        totalBytes += typeof item.message === 'string' ? Buffer.byteLength(item.message) : item.message.byteLength;
        if (totalBytes > JSON_MESSAGE_BYTES) throw new CoffreError(413, 'credential_proxy', `${method} accepts at most 1 MiB of messages per batch`);
        const message = base64url(bytesOf(item.message, method));
        if (operation === 'sign') return { message, purpose: item.purpose };
        if (typeof item.signature !== 'string') throw argument(`${method} takes item signature as a string`);
        if (item.version !== undefined && !isVersion(item.version)) throw argument(`${method} takes item version as a positive integer`);
        return { message, purpose: item.purpose, signature: item.signature, version: item.version };
      });
      const asked = { [operation]: { credential: named(name, operation), purpose, items: wireItems } };
      const made = await this.#made(placed(options), JSON_HEADERS, JSON.stringify(asked));
      if (!Array.isArray(made.items) || made.items.length !== items.length) throw new Error(`coffre returned no ${operation} batch`);
      return made.items;
    }

    async jwks(signer: string, options: { place?: string } = {}): Promise<Jwks> {
      const made = await this.#made(placed(options), JSON_HEADERS, JSON.stringify({ jwks: { credential: named(signer, 'jwks') } }));
      if (!Array.isArray(made.keys)) throw new Error('coffre answered no jwks');
      return { keys: made.keys as JwksKey[] };
    }

    async presign(credential: string, path: string, options: PresignOptions & { place?: string } = {}): Promise<{ url: string; expiresAt: string }> {
      if (typeof path !== 'string') throw argument('presign takes the path under the credential as a string, /bucket/key');
      const { expiresIn, method, query } = plain(options, 'presign') as PresignOptions;
      if (expiresIn !== undefined && !Number.isFinite(expiresIn)) throw argument('presign takes expiresIn as a number of seconds');
      if (method !== undefined && typeof method !== 'string') throw argument('presign takes method as a string, GET or HEAD');
      if (query !== undefined && Object.values(plain(query, 'presign\'s query')).some((value) => typeof value !== 'string')) throw argument('presign takes query as an object of strings');
      const asked = { presign: { credential: named(credential, 'presign'), path, ...(method === undefined ? {} : { method }), ...(expiresIn === undefined ? {} : { expiresIn }), ...(query === undefined ? {} : { query }) } };
      const made = await this.#made(placed(options), JSON_HEADERS, JSON.stringify(asked));
      if (typeof made.url !== 'string' || typeof made.expiresAt !== 'string') throw new Error('coffre presigned nothing');
      return { url: made.url, expiresAt: made.expiresAt };
    }

    async encrypt(cipher: string, plaintext: string | Uint8Array, options: EncryptOptions & { place?: string } = {}): Promise<Sealed> {
      const { aad, purpose } = plain(options, 'encrypt') as { aad?: unknown; purpose?: unknown };
      if (purpose !== undefined && typeof purpose !== 'string') throw argument('encrypt takes purpose as a string');
      const asked = {
        encrypt: {
          credential: named(cipher, 'encrypt'),
          plaintext: base64url(bytesOf(plaintext, 'encrypt')),
          ...(aad === undefined ? {} : { aad: base64url(bytesOf(aad, 'encrypt')) }),
          ...(purpose === undefined ? {} : { purpose }),
        },
      };
      const made = await this.#made(placed(options), JSON_HEADERS, JSON.stringify(asked));
      return decodeRewrapped(made, 'encrypted');
    }

    decrypt(cipher: string, sealed: Sealed, options?: DecryptOptions & { place?: string; details?: false }): Promise<Uint8Array | null>;
    decrypt(cipher: string, sealed: Sealed, options: DecryptOptions & { place?: string; details: true }): Promise<Decrypted | null>;
    async decrypt(cipher: string, sealed: Sealed, options: DecryptOptions & { place?: string; details?: boolean } = {}): Promise<Uint8Array | Decrypted | null> {
      const box = plain(sealed, 'decrypt') as { iv?: unknown; ciphertext?: unknown; tag?: unknown; version?: unknown };
      const { aad, purpose, version: optVersion, details } = plain(options, 'decrypt') as { aad?: unknown; purpose?: unknown; version?: unknown; details?: unknown };
      if (purpose !== undefined && typeof purpose !== 'string') throw argument('decrypt takes purpose as a string');
      if (details !== undefined && typeof details !== 'boolean') throw argument('decrypt takes details as a boolean');
      const version = optVersion ?? box.version;
      if (version !== undefined && !isVersion(version)) throw argument('decrypt takes version as a positive integer');
      const asked = {
        decrypt: {
          credential: named(cipher, 'decrypt'),
          iv: base64url(uint8Of(box.iv, 'decrypt', 'iv')),
          ciphertext: base64url(uint8Of(box.ciphertext, 'decrypt', 'ciphertext')),
          tag: base64url(uint8Of(box.tag, 'decrypt', 'tag')),
          ...(aad === undefined ? {} : { aad: base64url(bytesOf(aad, 'decrypt')) }),
          ...(purpose === undefined ? {} : { purpose }),
          ...(version === undefined ? {} : { version }),
        },
      };
      const made = await this.#made(placed(options), JSON_HEADERS, JSON.stringify(asked));
      return decodeDecrypted(made, details === true);
    }

    async rewrap(cipher: string, sealed: Sealed, options: RewrapOptions & { place?: string } = {}): Promise<Rewrapped | null> {
      const box = plain(sealed, 'rewrap') as { iv?: unknown; ciphertext?: unknown; tag?: unknown; version?: unknown };
      const { aad, purpose, version: optVersion } = plain(options, 'rewrap') as { aad?: unknown; purpose?: unknown; version?: unknown };
      if (purpose !== undefined && typeof purpose !== 'string') throw argument('rewrap takes purpose as a string');
      const version = optVersion ?? box.version;
      if (!isVersion(version)) throw argument('rewrap requires version as a positive integer');
      const asked = {
        rewrap: {
          credential: named(cipher, 'rewrap'),
          iv: base64url(uint8Of(box.iv, 'rewrap', 'iv')),
          ciphertext: base64url(uint8Of(box.ciphertext, 'rewrap', 'ciphertext')),
          tag: base64url(uint8Of(box.tag, 'rewrap', 'tag')),
          version,
          ...(aad === undefined ? {} : { aad: base64url(bytesOf(aad, 'rewrap')) }),
          ...(purpose === undefined ? {} : { purpose }),
        },
      };
      const made = await this.#made(placed(options), JSON_HEADERS, JSON.stringify(asked));
      if (made.ciphertext === null) return null;
      return decodeRewrapped(made, 'rewrapped');
    }

    async encryptBatch(cipher: string, items: readonly EncryptBatchItem[], options: BatchOptions & { place?: string } = {}): Promise<Rewrapped[]> {
      if (!Array.isArray(items) || items.length < 1 || items.length > 256) throw argument('encryptBatch takes an array of 1 to 256 items');
      const { purpose } = plain(options, 'encryptBatch') as { purpose?: unknown };
      if (purpose !== undefined && typeof purpose !== 'string') throw argument('encryptBatch takes purpose as a string');
      const wireItems = items.map((rawItem) => {
        const item = plain(rawItem, 'encryptBatch item') as { plaintext?: unknown; aad?: unknown; purpose?: unknown };
        if (item.purpose !== undefined && typeof item.purpose !== 'string') throw argument('encryptBatch takes item purpose as a string');
        return {
          plaintext: base64url(bytesOf(item.plaintext, 'encryptBatch')),
          ...(item.aad === undefined ? {} : { aad: base64url(bytesOf(item.aad, 'encryptBatch')) }),
          ...(item.purpose === undefined ? {} : { purpose: item.purpose }),
        };
      });
      const asked = {
        encrypt: {
          credential: named(cipher, 'encryptBatch'),
          ...(purpose === undefined ? {} : { purpose }),
          items: wireItems,
        },
      };
      const made = await this.#made(placed(options), JSON_HEADERS, JSON.stringify(asked));
      if (!Array.isArray(made.items) || made.items.length !== items.length) throw new Error('coffre encrypted nothing');
      return made.items.map((entry) => decodeRewrapped((typeof entry === 'object' && entry !== null ? entry : {}) as Record<string, unknown>, 'encrypted'));
    }

    decryptBatch(cipher: string, items: readonly DecryptBatchItem[], options?: BatchOptions & { place?: string; details?: false }): Promise<(Uint8Array | null)[]>;
    decryptBatch(cipher: string, items: readonly DecryptBatchItem[], options: BatchOptions & { place?: string; details: true }): Promise<(Decrypted | null)[]>;
    async decryptBatch(cipher: string, items: readonly DecryptBatchItem[], options: BatchOptions & { place?: string; details?: boolean } = {}): Promise<(Uint8Array | Decrypted | null)[]> {
      if (!Array.isArray(items) || items.length < 1 || items.length > 256) throw argument('decryptBatch takes an array of 1 to 256 items');
      const { purpose, details } = plain(options, 'decryptBatch') as { purpose?: unknown; details?: unknown };
      if (purpose !== undefined && typeof purpose !== 'string') throw argument('decryptBatch takes purpose as a string');
      if (details !== undefined && typeof details !== 'boolean') throw argument('decryptBatch takes details as a boolean');
      const wireItems = items.map((rawItem) => {
        const item = plain(rawItem, 'decryptBatch item') as { iv?: unknown; ciphertext?: unknown; tag?: unknown; version?: unknown; aad?: unknown; purpose?: unknown };
        if (item.purpose !== undefined && typeof item.purpose !== 'string') throw argument('decryptBatch takes item purpose as a string');
        if (item.version !== undefined && !isVersion(item.version)) throw argument('decryptBatch takes item version as a positive integer');
        return {
          iv: base64url(uint8Of(item.iv, 'decryptBatch', 'iv')),
          ciphertext: base64url(uint8Of(item.ciphertext, 'decryptBatch', 'ciphertext')),
          tag: base64url(uint8Of(item.tag, 'decryptBatch', 'tag')),
          ...(item.version === undefined ? {} : { version: item.version }),
          ...(item.aad === undefined ? {} : { aad: base64url(bytesOf(item.aad, 'decryptBatch')) }),
          ...(item.purpose === undefined ? {} : { purpose: item.purpose }),
        };
      });
      const asked = {
        decrypt: {
          credential: named(cipher, 'decryptBatch'),
          ...(purpose === undefined ? {} : { purpose }),
          items: wireItems,
        },
      };
      const made = await this.#made(placed(options), JSON_HEADERS, JSON.stringify(asked));
      if (!Array.isArray(made.items) || made.items.length !== items.length) throw new Error('coffre decrypted nothing');
      return made.items.map((entry) => decodeDecrypted((typeof entry === 'object' && entry !== null ? entry : {}) as Record<string, unknown>, details === true));
    }

    async rewrapBatch(cipher: string, items: readonly RewrapBatchItem[], options: BatchOptions & { place?: string } = {}): Promise<(Rewrapped | null)[]> {
      if (!Array.isArray(items) || items.length < 1 || items.length > 256) throw argument('rewrapBatch takes an array of 1 to 256 items');
      const { purpose } = plain(options, 'rewrapBatch') as { purpose?: unknown };
      if (purpose !== undefined && typeof purpose !== 'string') throw argument('rewrapBatch takes purpose as a string');
      const wireItems = items.map((rawItem) => {
        const item = plain(rawItem, 'rewrapBatch item') as { iv?: unknown; ciphertext?: unknown; tag?: unknown; version?: unknown; aad?: unknown; purpose?: unknown };
        if (item.purpose !== undefined && typeof item.purpose !== 'string') throw argument('rewrapBatch takes item purpose as a string');
        if (!isVersion(item.version)) throw argument('rewrapBatch requires item version as a positive integer');
        return {
          iv: base64url(uint8Of(item.iv, 'rewrapBatch', 'iv')),
          ciphertext: base64url(uint8Of(item.ciphertext, 'rewrapBatch', 'ciphertext')),
          tag: base64url(uint8Of(item.tag, 'rewrapBatch', 'tag')),
          version: item.version,
          ...(item.aad === undefined ? {} : { aad: base64url(bytesOf(item.aad, 'rewrapBatch')) }),
          ...(item.purpose === undefined ? {} : { purpose: item.purpose }),
        };
      });
      const asked = {
        rewrap: {
          credential: named(cipher, 'rewrapBatch'),
          ...(purpose === undefined ? {} : { purpose }),
          items: wireItems,
        },
      };
      const made = await this.#made(placed(options), JSON_HEADERS, JSON.stringify(asked));
      if (!Array.isArray(made.items) || made.items.length !== items.length) throw new Error('coffre rewrapped nothing');
      return made.items.map((entry) => {
        const record = (typeof entry === 'object' && entry !== null ? entry : {}) as Record<string, unknown>;
        if (record.ciphertext === null) return null;
        return decodeRewrapped(record, 'rewrapped');
      });
    }

    async #made(place: string, headers: Record<string, string>, body: string | Uint8Array<ArrayBuffer>, query = ''): Promise<Record<string, unknown>> {
      const request = new Request(`https://coffre/compute${place}${query}`, { method: 'POST', headers: { ...headers, accept: 'application/json' }, body });
      const response = await served(request, this.env, this.ctx, open);
      const answer = (await response.json().catch(() => null)) as Record<string, unknown> | null;
      if (response.ok && typeof answer === 'object' && answer !== null) return answer;
      const said = (key: string) => (typeof answer?.[key] === 'string' ? (answer[key] as string) : undefined);
      throw new CoffreError(response.ok ? 502 : response.status, said('error') ?? 'refused', said('message') ?? `coffre answered ${response.status}`, said('reason'));
    }
  };
}

async function served<Env>(request: Request, env: Env, ctx: BoundContext, open: Open<Env>): Promise<Response> {
  const service = boundService(ctx.props);
  if (service === null) return refusal(403, 'this binding names no service: its props say { "service": "<name>" }, the service account coffre holds it to', 'props');
  if (request.headers.get('upgrade') !== null) return refusal(403, 'a call over a service binding opens no WebSocket', 'bound');
  const { runtime, end } = open(env);
  const left: Promise<unknown>[] = [];
  const track = (work: Promise<unknown>) => void left.push(work);
  try {
    if (!(await schemaReady(runtime))) return migrating(request);
    const answer = bindingRoute(request, runtime, service, track);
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

const JSON_HEADERS = { 'content-type': 'application/json' };

const argument = (message: string) => new CoffreError(400, 'bad_request', message);

function isVersion(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 1 && value <= 2 ** 31 - 1;
}

function placed(options: unknown): string {
  const { place } = plain(options, 'a call') as { place?: unknown };
  if (place === undefined) return '';
  const [project, environment, ...more] = typeof place === 'string' ? place.split('/') : [];
  if (!slug.safeParse(project).success || !slug.safeParse(environment).success || more.length > 0) throw argument('place names an environment as project/environment, market/prod');
  return `/${project}/${environment}`;
}

function named(name: unknown, what: string): string {
  if (typeof name !== 'string') {
    const kind = what === 'presign' ? 'credential' : what === 'sign' || what === 'jwks' ? 'signer' : what === 'verify' ? 'verifier' : 'cipher';
    throw argument(`${what} names its ${kind} as a string`);
  }
  return name;
}

function plain(value: unknown, what: string): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Object.getPrototypeOf(value) !== Object.prototype) throw argument(`${what} takes its options as a plain object`);
  return value as Record<string, unknown>;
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

function decodeRewrapped(made: Record<string, unknown>, what: string): Rewrapped {
  const [iv, ciphertext, tag] = [made.iv, made.ciphertext, made.tag].map((part) => (typeof part === 'string' ? fromBase64url(part) : null));
  if (!iv || !ciphertext || !tag || typeof made.version !== 'number' || made.alg !== 'a256gcm') throw new Error(`coffre ${what} nothing`);
  return { iv, ciphertext, tag, version: made.version, alg: 'a256gcm' };
}

function decodeDecrypted(made: Record<string, unknown>, details: boolean): Uint8Array | Decrypted | null {
  if (made.plaintext === null) return null;
  if (typeof made.plaintext !== 'string') throw new Error('coffre decrypted nothing');
  const plaintext = fromBase64url(made.plaintext);
  if (plaintext === null) throw new Error('coffre decrypted nothing');
  if (!details) return plaintext;
  if (typeof made.version !== 'number' || typeof made.stale !== 'boolean') throw new Error('coffre decrypted nothing');
  return { plaintext, version: made.version, stale: made.stale };
}

const base64url = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url');
