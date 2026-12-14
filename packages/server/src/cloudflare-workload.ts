import { CoffreError, isJsonObject, type JsonObject, type JsonValue } from '@coffre/client';
import { JSON_MESSAGE_BYTES } from '@coffre/client/dpop';
import {
  bytesInput, decodePlaintext, decodeRewrapped, isVersion, namedCredential, parseAesByteItem, parseBatchByteCall,
  parsePresignByteCall, parseSealedByteCall, plainObject, rawSignQuery,
  type BatchOp, type BatchOptions, type ByteCall, type CoffreBinding, type DecryptBatchItem, type Decrypted,
  type DecryptOptions, type EncryptBatchItem, type EncryptOptions, type Jwks, type JwksKey, type PresignOptions,
  type RewrapBatchItem, type Rewrapped, type RewrapOptions, type Sealed, type SignBatchItem, type SignatureFormat,
  type Signed, type VerifyBatchItem, type Verified,
} from '@coffre/client/workload';
import { isServiceMember, slug } from '@coffre/core/schemas';
import { WorkerEntrypoint } from 'cloudflare:workers';

import { migrating, schemaReady } from './app.ts';
import { errorResponse } from './http.ts';
import { bindingCompute, bindingRoute } from './plugins.ts';
import type { Computed } from './proxy.ts';
import type { CoffreRuntime } from './runtime.ts';

export type BoundContext = { readonly props?: unknown; waitUntil(promise: Promise<unknown>): void };

export function boundService(props: unknown): string | null {
  if (typeof props !== 'object' || props === null || Array.isArray(props) || !('service' in props)) return null;
  const service = props.service;
  if (typeof service !== 'string') return null;
  const member = service.startsWith('token:') ? service : `token:${service}`;
  return isServiceMember(member) ? member : null;
}

const refusal = (status: number, message: string, reason: string) =>
  Response.json({ error: status === 404 ? 'not_found' : 'forbidden', reason, message }, { status, headers: { 'coffre-proxy': 'refused' } });

export type WorkloadEntrypoint<Env> = new (ctx: BoundContext, env: Env) => Omit<CoffreBinding, 'fetch'> & { fetch(request: Request): Promise<Response> };

type Open<Env> = (env: Env) => { runtime: CoffreRuntime; end(): Promise<void> };
type Fields = JsonObject | Computed;

const argument = (message: string) => new CoffreError(400, 'bad_request', message);
const failed = (what: string) => () => new Error(`coffre ${what} nothing`);
const computeUrl = (path: string | null) => `https://coffre/compute${path ? `/${path}` : ''}`;

function isSignedAlg(value: unknown): value is Signed['alg'] {
  return value === 'EdDSA' || value === 'ES256' || value === 'RS256' || value === 'hs256' || value === 'hs512';
}

function isSignedItem(item: Fields): item is Signed {
  return 'signature' in item && typeof item.signature === 'string' && 'version' in item && typeof item.version === 'number' && 'alg' in item && isSignedAlg(item.alg);
}

function isVerifiedItem(item: Fields): item is Verified {
  if (!('valid' in item)) return false;
  if (item.valid === false) return true;
  return item.valid === true && 'version' in item && typeof item.version === 'number' && 'stale' in item && typeof item.stale === 'boolean';
}

function isJwksKey(value: unknown): value is JwksKey {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isJsonValue(value: unknown): value is JsonValue {
  return value === null || typeof value === 'boolean' || typeof value === 'number' || typeof value === 'string' || typeof value === 'object';
}

function placed(options: unknown): string | null {
  const { place } = plainObject(options, 'a call');
  if (place === undefined) return null;
  const [project, environment, ...more] = typeof place === 'string' ? place.split('/') : [];
  if (!slug.safeParse(project).success || !slug.safeParse(environment).success || more.length > 0) throw argument('place names an environment as project/environment, market/prod');
  return `${project}/${environment}`;
}

function rawSign(path: string | null, credential: string, body: Uint8Array<ArrayBuffer>, purpose?: string, format?: SignatureFormat) {
  return new Request(computeUrl(path) + rawSignQuery(credential, purpose, format), {
    method: 'POST', headers: { 'content-type': 'application/octet-stream', 'content-length': String(body.byteLength), accept: 'application/json' }, body,
  });
}

function customRequest({ path, operation, given }: ByteCall) {
  const body = JSON.stringify({ [operation]: given }, (_, field: unknown) => field instanceof Uint8Array ? Buffer.from(field.buffer, field.byteOffset, field.byteLength).toString('base64url') : field);
  return new Request(computeUrl(path), { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json' }, body });
}

type Track = (work: Promise<unknown>) => void;

function compute(call: ByteCall, runtime: CoffreRuntime, service: string, track: Track) {
  return bindingCompute(call, runtime, service, track) ?? bindingRoute(customRequest(call), runtime, service, track);
}

async function drain(left: Promise<unknown>[]): Promise<void> {
  if (left.length === 0) return;
  await Promise.allSettled(left.splice(0));
  return drain(left);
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
    ctx.waitUntil(drain(left).then(() => end()));
  }
}

export function workloadEntrypoint<Env>(open: Open<Env>): WorkloadEntrypoint<Env> {
  return class CoffreWorkload extends WorkerEntrypoint<Env> implements Omit<CoffreBinding, 'fetch'> {
    fetch(request: Request): Promise<Response> {
      return served(request, this.env, this.ctx, open, bindingRoute);
    }

    async sign(signer: string, message: string | Uint8Array, options: { place?: string; purpose?: string; format?: SignatureFormat } = {}): Promise<string> {
      const bytes = bytesInput(message, 'sign');
      const { purpose, format } = plainObject(options, 'sign');
      if (purpose !== undefined && typeof purpose !== 'string') throw argument('sign takes purpose as a string');
      if (format !== undefined && format !== 'der' && format !== 'p1363') throw argument("sign takes format as 'der' or 'p1363'");
      const credential = namedCredential(signer, 'sign');
      const path = placed(options);
      const made = bytes.byteLength > JSON_MESSAGE_BYTES
        ? await this.#made(rawSign(path, credential, bytes, purpose, format))
        : await this.#made({
            path,
            operation: 'sign',
            given: {
              credential,
              message: bytes,
              ...(purpose === undefined ? {} : { purpose }),
              ...(format === undefined ? {} : { format }),
            },
          });
      if (!('signature' in made) || typeof made.signature !== 'string') throw new Error('coffre signed nothing');
      return made.signature;
    }

    async verify(verifier: string, message: string | Uint8Array, signature: string, options: { place?: string; purpose?: string; version?: number } = {}): Promise<boolean> {
      if (typeof signature !== 'string') throw argument('verify takes the signature as a string, as its header carried it');
      const { purpose, version } = plainObject(options, 'verify');
      if (purpose !== undefined && typeof purpose !== 'string') throw argument('verify takes purpose as a string');
      if (version !== undefined && !isVersion(version)) throw argument('verify takes version as a positive integer');
      const given = {
        credential: namedCredential(verifier, 'verify'),
        message: bytesInput(message, 'verify'),
        signature,
        ...(purpose === undefined ? {} : { purpose }),
        ...(version === undefined ? {} : { version }),
      };
      const made = await this.#made({ path: placed(options), operation: 'verify', given });
      if (!('valid' in made) || typeof made.valid !== 'boolean') throw new Error('coffre verified nothing');
      return made.valid;
    }

    async signBatch(signer: string, items: readonly SignBatchItem[], options: BatchOptions & { place?: string } = {}): Promise<Signed[]> {
      const { items: raw } = await this.#batch('sign', signer, items, options);
      if (!raw.every(isSignedItem)) throw new Error('coffre signed nothing');
      return raw;
    }

    async verifyBatch(verifier: string, items: readonly VerifyBatchItem[], options: BatchOptions & { place?: string } = {}): Promise<Verified[]> {
      const { items: raw } = await this.#batch('verify', verifier, items, options);
      if (!raw.every(isVerifiedItem)) throw new Error('coffre verified nothing');
      return raw;
    }

    async jwks(signer: string, options: { place?: string } = {}): Promise<Jwks> {
      const made = await this.#made({ path: placed(options), operation: 'jwks', given: { credential: namedCredential(signer, 'jwks') } });
      if (!('keys' in made) || !Array.isArray(made.keys) || !made.keys.every(isJwksKey)) throw new Error('coffre answered no jwks');
      return { keys: made.keys };
    }

    async presign(credential: string, path: string, options: PresignOptions & { place?: string } = {}): Promise<{ url: string; expiresAt: string }> {
      const made = await this.#made({ path: placed(options), operation: 'presign', given: parsePresignByteCall(credential, path, options) });
      if (!('url' in made) || typeof made.url !== 'string' || typeof made.expiresAt !== 'string') throw new Error('coffre presigned nothing');
      return { url: made.url, expiresAt: made.expiresAt };
    }

    async encrypt(cipher: string, plaintext: string | Uint8Array, options: EncryptOptions & { place?: string } = {}): Promise<Sealed> {
      const { aad, purpose } = plainObject(options, 'encrypt');
      const given = { credential: namedCredential(cipher, 'encrypt'), ...parseAesByteItem('encrypt', { plaintext, aad, purpose }) };
      return decodeRewrapped(await this.#made({ path: placed(options), operation: 'encrypt', given }), failed('encrypted'));
    }

    decrypt(cipher: string, sealed: Sealed, options?: DecryptOptions & { place?: string; details?: false }): Promise<Uint8Array | null>;
    decrypt(cipher: string, sealed: Sealed, options: DecryptOptions & { place?: string; details: true }): Promise<Decrypted | null>;
    async decrypt(cipher: string, sealed: Sealed, options: DecryptOptions & { place?: string; details?: boolean } = {}): Promise<Uint8Array | Decrypted | null> {
      const { given, details } = parseSealedByteCall('decrypt', cipher, sealed, options);
      return decodePlaintext(await this.#made({ path: placed(options), operation: 'decrypt', given }), details, failed('decrypted'));
    }

    async rewrap(cipher: string, sealed: Sealed, options: RewrapOptions & { place?: string } = {}): Promise<Rewrapped | null> {
      const { given } = parseSealedByteCall('rewrap', cipher, sealed, options);
      const made = await this.#made({ path: placed(options), operation: 'rewrap', given });
      return 'ciphertext' in made && made.ciphertext === null ? null : decodeRewrapped(made, failed('rewrapped'));
    }

    async encryptBatch(cipher: string, items: readonly EncryptBatchItem[], options: BatchOptions & { place?: string } = {}): Promise<Rewrapped[]> {
      return (await this.#batch('encrypt', cipher, items, options)).items.map((item) => decodeRewrapped(item, failed('encrypted')));
    }

    decryptBatch(cipher: string, items: readonly DecryptBatchItem[], options?: BatchOptions & { place?: string; details?: false }): Promise<(Uint8Array | null)[]>;
    decryptBatch(cipher: string, items: readonly DecryptBatchItem[], options: BatchOptions & { place?: string; details: true }): Promise<(Decrypted | null)[]>;
    async decryptBatch(cipher: string, items: readonly DecryptBatchItem[], options: BatchOptions & { place?: string; details?: boolean } = {}): Promise<(Uint8Array | Decrypted | null)[]> {
      const batch = await this.#batch('decrypt', cipher, items, options);
      return batch.items.map((item) => decodePlaintext(item, batch.details, failed('decrypted')));
    }

    async rewrapBatch(cipher: string, items: readonly RewrapBatchItem[], options: BatchOptions & { place?: string } = {}): Promise<(Rewrapped | null)[]> {
      return (await this.#batch('rewrap', cipher, items, options)).items.map((item) =>
        'ciphertext' in item && item.ciphertext === null ? null : decodeRewrapped(item, failed('rewrapped')));
    }

    async #batch(operation: BatchOp, name: string, items: readonly unknown[], options: BatchOptions & { place?: string }): Promise<{ items: Fields[]; details: boolean }> {
      const { given, details } = parseBatchByteCall(operation, name, items, options);
      const expected = given.items?.length ?? 0;
      const made = await this.#made({ path: placed(options), operation, given });
      if (!('items' in made) || !Array.isArray(made.items) || made.items.length !== expected) throw new Error(`coffre returned no ${operation} batch`);
      const out: Fields[] = [];
      for (const item of made.items) {
        if (isJsonValue(item) && isJsonObject(item)) out.push(item);
        else out.push({});
      }
      return { items: out, details };
    }

    async #made(call: Request | ByteCall): Promise<Fields> {
      const response = call instanceof Request ? await this.fetch(call) : await served(call, this.env, this.ctx, open, compute);
      if (!(response instanceof Response)) return response;
      const raw: unknown = await response.json().catch(() => null);
      const answer = isJsonValue(raw) && isJsonObject(raw) ? raw : null;
      if (response.ok && answer !== null) return answer;
      const said = (key: string) => {
        const value = answer?.[key];
        return typeof value === 'string' ? value : undefined;
      };
      throw new CoffreError(response.ok ? 502 : response.status, said('error') ?? 'refused', said('message') ?? `coffre answered ${response.status}`, said('reason'));
    }
  };
}
