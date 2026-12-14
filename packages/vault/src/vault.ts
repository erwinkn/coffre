import type { JsonObject } from '@coffre/core/schemas';
import { withFreshness } from './ops/fresh.ts';
import { keyCheckOf } from '@coffre/core/kek';
import { PURPOSES, type About, type Asked, type Change, type McpUnasked, type Presented, type Unasked, type Upstream, type UseInput, type Vault, type WorkloadsUnasked } from '@coffre/core/vault';
import type { Database } from '@coffre/db';
import { logged } from '@coffre/db/dialect';

import type { ResolvedVaultConfig } from './config.ts';
import { caller } from './caller.ts';
import { change, weigh } from './change.ts';
import { resolveEnv, type RuntimeEnv } from './env.ts';
import { OPERATIONS } from './ops/index.ts';
import { bound, HASH, presented, text } from './ops/input.ts';
import { through } from './ops/via.ts';
import { keyOf } from './rows.ts';
import { checkVersion, memoryOf, peek, use, type Ask, type Serving } from './use.ts';

export type PreparedVault = Pick<Serving, 'keys' | 'keks' | 'cap' | 'workloads' | 'passkeys' | 'memory' | 'refused'> & Pick<Deciding, 'owners'> & { about: About };

export function prepareVault(config: ResolvedVaultConfig): PreparedVault {
  const kek = { provider: config.keks.primary.provider, id: config.keks.primary.keyId };
  const previous = config.keks.all.slice(1).map(({ provider, keyId }) => ({ provider, id: keyId }));
  const about: About = { kek, previous, checks: config.signingKeys.map(keyCheckOf) };
  return { keys: config.signingKeys.map(keyOf), keks: config.keks, passkeys: config.passkeys, cap: config.bulkLimit, workloads: config.workloads, memory: memoryOf(config.memorySeconds, config.outageSeconds), refused: new Map(), owners: config.owners, about };
}

export function about(prepared: PreparedVault): About {
  return structuredClone(prepared.about);
}

export type VaultOptions = { wake(hash: Buffer): void | Promise<void>; now?(): number; env?: RuntimeEnv };

function asked(input: UseInput): Ask {
  const { project, environment, mine, purpose, upstream, route, version, fresh = false } = input;
  const keys = input.keys === null ? null : Array.isArray(input.keys) ? [...input.keys] : undefined;
  const named = keys === null || (keys !== undefined && keys.length <= 1000 && keys.every(text));
  const to = upstreamOf(upstream);
  if (!text(project) || !text(environment) || typeof mine !== 'boolean' || !named || !PURPOSES.includes(purpose) || to === undefined || typeof fresh !== 'boolean') {
    throw new TypeError('a use names a place by its slugs, 1,000 keys at most, a purpose the contract has, and its upstream as { credential, host?, egress?: true }');
  }
  if (route !== undefined && (purpose !== 'use' || !to || !text(route) || !HASH.test(route))) throw new TypeError('a stored route needs its upstream name and definition digest');
  const who = 'bound' in input ? { token: null, proof: null, ...bound(input) } : { ...presented(input), bound: null };
  const ask: Ask = {
    ...who, project, environment, mine, keys, purpose, upstream: to, fresh,
    ...(route === undefined ? {} : { route }),
    ...(version === undefined ? {} : { version }),
    ...(input.includeVersions === undefined ? {} : { includeVersions: input.includeVersions }),
  };
  return checkVersion(ask);
}

function hostname(value: unknown): value is string {
  if (typeof value !== 'string' || value.length === 0 || value.length > 253) return false;
  try {
    return new URL(`https://${value}/`).hostname === value;
  } catch {
    return false;
  }
}

function upstreamOf(value: unknown): Upstream | null | undefined {
  if (value === null) return null;
  if (typeof value !== 'object' || Array.isArray(value)) return undefined;
  const { credential, host, egress, ...rest } = value as JsonObject;
  if (Object.keys(rest).length > 0 || !text(credential) || !(host === undefined || hostname(host)) || !(egress === undefined || egress === true)) return undefined;
  return { credential, ...(host === undefined ? {} : { host }), ...(egress === true ? { egress } : {}) };
}

const UNASKED: Record<Unasked | WorkloadsUnasked | McpUnasked, true> = { signin: true, 'device.start': true, 'device.redeem': true, 'token.exchange': true, 'workload.signin': true, 'enrollment.tripwire': true, 'mcp.token': true, 'mcp.revoke': true, 'oauth.register': true };

export type Deciding = Pick<Serving, 'workloads' | 'passkeys'> & { owners: readonly string[] };

export function openVault(db: Database, prepared: PreparedVault, { wake, now, env }: VaultOptions): Vault {
  const runtime = resolveEnv({ ...(env === undefined ? {} : { env }), ...(now === undefined ? {} : { now }) });
  const clock = now ?? runtime.clock;
  const failed = (error: unknown) => console.error('coffre: the signer was not told of an entry', logged(error));
  const told = (hash: Buffer) => {
    try {
      void Promise.resolve(wake(hash)).catch(failed);
    } catch (error) {
      failed(error);
    }
  };
  const serving: Serving = { ...prepared, db, now: clock, env: runtime, wake: told };
  const operation = <O extends Change['op']>(input: Asked<O>) => {
    if (!Object.hasOwn(OPERATIONS, input.op)) throw new TypeError('a change names an operation the contract has');
    // Safety: Asked distributes over O and each variant carries its own operation name.
    const op = input.op as O;
    const made = OPERATIONS[op];
    const operation = made(input, prepared);
    if (!('via' in input) || input.via === undefined) return withFreshness(input, operation, prepared.passkeys);
    if (Object.hasOwn(UNASKED, input.op)) throw new TypeError('a change nobody asks is made for no connection');
    return withFreshness(input, through(operation, input.via, presented(input as Presented).token), prepared.passkeys);
  };
  return {
    async use(input) {
      const answer = await use(serving, asked(input));
      if ('refused' in answer) return answer;
      return { ...answer, values: answer.values.map((value) => ('refused' in value ? value : { ...value, value: value.value.toString('utf8') })) };
    },
    async peek(input) {
      if (input.version !== undefined) throw new TypeError('peek does not support versioned reads');
      return peek(serving, asked(input));
    },
    async caller(input) {
      return caller(serving, { ...presented(input), head: input.head === true });
    },
    async change(input) {
      const result = await change(serving, operation(input));
      if ('answer' in result) {
        if (input.op === 'secret.prune') serving.memory.reads.clear();
        if (input.op === 'passkey.add' || input.op === 'passkey.remove' || (input.op === 'signin' && input.passkey && 'add' in input.passkey)) serving.memory.callers.clear();
        else if (input.op === 'signin' && input.replaces) serving.memory.callers.delete(input.replaces);
        else if ('token' in input && typeof input.token === 'string') serving.memory.callers.delete(input.token);
      }
      return result;
    },
    async weigh(input) {
      if (Object.hasOwn(UNASKED, input.op)) throw new TypeError('a change nobody asks is not weighed');
      return weigh(serving, operation(input));
    },
    async about() {
      return about(prepared);
    },
  };
}
