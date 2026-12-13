import { decodeJson } from '@coffre/core/schemas';
import { chmodSync, existsSync, lstatSync, rmSync } from 'node:fs';
import { Agent, createServer, request as httpRequest, type IncomingMessage } from 'node:http';

import type { Vault } from '@coffre/core/vault';
import type { Database } from '@coffre/db';
import { openDatabase } from '@coffre/db/connect';
import { logged } from '@coffre/db/dialect';

import { resolveVaultConfig, type VaultConfig } from './config.ts';
import { failureOf } from './failure.ts';
import { METHODS, openLocalVault, type LocalVault } from './local.ts';
import { prepareVault, type VaultOptions } from './vault.ts';

export type { Vault, VaultConfig };
export * from './index.ts';
export type { LocalVault, VaultOptions };

export type NodeVaultConfig = VaultConfig & {
  database: string | Database;
};

export async function localVault(config: NodeVaultConfig, options: VaultOptions): Promise<LocalVault> {
  const prepared = prepareVault(resolveVaultConfig(config));
  if (typeof config.database !== 'string') return openLocalVault(config.database, prepared, options);
  const { db, close } = await openDatabase(config.database);
  return openLocalVault(db, prepared, options, close);
}

const METHOD_NAMES = new Set<string>(METHODS);
const MAX_BODY = 8 * 1024 * 1024;

export type VaultServer = { socket: string; close(): Promise<void> };

export async function serveVault(config: NodeVaultConfig & { socket: string }, options: VaultOptions): Promise<VaultServer> {
  const vault = await localVault(config, options);
  async function handle(req: IncomingMessage, res: import('node:http').ServerResponse): Promise<void> {
    const name = (req.url ?? '').slice(1);
    const reply = (status: number, body: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(body));
    };
    if (req.method !== 'POST' || !METHOD_NAMES.has(name)) return reply(404, { error: 'not a vault call' });
    try {
      const args = argumentsOf(await readBody(req));
      if (args === undefined) return reply(400, { error: 'the arguments must be a JSON array' });
      // Safety: METHOD_NAMES enumerates the Vault contract. Each method validates its incoming arguments.
      const result = await (vault[name as keyof Vault] as (...args: unknown[]) => ReturnType<Vault[keyof Vault]>)(...args);
      reply(200, result === undefined ? {} : { result });
    } catch (error) {
      console.error(`vault ${name} failed`, logged(error));
      const { status, body } = failureOf(error);
      reply(status, body);
    }
  }
  const server = createServer((req, res) => {
    void handle(req, res);
  });

  server.keepAliveTimeout = 0;

  if (existsSync(config.socket)) {
    if (!lstatSync(config.socket).isSocket()) throw new Error(`${config.socket} exists and is not a socket`);
    rmSync(config.socket);
  }
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(config.socket, () => resolve());
  });
  chmodSync(config.socket, 0o660);

  return {
    socket: config.socket,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => void vault.close().then(resolve));
        server.closeAllConnections();
      }),
  };
}

export function connectVault(socket: string): Vault {
  const agent = new Agent({ keepAlive: true });
  const call = <T>(name: keyof Vault, ...args: unknown[]) =>
    new Promise<T>((resolve, reject) => {
      const body = JSON.stringify(args);
      const req = httpRequest(
        {
          socketPath: socket,
          agent,
          method: 'POST',
          path: `/${name}`,
          headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) },
        },
        (res) => {
          readBody(res).then((text) => {
            const decoded = decodeJson(text);
            if (!decoded.ok) return reject(decoded.error);
            // Safety: The local vault serializes the result of the requested method.
            const payload = decoded.value as { result: T; error?: string; code?: string; name?: string };
            if (res.statusCode === 200) return resolve(payload.result);
            const failed = new Error(`vault ${name}: ${payload.error ?? `status ${res.statusCode}`}`);
            if (payload.name !== undefined) failed.name = payload.name;
            reject(payload.code === undefined ? failed : Object.assign(failed, { code: payload.code }));
          }, reject);
        },
      );
      req.on('error', (error: NodeJS.ErrnoException) =>
        reject(new Error(`the vault at ${socket} is unreachable: ${error.message}`, { cause: error.code === 'ENOENT' ? Object.assign(error, { code: 'ECONNREFUSED' }) : error })));
      req.end(body);
    });
  return {
    use: (...args) => call('use', ...args),
    peek: (...args) => call('peek', ...args),
    caller: (...args) => call('caller', ...args),
    change: (...args) => call('change', ...args),
    weigh: (...args) => call('weigh', ...args),
    about: (...args) => call('about', ...args),
  };
}

function argumentsOf(body: string): unknown[] | undefined {
  try {
    const args = JSON.parse(body) as unknown;
    return Array.isArray(args) ? args : undefined;
  } catch {
    return undefined;
  }
}

async function readBody(stream: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of stream) {
    size += (chunk as Buffer).length;
    if (size > MAX_BODY) throw new Error('the message is too large');
    chunks.push(chunk as Buffer);
  }
  return Buffer.concat(chunks).toString('utf8');
}
