import { spawn, type ChildProcess } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { constants, tmpdir } from 'node:os';
import { join } from 'node:path';
import * as tls from 'node:tls';

import { postgresOptions } from '@coffre/db/connect';

export type Libpq = {
  env: Record<string, string>;
  database: string;
  login: string;
  close(): void;
};

export function libpqOf(url: URL): Libpq {
  const target = postgresOptions(url.href) as {
    host?: string;
    path?: string;
    port: number;
    user: string;
    pass: string;
    database?: string;
    ssl: false | { rejectUnauthorized: boolean; ca?: string | Buffer | (string | Buffer)[]; crl?: string[] };
    connect_timeout?: number;
    connection: Record<string, string>;
  };
  const query = new Map([...url.searchParams].filter(([, value]) => value !== ''));
  if (target.host?.startsWith('@')) throw new Error("a host that begins with @ is an abstract Unix socket to libpq, which coffre's own connections cannot reach: name the server's host, or its socket's directory");
  if (target.path !== undefined && target.ssl !== false) {
    throw new Error("a Unix socket carries no TLS, and libpq ignores sslmode on one: leave TLS out of a socket's URL (sslmode and the ssl files), or name the server's host");
  }
  const passphrase = query.get('sslpassword');
  if (passphrase !== undefined && /[\r\n]/.test(passphrase)) throw new Error("a client key's sslpassword holds no line break");
  if (passphrase !== undefined && /\s$/.test(passphrase)) throw new Error("a client key's sslpassword that ends in a space cannot reach libpq, which strips the end of each line of its service file");

  const env: Record<string, string> = {
    PGHOST: target.path === undefined ? target.host! : target.path.slice(0, target.path.lastIndexOf('/')),
    PGPORT: String(target.port),
    PGUSER: target.user,
    PGDATABASE: target.database ?? target.user,
    PGGSSENCMODE: 'disable',
    PGPASSFILE: NO_FILE,
  };
  if (target.pass !== '') env.PGPASSWORD = target.pass;
  const files: Record<string, string> = {};
  if (target.ssl !== false) Object.assign(env, { PGSSLROOTCERT: NO_FILE, PGSSLCRL: NO_FILE, PGSSLCRLDIR: NO_FILE, PGSSLCERT: NO_FILE, PGSSLKEY: NO_FILE });
  if (target.ssl === false) env.PGSSLMODE = 'disable';
  else if (!target.ssl.rejectUnauthorized) env.PGSSLMODE = 'require';
  else {
    const chain = query.get('uselibpqcompat') === 'true' && ['require', 'verify-ca'].includes(query.get('sslmode') ?? '');
    env.PGSSLMODE = chain ? 'verify-ca' : 'verify-full';
    const rootcert = query.get('sslrootcert');
    if (rootcert !== undefined && rootcert !== 'system') env.PGSSLROOTCERT = rootcert;
    else files['root.crt'] = (rootcert === 'system' && target.ssl.ca !== undefined ? [target.ssl.ca].flat() : nodeRoots()).map(String).join('\n');
  }
  if (target.ssl !== false && target.ssl.crl !== undefined) files['root.crl'] = target.ssl.crl.join('\n');
  for (const [parameter, variable] of [
    ['sslcert', 'PGSSLCERT'],
    ['sslkey', 'PGSSLKEY'],
    ['sslnegotiation', 'PGSSLNEGOTIATION'],
  ] as const) {
    if (query.has(parameter)) env[variable] = query.get(parameter)!;
  }
  if (target.connect_timeout !== undefined) env.PGCONNECT_TIMEOUT = String(target.connect_timeout);
  const { application_name, options, ...settings } = target.connection;
  if (application_name !== undefined) env.PGAPPNAME = application_name;
  const given = [options, ...Object.entries(settings).filter(([name]) => name !== 'fallback_application_name').map(([name, value]) => `-c ${name}=${value.replace(/[\\ ]/g, '\\$&')}`)];
  if (given.some((option) => option !== undefined)) env.PGOPTIONS = given.filter((option) => option !== undefined).join(' ');
  if (passphrase !== undefined) files['pg_service.conf'] = `[coffre]\nsslpassword=${passphrase}\n`;

  let close = () => {};
  if (Object.keys(files).length > 0) {
    const dir = privateDir();
    close = dir.remove;
    for (const [name, text] of Object.entries(files)) writeFileSync(join(dir.path, name), text, { mode: 0o600 });
    if (files['root.crt'] !== undefined) env.PGSSLROOTCERT = join(dir.path, 'root.crt');
    if (files['root.crl'] !== undefined) env.PGSSLCRL = join(dir.path, 'root.crl');
    if (files['pg_service.conf'] !== undefined) Object.assign(env, { PGSERVICEFILE: join(dir.path, 'pg_service.conf'), PGSERVICE: 'coffre' });
  }
  return { env, database: `${env.PGHOST}/${env.PGDATABASE}`, login: target.user, close: () => close() };
}

export function unixOnly(command: string): void {
  if (process.platform === 'win32') throw new ToolError(`${command} does not run on Windows: run it under WSL, as on Linux`);
}

const NO_FILE = '/dev/null/none';

function nodeRoots(): string[] {
  const read = (tls as { getCACertificates?: typeof tls.getCACertificates }).getCACertificates;
  if (typeof read === 'function') return read('default');
  const extra = process.env.NODE_EXTRA_CA_CERTS;
  return [...tls.rootCertificates, ...(extra === undefined || extra === '' ? [] : [readFileSync(extra, 'utf8')])];
}

export function privateDir(): { path: string; remove(): void } {
  const path = mkdtempSync(join(tmpdir(), 'coffre-'));
  live.paths.add(path);
  guard();
  return {
    path,
    remove: () => {
      rmSync(path, { recursive: true, force: true });
      live.paths.delete(path);
    },
  };
}

export function unfinished(paths: readonly string[]): { keep(): void } {
  for (const path of paths) live.paths.add(path);
  guard();
  return { keep: () => paths.forEach((path) => live.paths.delete(path)) };
}

export function stopTool(tool: ChildProcess): void {
  if (tool.pid === undefined) return;
  try {
    process.kill(-tool.pid, 'SIGKILL');
  } catch {
    return;
  }
}

function restoreTerminal() {
  try {
    if (process.stdin.isRaw) process.stdin.setRawMode(false);
  } catch {
    return;
  }
}

const live = { tools: new Set<ChildProcess>(), paths: new Set<string>() };
let guarded = false;

export function guard(): void {
  if (guarded) return;
  guarded = true;
  process.on('exit', () => {
    for (const path of live.paths) rmSync(path, { recursive: true, force: true });
  });
  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP'] as const) {
    process.on(signal, () => {
      restoreTerminal();
      const running = [...live.tools];
      for (const tool of running) stopTool(tool);
      void Promise.all(
        running.flatMap((tool) =>
          tool.pid !== undefined && tool.exitCode === null && tool.signalCode === null
            ? [new Promise((resolve) => tool.once('exit', resolve))]
            : [],
        ),
      ).then(() => process.exit(128 + constants.signals[signal]));
    });
  }
}

function envOf(libpq: Libpq | null): NodeJS.ProcessEnv {
  return { ...Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith('PG'))), ...libpq?.env };
}

export class ToolError extends Error {}

export type Outcome = { code: number | null; signal: NodeJS.Signals | null; stderr: string };

export function failure(tool: string, { code, signal, stderr }: Outcome): string {
  return `${tool} failed: ${stderr || (signal === null ? `exit ${code}` : `ended by ${signal}`)}`;
}

export function pgTool(
  tool: 'pg_dump' | 'pg_restore' | 'psql',
  args: readonly string[],
  libpq: Libpq | null,
  stdio: { stdin?: 'pipe' | 'ignore'; stdout?: 'pipe' | 'ignore' } = {},
): { child: ChildProcess; done: Promise<Outcome> } {
  const child = spawn(tool, libpq === null ? args : [...args, '--no-password'], {
    env: envOf(libpq),
    stdio: [stdio.stdin ?? 'ignore', stdio.stdout ?? 'ignore', 'pipe'],
    detached: true,
  });
  live.tools.add(child);
  guard();
  for (const event of ['close', 'error']) child.once(event, () => live.tools.delete(child));
  let stderr = '';
  child.stderr!.setEncoding('utf8').on('data', (chunk: string) => (stderr += chunk));
  const done = new Promise<Outcome>((resolve, reject) => {
    child.on('error', reject);
    child.on('close', (code, signal) => resolve({ code, signal, stderr: stderr.trim() }));
  }).catch((error: NodeJS.ErrnoException) => {
    if (error.code !== 'ENOENT') throw error;
    throw new ToolError(`${tool} is not on PATH: coffre runs PostgreSQL's own, of the server's major version. Install PostgreSQL's client tools`);
  });
  return { child, done };
}
