// How PostgreSQL's own client tools, pg_dump, pg_restore and psql, reach the
// database a URL names: through libpq's own settings (its "Environment
// Variables"), held to what coffre's own connections make of the URL
// (`postgresOptions` in @coffre/db). Nothing of the caller's own PG* goes in,
// and the password is in PGPASSWORD, never an argument. TLS as the URL says,
// by libpq's modes: where coffre verifies the host, verify-full; the chain
// alone, verify-ca; nothing, require. Against the same CAs as coffre's own
// connections: the URL's file, or else the very certificates Node trusts
// for it, written to a file, since libpq's `system` may be another set. A
// client key's passphrase reaches libpq through no environment variable: it
// is in a service file. Both files are in a directory only this user can
// enter, gone when the command ends, a signal's end included, which first
// stops the tools still running, each with whatever it started. Nothing of
// the user's home: libpq would read ~/.postgresql's CA, CRL and client
// certificate, where coffre's own connections read none. Not on Windows
// (`unixOnly`).
import { spawn, type ChildProcess } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { constants, tmpdir } from 'node:os';
import { join } from 'node:path';
import * as tls from 'node:tls';

import { postgresOptions } from '@coffre/db/connect';

export type Libpq = {
  /** What libpq reads to connect. */
  env: Record<string, string>;
  /** The database, as people read it: its host, or its socket's directory, and its name. */
  database: string;
  /** The login. */
  login: string;
  /** Remove what it wrote, if anything. */
  close(): void;
};

/** The connection `url` names, as libpq reads one. */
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
  // libpq speaks no TLS on a socket, whatever sslmode says, where coffre's own connections would ask the server for it.
  // A host that begins with @, libpq's abstract socket, which coffre's own connections would look up as a name instead.
  if (target.host?.startsWith('@')) throw new Error("a host that begins with @ is an abstract Unix socket to libpq, which coffre's own connections cannot reach: name the server's host, or its socket's directory");
  if (target.path !== undefined && target.ssl !== false) {
    throw new Error("a Unix socket carries no TLS, and libpq ignores sslmode on one: leave TLS out of a socket's URL (sslmode and the ssl files), or name the server's host");
  }
  const passphrase = query.get('sslpassword');
  if (passphrase !== undefined && /[\r\n]/.test(passphrase)) throw new Error("a client key's sslpassword holds no line break");
  // libpq strips the end of each line of a service file: a passphrase that ends in a space would reach it shorter.
  if (passphrase !== undefined && /\s$/.test(passphrase)) throw new Error("a client key's sslpassword that ends in a space cannot reach libpq, which strips the end of each line of its service file");

  const env: Record<string, string> = {
    PGHOST: target.path === undefined ? target.host! : target.path.slice(0, target.path.lastIndexOf('/')),
    PGPORT: String(target.port),
    PGUSER: target.user,
    PGDATABASE: target.database ?? target.user,
    // coffre's own connections never take GSS's encryption, so neither does libpq: TLS, or nothing.
    PGGSSENCMODE: 'disable',
    // Nor a password of the user's ~/.pgpass, which coffre's own connections never read.
    PGPASSFILE: NO_FILE,
  };
  if (target.pass !== '') env.PGPASSWORD = target.pass;
  const files: Record<string, string> = {};
  if (target.ssl !== false) Object.assign(env, { PGSSLROOTCERT: NO_FILE, PGSSLCRL: NO_FILE, PGSSLCRLDIR: NO_FILE, PGSSLCERT: NO_FILE, PGSSLKEY: NO_FILE });
  if (target.ssl === false) env.PGSSLMODE = 'disable';
  // With no CA file, libpq's require checks nothing, as coffre's own connections do; with one, it would check the chain.
  else if (!target.ssl.rejectUnauthorized) env.PGSSLMODE = 'require';
  else {
    // The chain alone only for libpq's own modes that check no more, with a CA of the URL's; the host too otherwise.
    const chain = query.get('uselibpqcompat') === 'true' && ['require', 'verify-ca'].includes(query.get('sslmode') ?? '');
    env.PGSSLMODE = chain ? 'verify-ca' : 'verify-full';
    const rootcert = query.get('sslrootcert');
    if (rootcert !== undefined && rootcert !== 'system') env.PGSSLROOTCERT = rootcert;
    // For `system`, the very CAs postgresOptions gave coffre's own connection, if it named some; Node's default ones otherwise.
    else files['root.crt'] = (rootcert === 'system' && target.ssl.ca !== undefined ? [target.ssl.ca].flat() : nodeRoots()).map(String).join('\n');
  }
  // The URL's revocation lists, as postgresOptions read and parsed them, in a file of the CLI's: libpq checks the very
  // lists coffre's own connections check, and a file changed since is not read again.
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
  // The settings the URL gives the server as it connects, as libpq gives them: `-c name=value`, a space in one escaped.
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

/**
 * Refuse to run on Windows: libpq there reads its settings case-blind, a
 * drive letter as a socket, and a private directory needs an ACL of its
 * own, none of which coffre's own connections share. Under WSL it runs as
 * on Linux.
 */
export function unixOnly(command: string): void {
  if (process.platform === 'win32') throw new ToolError(`${command} does not run on Windows: run it under WSL, as on Linux`);
}

/** A path no file can be at, /dev/null being no directory: libpq, told one, reads none of the user's own. */
const NO_FILE = '/dev/null/none';

/** The CAs Node trusts by default, those of NODE_EXTRA_CA_CERTS with them, for a URL that names no CA. */
function nodeRoots(): string[] {
  // Looked up, not imported: Node 20, which the published CLI runs on, has none, and would refuse to load the module.
  const read = (tls as { getCACertificates?: typeof tls.getCACertificates }).getCACertificates;
  if (typeof read === 'function') return read('default');
  const extra = process.env.NODE_EXTRA_CA_CERTS;
  return [...tls.rootCertificates, ...(extra === undefined || extra === '' ? [] : [readFileSync(extra, 'utf8')])];
}

/**
 * A directory for this user alone (mkdtemp makes it 0700; write each file
 * in it 0600), removed by `remove`, or as the command ends, however it ends.
 */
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

/**
 * `paths` removed if the command ends before `keep` says they are whole: a
 * signal, an error or an exit on the way. A backup's dump and manifest,
 * made before anything is written into them.
 */
export function unfinished(paths: readonly string[]): { keep(): void } {
  for (const path of paths) live.paths.add(path);
  guard();
  return { keep: () => paths.forEach((path) => live.paths.delete(path)) };
}

/**
 * Stop `tool` and whatever it started: each tool leads a process group of
 * its own, which a wrapper's children are in too (a script that runs the
 * real one, a container's client).
 */
export function stopTool(tool: ChildProcess): void {
  if (tool.pid === undefined) return;
  try {
    process.kill(-tool.pid, 'SIGKILL');
  } catch {
    // The group is gone already.
  }
}

/**
 * What a signal that ends the command would leave behind: the tools still
 * running, a restore's psql among them, and the paths above. On one, the
 * tools are stopped, their groups whole, and reaped, a restore's
 * transaction rolled back with its connection, and the paths removed,
 * before the command ends as the signal would have ended it. On any other
 * end too, the paths go.
 */
const live = { tools: new Set<ChildProcess>(), paths: new Set<string>() };
let guarded = false;

/** Stand by for a signal: from before a command's first prompt, whose raw mode it undoes. */
export function guard(): void {
  if (guarded) return;
  guarded = true;
  process.on('exit', () => {
    for (const path of live.paths) rmSync(path, { recursive: true, force: true });
  });
  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP'] as const) {
    process.on(signal, () => {
      // A hidden prompt's raw mode, which the terminal would keep.
      try {
        if (process.stdin.isRaw) process.stdin.setRawMode(false);
      } catch {
        // The terminal may already have disconnected on SIGHUP.
      }
      const running = [...live.tools];
      for (const tool of running) stopTool(tool);
      void Promise.all(running.map((tool) => (tool.pid !== undefined && tool.exitCode === null && tool.signalCode === null ? new Promise((resolve) => tool.once('exit', resolve)) : null))).then(() =>
        process.exit(128 + constants.signals[signal]),
      );
    });
  }
}

/** The environment a client tool runs in: the caller's, without its PG*, and `libpq`'s. */
function envOf(libpq: Libpq | null): NodeJS.ProcessEnv {
  return { ...Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith('PG'))), ...libpq?.env };
}

export class ToolError extends Error {}

/** How a tool ended: its exit code, or the signal that ended it, and its stderr. */
export type Outcome = { code: number | null; signal: NodeJS.Signals | null; stderr: string };

/** Why a tool failed, as people read it: what it said, or else how it ended. */
export function failure(tool: string, { code, signal, stderr }: Outcome): string {
  return `${tool} failed: ${stderr || (signal === null ? `exit ${code}` : `ended by ${signal}`)}`;
}

/**
 * PostgreSQL's `tool`, connected as `libpq` says if it connects at all, and
 * its outcome: its exit code and its stderr, which holds no password. Its
 * stdout as `stdout` says: ignored, or a pipe for the caller.
 */
export function pgTool(
  tool: 'pg_dump' | 'pg_restore' | 'psql',
  args: readonly string[],
  libpq: Libpq | null,
  stdio: { stdin?: 'pipe' | 'ignore'; stdout?: 'pipe' | 'ignore' } = {},
): { child: ChildProcess; done: Promise<Outcome> } {
  const child = spawn(tool, libpq === null ? args : [...args, '--no-password'], {
    env: envOf(libpq),
    stdio: [stdio.stdin ?? 'ignore', stdio.stdout ?? 'ignore', 'pipe'],
    // A process group of its own, which `stopTool` ends whole.
    detached: true,
  });
  live.tools.add(child);
  guard();
  // Its output closed, so whatever it started that held it is gone too; or never started (a tool not found).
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
