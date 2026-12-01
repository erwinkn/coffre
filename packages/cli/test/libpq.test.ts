import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createRequire, syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { getCACertificates } from 'node:tls';
import { fileURLToPath } from 'node:url';

import { libpqOf, unixOnly } from '../src/libpq.ts';

const libpq = fileURLToPath(new URL('../src/libpq.ts', import.meta.url));

test('libpq checks the server against the very CAs coffre’s own connections trust', () => {
  for (const [query, which] of [['?sslmode=require', 'default'], ['?sslrootcert=system', 'system']] as const) {
    const made = libpqOf(new URL(`postgresql://u:p@db.example.com/coffre${query}`));
    try {
      assert.equal(made.env.PGSSLMODE, 'verify-full');
      assert.equal(readFileSync(made.env.PGSSLROOTCERT!, 'utf8'), (which === 'system' ? [...getCACertificates('system'), ...getCACertificates('extra')] : getCACertificates('default')).join('\n'));
      assert.equal(statSync(made.env.PGSSLROOTCERT!).mode & 0o777, 0o600);
    } finally {
      made.close();
    }
    assert.equal(existsSync(made.env.PGSSLROOTCERT!), false);
  }
  // A CA file of the URL's own is read by both.
  const dir = mkdtempSync(join(tmpdir(), 'coffre-libpq-test-'));
  try {
    writeFileSync(join(dir, 'ca.pem'), 'the CA');
    assert.equal(libpqOf(new URL(`postgresql://u:p@db.example.com/coffre?sslmode=verify-full&sslrootcert=${join(dir, 'ca.pem')}`)).env.PGSSLROOTCERT, join(dir, 'ca.pem'));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('on Node 20, which cannot read the system’s CAs, libpq trusts for sslrootcert=system what coffre’s own connections do: Node’s own', () => {
  const nodeTls = createRequire(import.meta.url)('node:tls') as { getCACertificates?: unknown; rootCertificates: readonly string[] };
  const read = nodeTls.getCACertificates;
  nodeTls.getCACertificates = undefined;
  syncBuiltinESMExports();
  try {
    const made = libpqOf(new URL('postgresql://u:p@db.example.com/coffre?sslrootcert=system'));
    try {
      const extra = process.env.NODE_EXTRA_CA_CERTS;
      assert.equal(readFileSync(made.env.PGSSLROOTCERT!, 'utf8'), [...nodeTls.rootCertificates, ...(extra ? [readFileSync(extra, 'utf8')] : [])].join('\n'));
    } finally {
      made.close();
    }
  } finally {
    nodeTls.getCACertificates = read;
    syncBuiltinESMExports();
  }
});

test('libpq reads nothing of the user’s ~/.postgresql: TLS that checks nothing checks nothing, and a client certificate is the URL’s', () => {
  const none = libpqOf(new URL('postgresql://u:p@db.example.com/coffre?sslmode=no-verify'));
  assert.equal(none.env.PGSSLMODE, 'require');
  for (const variable of ['PGSSLROOTCERT', 'PGSSLCRL', 'PGSSLCRLDIR', 'PGSSLCERT', 'PGSSLKEY', 'PGPASSFILE']) assert.equal(none.env[variable], '/dev/null/none');
  // Nor its ~/.pgpass, TLS or not.
  assert.equal(libpqOf(new URL('postgresql://u@db.example.com/coffre')).env.PGPASSFILE, '/dev/null/none');
  const dir = mkdtempSync(join(tmpdir(), 'coffre-libpq-test-'));
  try {
    for (const name of ['c.pem', 'k.pem']) writeFileSync(join(dir, name), 'the file');
    // The URL's revocation lists, as coffre's own connections read them, in a file of the CLI's: the URL's, changed
    // after, is not read again.
    writeFileSync(join(dir, 'crl.pem'), `${CRL}\n`);
    const revoking = libpqOf(new URL(`postgresql://u:p@db.example.com/coffre?sslcrl=${join(dir, 'crl.pem')}`));
    try {
      assert.equal(revoking.env.PGSSLMODE, 'verify-full');
      writeFileSync(join(dir, 'crl.pem'), 'changed');
      assert.notEqual(revoking.env.PGSSLCRL, join(dir, 'crl.pem'));
      assert.equal(readFileSync(revoking.env.PGSSLCRL!, 'utf8'), CRL);
      assert.equal(statSync(revoking.env.PGSSLCRL!).mode & 0o777, 0o600);
    } finally {
      revoking.close();
    }
    const given = libpqOf(new URL(`postgresql://u:p@db.example.com/coffre?sslmode=no-verify&sslcert=${join(dir, 'c.pem')}&sslkey=${join(dir, 'k.pem')}`));
    assert.deepEqual([given.env.PGSSLCERT, given.env.PGSSLKEY, given.env.PGSSLCRL], [join(dir, 'c.pem'), join(dir, 'k.pem'), '/dev/null/none']);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  assert.equal(libpqOf(new URL('postgresql://u:p@db.example.com/coffre?sslmode=disable')).env.PGSSLCERT, undefined);
});

test('what libpq cannot do as coffre’s own connections would is refused before any tool runs', () => {
  // libpq ignores sslmode on a socket, where coffre's own connections would ask the server for TLS.
  assert.throws(() => libpqOf(new URL('postgresql://u@localhost/coffre?host=/var/run/postgresql&sslmode=require')), /a Unix socket carries no TLS/);
  assert.equal(libpqOf(new URL('postgresql://u@localhost/coffre?host=/var/run/postgresql')).env.PGSSLMODE, 'disable');
  // A host that begins with @ is an abstract socket to libpq, a name to look up to coffre's own connections.
  for (const query of ['?host=@coffre', '?host=@coffre&sslmode=verify-full']) {
    assert.throws(() => libpqOf(new URL(`postgresql://u@localhost/coffre${query}`)), /an abstract Unix socket to libpq/);
  }
  // libpq strips the end of a service file's line, a passphrase's last spaces with it.
  assert.throws(() => libpqOf(new URL('postgresql://u:p@db.example.com/coffre?sslmode=require&sslpassword=ends%20in%20a%20space%20')), /sslpassword that ends in a space/);
});

test('backup, restore and verify backup refuse to run on Windows, and say to run them under WSL', () => {
  const platform = Object.getOwnPropertyDescriptor(process, 'platform')!;
  try {
    unixOnly('coffre restore');
    Object.defineProperty(process, 'platform', { ...platform, value: 'win32' });
    assert.throws(() => unixOnly('coffre restore'), /coffre restore does not run on Windows: run it under WSL/);
  } finally {
    Object.defineProperty(process, 'platform', platform);
  }
});

test('a signal that ends the command removes the passphrase’s file, and ends it as the signal would', async () => {
  const script = `
    import { libpqOf } from ${JSON.stringify(libpq)};
    const made = libpqOf(new URL('postgresql://u:p@db.example.com/coffre?sslmode=require&sslpassword=the-passphrase'));
    console.log(made.env.PGSERVICEFILE);
    setInterval(() => {}, 1000);`;
  const child = spawn(process.execPath, ['--conditions=coffre:source', '--input-type=module', '-e', script], { stdio: ['ignore', 'pipe', 'inherit'] });
  const file = await new Promise<string>((resolve) => child.stdout.setEncoding('utf8').once('data', (line: string) => resolve(line.trim())));
  assert.equal(readFileSync(file, 'utf8'), '[coffre]\nsslpassword=the-passphrase\n');
  child.kill('SIGTERM');
  const [code] = await new Promise<[number | null]>((resolve) => child.once('exit', (...outcome) => resolve([outcome[0]])));
  assert.equal(code, 143);
  assert.equal(existsSync(file), false);
});

test('hangup exits even if the terminal disconnected and a client tool could not spawn', () => {
  const script = `
    import { pgTool } from ${JSON.stringify(libpq)};
    process.stdin.isRaw = true;
    process.stdin.setRawMode = () => { throw new Error('terminal disconnected'); };
    process.env.PATH = '/dev';
    const tool = pgTool('psql', [], null);
    tool.done.catch(() => {});
    if (tool.child.pid !== undefined) throw new Error('unexpected psql process');
    setInterval(() => {}, 1000);
    process.emit('SIGHUP');`;
  const child = spawnSync(process.execPath, ['--conditions=coffre:source', '--input-type=module', '-e', script], { encoding: 'utf8', timeout: 5000 });
  assert.equal(child.status, 129, child.error?.message ?? child.stderr);
});

/** A revocation list of a test CA's, PEM, which revokes nothing. */
const CRL = [
  '-----BEGIN X509 CRL-----',
  'MIGvMFcCAQEwCgYIKoZIzj0EAwIwFjEUMBIGA1UEAwwLY3JsLXRlc3QtY2EXDTI2',
  'MTIwMTExNDYwOVoYDzIxMjYxMTA3MTE0NjA5WqAOMAwwCgYDVR0UBAMCAQEwCgYI',
  'KoZIzj0EAwIDSAAwRQIhALNhJu6PJ9qGTzdUlfxfAudhJXZUy5+CGuYXBQthzUyk',
  'AiAH4XiRermBhEeQpqbxxvIxXXCpajIJ025tMSBjkxLqxQ==',
  '-----END X509 CRL-----',
].join('\n');
