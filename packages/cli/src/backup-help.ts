// What `coffre backup`, `coffre restore` and `coffre verify backup` say to
// --help: apart from the commands, which load the database driver, so that
// help loads nothing. What each checks is docs/restore.md, "What a
// backup holds, and what the checks prove".

export const BACKUP_USAGE = `usage: coffre backup [<file>]

Dumps the database with pg_dump, as a backup login, a member of
coffre_backup (\`coffre migrate --backup-login <login>\` grants it), into
<file> (coffre-<UTC time>.dump by default), and writes what it holds
beside it, <file minus .dump>.manifest.json: each table's rows, counted and
hashed, the newest migration and the log's signed head, read in the
snapshot pg_dump dumps, and the dump's SHA-256. Neither file holds a key:
values stay encrypted, but plain ones are in the clear, so the files are
yours alone.

Asks for the login's connection string at a hidden prompt, or reads it from
stdin, never an argument. Needs PostgreSQL's pg_dump, of the server's major
version or newer, on PATH, which coffre connects as the URL says, its TLS
verified as coffre verifies it.`;

const CHECKS_HELP = `Without a key, it checks that the dump is the one its manifest describes,
every table has the rows backed up, the migrations are the same, and the
log reaches its head: each of its two trees, rebuilt from its entries,
ends at the head's root.

With --keys, it asks for the vault's keys, separated by spaces, each in
the role its configuration gives it: <ID>=<key> for its kek and each in
previousKeks, and signingKey:<key> if it has one, as in

  vault-2026-11-01-k7q2xm=<base64> vault-2025-01-10-a1b2c3=<base64>

It then checks what a vault deployed with them would: the head carries
the vault's MAC, so every entry in the log is one it signed; so does every
sealed row, and every entry waiting to be signed; and every version of
every value opens, under the vault key whose ID its row names. Before the
vault has adopted a database, its values in 0.14's envelope open as the
adoption opens them. On stdin, the connection string is the first line
and the keys the second. Only local vault keys open values: one in a key
service never leaves it.

--no-manifest checks a dump coffre backup did not take, a pg_dump of your
own: what the database proves of itself, not that it is the one taken.`;

export const RESTORE_USAGE = `usage: coffre restore <dump> [--keys] [--no-manifest]

Restores a dump \`coffre backup\` made into an empty database, as its
owner, in one transaction on one connection (pg_restore's SQL, run by
psql after it checks the database is empty), then checks it. Says what is left to do before the
deployment runs on it: a new signerName for the vault among it, one no
restore has suggested before.

Asks for the owner's connection string at a hidden prompt, or reads it
from stdin, never an argument. The server needs coffre's roles, which the
dump's grants name. Needs PostgreSQL's pg_restore and psql, of the
server's major version, on PATH.

${CHECKS_HELP}

Exits 1 when a check fails.`;

/** What `coffre verify log`, 0.14's walk of the whole audit log, says in 0.16.0. */
export const LOG_GONE =
  'coffre verify log is not in 0.16.0: the vault signs the audit log, checks its end every minute and re-checks its older entries a few blocks a minute, and the audit page proves each entry it shows against what was signed, marking any past it as not proven';

export const VERIFY_BACKUP_USAGE = `usage: coffre verify backup <dump> [--keys] [--no-manifest]

Restores a dump \`coffre backup\` made into an empty scratch database, then
checks it as \`coffre restore\` does. Leaves owners and grants out, so it
needs none of coffre's roles on that server; the copy stays, for you to
drop. Asks for that database's owner's connection string at a hidden
prompt, or reads it from stdin. Needs pg_restore and psql on PATH.

${CHECKS_HELP}

Exits 1 when a check fails.`;
