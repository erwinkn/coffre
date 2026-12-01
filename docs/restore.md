# Restoring from a backup

Everything coffre knows is in one Postgres database: values (encrypted),
wrapped data keys, members and grants, sessions and tokens, and the log
with its signed head. A backup of that database and the keys bring all of
it back. The one thing outside it is the signer's own storage, a Durable
Object of the vault Worker's, which no backup holds and no restore needs:
a restore deploys the vault with a new signer, which goes on from the
restored log's head.

This page says what to keep, how to back up and restore on PlanetScale
Postgres or plain Postgres, how to check a backup and the result, how to go
back after the upgrade from 0.14, and what the local drill
(`scripts/restore-drill.sh`) shows. `coffre backup`, `coffre restore` and
`coffre verify backup` run PostgreSQL's own `pg_dump`, `pg_restore` and
`psql`, and check what they made; what each check proves is
[below](#what-a-backup-holds-and-what-the-checks-prove). They run on Linux
and macOS, and refuse to run on Windows: run them under WSL there.

## What to keep, and where

| What | Where | Without it |
|---|---|---|
| The database | PlanetScale's backups, or `pg_dump` files you keep off the server | nothing to restore |
| The vault key, `VAULT_KEY`, with its vault ID, `VAULT_KEY_ID`, and every earlier vault key in `previousKeks` | your password manager, never beside the backups | no value can be read, ever: the backup holds only wrapped data keys. The vault's own keys come from the vault key too, so its new signer cannot take the restored log's head as the vault's, and the vault serves nothing |
| The app key, `APP_KEY` | your password manager | little: it seals only the cookies of sign-ins under way and, behind Cloudflare Access, the one that ties a browser to its session. Those sign in again; sessions, tokens and the log are untouched. |
| The OAuth client secret and the deployment's settings | your password manager and the deployment's repository | nobody can sign in |

With AWS KMS, the vault key is the key in KMS, not a value to escrow: keep
the key, and its alias, from being deleted, and the vault's IAM credentials
in your password manager, with its `SIGNING_KEY`, which a KMS deployment has
instead of deriving one from the vault key. See [keys.md](keys.md).

Keep the keys apart from the backups. A backup alone opens nothing, and the
keys alone hold nothing; whoever has both has every value.

Check your escrow before you need it: `coffre verify keys`, as an Admin or
Owner of the whole instance, asks for the vault key you keep, or with a key
service the `signingKey`, and checks it against the running instance on your
machine, sending nothing of it. A vault key it replaced is named as such ([keys.md](keys.md#check-your-escrow)). Do
it once the keys are saved, and after every rotation.

## Before you restore

Restore the whole database to one moment. coffre's guarantees hold between
the tables of one database at one point in time: members and grants, the log
that records them, the versions it names. Never restore some tables, or two
databases to different moments.

A backup taken before a project or environment was [deleted for
good](architecture.md#deleting-for-good) still holds its encrypted values,
and restoring it brings them back, readable with the vault key. Deleting
frees the live database, not its copies: expire backups as your retention
policy says.

Check the keys you will deploy while the instance still answers: `coffre
verify keys`, with the vault key from the escrow (or, with a key service,
the `signingKey`), must say it is the one the instance signs with now. A
restore deployed with other keys serves nothing until the right ones are
deployed ([below](#if-the-vault-key-is-wrong)).

Stop traffic first. An instance left running against the old database keeps
writing to it. And deploy the restored database with a new signer name
(below): the signer that ran before it remembers every entry and row since
the backup, and would report each one as tampered with, for good.

## The signer after a restore

The signer keeps, in its own storage, the head it signed last and what each
sealed row should be. A restored
database is behind it. So a restore names a new signer object, in the vault
Worker's configuration:

```ts
export default vault((env: Env) => ({
  database: postgres(env.VAULT_HYPERDRIVE),
  kek: { id: env.VAULT_KEY_ID, key: env.VAULT_KEY },
  owners: env.OWNERS.split(',').map((email) => email.trim()),
  workloads: {}, // as before the restore
  // The object the signer runs in, `signer` until a restore: a new name after each.
  signerName: 'signer-2026-11-14',
}));
```

The object of the new name is blank. At the vault's first call it goes on
from the restored database's head: it checks the head's MAC under the
vault's keys, rebuilds both trees of the log from their tiles and last
entries and requires them to reach the head's roots (its walk then checks
every older entry, as any signer's does), takes the rows as they stand, and numbers
the next entry after the head's last. The vault's log says so once:

```
coffre: the signer's storage was empty: it took the database as it stands, a log begun that it did not sign, from its head
```

If the head is not the vault's (the keys are not the ones the database was
written under) or the log does not reach it, every call is answered 503
`adopting`, and the vault's log says why: `the database's log is begun, and
its signer has signed none of it: its head is not the vault's`, or `its log
does not reach its head`. Nothing is written, and the signer stays blank:
its alarm signs nothing, and removes nothing that waits, until it has gone
on from the head. It tries again every 10 seconds, and the same name serves
once the right keys are deployed.

The object named before stops. Its alarm, the next time it fires, is not
set again, and it refuses every call, so it signs nothing of the new
signer's log. It writes nothing, to the database or its own storage, which
stays in the namespace as it was. Do not reuse a name: named again, that
object finds a database that moved on without it, and reports it.

*Example.* A bulk change goes wrong at 11:40. Ada restores the 06:00 backup,
deploys the vault with `signerName: 'signer-2026-11-14'`, and signs in. The
backup's log holds 1,202 entries; her first change is the 1,203rd, and the
signer's checks find nothing. Had she kept the old name, the signer would
report every member, grant and value changed between 06:00 and 11:40 as
`row`, and the head rewritten, for good, and number her change after the
1,250 entries it had signed, leaving a hole of 48 that its daily walk
reports `lost`.

## On PlanetScale Postgres

PlanetScale's backups are physical: a base backup and its write-ahead log,
replayed to the moment you choose, every 12 hours by default and kept for 2
days. A restore always makes a new branch. It brings back the whole
database, the roles included, but **resets every role's password**, and a
role logs in to the new branch as `<role>.<new branch id>`.

1. Stop traffic: put the Workers behind a maintenance page, or delete their
   routes, so nothing writes to either branch.
2. Restore. In the database's **Backups** page, either choose a backup and
   **Restore to new branch**, or use **Point-in-time recovery** with the
   source branch and the moment. Name the branch, e.g. `restore-2026-10-01`.
3. Set the logins up again on the new branch, with the owner's connection
   string for it, as when the deployment was made, from the deployment's
   directory:

   ```sh
   pnpm exec coffre setup --reset-passwords
   ```

   It sets the three logins' passwords again, which the restore reset,
   and shows each login's new connection string, under the new branch id:
   the backup login's goes in your backup job's secrets, in place of the
   old one.
   It migrates: missing migrations are applied, and the database-level
   privileges reasserted, on every run, even when the schema is current; a
   database a newer release migrated is refused. It checks the boundary as
   each login. It makes no keys: the restored database has its own.
4. Point both Hyperdrive configs at the new branch, with the
   `wrangler hyperdrive update` commands it shows, and check that caching
   stays disabled:

   ```sh
   pnpm exec wrangler hyperdrive get <app config id>   # caching: disabled
   ```

   Each update reads its database URL at a silent prompt, as in
   [deploy.md](deploy.md#2-two-hyperdrive-configs), so the password stays
   out of your shell's history; the Cloudflare dashboard's Hyperdrive page
   does the same.

   By hand, steps 3 and 4 are `\password` for the three logins as the
   owner, the two updates with `coffre_runtime.<branch id>` and
   `coffre_vault_runtime.<branch id>`, and `pnpm exec coffre migrate`, in
   the deployment's directory, with the owner's URL for the new branch.
5. Give the vault a new `signerName` ([above](#the-signer-after-a-restore)),
   and redeploy both Workers with `pnpm run deploy`, the same keys and
   settings.
6. Check the result, below, then reopen traffic. Promote the branch, or
   point production at it, as PlanetScale's branching docs describe.

## On plain Postgres

A dump is a logical copy of one database: its tables, rows, privileges and
row-level policies, but not the cluster's roles or their passwords, and
not the privileges on the database itself. Provision the roles before
restoring; `coffre migrate` reasserts the database privileges afterwards.
This is what the drill runs.

Use PostgreSQL's `pg_dump` of the server's major version or newer, and
`pg_restore` and `psql` of the server's major version, each 14.24,
15.19, 16.15, 17.11, 18.6 or later: a newer major's `pg_restore` writes
settings an older server lacks, which stops the restore at once,
restoring nothing. Older client tools are refused before they read the
dump, since a tampered dump's backslash commands, `\!` a shell command
among them, would run on the machine that holds the vault's keys:
`pg_restore` before 13.22, 14.19, 15.14, 16.10 and 17.6 writes them as
they are (CVE-2025-8714), and `psql` before the releases above runs one
even under the `\restrict` later ones write first (CVE-2026-18408).
PostgreSQL 13 has neither fix. The restore also requires `pg_restore`'s
SQL to start with its banner and then `\restrict`, before anything of
the dump's own, and refuses any other start before `psql` runs. The tools check the server's certificate against the same CAs as
coffre's own connections: the URL's `sslrootcert` file, or else the ones
Node trusts for it, which the CLI hands them in a file of its own. They
read nothing of the user's `~/.postgresql` or `~/.pgpass`: they check
the certificate in the modes coffre's own connections do, so
`sslmode=require` verifies the chain and the host, and only
`sslmode=no-verify`, `uselibpqcompat=true&sslmode=prefer`, or
`uselibpqcompat=true&sslmode=require` without an `sslrootcert`, checks nothing, whatever `root.crt` is there, a client certificate is the URL's `sslcert`,
or none, and a password the URL's. A revocation list is the URL's
`sslcrl`, a file of PEM CRLs, which coffre's own connections check too and
the CLI hands the tools as it read it; a list in it that cannot be read is
refused before anything runs, since libpq would skip it and check nothing;
`sslcrldir` is refused, since Node cannot read one. A host that begins with `@`, an
abstract socket to libpq, is refused too.

Two differences between libpq and Node remain, and are accepted rather
than met with a restriction on URLs that managed Postgres hands out, which
use `sslmode=require` and, as Scaleway's, an IP address with a CA file:

- Which CAs Node trusts by default, when the URL names no `sslrootcert`:
  Node 20, which runs no `getCACertificates`, hands libpq its bundled
  Mozilla roots, even under `--use-openssl-ca`, which has Node itself trust
  OpenSSL's store instead. Name the CA file in the URL to have both trust
  exactly it.
- Under `verify-full`, for a host that is an IP address, libpq takes a
  certificate whose common name or DNS name is that address, where Node
  wants it among the certificate's IP addresses. A certificate libpq
  takes and Node refuses restores, then fails the checks after.

`coffre restore` and `verify backup` restore from a copy of the dump, read
once, hashed and listed as it is restored, in a directory of the user's
alone under `TMPDIR`, removed as the command ends: a dump the path names
anew while it runs, as a nightly job's `latest.dump`, is never restored in
place of the one checked. That directory needs room for the dump.

### Backing up

Back up as a login of its own, here `coffre_backup_login`, as often as you
can afford to lose. Its group, `coffre_backup`, which the migrations make,
reads every row, the log's included, and writes none, so the backup
job never holds the owner's password. `coffre setup` makes it, grants it
its group and shows its URL once, as `Backup database URL`; `coffre setup
--reset-passwords` gives it a new password, as it does the others. A login
is the server's: on a server another deployment set up first, setup keeps
the login that deployment made, password and all, unless it cannot log in. On a database set up by
hand, make it once, as the owner, the same way as the runtime logins:

```sql
CREATE ROLE coffre_backup_login LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
\password coffre_backup_login
```

then run `pnpm exec coffre migrate --backup-login coffre_backup_login` in
the deployment's directory, which grants the login its group. Passing it on
every run, as a pipeline does, is harmless. Migrate never makes the login
and never revokes its group: revoke it yourself when it should go. Postgres
keeps one membership per grantor, the role whose `ADMIN OPTION` granted it
(the owner, when a member of the owner migrated). A `REVOKE` naming no
grantor removes only the caller's own, and anyone else's, a superuser's
included, only warns while the login keeps reading.
List the grantors, then revoke each, as a superuser or that grantor:

```sql
SELECT grantor::regrole FROM pg_auth_members
 WHERE roleid = 'coffre_backup'::regrole AND member = 'coffre_backup_login'::regrole;
REVOKE coffre_backup FROM coffre_backup_login GRANTED BY <grantor>;
```

The backup itself, with the login's connection string on stdin, never on
the command line:

```sh
printf '%s' "$BACKUP_URL" | pnpm exec coffre backup
```

It writes `coffre-<UTC time>.dump`, PostgreSQL's custom format, and beside
it `coffre-<UTC time>.manifest.json`: each table's rows, counted and hashed,
the newest migration and the log's signed head, all read in the snapshot
`pg_dump` dumps, so the dump and its manifest are of one moment, and the
dump's SHA-256. Both files are new and readable by you alone: the dump
holds no key, but plain values are in the clear. A table in the database
that coffre's migrations did not make, `coffre_backup` cannot read, and the
backup stops at it: grant it `SELECT`, or move it to another database. A
table with row-level security, which none of coffre's has, stops it too,
rather than dump only the rows the login sees.

Plain `pg_dump` makes the same dump, without the manifest:

```sh
PGPASSWORD=… pg_dump --format=custom -h <host> -U coffre_backup_login -d coffre -f coffre-$(date -u +%Y%m%dT%H%MZ).dump
```

### Checking a backup

`coffre verify backup` restores a dump into an empty scratch database,
without owners or grants, so it needs none of coffre's roles there, and
checks it; the copy stays for you to drop:

```sh
createdb coffre_check
printf '%s\n%s\n' "$SCRATCH_OWNER_URL" "$VAULT_KEY_ID=$VAULT_KEY" | pnpm exec coffre verify backup coffre-….dump --keys
```

Without `--keys`, it checks what anyone may: the dump is the one its
manifest describes, every table has its rows, and the log reaches its head
(each of its two trees, rebuilt from its entries, ends at the head's root).
A nightly job can run that much. With `--keys`, the vault's keys on one
line, each in the role its configuration gives it (`<ID>=<key>` for its
`kek` and each in `previousKeks`, and `signingKey:<key>` if it has one),
it checks what a vault deployed with them would:
the head carries the vault's MAC, and with it every entry of the log; so
does every sealed row, and every entry waiting to be signed; and every
version of every value opens. Run that on your own machine, never in the
job that backs up: it holds the vault key.

Under a wrong vault key, it fails the head ("its MAC is not the vault's
under any key given: a vault deployed with them takes nothing from this
database, and answers every call 503 adopting") and the values. A key
under another's ID fails the values, as a vault configured so would. So a
backup checked with the escrowed keys, as the configuration names them,
is one a restore with them will serve. Before the vault has adopted the
database, there is no head to check: its values in 0.14's envelope are
opened as the adoption opens them, which it must to adopt.

`--no-manifest` checks a dump `coffre backup` did not take, a `pg_dump` of
your own: what the database proves of itself, not that it is the one
taken, so the dump's hash and the rows' counts are not checked.

### Restoring

1. Stop both Workers.
2. Create the runtime logins if this server lacks them, and set their
   passwords, as in [deploy.md](deploy.md#appendix-the-database-by-hand):

   ```sql
   CREATE ROLE coffre_runtime LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
   CREATE ROLE coffre_vault_runtime LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
   \password coffre_runtime
   \password coffre_vault_runtime
   ```

   The group roles, `coffre_app`, `coffre_vault` and `coffre_backup`, and
   the runtime logins' membership in them must exist too: run
   `pnpm exec coffre migrate` once against an empty database on this server
   if they do not. Make `coffre_backup_login` too, to back the restored
   database up: step 4 grants it its group.
3. Create an empty database, and restore into it as the owner, in one
   transaction, so a restore that fails leaves it empty:

   ```sh
   createdb --owner=coffre_owner coffre_restored
   printf '%s\n%s\n' "$OWNER_URL_OF_COFFRE_RESTORED" "$VAULT_KEY_ID=$VAULT_KEY" | pnpm exec coffre restore coffre-….dump --keys
   ```

   It checks the restored database as `verify backup` does, and lists what
   is left to do, with a new `signerName` to give the vault. By hand, the
   restore is `pg_restore --no-owner --exit-on-error --single-transaction
   -U coffre_owner -d coffre_restored coffre-….dump`, which commits only
   once the whole dump is restored. `coffre restore` runs the same through
   `psql`, in one transaction on the connection that found the database
   empty, and writes `COMMIT` only once `pg_restore` has written the whole
   dump: stopped before, by a failure or a signal, it leaves the database
   empty. A signal stops the tools whole, each with whatever it started, a
   wrapper's child too; and a `coffre backup` stopped by one leaves neither
   its dump nor its manifest, so it can run again under the same name.

   Every object belongs to the login that restores, the one the deployment
   migrates as, whoever owned it before; the grants come back as they were.
   The database's default privileges name the role that owned it (`ALTER
   DEFAULT PRIVILEGES FOR ROLE coffre_owner`), so restore as that role, or
   as a member of it, on a server that has it.
4. In the deployment's directory, run `coffre migrate` with the owner's
   URL for the restored database, or `coffre setup --reset-passwords` if
   the runtime logins' passwords changed:

   ```sh
   printf '%s' "$OWNER_URL_OF_COFFRE_RESTORED" | pnpm exec coffre migrate --yes --backup-login coffre_backup_login
   ```

   Besides applying missing migrations, every run revokes `CREATE` and
   `TEMPORARY` on that database from `PUBLIC`, both runtime logins and the
   group roles. This repairs what a one-database dump leaves out, even when
   no schema migration is pending.
5. Check the app's login has exactly its privileges:

   ```sh
   COFFRE_RUNTIME_ROLE=coffre_runtime DATABASE_URL="<coffre_runtime URL>" \
     pnpm --dir packages/db run db:verify:runtime
   ```

6. Point both Hyperdrive configs at the restored database, each with its
   own login. Keep the same keys and settings.
7. Give the vault a new `signerName` ([above](#the-signer-after-a-restore)),
   and redeploy both Workers.

## Checking the result

Before reopening traffic:

1. The vault's log says the signer went on from the head
   ([above](#the-signer-after-a-restore)), and a minute on, its first check
   sends no alert.
2. Reveal a canary: a secret kept for this, whose value you know.
3. Look at the Users page: members, owners, grants and the removed, as they
   were at the backup's moment. Someone removed before it stays removed, and
   their old sessions and tokens stay refused.
4. Write a value and read it back.
5. `coffre verify keys` with the keys you deployed it with, from the
   escrow: both must be the instance's, the vault key the current one.
6. Optionally, `coffre verify instance` from outside: as no one, then as
   you, with a token of its own ([conformance.md](conformance.md#against-a-running-instance)).

The signer holds the restored log to its head, and the head to the vault's
keys. It cannot show what was written after the backup: a complete older
database, put back, is taken as well as a recent one.

## What a backup holds, and what the checks prove

`coffre backup` opens one read-only, repeatable-read transaction, exports
its snapshot, and runs `pg_dump` in it, as the backup login. In the same
snapshot it reads what the manifest says, so the dump and the manifest
describe one moment. The manifest, `coffre.backup.v2`, holds:

| Field | What it holds |
|---|---|
| `tables` | every table in `public` and `drizzle`: its rows, counted, and a digest of them in any order (the sum of the first 64 bits of each row's SHA-256) |
| `migrations` | how many ran, and the newest's hash |
| `log` | the `log_head` row whole: its size, both trees' sizes and roots, `agingFrom`, `signedAt` and its MAC; null before the vault has signed its first entry |
| `dump` | its file name, size and SHA-256 |
| `coffre`, `takenAt`, `database`, `login` | which CLI took it, when, from where, as whom (no password) |

A manifest of 0.14's, `coffre.backup.v1`, is refused, naming the release
that reads it, `@coffre/cli@0.14.7`; one of a schema newer than this CLI knows
is refused too, naming the CLI that took it.

`coffre verify backup` and `coffre restore` run the same checks. Before the
restore:

1. **dump**: its size and SHA-256 are the manifest's (on the private copy
   the CLI restores from).

After it, without a key:

2. **rows**: every table has the rows backed up, counted and digested.
3. **migrations**: the ledger is the one backed up, and every row of it is
   the migration this CLI ships at its place, made when it was and of its
   text: an empty ledger, or 0.14's, fails. At this CLI's newest migration,
   every table its schema has is there, with every column, constraint and
   index, by name and of its kind: an index named as `log_head`'s primary
   key is no key the signer's upsert can name, and a unique constraint
   named as an index is no index a migration can drop. pg_dump writes keys,
   constraints and indexes after the data, so a dump cut short there
   restores tables the vault cannot write.
4. **log**: the head is the manifest's, and the log reaches it. Each of the
   two trees, rebuilt from its entries (the kept tree from its first, the
   aging tree from its first use kept, on the tiles pruning left above it),
   ends at the head's size and root, and every tile the rebuild makes is
   stored as made, since the new signer goes on from the last ones. No use
   is left below the first one kept. The walk reads a batch of entries at a
   time, so its memory does not grow with the log.

With the vault's keys (`--keys`):

5. **head**: its MAC is the vault's, under one of the keys given. With 4,
   every entry of the log is one the vault signed.
6. **sealed rows**: every row that turns into access carries the vault's
   MAC.
7. **waiting entries**: each in `log_pending` carries the vault's MAC, so
   the new signer signs them rather than refusing them as forged.
8. **values**: every version of every value opens, each under the vault key
   its row names, and each plain one reads as its text; every secret's
   current version is there. An erased version, or one in a key service,
   is counted, not opened.

The keys are taken as the vault's configuration takes them (`kek` and
`signingKeys` in `packages/vault/src/config.ts`), each only in the role it
is given: a vault key typed as the `signingKey`, or two keys under each
other's IDs, fail as a vault configured so would. The rules are the
vault's own, not copies: the CLI bundles `@coffre/vault/offline`.

A database backed up after the upgrade from 0.14 and before the vault's
first deploy has no head and nothing sealed. It passes as one awaiting
adoption only if it holds nothing the adoption writes (no role, no policy,
no sealed row): one that does was adopted and lost its log, and fails 4.
Awaiting adoption, 5 and 6 are skipped; 8 opens each value in 0.14's
envelope as the adoption opens it, and **0.14's policy** holds 0.14's
newest `policy.change` and `settings.change` to its vault's MAC under the
signing keys given, as the adoption does. The output then says what was
proven: the values and the policy, not a head. One whose first entry
waiting is the adoption's own, `vault.adopt`, was adopted: 6 and 7 are
checked.

What the checks do not prove:

- That the backup is the newest state: a complete older database, put
  back, proves itself as well.
- The rows of tables under no MAC beyond the manifest's digest:
  `secret_versions` (bound by their encryption instead), `exposures`,
  `log_index`, sessions' last use. Someone who could write the source
  database could have changed them before the backup, as they could have
  changed them live.
- That the signer's own storage agreed with the rows when the backup ran:
  no backup holds it, and the new signer takes the rows as they stand.
- Values in a key service: they open only in the vault.

What 0.14's versions checked that these do not: the app key, which signs
nothing that lasts in 0.16, so it is not asked for; the chain walk, which
the trees and the head's one MAC replace; and row-level security, which no
0.16 table has: `pg_dump` runs without `--enable-row-security`, and stops
at a table that has some rather than dump what the login sees.

## What the checks assume

Each command connects to the server its URL names more than once, in
turn: `backup` with the session that exports its snapshot and reads the
manifest's facts, then `pg_dump`; `restore` and `verify backup` with
`psql`, which checks the database is empty and restores in one
transaction, then with the session that checks what was restored. They
assume every connection of one command reaches the same server, as a
direct URL to one Postgres does. Infrastructure that splits one command's
connections across servers, a pooler or a proxy that balances them, a
failover between two, a name that resolves elsewhere the second time, is
out of scope: `pg_dump` could import another server's snapshot of the same
name, or the checks read another database than the one restored. With a
manifest, every table's rows, counted and hashed, tell a database other
than the one backed up; with `--no-manifest`, nothing does. Give the
commands the server's own direct address, never a pooler's.

## If the vault key is wrong

With a local vault key, the vault's own keys come from it
([keys.md](keys.md#a-local-key)). Under another vault key, whether a
mistyped key under the right `VAULT_KEY_ID` or the wrong escrowed key, the
signer cannot take the restored head as the vault's, and every call is
answered 503 `adopting`, with the reason in the vault's log (above). Nobody
signs in, and nothing is read or written.

With a key service and a `signingKey`, the signing key is what the head is
held to. The right `signingKey` beside another KMS key serves, and each
value whose data key that KMS key did not wrap is refused, `unreadable`.

`coffre verify backup --keys` tells it before any deploy: under a wrong
local vault key, its head check fails.

Either way, deploy the escrowed keys, `coffre verify keys` first if the old
instance still answers, under the same `signerName`: the signer that
refused the head kept nothing, and its alarm left the log as the backup
had it, the entries that waited included.

## If the signer's storage is lost

The signer's storage is the vault Worker's Durable Object (`CoffreSigner`).
What loses it:

- the object's class or its namespace deleted, or renamed without
  Wrangler's `renamed_classes` migration, which moves the storage;
- the vault Worker deployed under another name, or to another Cloudflare
  account: the namespace is the Worker's own.

A new signer over a database whose log was begun goes on from its head, as
after a restore, holding the head to the vault's keys and the log to the
head. What it cannot tell is a database a writer emptied or rolled back
behind it: an emptied log is adopted again, with whatever rows were planted.

How you know: the vault's log and the signer's `status` (`took`) say
`the signer's storage was empty: it took the database as it stands`, with
the time. A fresh install never says it, an upgrade from 0.14 says it
once, at its adoption, and a restore once, under its new name. At any
other time, the storage was lost.

What to do:

1. Stop traffic, as before any restore ([Before you restore](#before-you-restore)),
   and keep it stopped: the vault serves the database it took. When you
   know the loss is coming (a move to another account), stop it before.
2. Restore the last backup taken before the loss, as above, or compare the
   database with it, members, grants, roles and policy first, and put back
   by hand what differs.

Changes made after the backup are lost with a restore. Compare instead
when you must keep them.

## Going back after the upgrade from 0.14

The upgrade takes coffre offline
and backs up the 0.14 database before it migrates. That backup is the way
back, and 0.14.7's own CLI takes it, checks it and restores it: 0.16's
CLI reads 0.16's tables, and refuses 0.14's manifest, `coffre.backup.v1`.

### Before the upgrade backup

1. While 0.14.7 is online, run `npx @coffre/cli@0.14.7 verify log`. Check the members page for
   standing tamper reports. Remove each affected member, then add them again
   if they should retain access.
2. Check `vault_grants` for old global grants (both `project_id` and
   `environment_id` are null). Have each holder sign in on 0.14.7 to convert
   the grant, or remove that member.
3. Set every runtime login that belongs to `coffre_app` or `coffre_vault`,
   directly or through another role, to `NOLOGIN`. End all their existing
   sessions on the coffre database. The migration excludes its own login,
   superusers and roles with `CREATEROLE`.
4. With coffre offline, take and verify the backup:

```sh
printf '%s' "$BACKUP_URL" | npx @coffre/cli@0.14.7 backup coffre-0.14.7-$(date -u +%Y%m%dT%H%MZ).dump
printf '%s\n%s\n%s\n' "$SCRATCH_OWNER_URL" "$VAULT_KEY" "$APP_KEY" | npx @coffre/cli@0.14.7 verify backup coffre-0.14.7-….dump --keys
```

`verify backup --keys` restores the dump into an empty scratch database and
checks it against its manifest, walks the audit chain with every MAC, and
opens every value (0.14.7's `docs/restore.md`, "Checking a backup").
Run it on your own machine, never in a pipeline: it holds both keys. Upgrade
only once it passes.

If the upgrade stops before the migration commits, re-enable the runtime logins
and resume 0.14.7 on its unchanged schema. If the migration has committed,
restore the verified backup before running 0.14.7 again.

### Going back once 0.16.0 has been deployed

1. Take coffre offline again: set the same runtime logins to `NOLOGIN` and end their
   sessions. What 0.16 wrote since the upgrade is lost.
2. Restore into an empty database, as the owner, with 0.14.7's CLI:

   ```sh
   printf '%s\n%s\n%s\n' "$OWNER_URL_OF_COFFRE_RESTORED" "$VAULT_KEY" "$APP_KEY" | npx @coffre/cli@0.14.7 restore coffre-0.14.7-….dump --keys
   ```

   It checks what `verify backup` checks, and lists what is left to do.
3. Keep the signer's Durable Object class. 0.14.7's vault Worker exports no
   `CoffreSigner`, and its namespace stays bound
   (`vault/wrangler.jsonc`), so the deployment's own vault Worker exports
   one that does nothing, beside 0.14.7's code:

   ```ts
   // The signer's class, kept while 0.14.7 runs: 0.16 brings it back.
   import { DurableObject } from 'cloudflare:workers';
   export class CoffreSigner extends DurableObject {}
   ```

   Leave the binding and the migration in `vault/wrangler.jsonc` as 0.16
   wrote them. Cloudflare's documentation does not say what a deploy of a
   Worker that drops a class with a migration does under the `migrations`
   form coffre uses ([Durable Object migrations](https://developers.cloudflare.com/durable-objects/reference/durable-object-class-migrations-legacy/)),
   and its newer `exports` form refuses one
   (`orphaned_provisioned_namespace`, [Durable Object class exports](https://developers.cloudflare.com/durable-objects/reference/durable-objects-migrations/)).
   A `deleted_classes` migration would delete the class's every object and
   its storage, and the documentation does not say that a class deleted can
   be made again under its name: keeping the class needs neither.
4. Point both Hyperdrive configs at the restored database, and deploy
   0.14.7: the vault, then the app.
5. Set the runtime logins you disabled back to `LOGIN`.
6. Check the result as 0.14.7's `docs/restore.md` says: `npx @coffre/cli@0.14.7 verify log`,
   a canary, `/readyz` checkpointed.

**Upgrading again** later is the upgrade from the start, with one change:
0.16's vault config names a new `signerName`. The old object signed 0.16's
first log, and refuses a database that shows none, so every call would be
answered 503 `adopting`; the new one is blank, and adopts it.

Rehearse the way back once, on a copy of the deployment on its own
Cloudflare account, before the upgrade.

## The local drill

`scripts/restore-drill.sh` runs the plain-Postgres backup, check and
restore end to end on this machine, against the compose Postgres, with the
CLI of this checkout and `pg_dump`, `pg_restore` and `psql` of the compose
server's major version, at a release the CLI accepts (`postgres:16.16`'s), after `pnpm build`, over four databases of its own, which it
creates and alone drops, named by a random suffix:

1. It builds the Workers example (as `coffre init` writes it) and starts it
   under `wrangler dev`, over a new database, `coffre_drill_<random>`, with the dev IdP for
   sign-in and `.env.dev`'s keys. It seeds it, writes a canary, grants a
   member access, removes another whose browser session it keeps, and issues
   a service token.
2. It backs the database up with `coffre backup`, as `coffre_backup_login`,
   which migrate granted `coffre_backup` (`--backup-login`).
3. It checks the backup with `coffre verify backup --keys` and the vault
   key, into `coffre_drill_<random>_check`: every check passes. Then with a random
   vault key, into `coffre_drill_<random>_wrong`: the head and the values fail.
4. It restores into `coffre_drill_<random>_restored` with `coffre restore --keys`,
   runs migrate to reassert database privileges, and checks the app login's
   privileges.
5. It starts the example over the restored database with the same keys and
   a signer whose storage is new, as a new `signerName` gives, and checks:
   - members, owners, grants and the removed are exactly as backed up;
   - the canary reveals;
   - the removed member's kept session is refused, and they cannot sign in;
   - a new value writes and reads back;
   - the signer said it went on from the backup's head, its first check a
     minute on reports nothing, and the log has no hole: one entry per
     number, all of them counted by the head.
6. It restarts the example with a random vault key under the same id, and
   checks that its Owner cannot sign in, and that reading the canary and a
   new write, with the restored token, both answer 503.

It drops its databases and stops what it started, the tools' containers
included, each named for the run, however it ends. It
does not drill a PlanetScale branch: there, the steps that differ are the
restore itself and the login names, and a physical restore brings back the
roles and database privileges. Nor does it drill the way back from the
upgrade, which is 0.14.7's own drill.
