#!/usr/bin/env bash
# The restore drill of docs/restore.md, on this machine: run the Workers
# example over a seeded database, back it up with `coffre backup` as the
# backup login, check the backup with `coffre verify backup --keys`, and with
# a wrong vault key, which it must refuse, restore it with `coffre restore
# --keys` into a new database, and run the example over that with the same
# keys and a signer whose storage is new, as a restore deploys: everything
# comes back, and the signer goes on from the backup's head with nothing to
# report. Then the example once more with the wrong KEK, which serves
# nothing.
#
#   pnpm build && ./scripts/restore-drill.sh
#
# It uses the compose Postgres, the CLI from this checkout with pg_dump,
# pg_restore and psql of the compose server's major version, at a release
# the CLI accepts (an image's, run on this machine's network), the dev IdP for sign-in and .env.dev's keys, on ports
# 3400 to 3402 and 8481 (COFFRE_DEV_PORT, COFFRE_DEV_IDP_PORT), over four
# databases of its own, coffre_drill_<random> and the same with _check,
# _wrong and _restored after it (COFFRE_DRILL_DATABASE names the prefix,
# coffre_drill). It waits a minute and more for the signer's first check.
# The databases it made, the processes and the dump go when it ends,
# however it ends; a database it did not make, it never drops.
set -euo pipefail

cd "$(dirname "$0")/.."
root="$PWD"
export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-coffre}"
set -a
# shellcheck disable=SC1091
. ./.env.dev
set +a

port="${COFFRE_DEV_PORT:-3400}"
idp_port="${COFFRE_DEV_IDP_PORT:-8481}"
source_db="${COFFRE_DRILL_DATABASE:-coffre_drill}_$(openssl rand -hex 4)"
restored_db="${source_db}_restored"
check_db="${source_db}_check"
wrong_db="${source_db}_wrong"
scratch="$(mktemp -d "${TMPDIR:-/tmp}/coffre-drill.XXXXXX")"
export COFFRE_DEV_URL="http://127.0.0.1:$port" COFFRE_DEV_IDP_URL="http://127.0.0.1:$idp_port" COFFRE_DEV_IDP_PORT="$idp_port"
# The drill's stack is never behind a tunnel, whatever the shell exports.
export COFFRE_DEV_PUBLIC_URL="$COFFRE_DEV_URL" COFFRE_DEV_IDP_PUBLIC_URL="$COFFRE_DEV_IDP_URL"
owner_url() { echo "postgresql://coffre_owner:local-dev-only@127.0.0.1:${COFFRE_POSTGRES_PORT:-55432}/$1"; }
backup_url() { echo "postgresql://coffre_backup_login:local-backup-only@127.0.0.1:${COFFRE_POSTGRES_PORT:-55432}/$1"; }
# The CLI, its PID kept for the cleanup, which stops it before it sweeps the containers it may still start.
coffre_cli() {
    node --conditions=coffre:source packages/cli/src/main.ts "$@" <&0 &
    echo "$!" >"$scratch/cli.pid"
    local status=0
    wait "$!" || status=$?
    rm -f "$scratch/cli.pid"
    return "$status"
}
psql_as_owner() { docker compose exec -T postgres psql -v ON_ERROR_STOP=1 -qU coffre_owner "$@"; }
log() { printf '\n==> %s\n' "$1"; }

idp=''
coffre=''
stop_coffre() {
    if [ -n "$coffre" ]; then kill "$coffre" 2>/dev/null || true; wait "$coffre" 2>/dev/null || true; fi
    coffre=''
}
# The databases this run made, which alone it drops: CREATE DATABASE fails on a name another run took.
made=()
make_database() {
    psql_as_owner -d postgres -c "CREATE DATABASE $1"
    made+=("$1")
    # The logins the app, the vault and backups take: the database is there, so this makes those alone.
    node --conditions=coffre:source scripts/ensure-database.mjs "$1"
}
# The containers of the tools below, which a signal to their docker client leaves running: named for this run alone.
containers="coffre-drill-${scratch##*.}"
cleanup() {
    stop_coffre
    if [ -n "$idp" ]; then kill "$idp" 2>/dev/null || true; fi
    if [ -s "$scratch/cli.pid" ]; then
        cli="$(cat "$scratch/cli.pid")"
        kill "$cli" 2>/dev/null || true
        for _ in $(seq 100); do kill -0 "$cli" 2>/dev/null || break; sleep 0.1; done
    fi
    docker ps -aq --filter "name=^$containers-" | xargs -r docker rm -f >/dev/null 2>&1 || true
    for db in ${made[@]+"${made[@]}"}; do
        psql_as_owner -d postgres -c "DROP DATABASE IF EXISTS $db WITH (FORCE)" || true
    done
    rm -rf "$scratch"
}
trap cleanup EXIT

# The Workers example, as `coffre init` writes it, over database $1, with
# the KEK $2: both Workers under wrangler dev, each with its own login, the
# app as it builds, behind conformance's entry for wrangler dev.
app_config=''
start_coffre() {
    local state="$scratch/state-$1-$RANDOM"
    (
        cd examples/workers
        # Passkeys off: the drill signs in at 127.0.0.1, where no browser offers one.
        export PUBLIC_URL="$COFFRE_DEV_URL" OWNERS="$COFFRE_OWNERS" PASSKEYS=off WRANGLER_SEND_METRICS=false
        export GITHUB_CLIENT_ID=coffre-local GITHUB_CLIENT_SECRET=coffre-local-secret
        export APP_KEY="$COFFRE_APP_KEY" VAULT_KEY_ID="$COFFRE_VAULT_KEY_ID" VAULT_KEY="$2"
        export CLOUDFLARE_HYPERDRIVE_LOCAL_CONNECTION_STRING_HYPERDRIVE="postgresql://coffre_runtime:local-runtime-only@127.0.0.1:${COFFRE_POSTGRES_PORT:-55432}/$1"
        export CLOUDFLARE_HYPERDRIVE_LOCAL_CONNECTION_STRING_VAULT_HYPERDRIVE="postgresql://coffre_vault_runtime:local-vault-only@127.0.0.1:${COFFRE_POSTGRES_PORT:-55432}/$1"
        exec ./node_modules/.bin/wrangler dev -c "$app_config" -c vault/wrangler.jsonc \
            --ip 127.0.0.1 --port "$port" --inspector-port "$((port + 2))" --persist-to "$state" \
            --show-interactive-dev-session=false \
            --var "GITHUB_URL:$COFFRE_DEV_IDP_URL/github" --var "GITHUB_API_URL:$COFFRE_DEV_IDP_URL/github/api"
    ) >"$scratch/coffre-$1.log" 2>&1 &
    coffre=$!
    for _ in $(seq 120); do
        if curl -sf "$COFFRE_DEV_URL/livez" >/dev/null; then return; fi
        sleep 1
    done
    cat "$scratch/coffre-$1.log" >&2
    return 1
}

log 'starting the dev IdP'
node --conditions=coffre:source dev/idp/server.ts >"$scratch/idp.log" 2>&1 &
idp=$!

log 'building the app'
(cd examples/workers && ./node_modules/.bin/vite build app >"$scratch/build.log" 2>&1) || { cat "$scratch/build.log" >&2; exit 1; }
app_config="$(node packages/conformance/src/draining.ts examples/workers/app/dist/server)"

log "a seeded instance over $source_db"
make_database "$source_db"
DATABASE_URL="$(owner_url "$source_db")" pnpm --dir packages/db run db:migrate --backup-login coffre_backup_login >/dev/null
start_coffre "$source_db" "$COFFRE_VAULT_KEY"
DATABASE_URL="$(owner_url "$source_db")" node --conditions=coffre:source dev/seed.mjs >/dev/null
node scripts/restore-drill.mjs prepare >"$scratch/state.json"
stop_coffre

# pg_dump, pg_restore and psql of the compose server's major version, which `coffre` finds first on PATH, at a release
# whose psql runs no dump's commands (CVE-2026-18408), which the CLI requires: postgres:16.16's, on this machine's network, writing and reading the scratch folder as this user, with the libpq settings
# coffre gives them (packages/cli/src/libpq.ts). Each container is named for this run, for the cleanup above. The CLI's
# private files, a restore's copy of the dump among them, go in the scratch folder too, where the containers see them.
image=postgres:16.16-alpine
server="$(docker inspect -f '{{.Config.Image}}' "$(docker compose ps -q postgres)")"
[[ "$server" == postgres:16.* ]] || { echo "restore-drill: the compose server is $server, and the tools are $image: one major" >&2; exit 1; }
mkdir "$scratch/bin" "$scratch/tmp"
for tool in pg_dump pg_restore psql; do
    printf '#!/usr/bin/env bash\nexec docker run --rm -i --name "%s-%s-$$-$RANDOM" --network host -u "$(id -u):$(id -g)" -e PGHOST -e PGPORT -e PGUSER -e PGPASSWORD -e PGDATABASE -e PGSSLMODE -e PGSSLROOTCERT -e PGSSLCRL -e PGSSLCERT -e PGSSLKEY -e PGSSLNEGOTIATION -e PGSERVICEFILE -e PGSERVICE -e PGGSSENCMODE -e PGCONNECT_TIMEOUT -e PGOPTIONS -e PGAPPNAME -v %q:%q -w %q %q %s "$@"\n' \
        "$containers" "$tool" "$scratch" "$scratch" "$scratch" "$image" "$tool" >"$scratch/bin/$tool"
    chmod +x "$scratch/bin/$tool"
done
export PATH="$scratch/bin:$PATH" TMPDIR="$scratch/tmp"

log "backing up $source_db with coffre backup, as coffre_backup_login"
backup_url "$source_db" | coffre_cli backup "$scratch/backup.dump"

log "checking the backup with coffre verify backup, under the vault key"
make_database "$check_db"
printf '%s\n%s\n' "$(owner_url "$check_db")" "$COFFRE_VAULT_KEY_ID=$COFFRE_VAULT_KEY" | coffre_cli verify backup "$scratch/backup.dump" --keys

log 'and under a wrong vault key, which it must refuse'
make_database "$wrong_db"
if printf '%s\n%s\n' "$(owner_url "$wrong_db")" "$COFFRE_VAULT_KEY_ID=$(openssl rand -base64 32)" | coffre_cli verify backup "$scratch/backup.dump" --keys 2>"$scratch/wrong.log"; then
    cat "$scratch/wrong.log" >&2; echo 'verify backup took a wrong vault key' >&2; exit 1
fi
for said in "✗ head                its MAC is not the vault's under any key given" "the keys given are not the ones their IDs name"; do
    grep -F "$said" "$scratch/wrong.log" >/dev/null || { cat "$scratch/wrong.log" >&2; echo "verify backup did not say: $said" >&2; exit 1; }
done
echo "    refused: the head is not the vault's under it, and no value opens"

log "restoring into $restored_db with coffre restore, under the vault key"
make_database "$restored_db"
printf '%s\n%s\n' "$(owner_url "$restored_db")" "$COFFRE_VAULT_KEY_ID=$COFFRE_VAULT_KEY" | coffre_cli restore "$scratch/backup.dump" --keys
# Migrate reasserts database privileges, which a dump of one database leaves out.
DATABASE_URL="$(owner_url "$restored_db")" pnpm --dir packages/db run db:migrate --backup-login coffre_backup_login >/dev/null
COFFRE_RUNTIME_ROLE=coffre_runtime DATABASE_URL="postgresql://coffre_runtime:local-runtime-only@127.0.0.1:${COFFRE_POSTGRES_PORT:-55432}/$restored_db" \
    pnpm --dir packages/db run db:verify:runtime >/dev/null

log 'checking the restored instance, with the same keys and a signer whose storage is new'
start_coffre "$restored_db" "$COFFRE_VAULT_KEY"
node scripts/restore-drill.mjs check "$scratch/state.json"
log "the signer's first check, a minute on"
sleep 70
grep -F "a log begun that it did not sign, from its head" "$scratch/coffre-$restored_db.log" >/dev/null || { cat "$scratch/coffre-$restored_db.log" >&2; echo 'the signer did not say it went on from the head' >&2; exit 1; }
if grep -F "coffre's signer reports" "$scratch/coffre-$restored_db.log" >&2; then echo 'the signer found something in the restored database' >&2; exit 1; fi
# The log has no hole: one entry per number, and the head counts them all.
[[ "$(psql_as_owner -d "$restored_db" -At -c 'SELECT count(*) = max(seq) + 1 AND count(*) = (SELECT size FROM log_head) FROM log')" == t ]] || { echo 'the log has a hole, or its head does not count it' >&2; exit 1; }
echo "    the signer went on from the backup's head, found nothing, and the log has no hole"
stop_coffre

log 'once more, with the wrong KEK'
start_coffre "$restored_db" "$(openssl rand -base64 32)"
node scripts/restore-drill.mjs wrong-kek "$scratch/state.json"
stop_coffre

log 'the restore drill passed'
