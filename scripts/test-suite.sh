#!/usr/bin/env bash
# Each test process gets a clone of one migrated template. Cases within a
# file still run sequentially and retain all their resets and transaction guards.
# COFFRE_TEST_DATABASE is the base name; a random suffix isolates each run.
set -euo pipefail

cd "$(dirname "$0")/.."
trap 'exit 130' INT
trap 'exit 143' TERM

# List before opening a database. Keep Node's other flags for both passes.
list_only=false
if [[ "${1:-}" == --list ]]; then list_only=true; shift; fi
sharded=false
if [[ "${1:-}" == --shard ]]; then
    sharded=true
    list="$(node scripts/test-files.mjs --suite --shard "${2:-}")"
    shift 2
else
    list="$(node scripts/test-files.mjs --suite)"
fi
if [[ "$list_only" == true ]]; then printf '%s\n' "$list"; exit 0; fi

# A read loop, not mapfile: macOS's Bash 3.2 has none.
files=()
sdk=""
proxy=()
while IFS= read -r file; do
    # Its mock clock advances after a fixed number of real event-loop turns.
    # Give the HTTP exchanges the runner to themselves on CI.
    if [[ "$sharded" == true && "$file" == packages/cli/test/workload-sdk.test.ts ]]; then
        sdk="$file"
        continue
    fi
    case "$file" in
        'proxy '*) proxy+=("${file#proxy }") ;;
        *) files+=("$file") ;;
    esac
done <<< "$list"

export COFFRE_TEST_DATABASE="$(node --input-type=module -e '
    import { randomBytes } from "node:crypto";
    const base = (process.env.COFFRE_TEST_DATABASE || "coffre_test").replace(/[^a-zA-Z0-9_]/g, "_").slice(0, 32);
    console.log(`${base}_${randomBytes(8).toString("hex")}`);
')"
trap 'node --conditions=coffre:source scripts/test-databases.mjs cleanup "$COFFRE_TEST_DATABASE"' EXIT
# Separate templates still migrate cluster-wide roles. Serialize only setup
# when shards share a local Postgres, as ensure-postgres.sh does for startup.
lock="${TMPDIR:-/tmp}/coffre-migrate-${UID}-${COMPOSE_PROJECT_NAME:-coffre}.lock"
if command -v flock >/dev/null; then
    flock -w 120 "$lock" ./scripts/setup-test-database.sh
elif command -v lockf >/dev/null; then
    lockf -t 120 "$lock" ./scripts/setup-test-database.sh
else
    ./scripts/setup-test-database.sh
fi

run_tests() {
    node --conditions=coffre:source --import ./scripts/test-database-worker.mjs --test --test-concurrency=4 "$@"
}
if [[ -n "$sdk" ]]; then run_tests "$@" "$sdk"; fi
if ((${#files[@]})); then run_tests "$@" "${files[@]}"; fi

# The same proxy requests and assertions over an in-memory definition row source.
if ((${#proxy[@]})); then
    run_tests --conditions=coffre:proxy-rows "$@" "${proxy[@]}"
fi
