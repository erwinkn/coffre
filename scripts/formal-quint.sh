#!/usr/bin/env bash
# Checks the 0.16 Quint protocol models (formal/quint/change.qnt, log.qnt,
# rotate.qnt, enrollment.qnt, use_memory.qnt), requires each negative mutation
# (one protection off) to violate its invariant, and replays generated ITF
# traces against real Postgres and pure TypeScript state machines.
#
#   pnpm formal
#   pnpm formal:quint
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

quint="$root/node_modules/.bin/quint"
if [ ! -x "$quint" ]; then
  echo "scripts/formal-quint.sh: @informalsystems/quint is not installed; run pnpm install" >&2
  exit 1
fi

seed="${COFFRE_QUINT_SEED:-0x20261213}"
scratch="$(mktemp -d "${TMPDIR:-/tmp}/coffre-quint-XXXXXX")"
db=""
cleanup() {
  rm -rf "$scratch"
  if [ -n "$db" ]; then
    node --conditions=coffre:source "$root/scripts/test-databases.mjs" cleanup "$db" || true
  fi
}
trap cleanup EXIT

for spec in formal/quint/change.qnt formal/quint/log.qnt formal/quint/rotate.qnt formal/quint/enrollment.qnt formal/quint/use_memory.qnt; do
  echo "==> quint typecheck $spec"
  "$quint" typecheck "$spec"
done

expect_hold() {
  local spec="$1" main="$2" inv="$3" samples="$4" steps="$5" traces="$6" prefix="$7"
  echo "==> quint run $spec --main $main (expect hold, $samples samples, $traces ITF traces)"
  "$quint" run "$spec" \
    --backend=typescript \
    --main "$main" \
    --invariant "$inv" \
    --max-samples "$samples" \
    --max-steps "$steps" \
    --seed "$seed" \
    --verbosity 1 \
    --mbt \
    --n-traces "$traces" \
    --out-itf "$scratch/${prefix}-{seq}.itf.json"
}

expect_fail() {
  local spec="$1" main="$2" inv="$3" samples="$4" steps="$5"
  echo "==> quint run $spec --main $main (expect violation of $inv)"
  if "$quint" run "$spec" \
    --backend=typescript \
    --main "$main" \
    --invariant "$inv" \
    --max-samples "$samples" \
    --max-steps "$steps" \
    --seed "$seed" \
    --verbosity 0 >/dev/null 2>&1; then
    echo "ERROR: $spec ($main) held $inv with its protection turned off" >&2
    exit 1
  fi
}

expect_hold formal/quint/change.qnt sound safe 1000 30 10 change
expect_fail formal/quint/change.qnt noReadSet safe 2000 30
expect_fail formal/quint/change.qnt stampLate safe 2000 30

expect_hold formal/quint/log.qnt logSound safe 1000 30 10 log-one
expect_hold formal/quint/log.qnt logTwo safe 500 30 5 log-two
for broken in noWake noDedupe twice stale captureLate twoReads forgetful noSize noChain; do
  expect_fail formal/quint/log.qnt "$broken" safe 5000 30
done
expect_fail formal/quint/log.qnt noReads safe 20000 30

expect_hold formal/quint/enrollment.qnt enrollmentSound safe 1000 30 10 enrollment
for broken in noCapacity noLiftFence noMinterBound noFreezeCheck noSupersedeCheck; do
  expect_fail formal/quint/enrollment.qnt "$broken" safe 5000 30
done

expect_hold formal/quint/use_memory.qnt useMemorySound safe 1000 30 10 use-memory
for broken in noOrderCheck noGenCheck noRetireOnRefuse cachePersonReveal staleOutageSpare; do
  expect_fail formal/quint/use_memory.qnt "$broken" safe 5000 30
done

echo "==> replaying use_memory.qnt ITF traces against UseCacheMachine"
node --conditions=coffre:source packages/vault/test/replay-use-memory.ts "$scratch"/use-memory-*.itf.json

db="$(node --input-type=module -e '
  import { randomBytes } from "node:crypto";
  console.log(`coffre_quint_${randomBytes(8).toString("hex")}`);
')"
export COFFRE_TEST_DATABASE="$db"

lock="${TMPDIR:-/tmp}/coffre-migrate-${UID:-0}-${COMPOSE_PROJECT_NAME:-coffre}.lock"
if command -v flock >/dev/null; then
  flock -w 120 "$lock" ./scripts/setup-test-database.sh
elif command -v lockf >/dev/null; then
  lockf -t 120 "$lock" ./scripts/setup-test-database.sh
else
  ./scripts/setup-test-database.sh
fi

echo "==> replaying change.qnt ITF traces against Postgres"
node --conditions=coffre:source packages/vault/test/replay-change.ts "$scratch"/change-*.itf.json

echo "==> replaying log.qnt ITF traces against Postgres"
node --conditions=coffre:source packages/vault/test/replay-log.ts "$scratch"/log-one-*.itf.json "$scratch"/log-two-*.itf.json

echo "==> replaying enrollment.qnt ITF traces against Postgres"
node --conditions=coffre:source packages/vault/test/replay-enrollment.ts "$scratch"/enrollment-*.itf.json
