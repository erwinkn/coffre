# 0.16's models

Five [Quint](https://quint.sh) models of the 0.16 vault. `pnpm formal` /
`pnpm formal:quint` (`scripts/formal-quint.sh`) runs them in CI with the pinned
`@informalsystems/quint` 0.33.1 (typecheck, positive simulation, negative
mutations with each protection off, and ITF trace replay against real Postgres
and the real `UseCacheMachine`). Exhaustive TLC runs additionally need a Java
runtime.

- `change.qnt`: a change (read, decide, one write that compares every row it
  read), "always an Owner", and revocation against the vault's short memory.
  A row's MAC is a function of its content, so a row changed and changed back
  compares equal. `sound` passes, 24,627,382 distinct states. `noReadSet` and
  `stampLate` must fail. `packages/vault/test/replay-change.ts` replays its
  runs against the vault's change and its use on Postgres.
- `log.qnt`: the log, the signer and its mirror of the access rows' MACs,
  against a database writer without the key. `logSound` passes, 74,336,046
  states, with one row, MACs 0 to 2, three entries and two moves by the
  writer; `logTwo` passes, 260,671,515 states, with two rows, each there or not,
  where a change to one is decided on the other. Ten modules, each with one
  protection off, must fail. `packages/vault/test/replay-log.ts` replays its
  runs against the signer on Postgres.
- `enrollment.qnt`: 0.16 workload enrollment under `change.ts` CAS — minter
  holding bounds, promotion/supersession, `2 * replicas` capacity, freeze/lift
  fencing against stale tripwire contention checks, and single authoritative DB
  clock. `enrollmentSound` holds `safe`; five negative mutations (`noCapacity`,
  `noLiftFence`, `noMinterBound`, `noFreezeCheck`, `noSupersedeCheck`) must
  fail. `packages/vault/test/replay-enrollment.ts` replays its runs against the
  real vault on Postgres.
- `use_memory.qnt`: `UseCacheMachine` (`packages/vault/src/use-cache.ts`) —
  short memory, outage fallback spares, read ordering, generation fencing,
  refusal retirement, and person-reveal non-caching. `useMemorySound` holds
  `safe`; five negative mutations (`noOrderCheck`, `noGenCheck`,
  `noRetireOnRefuse`, `cachePersonReveal`, `staleOutageSpare`) must fail.
  `packages/vault/test/replay-use-memory.ts` replays its runs directly against
  `stepUseCache`.
- `rotate.qnt`: a rotation of the vault's key, with a vault not yet replaced
  beside a new one, and a writer who holds the old key (design-ahead spec).
  `rotateSound` passes, 12,294,943 distinct states, in about a minute. Five
  modules, each with one protection off, must fail: `noFence`, `underConfig`,
  `noDrain`, `retireAtOnce` (all on `quiet`) and `anyKey` (on `clean`).

```sh
# Full Quint check, negative mutations, and ITF replay
pnpm formal
# Sampled, in seconds
quint run log.qnt --main logSound --invariants quiet caught --max-samples 1000000 --max-steps 30
# Exhaustive, about five minutes on 8 cores
quint verify log.qnt --main logSound --invariant safe --backend tlc --tlc-config tlc.json
# A counterexample, readable
quint run log.qnt --main noChain --invariants caught --mbt --out-itf t.itf.json && node show.mjs t.itf.json
```
