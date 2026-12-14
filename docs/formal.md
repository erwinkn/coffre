# Models of the protocols

## 0.16 Quint models and ITF trace replay

The 0.16 vault replaces 0.14's audit-chain head lock with optimistic read-set
CAS (`packages/vault/src/change.ts`), per-principal advisory locks on bulk
exposure caps (`packages/vault/src/use.ts`), a single authoritative Postgres
clock with injectable `RuntimeEnv` (`packages/vault/src/env.ts`), and pure ADT
state machines (`packages/vault/src/use-cache.ts`,
`packages/vault/src/signer-core.ts`, `packages/client/src/workload-machine.ts`).
Its protocol models live in [`formal/quint/`](../formal/quint/README.md) and run
in CI on every change:

```sh
pnpm formal                  # typecheck, simulate, check negative mutations, replay ITF traces
pnpm formal:quint            # same
```

- [`formal/quint/change.qnt`](../formal/quint/change.qnt): optimistic read-set
  CAS, "always an Owner", and revocation against the vault's short memory,
  replayed against real Postgres by `packages/vault/test/replay-change.ts`.
  Negative mutations (`noReadSet`, `stampLate`) must violate `safe`.
- [`formal/quint/log.qnt`](../formal/quint/log.qnt): the log, the signer and
  its mirror of access-row MACs against a database writer without the vault
  key, replayed against real Postgres by `packages/vault/test/replay-log.ts`.
  Ten negative mutations (`noWake`, `noDedupe`, `twice`, `stale`,
  `captureLate`, `twoReads`, `forgetful`, `noSize`, `noChain`, `noReads`) must
  violate `safe`.
- [`formal/quint/enrollment.qnt`](../formal/quint/enrollment.qnt): 0.16
  workload enrollment under `change.ts` CAS — minter holding bounds,
  promotion/supersession, `2 * replicas` capacity, freeze/lift fencing against
  stale contention checks, and single DB clock — replayed against real Postgres
  by `packages/vault/test/replay-enrollment.ts`. Five negative mutations
  (`noCapacity`, `noLiftFence`, `noMinterBound`, `noFreezeCheck`,
  `noSupersedeCheck`) must violate `safe`.
- [`formal/quint/use_memory.qnt`](../formal/quint/use_memory.qnt):
  `UseCacheMachine` (`packages/vault/src/use-cache.ts`) — short memory, outage
  fallback spares, read ordering, generation fencing, refusal retirement, and
  person-reveal non-caching — replayed directly against `stepUseCache` by
  `packages/vault/test/replay-use-memory.ts`. Five negative mutations
  (`noOrderCheck`, `noGenCheck`, `noRetireOnRefuse`, `cachePersonReveal`,
  `staleOutageSpare`) must violate `safe`.
- [`formal/quint/rotate.qnt`](../formal/quint/rotate.qnt): vault-key rotation
  fencing (design-ahead spec).

CI runs `pnpm formal:quint` in the *Formal Quint & ITF replay* job of
`.github/workflows/validate.yml`.

## Tier 3A deterministic simulation testing (DST)

Three pure, total ADT state machines are exercised directly under seeded
randomized schedules in the standard test suite:

- `packages/vault/test/dst-simulation.test.ts`: drives `UseCacheMachine`
  (6,000 steps) and `SignerCore` + `SignerHost` policy helpers (5,000 steps)
  through forward/backward clock jumps, DB outages, concurrent out-of-order
  reads, crash-before-move KV recovery, adversarial DB tampering, replays, and
  invalidation storms.
- `packages/client/test/workload-dst.test.ts`: drives `WorkloadSessionMachine`
  (6,000 steps) through initial exchange, 202/429 `Retry-After` budgets,
  single-owner exchange/renewal locks, DPoP nonce races, fixed expired
  enrollments, single-use spent proofs, and close/late-completion races.

Set `COFFRE_DST_SEED=<number>` to replay any seed deterministically.

# Proofs in Lean

Quint and DST explore protocol interleavings. Lean proves properties of
models of the access rules, envelope encryption and the tiled Merkle log.
A differential test compares those models with the TypeScript on generated
cases.

```sh
pnpm formal:lean               # the proofs, and about 200,000 cases
pnpm formal:lean --long        # ten times the cases
pnpm formal:lean --seed=42     # another reproducible set
```

- [`formal/lean/Coffre/Access.lean`](../formal/lean/Coffre/Access.lean) is
  `packages/core/src/access.ts`, a definition for each function, under its
  name. [`AccessProofs.lean`](../formal/lean/Coffre/AccessProofs.lean) proves
  what the rules promise.
- [`Envelope.lean`](../formal/lean/Coffre/Envelope.lean) is the AAD and the
  envelope, as envelope format 2 binds them.
- [`Log.lean`](../formal/lean/Coffre/Log.lean) models the split into
  complete left and remaining right subtrees in [`tree.ts`](../packages/core/src/log/tree.ts)
  and the edge and tile addresses in [`tiles.ts`](../packages/core/src/log/tiles.ts).
  A tile holds 256 hashes. The model represents its unfinished part by
  eight binary digits, each occupied digit holding a complete subtree root.
  For example, 13 hashes give roots of sizes 8, 4 and 1. Adding the 256th
  hash carries a single root into the next tile level.
- [`Oracle.lean`](../formal/lean/Oracle.lean) runs the model on JSON cases,
  and [`scripts/formal-lean.ts`](../scripts/formal-lean.ts) generates them,
  runs each through the TypeScript and the oracle, and fails on any answer
  that differs. [`scripts/formal-lean.sh`](../scripts/formal-lean.sh) builds
  both and runs it.

CI runs it in the *Formal proofs* job of `.github/workflows/validate.yml`.

The vault's read decision, which key of a read is handed back, used or
refused ([`packages/vault/src/use.ts`](../packages/vault/src/use.ts)), has
no Lean model: tests hold it, not proofs ("What it does not cover", below).

## What is proved

Each theorem is about the model; the next section is what ties the model to
the code.

| Theorem | In plain words |
|---|---|
| `credential_within_holder` | A request on a credential holds nothing its holder does not hold now. |
| `personal_token_within_issuer` | A personal token issued by 0.10 or later holds nothing its issuer did not hold when they made it, at the place as it was named then, whatever happened since: roles widened, environments protected or unprotected or renamed, grants added. At a protected environment, it is held to what the issuer held there protected. |
| `role_edits_never_widen_credentials` | What a credential's scope leaves to its holder is the same under any edit of any role. |
| `protected_never_widens` | Under valid roles (`definitionProblem`), a person holds no more in an environment once it is protected. |
| `owner_issued_only` | A request reads a project's sensitive values only as a service, on a credential with a grant in that project whose own issuer owned the project when they issued it (R32). One from before 0.11 reads them if its own issuer owns the project when it is sealed (`sealCredentials`), which the model leaves out. |
| `encodeAad_injective` | No two contexts encode to the same AAD. |
| `open_only_as_sealed` | A row that opens as a context holds a key the vault wrapped as exactly that context (project, environment, key, owner, sensitivity, plainness, version), and opens to the value the app encrypted under that key for those ids: nothing swaps across them. A rewrap, one key wrapped again as another version, is part of the history it covers. |
| `versions_bound` | A row whose key the vault never wrapped as the version asked for does not open: an older version's row put back over the newer, or a wrap of before envelope format 2, which names no version. A database write can still make the older version the current one, which opens as itself: the rollback coffre accepts. |
| `root_injective` | Equal roots commit to the same leaves in the same order. |
| `append_ok`, `append_root` | Appending any batch to a valid edge preserves its representation and gives the root of the concatenated leaves computed from scratch. |
| `inclusion_sound` | Given a log's root and size, a proof accepted for index i identifies the leaf at i. |
| `consistency_sound`, `append_only` | Given a log's root and size, an accepted proof for an earlier size m pins the earlier root to the first m leaves. If both roots describe logs, the earlier log is a prefix of the later one. |
| `edge_tile`, `tile_address`, `tile_fits` | Each edge tile has the expected index and width. A node's address recovers its level scale and first hash, and its entire span fits inside one tile. |

## What is assumed

Nothing is assumed in a `sorry` or an `axiom`:
[`CheckAxioms.lean`](../formal/lean/CheckAxioms.lean) has Lean list what
every declaration of the proofs depends on, and fails on anything but Lean's
own three axioms (`propext`, `Classical.choice`, `Quot.sound`), a `sorry` or
a `native_decide` included. The models idealize the cryptographic
properties they rely on.

- **AEAD integrity** (`Envelope.Assumptions`): whatever opens under the KEK
  is a wrap the vault made, of a DEK, with its AAD; whatever opens under a
  DEK the vault wrapped is the value the app encrypted under it, against
  anyone who never held the DEK. The app, which encrypts, holds every DEK:
  this assumes it encrypts under each only the value it made it for. Each
  DEK encrypts one value; it may be wrapped several times, once a version,
  as a rewrap does. We do not prove AES-256-GCM has this property.
- **Collision resistance.** The log uses symbolic hashes. Empty, leaf and
  internal hashes are distinct, and equal node hashes have equal left and
  right children. This idealizes the domain separation and collision
  resistance of SHA-256. The proofs take the log size and root as given.
  They do not authenticate the signed head or prove that it is recent.
- **About the data**: an environment's id is never `""` (`NoBlankEnv`), and
  contexts are well formed, as `checkContext` makes them.

## How the model is tied to the code

`scripts/formal-lean.ts` draws cases from a seeded generator over a small
world (two projects, their environments, a fork, a personal config, ids no
row has) that meets every branch: edited and invalid roles, custom roles,
protected environments and `*`, credentials of 0.10 and of before, services,
contexts of both envelope formats, holders with no policy, scope grants
with no project, and names a plain object
already holds (`constructor`, `__proto__`). Each case runs through the
TypeScript and through the oracle, which runs the very definitions the
proofs are about. A case without a field the code needs is an error to the
oracle, never an answer, so it cannot pass for one the code would refuse.
They run a batch of 20,000 at a time.

| Compared | Cases | From |
|---|---|---|
| `allows`, `withinCredential` | 20,000 each | `@coffre/core/access` |
| `givesService`, `managesService`, `issuesCredential` | about 6,500, 6,000, 6,000 | `@coffre/core/access` |
| `heldColumns`, `issuedGrant`, `readsSensitive`, `ownsProject`, `mayManageAccess`, `runsInstance`, `readsWholeLog`, `makesProjects` | 4,000 each | `@coffre/core/access` |
| `useOnly` | 6,000 | `@coffre/core/access` |
| `encodeAad` | 2,000 | `@coffre/core/envelope` |
| `treeHash`, `edgeOf` and incremental append | 1,024 | `@coffre/core/log`, including 255–257 and 65,535–65,537 leaves |
| `tileOf` | 18,976 | `@coffre/core/log` |
| `verifyInclusion`, `verifyConsistency` | 40,000 each | `@coffre/core/log`, half valid and half corrupted |

For the log, the driver builds real tiles from numbered leaves, reloads
the edge partway through and compares the resulting root with a full
recomputation. It expands the root into leaf and node terms for comparison
with Lean. The driver identifies proof siblings by their actual digests
and sends the ranges they cover. Lean rebuilds both roots recursively
in split order. The TypeScript verifiers walk the wire path with integer
indices. Cases include empty prefixes, equal sizes, wrong roots, invalid
positions and changed, missing or extra siblings. This is a bounded check
of the TypeScript, including its byte storage and indexing, against the
proved model.

The run prints how often each yes-or-no function says yes, so a generator
that stopped meeting one answer shows.

## What it does not cover

- **The read decision.** Which key of a read is handed back, used or refused
  (`decide` in `packages/vault/src/use.ts`), what making a reference needs
  (`packages/vault/src/ops/secrets.ts`) and what a fork copies
  (`packages/vault/src/ops/places.ts`) are held by tests, not by a Lean model.
- **The cryptography itself**, as assumed above. KMS's encryption context
  (`kek/aws-kms.ts`) is not encoded, and needs no injectivity proof: it is a
  map, so distinct contexts are distinct by construction; KMS binds the
  ciphertext to the key, whose returned `KeyId` the code checks.
- **Freshness.** A proof of consistency needs a trusted earlier root to
  distinguish a rollback from an older valid history.
- **Bytes.** The model encodes the AAD as characters; the code, UTF-8. They
  agree on the ASCII contexts `checkContext` admits, which the cases compare.

## Lean

- **Version:** Lean 4.35.0 (`formal/lean/lean-toolchain`), released
  2026-10-12, core alone: no Mathlib, so a clean build of every proof and the
  oracle takes seconds. `scripts/formal-lean.sh` pins each platform's release
  archive by SHA-256 and uses elan's Lean instead when it is that release.
- **Adding a rule:** a definition in `Access.lean` beside the code's, an
  operation in `Oracle.lean` and its cases in `formal-lean.ts`, then the
  theorem. Workload sessions narrowed from a parent's would be one more
  `IssuedBy`, and `personal_token_within_issuer` the shape of its proof.
