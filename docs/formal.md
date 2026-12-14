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

Quint and DST explore interleavings of protocol transitions; they do not prove
universal properties over unbounded policy shapes. The access rules (who holds
what where, what a token keeps), what a ciphertext is bound to, and what 0.14's
audit chain's checks accept are proved in [Lean 4](https://lean-lang.org),
about a model of the code, and that model is held to the code case by case:

```sh
pnpm formal:lean               # the proofs, and about 100,000 cases, half a minute
pnpm formal:lean --long        # ten times the cases
pnpm formal:lean --seed=42     # another reproducible set
```

- [`formal/lean/Coffre/Access.lean`](../formal/lean/Coffre/Access.lean) is
  `packages/core/src/access.ts`, a definition for each function, under its
  name. [`AccessProofs.lean`](../formal/lean/Coffre/AccessProofs.lean) proves
  what the rules promise.
- [`Envelope.lean`](../formal/lean/Coffre/Envelope.lean) is the AAD and the
  envelope, as envelope format 2 binds them.
- [`Audit.lean`](../formal/lean/Coffre/Audit.lean) is 0.14's audit chain and
  its checkpoints. In 0.16.0 only the restore code awaiting its port
  (`packages/cli/src/restore.ts`) reads that chain, and 0.16's Merkle log
  (`@coffre/core/log`) has no Lean model.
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
| `verify_append`, `resume_sound` | Verifying a log in batches, or going on from where a walk stopped, decides over the entries it read exactly as one walk from genesis (R25). A row edited behind where it resumes is the vault's scrub's to find. |
| `head_determines_chain` | Two runs that verify from genesis to the same head are the same entries. |
| `checkpoint_pins_prefix` | A valid checkpoint pins the log up to it, every field and MAC, as its authors wrote it (the true log). |
| `walk_from_checkpoint_extends` | What a walk from a valid checkpoint accepts is the true log up to it, then entries that chain on, each its own hash and passing the walk's MAC check: the app's walk checks its own entries' MACs, the vault's its own, each the other's by place. |

## What is assumed

Nothing is assumed in a `sorry` or an `axiom`:
[`CheckAxioms.lean`](../formal/lean/CheckAxioms.lean) has Lean list what
every declaration of the proofs depends on, and fails on anything but Lean's
own three axioms (`propext`, `Classical.choice`, `Quot.sound`), a `sorry` or
a `native_decide` included. The cryptography is assumed as hypotheses of the
theorems that need it, each the standard property, idealised:

- **AEAD integrity** (`Envelope.Assumptions`): whatever opens under the KEK
  is a wrap the vault made, of a DEK, with its AAD; whatever opens under a
  DEK the vault wrapped is the value the app encrypted under it, against
  anyone who never held the DEK. The app, which encrypts, holds every DEK:
  this assumes it encrypts under each only the value it made it for. Each
  DEK encrypts one value; it may be wrapped several times, once a version,
  as a rewrap does. We do not prove AES-256-GCM has this property.
- **Collision resistance** (`Audit.Injective`): the entry hash is injective
  and never the genesis hash. This is the symbolic idealisation, stronger
  than collision resistance: a proof under it says an attacker must find a
  SHA-256 collision.
- **Unforgeability** (`Audit.Signed`): a checkpoint that verifies is one the
  vault signed, over a prefix of the log as it was.
- **MACs**: the chain's proofs take each entry's MAC check as given
  (`macOk`): whichever the walk makes, the app's of its own entries or the
  vault's of its own, each author checking its own over the same stretch.
  Who can make one is HMAC's property.
- **About the data**: an environment's id is never `""` (`NoBlankEnv`), and
  contexts are well formed, as `checkContext` makes them.

## How the model is tied to the code

`scripts/formal-lean.ts` draws cases from a seeded generator over a small
world (two projects, their environments, a fork, a personal config, ids no
row has) that meets every branch: edited and invalid roles, custom roles,
protected environments and `*`, credentials of 0.10 and of before, services,
contexts of both envelope formats, tampered chains, holders with no policy, scope grants with no project, and names a plain object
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
| `verifyEntries` | 2,000 | `@coffre/core/audit`, 0.14's chain, real keys and hashes |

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
- **Freshness.** Rolling back the log and all its checkpoints together needs
  no key.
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
