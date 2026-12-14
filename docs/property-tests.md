# Property tests

`pnpm test` includes the bounded Hegel properties under `node --test`.
`pnpm test:properties` runs just the properties that need no database: core's,
the CLI's and the server's pure ones (about 7 seconds).
`pnpm test:properties --long` runs 100 times as many generated cases (about 6 minutes).
`pnpm test:properties --long --seed=42` explores a different reproducible seed.
`pnpm test:properties:server` runs the database-backed ones (below), and
`pnpm test:properties:long` runs both sets long.

The default seed is 20261003. Each generated property's Node test name prints its seed.
Pass that exact number to `--seed` to replay it. Hegel prints the shrunk draws and
the original assertion on failure. Its example database is disabled, so an
old local failure cannot change what a seeded CI run explores. Budgets count
cases, not elapsed time. Key material is drawn by Hegel where an outcome
depends on it; where it cannot (the RSA and EC keys of the workload-token
properties, a pool made once a run, and `seal`'s data keys and IVs), it comes
from the host, and decides no outcome.

The `packages/core/test/access-properties.test.ts` target compares every permission across project and environment
places with an independent table transcribed from the README's role rules:
the instance roles inside their scopes, and the project roles of grants. It
also compares grant management, running the instance and making projects,
and that a scope written another way decides the same. Its boundary is
core's `Holdings`: the vault has already checked membership and filtered
expired grants. Service tokens hold the same grant permissions as people,
and no instance role.

The conversion target holds the vault's replacement of the grants on every
project of 0.4 (`convertEveryProjectGrants`) to an independent model of
what they gave: nobody ends up holding a permission they did not, at any
place, at any time, in a project made later included; and in the projects
there are now, they keep every permission they had, at any time, but what
the conversion names: a role it put on a project's environments instead,
on the project itself, and a role it says is lost.
Credential validity is checked before that boundary, not by core's `allows`.

## The shared domain

`scripts/properties/domain.ts` is Coffre's domain as Hegel generators, for
every package's properties: projects, environments, forks to three deep and
`@me` overlays, keys of each nature, references, a fork's removals, a policy an Owner
edited (roles, custom roles, instance roles, protected environments), scopes,
grants, personal tokens, service tokens and trust bindings. The generators
reuse core's built-in role and permission tables. The property tests still
compute expected decisions separately, and [Lean](formal.md#proofs-in-lean)
defines the built-in policy independently. Ids within a world
never repeat, though Hegel shrinks each towards zeros.
`packages/core/test/domain-properties.test.ts` holds every world it makes to
the database's keys and checks (`packages/db/src/schema.ts`), so a world the
database would refuse fails there first.

## More targets

Each file names its model and its sources in its header.

- **Access rules under any policy** (`access-rules-properties.test.ts`): every
  permission at every place, under edited and custom roles, protected
  environments and credentials of any kept columns, against the model;
  protecting an environment, losing a grant or narrowing a scope never widens
  anything; a personal token never holds more than its person now, nor more
  than they held when they issued it, in the column the place uses now (R15);
  a service token, no more than its account now and its role at issue; a
  person who does not manage access gives a service account nothing they do
  not hold, nor issues a credential reaching past themselves; who owns a
  project, that they hold everything in it, and that only a service
  credential reads sensitive values (R16, R30, R32); role definitions.
- **Envelopes and keys** (`envelope-properties.test.ts`): round trips; any
  change to the IV, tag, ciphertext, wrapped key, its claimed key or version
  fails to open; a value opened under another project, environment, secret,
  owner or sensitivity fails, the ids at the value's own AAD and the owner and
  sensitivity at the wrap's; the AAD is injective; rotation; the KMS
  encryption context; sign-in's sealed values, expiry to the millisecond.
- **Parsers and exports** (`dotenv-properties.test.ts`,
  `packages/cli/test/export-properties.test.ts`): dotenv round trips any
  value; shell exports evaluated by sh, dash, bash and busybox give back each
  value byte for byte and run nothing (sh and bash required, dash and busybox
  where installed); `$GITHUB_ENV` and its masks as the
  runner parses them; a parse problem never carries a value; the key-name
  patterns all agree; `coffre.json` and instance resolution.
- **Workload tokens** (`workload-token-properties.test.ts`): a token is
  accepted exactly when an oracle written from the token requirements and the JOSE RFCs
  accepts it, through alg confusion, kid games, embedded keys, respelled
  signatures and every time bound; uploaded key sets; binding claims; the
  Cloudflare Access verifier on a local JWKS.
- **SigV4 and the credential proxy** (`sigv4-properties.test.ts`,
  `credential-proxy-properties.test.ts`): the proxy's signer and presigner,
  and core's KMS signer, byte for byte against `@smithy/signature-v4`; the
  path an upstream is asked stays under the credential's base and `paths`
  whatever the encoding (`..;`, `%2e`, double encoding); redirects never
  followed or leaked; no CR, LF or NUL in a header; redaction the same
  however the body is split; private addresses in every spelling refused.
- **The Postgres tunnel** (`packages/server/test/tunnel-properties.test.ts`,
  `packages/cli/test/tunnel-properties.test.ts`): each real end, the Durable
  Object's `fromWebSocket` and the listener's `carry`, against a model of
  the other written from the design, over a simulated WebSocket whose
  schedule Hegel draws: every byte once and in order, nothing held past its
  bound, both ends finish, and a cheating peer gets its 1008 at the frame
  that cheats. Two files, as a server test may not import the CLI.
- **The workload gate** (`packages/server/test/gate-properties.test.ts`):
  a workload's gate
  against a reference written from the design: random requests with and
  without a proof or counts, clock steps both ways, restarts, and for a
  Durable Object's gate its writes and evictions; every answer must be the
  reference's. The reference keeps every proof taken across restarts, so a
  gate that took one twice disagrees. A small ceiling lets sequences reach
  `overloaded`. It needs no database, so `pnpm test:properties` runs it.

## Database-backed properties

`pnpm test:properties:server` runs these on one random scratch Postgres
database; `pnpm test` runs each on its private clone too.

- **Forks** (`forks-properties.test.ts`): random worlds of forks, a
  personal config, overrides, resets, references and dismissals, some
  restored, written as the vault's rows, resolve to the same keys listed
  and missed (the app's `resolveKeys`) and used (the vault's), each from
  the nearest environment that holds it live or dismissed it.
- **Request cost** (`request-cost.test.ts`): after any growth Hegel draws
  (writes elsewhere, other projects and forks, members, the reader's role
  flipped, protection, roles, references in, sensitivity, tokens), each
  route coffre serves, health and sign-in with the API's, makes the same
  calls to the vault and runs the same statements, and a caller reads the
  same rows of their own view, a page of a key's history among them, which
  each round grows. Postgres only.

*(Note: 0.14's `operations-properties.test.ts` and `natures-properties.test.ts`
were retired during the 0.16 vault rewrite; 0.16's vault and signer state
machines are instead exercised by Quint ITF trace replay via `pnpm formal:quint`
and dedicated vault tests.)*

## Native dependencies

Hegel 0.4.7 is an exact development dependency of core, server, the CLI and the
root, whose `scripts/properties/domain.ts` imports it. Tests load it under
`coffre:source`; shipped source and build entry points never import it.
No Vitest is used and install scripts stay disabled.

On Linux x64, Hegel loads `libhegel-linux-amd64.so` from the optional npm
package `@hegeldev/hegel-linux-x64` 0.4.7. It is libhegel 0.42.4, copied during
upstream packaging from the
[hegel-rust release](https://github.com/hegeldev/hegel-rust/releases/tag/libhegel-v0.42.4).
The installed library matches that release's SHA-256 sidecar:
`60fa1b48f83def125d0d6904bf4351c0022572b52be252ded756aab9e0990682`.

The npm registry publishes SLSA v1 provenance for both the JS package and
its platform package. The
[platform attestation](https://registry.npmjs.org/-/npm/v1/attestations/@hegeldev%2fhegel-linux-x64@0.4.7)
attributes packaging to `hegeldev/hegel-typescript` commit
`37b158df1e8455c8054db108f5c28f87ab827a83`, through its GitHub Actions CI workflow.
This identifies the npm packaging run, not an independent attestation of the
Rust binary's build. We inspected the published attestation payload and
compared the binary checksum; we did not independently verify its signatures
or reproduce the Rust build.

The lockfile resolves Hegel's FFI dependency to Koffi 3.3.1. Koffi declares
an install script, but its optional `@koromix/koffi-linux-x64` package supplies
the prebuilt Node addon. The native tests run with `ignoreScripts: true`,
without running that script or compiling Koffi.

## Database-backed properties (note on 0.14 operation sequences)

`pnpm test:properties:server` runs the database-backed property files above
(`forks-properties.test.ts` and `request-cost.test.ts`) against its own random
scratch Postgres database. `pnpm test:properties:server --long --seed=42` runs
ten times as many generated cases. Normal `pnpm test` includes each file with
its usual private database clone. The standalone command removes its scratch
data on exit.

## Every night

`.github/workflows/properties.yml` runs `pnpm test:properties --long` and
`pnpm test:properties:server --long` each night
on a fresh seed, and on demand with a seed to replay (Actions, Nightly
properties, Run workflow). The seed is printed first as a notice, and a
failure ends with an error naming it and the command that replays it
locally; Hegel's shrunk operations are in the step's log.
