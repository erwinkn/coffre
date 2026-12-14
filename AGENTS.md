# AGENTS.md

`coffre` is a pnpm monorepo secrets manager, shipped as packages a deployment imports
and configures in code: `packages/server` (`@coffre/server`: `/api`, sign-in,
its queries in `src/db`; `/cloudflare` and, once Node returns, `/node` entry
points; the optional plugins a deployment adds, in `src/plugins`), `packages/db` (`@coffre/db`: the Drizzle schema for Postgres, its
migrations and migrator, the dialect helpers, and the connections, Hyperdrive's
included), `packages/ui` (`@coffre/ui`: the TanStack
Start pages as a library, route options a deployment's own Start app mounts as file
routes, and `@coffre/ui/vite`, the Vite plugin its build adds), `packages/vault` (`@coffre/vault`: keys, grants, members, its
entries in the shared log), `packages/client` (the typed API client the CLI and UI call), `packages/cli`
(`coffre`, including `coffre init`), `packages/conformance` (`@coffre/conformance`:
`coffre-conformance`, which boots a deployment and holds it to what it must never do,
and the dev IdP, `@coffre/conformance/idp`, the local stand-in for Cloudflare Access,
GitHub and OIDC), and `packages/core` (`@coffre/core`: access rules, the log's Merkle trees,
envelope encryption, vault keys, identity and sign-in, and the contract between server and
vault in `src/vault.ts`). `examples/workers` and `examples/node` are deployments,
exactly what `coffre init` writes (a test diffs them); each one's `app/` is a
conventional TanStack Start app, built once by Vite, whose file routes
(`app/src/routes/`, and the generated `routeTree.gen.ts`, committed) mount coffre's
route options (`@coffre/ui`, `@coffre/server/routes`), whose `start.ts` adds coffre's
middleware (`@coffre/server/start`), and whose server entry hands each request coffre as
its context (`docs/architecture.md`, "The UI"); on Node, srvx runs the built app. `dev/` holds what only the dev
loop uses and nothing ships: `dev/start.sh` (`pnpm dev`), the deployment it runs, the
dev IdP's launcher (`dev/idp`) and the seed. `scripts/` holds what dev, tests and CI share. The root `README.md` and the
`package.json` scripts are the source of truth for commands; this file only adds what
they leave implicit.

## Packages

A package imports another only by name (`@coffre/core/vault`, never
`../../core/src/vault.ts`); the `coffre/package-imports` lint rule holds every
`src`, `test` and `scripts` to it, so each package builds, ships and can be
internalized into a deployment on its own. The `@coffre/*` dependencies are
`workspace:*` and every package carries one version: `pnpm bump <version>` moves
them all, the examples' pins and their `pnpm-lock.yaml` specifiers, heads
`CHANGELOG.md`'s `## Unreleased` notes `## <version> (<date>)` under a new,
empty `## Unreleased`, and says whether any dependency the release pins is
younger than the week deployments wait, for the release notes. A release is
that bump, a commit and a PR, with no `pnpm install` or hand edit: its diff is
exactly what Validate's version-only fast path accepts. `pnpm check:pins`
fails on any drift, including the examples' `packageManager`, which must be
the workspace's pnpm.

Every package's `exports` lists a `coffre:source` condition first, pointing at
`src/*.ts`. Inside the workspace, dev, tests and typecheck turn it on and read the
other packages' sources: `tsconfig.base.json` (`customConditions`), Node
(`--conditions=coffre:source`, in every test script and in `pnpm coffre`), and
`dev/deployment/app/vite.config.ts` (every Vite environment). Builds leave it off and read each
other's `dist/`, in pnpm's dependency order, as `dev/deployment` and the examples
do in their typecheck, like any deployment. Published, the condition is inert.
Running a package's `.ts` with plain `node` outside those scripts needs the flag.

## Setup

**Toolchain.** Node **>= 24**, pnpm 12.18.0 (via corepack), and Bun pinned in `.tool-versions` (`scripts/install-bun.sh` verifies its SHA-256 and installs it into `~/.bun/bin` for `bun lint` / `bun fmt` / `bun check`). Node 24 is a hard requirement
for workspace source, not just an `engines` field: the CLI, dev IdP, migrations, and the
`node --test` suite all execute TypeScript source (`*.ts`) directly with plain `node`,
which relies on native type-stripping (default only in Node 23.6+/24). The
published CLI is bundled JavaScript targeting Node 20 and runs on Node >= 20, as
does the published client (built for Node 20, no dependency); this does not relax the
workspace's or deployments' Node 24 requirement.
`pnpm install` itself is version-agnostic.

**Database.** Postgres runs in Docker via `docker compose` on **:55432** (owner
`coffre_owner`, restricted runtime logins `coffre_runtime` for the app and
`coffre_vault_runtime` for the vault). The running app and all the
DB-backed tests need it up. Export `COMPOSE_PROJECT_NAME=coffre` whenever you invoke
`docker compose` directly. A Postgres of your own, beside the shared one, is a
project and a port of its own: `COMPOSE_PROJECT_NAME=coffre_mine
COFFRE_POSTGRES_PORT=56432 pnpm test` starts it, and every script, test and
fixture connects to that port; `ensure-postgres.sh` refuses a project already
up on another.

`scripts/ensure-postgres.sh` reuses a healthy or initializing container and
serializes cold starts across worktrees with the host's advisory lock
(`flock` on Linux, `lockf` on macOS), then starts with `--no-recreate`. CI reserves 55432 from Linux's outgoing port allocation before
package downloads; the port is inside the default outgoing range. The
reservation script is CI-only and does not change a developer's host.

**Run the stack.** `pnpm dev` brings up Postgres + dev IdP (:8081) + coffre (:3000) +
seed data. It runs `dev/deployment/`, shaped like `examples/workers` (`app/`, a
Start app, and `vault/`), under `vite dev`, with the vault as an auxiliary Worker
beside the app and no port of its own. Its routes are files, as the examples', and
its root renders the Agentation toolbar. `dev/deployment/app/vite.config.ts` resolves
every `@coffre/*` import, the config's own included, to its sources through
`coffre:source`, so an edit to any package, a page or a route hot-reloads without a
build. The vault keeps its members, grants and log entries in the same
Postgres database, through its own login and Hyperdrive binding. Each
`pnpm dev` drops that database and the Workers' local storage, the signer's
with it (`dev/reset.mjs`), so the two start over together; the seed then
fills them through the API. A second stack on the same Postgres therefore
needs its own `COFFRE_DEV_DATABASE` and `COFFRE_STATE_DIR`: starting one
drops and recreates the database it names, and empties that storage. `COFFRE_DEV_PORT`, `COFFRE_DEV_IDP_PORT` and `COFFRE_DEV_DATABASE` run a
second stack beside the first, and `COFFRE_DEV_PUBLIC_URL` and `COFFRE_DEV_IDP_PUBLIC_URL`
sign in to it through a tunnel (see `dev/start.sh`). Sign in at
`http://127.0.0.1:3000/login`, through either button (the dev IdP plays GitHub and
an OIDC provider), as `admin@acme.example` (the Owner) or any of the seeded
personas; the seed signs in the same way. CLI: `pnpm coffre <cmd>` from the root;
`pnpm coffre login http://127.0.0.1:3000` once, a device login approved in the
browser, and its session is the default after.

**Config is code.** The packages read no environment variable of their own; a
deployment passes everything to `createCoffre(…)`, `vault(env => …)` or
`serveVault({…})`. The CLI reads none either. Flags configure: the session flags,
before the command (`coffre --url … --service … export …`), say which instance and,
for a CI run's ID token, which service. A secret is never a flag or an argument: the
command asks for it at a hidden prompt, or reads it from stdin when that is no
terminal (`packages/cli/src/secret.ts`); a CI run signs in with `coffre login <url>
--token` and the like, which save its session. The env vars left are `DATABASE_URL` for `coffre-server
migrate`, the platforms' own the CLI uses (GitHub's `ACTIONS_ID_TOKEN_REQUEST_*`,
`GITHUB_ENV`), and the dev and test tooling's (`COFFRE_DEV_*`, `COFFRE_STATE_DIR`,
`COFFRE_TEST_DATABASE`, `COFFRE_POSTGRES_PORT`, `COFFRE_CLIENT_NODES`). Don't add another to a package or the
CLI.

**Upgrades from 0.14.** Finish adoption with a 0.16 vault and verify a new
backup before moving to 0.17 (`docs/restore.md`). The 0.17 vault refuses
unfinished upgrades. Use `owners` in the vault configuration. The old
`bootstrapOwners` and `rootAdmins` fields are rejected.

**Migrations: expand, then contract.** A deployment runs `coffre migrate` in
its pipeline, before it deploys (with Workers Builds, both Workers' builds
do), so each migration first meets the previous release's code, and must
work with it: the old code serves on the new schema until the deploy. The
new code never meets the old schema: below its migrations, the app answers
everything but `/livez` and `/readyz` with 503 `migrating`, at one door
(`respond` in `packages/server/src/app.ts`), so no code checks whether a
migration has run. So a migration adds: tables, columns that are nullable
or have a default, indexes, grants. A migration that makes a table grants
`SELECT` on it to `coffre_backup`, by name, as it grants `coffre_app`;
`pnpm test:schema` fails on a table the backup cannot read. What removes or tightens (dropping or
renaming a table or a column, NOT NULL on an existing column, a narrower
check or type, a unique or foreign key the old code may break) ships one
release after the code stops using it. 0.4.0 is a clean break: one baseline,
for new databases only, and no code for earlier releases'
deployments or data. `pnpm test:compat` holds the newest release to this
checkout's schema, through that release's own conformance, in CI on every
change; it was off for 0.4.0, which had no earlier release on its schema,
and is off again for 0.16.0, which upgrades 0.14 in place and offline, so
0.14's code never serves on 0.16's schema: the job passes, saying why,
while npm's newest `@coffre/cli` is below 0.16.0, and holds 0.16.0 from
0.16.1 on, by itself.

**Transactions and the vault.** The app's database login only reads: the
vault writes every row and every log entry, so the app opens no transaction. A vault change reads its rows in
a short transaction of its own, then, with none open, runs its `check` (a
signature, asynchronous on Workers) and decides synchronously on what it
read, and writes its rows and its entry in one more. Each is `bounded` in
`packages/vault/src/change.ts`: its lock waits and run are capped, and
nothing is awaited inside it. A row read that moved by the write starts the
change over.

**Reviews.** coffre's adversary can write any row of its database but holds
none of the vault's keys. A
finding that needs that write access is not a P1 or a P2: an edge case in
which someone with database access can cheat is accepted, and work continues.

**What an isolate keeps.** On Workers, every call opens its own database
and its I/O belongs to it; the isolate keeps state between calls (the vault's
prepared state, config caches). Keep only settled values there, never a
pending promise: a call that awaits another call's in-flight work is
cancelled as hung on Cloudflare when that call goes, which local workerd
does not reproduce. The vault makes its prepared state from its
configuration alone, with no I/O, and remembers a use's rows only once it
has read them (`packages/vault/test/workers.test.ts`).

**One connection per call.** On Workers, each app request and each vault
call has one Postgres client through Hyperdrive (`HyperdrivePool` in
`@coffre/db`), connected on its first query. Its queries take turns on it,
and a transaction holds it from BEGIN to COMMIT. So code inside a
transaction queries through its `tx`, never the database: a query on the
database would wait for the transaction, which waits for it. `createDatabase`
refuses one at once, on Node too, so the suites catch it: each transaction's
work runs in an `AsyncLocalStorage` naming it, and a query or a transaction
asked of its pool from there throws `QueryOutsideTransaction`. A call that
opened several Hyperdrive connections at once was now and then cancelled
as hung on Cloudflare (`packages/vault/test/workers.test.ts` counts them).
A request asks the vault about its caller once: a page's render checks its
credential once for all its API calls (`pageClient`), and a read of values
is one `use`, which asks it again: the vault's own memory of a use's rows
(`memorySeconds`) is the only one.

**Tests / checks.**
`Validate` runs the full CI suite except for a proven, synchronized version
bump. `scripts/version-only.mjs` compares Git objects and rejects any edit
beyond package versions, example pins, their lockfile specifiers, the
Action's literal CLI pin and the release notes' heading for the new version.
The detector and gate tests run even on that fast path. Parse errors or an
unsupported diff select full validation.

- `pnpm lint` runs Bun's type-aware linter (`bunfig.toml`, `flavor = "oxlint"`, `typeAware = true`), enforcing strict types, exhaustive switches, async correctness, React/JSX rules in `packages/ui`, Coffre's boundary plugins (`scripts/lint/coffre.mjs`), plain control flow and `comments/allowlist`. Keep only licenses, directives, `// Issue: https://github.com/…`, or up to two lines of `// Safety: …` beside a necessary assertion or `// External(party): …` for a surprising external constraint. See `bunfig.toml` for parties. Fix violations in code. `pnpm lint:debt` (`scripts/lint/debt.mjs` + `scripts/lint/debt.toml`) ratchets changed lines against non-const type assertions, non-null assertions, unsafe `any` flows, deprecated calls and hot-path `await` in loops.
- `pnpm test` = lint + migrate a scratch template + `node --test --test-concurrency=4`.
  Each file gets a private Postgres clone; cases within a file remain
  sequential and reset per test. Templates and clones are removed after the run.
  `COFFRE_TEST_DATABASE` sets the scratch name prefix; a random suffix isolates
  simultaneous runs and other checkouts sharing compose Postgres. `pnpm test:schema`
  still recreates the exact database it names. Needs Postgres. While 0.16 is
  moved in, it runs every test file but those `packages/server/tsconfig.json`
  excludes, 0.14's that do not build yet (`scripts/test-files.mjs`), which
  `pnpm typecheck` skips too: each area's move takes its files off the list.
- `pnpm test:schema` verifies both runtime logins' privileges. It also runs the
  full migration as a non-superuser owner in a disposable Postgres cluster,
  checks TLS trust and hostname verification, and runs `coffre setup` against
  another disposable cluster (`scripts/test-setup.sh`), as its superuser and
  as such an owner: setup makes cluster-wide roles, so never on the shared
  one.
- `pnpm test:upgrade` upgrades a 0.14 database with a row of every kind to
  0.16, on a disposable
  cluster, since it sets the runtime logins NOLOGIN, which are the cluster's;
  then requires that database, one migrated from nothing and one made from
  `schema.ts` alone to have the same schema. It also checks that the current
  vault refuses the unfinished upgrade and adopts a fresh database. It needs Docker.
- `pnpm build` builds every package in dependency order (core and client first). The
  UI builds as a library, `vite build`, each page a module of its own
  (`@coffre/ui/pages/<name>`), which the examples' file routes name, and Start splits. Core's tests
  use conformance's dev IdP, and conformance runs the CLI, which bundles core,
  db and the vault's offline checks, so the graph has a cycle, which pnpm
  refuses inside one run. The script names the order instead, a run each:
  core and client, then db, then the vault, then the CLI, then the rest. The CLI's build fails on an import it cannot
  resolve rather than ship it. Conformance, the examples' typecheck and
  `test:consumer` want it first.
- `pnpm conformance:workers` / `pnpm conformance:node` run an example's own
  `pnpm conformance` (`docs/conformance.md`), on ports 3082 to +2; add `--port <n>`
  for another three. Each first builds the example's app with its own Vite, as it
  deploys; Workers then runs `app/dist/server/wrangler.json`, which wrangler does not
  bundle again, behind an entry of the harness's own that reads an unread request
  body (locally, wrangler fails the next request otherwise; coffre never waits on one). Each needs Postgres and makes its own
  `coffre_conformance_<hex>` database, dropped after, each component through its own
  login; Node runs the built app under srvx, as its `pnpm start`. Each holds the build's client
  files to holding no server code (`packages/conformance/src/bundle.ts`): a deployment's
  own build no longer checks. A check that fails prints what it saw, then the processes'
  output. 0.16.0 ships for Workers only: until `@coffre/server` exports `./node` again,
  Node conformance and the packed consumer's `node` leg pass in CI with a notice
  (`scripts/node-ships.mjs`), `pnpm typecheck` skips `examples/node`, and
  `pnpm conformance:node` and `pnpm bench:node` fail.
- `pnpm test:compat [--release <v>] [--schema <v>]` installs
  the newest release of this checkout's minor line from npm as `init` writes it, has its own conformance
  migrate with this checkout's migrations, and requires it conformant; then
  requires a synthetic destructive migration to fail it. `--schema` applies a
  published version's migrations instead, to check past releases. It needs
  network and Postgres. Workers only: the newest release's Node deployment
  runs on SQLite, which this checkout no longer migrates. CI runs it only
  once a 0.16 release is on npm ("Migrations: expand, then contract").
- `pnpm test:consumer [--kind workers|node] [<dir>]` packs the eight packages, runs the packed CLI's
  `init` for both kinds (Workers alone until `@coffre/server` exports `./node`) outside the workspace, diffs them against the examples,
  installs the tarballs (pnpm overrides, no workspace links), then typechecks,
  builds and runs conformance on each. It also loads and calls the packed
  client, which declares Node >= 20, with each Node `COFFRE_CLIENT_NODES`
  lists (`scripts/client-smoke.cjs`; the current one when unset; CI names 20,
  22 and 24). It needs network for third-party packages.
- `pnpm test:image` builds the CLI's image (`packages/cli/Dockerfile`) from
  this revision's packed CLI for linux/amd64 and linux/arm64, then runs the
  native one: `--version`, its non-root user, and `coffre serve` on a
  read-only root against the fake coffre on the host's network
  (`packages/cli/scripts/image-smoke.ts`). It needs Docker on Linux and
  removes its images. The release builds the same Dockerfile from npm's
  tarball and pushes it to `ghcr.io/erwinkn/coffre-cli`.
- `pnpm bench:workers` / `pnpm bench:node` (after `pnpm build`) boot an example as
  conformance does, on ports 3182 to +2, and print the CPU each hot path costs, cold (a
  new isolate or process) and warm, read from Linux's per-thread counters: on Workers,
  the workerd that runs both Workers, not wrangler's own; on Node, the server and the
  vault apart. `--entries` and `--members` grow the instance first. Workers' Free plan
  gives an invocation 10 ms of CPU; `request-cost.test.ts` holds a request's
  statements and rows to the same however the instance grows.
- `pnpm formal` / `pnpm formal:quint` (`scripts/formal-quint.sh`) typechecks
  the 0.16 Quint protocol models (`formal/quint/change.qnt`, `log.qnt`,
  `rotate.qnt`, `enrollment.qnt`, `use_memory.qnt`) with the pinned
  `@informalsystems/quint`, verifies positive runs and negative mutations (each
  protection off must violate `safe`), and replays generated ITF traces against
  real Postgres (`packages/vault/test/replay-change.ts`, `replay-log.ts`,
  `replay-enrollment.ts`) and `UseCacheMachine`
  (`packages/vault/test/replay-use-memory.ts`). It needs Postgres and runs in
  CI on every change (`docs/formal.md`).
- Pure-TS deterministic simulation tests (Tier 3A DST) in
  `packages/vault/test/dst-simulation.test.ts` and
  `packages/client/test/workload-dst.test.ts` drive `UseCacheMachine`,
  `SignerCore`, and `WorkloadSessionMachine` across 17,000+ seeded steps with
  clock jumps, DB outages, crashes, tampering, and retries.
- `pnpm formal:lean` checks the Lean proofs in `formal/lean` (`docs/formal.md`,
  "Proofs in Lean") and holds their model to `@coffre/core/access`, the AAD
  and `@coffre/core/log` on about 200,000 generated cases (`--long`,
  `--seed=<n>`).
  It uses elan's Lean if it is the pinned release, or downloads that release
  once, checked against its SHA-256. A change to any of those rules changes
  `formal/lean` in the same pull request, or the cases disagree.
- `pnpm lint`, `pnpm check:pins`, `pnpm check:contrast` and `pnpm check:docs`
  (every path, script and link the docs name exists) do not need Postgres.
- `scripts/restore-drill.sh` (after `pnpm build`) backs up a seeded Workers
  stack with `coffre backup` as the backup login, checks the backup with
  `coffre verify backup --keys`, and refused under a wrong vault key,
  restores it with `coffre restore --keys`, and checks it came back under a
  signer whose storage is new, which goes on from the backup's head with no
  finding (it waits a minute for the first check), then the wrong-KEK case,
  on ports 3400 to 3402 and 8481 and four databases it creates,
  `coffre_drill_<random>` and the same with `_check`, `_wrong` and
  `_restored` (`COFFRE_DEV_PORT`, `COFFRE_DEV_IDP_PORT`,
  `COFFRE_DRILL_DATABASE` names the prefix; `docs/restore.md`). The CLI runs
  `pg_dump`, `pg_restore` and `psql` of the compose server's major version,
  from `postgres:16.16`'s image, a release whose `psql` it accepts, and the drill drops the databases it made, and no other, and stops
  its processes and the tools' containers, named for the run, however it
  ends. `packages/cli/test/backup.test.ts` runs
  the commands against a database the vault wrote, and needs `pg_dump`,
  `pg_restore` and `psql` of the server's major version on PATH (CI's
  runner has Postgres 16's): it skips without them.
- `pnpm typecheck` covers every package, `dev/deployment` and both examples. It does
  not need Postgres, but on a fresh checkout it fails until `pnpm build` has run:
  that writes the `dist/` the deployments typecheck against. It runs them in no
  order (`--no-sort`): none needs another's, and pnpm refuses the cycle in a
  sorted run.
- Run an example's scripts from the root, `pnpm --filter coffre-workers <script>`, not
  with `--dir`: each example has its own `pnpm-workspace.yaml` (as `init` output
  needs), so pnpm would treat it as a separate, uninstalled workspace.

**Dependencies.** `pnpm install` enforces exact pins, `ignore-scripts`, and a 7-day
`minimumReleaseAge` (`pnpm-workspace.yaml`). Add deps with `pnpm run add:dep`
(`--save-exact`), never a bare `pnpm add` (it writes caret ranges).
The examples pin `@coffre/*` at the packages' version, and `linkWorkspacePackages` links
them to the workspace; `pnpm bump` keeps them in step. `@coffre/ui`'s peers (React, react-dom,
TanStack Router, Start, Query, its SSR integration, and Vite) are exact pins too, and
each example pins them at exactly those versions: `pnpm check:pins` fails on drift, as
does a deployment's own build (`@coffre/ui/vite`), and `coffre update` moves them with
coffre's packages. `@coffre/server` peers on the same TanStack, and both depend on
`@tanstack/router-core` at the version react-router does: their declarations import
it, and a copy of its types would lack react-router's additions (`check:pins`). The same `minimumReleaseAge`
is in each example's `pnpm-workspace.yaml`, so in every deployment `init` writes,
with `@coffre/*` exempt so that a coffre fix is not held back a week.

## Cursor

The Cloud Agent environment is defined in-repo by `.cursor/environment.json` and
`.cursor/Dockerfile` (Node 24 via nvm, pnpm 12.18.0 via corepack, and a Docker engine set
up for the nested VM). Two things worth knowing:

- **Docker and Postgres** come up each boot via `.cursor/start.sh`
  (`sudo service docker start`, then compose Postgres). PID 1 is tini, not
  systemd; the SysV script is what actually starts dockerd. Snapshot compose
  containers are dead until recreated. `/var/run` is not a symlink to `/run`
  here; snapshots and `service docker start` can leave it `0700`, so the
  script `chmod 755`s it *after* the daemon is up or `ubuntu` cannot see
  `docker.sock`. If `docker info` fails or `:55432` is down, re-run that
  script. Web and the dev IdP are started by `pnpm dev`, or by hand.
- **Node on PATH.** The Cloud runtime injects its own Node 22 ahead on `PATH`, so the
  image prepends the nvm-managed Node 24 in `~/.bashrc` (above the stock interactive-guard
  early return, since the runtime sources it for non-interactive shells too) and in
  `/etc/profile.d`. If `node -v` ever shows 22, that prepend did not run.
