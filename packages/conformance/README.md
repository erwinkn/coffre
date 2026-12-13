# @coffre/conformance

Checks a coffre deployment from outside: what it must never do, whatever
code it runs. `coffre-conformance workers|node [<dir>]` boots the deployment
in `<dir>` on its own keys and a scratch database, takes a handful of people
through it, and checks, among others, that no value leaks into any page,
table or log, that the vault logs each read and each stored version, and
that the signer reports tampering. Each kind takes
`--postgres <owner URL>`, `--runtime <coffre_runtime URL>` and
`--vault-runtime <coffre_vault_runtime URL>` on a local Postgres server;
it creates and drops its own database. Neither run uses the deployment's real database or keys. A running
instance is checked from outside by the CLI, `coffre verify instance`
(`@coffre/cli`), which the run takes too; see
[Against a running instance](https://github.com/erwinkn/coffre/blob/main/docs/conformance.md#against-a-running-instance).

`@coffre/conformance/idp` is the stand-in identity provider it signs in
with, which plays GitHub, an OIDC provider and Cloudflare Access, and a CI
platform that signs ID tokens for its runs.

## Waiting for the signer

The signer checks the database once a minute. The suite cuts the newest
change from the log, waits for the signer to name that cut and puts the
entry back before running the CLI. Later it does the same for the newest
use. Two separate alerts show that the alarm ran again. The final audit
page must prove both restored entries, including the first one now further
back in the log.

The four checks that need a row alert use separate people. Each finishes
its writes and its request before the next starts. Once all four are
waiting, the suite can cut the use. Each check waits for its own row by
table and ID. Even if its alert arrives early, it waits for the log entry
to go back before testing recovery. A recovery read could otherwise append
a newer use and hide the cut from the next check.

Part of [coffre](https://github.com/erwinkn/coffre), a secrets manager you
deploy as a small project of your own. Its eight `@coffre/*` packages are
released together, at one version. MIT licensed.
