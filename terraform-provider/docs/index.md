---
page_title: "coffre provider"
description: |-
  Writes coffre secrets and configuration from Terraform and OpenTofu, and keeps no value or credential: not in state, a plan or a log.
---

# coffre provider

Manages [coffre](https://github.com/erwinkn/coffre) secrets and configuration:
keys and their values (`coffre_secret`), environments (`coffre_environment`),
grants (`coffre_grant`), service accounts (`coffre_service_account`), and their
trust bindings (`coffre_trust`). Secret values go in a write-only attribute:
Terraform sends them to coffre and keeps them nowhere, not in state, a plan or
a log. It needs Terraform 1.11 or OpenTofu 1.11 at least.

The provider has two ways to sign in:

- **As a service account** (`token` or `oidc`): by a service account's token,
  or, in CI, with the run's ID token, which it trades for a credential of five
  minutes, renewed as it runs (`coffre_trust` or `coffre trust` binds the
  service account to the workflow). Use this for `coffre_secret`,
  `coffre_environment` (other than taking protection off), and `coffre_grant`.
  For `coffre_secret`, the account needs `secret.write` to write keys,
  `secret.archive` to destroy them, and to list the environment: the built-in
  `maintainer` role holds all three.
- **As a person** (`session = true`): by the session `coffre login <url>` saved
  in `~/.coffre/credentials.json` (read once, never written, and kept nowhere).
  Required by `coffre_service_account`, `coffre_trust`, and taking `protected`
  off a `coffre_environment`: apply those from a configuration of their own
  that CI does not apply.

## Example

```terraform
provider "coffre" {
  url  = "https://secrets.acme.example"
  oidc = { service = "terraform" }
}
```

For service accounts and their trust bindings, sign in with your own CLI
session:

```terraform
provider "coffre" {
  url     = "https://secrets.acme.example"
  session = true
}
```

Declare every variable that holds a value or a credential `ephemeral = true`:
a saved plan keeps any other variable's value, sensitive or not.

## Schema

### Required

- `url` (String) The instance's URL, such as `https://secrets.acme.example`: https, or http on loopback.

### Optional

Give exactly one of `token`, `oidc` or `session = true`. All provider attributes must be known at plan time.

- `token` (String, Sensitive) A service account's token (`coffre_svc_…`). Give this, `oidc` or `session`.
- `oidc` (Attributes) Sign in with the CI run's ID token, traded for a credential of five minutes, renewed as it runs. Give this, `token` or `session`.
  - `service` (String, Required) The service account, `terraform` or `token:terraform`, whose trust binding takes this run.
  - `id_token` (String, Optional, Sensitive) The run's ID token, for the instance's URL as its audience. It serves one exchange, so one run: `terraform plan -out`, or the apply of a saved plan. Left out in GitHub Actions (`permissions: id-token: write`), the provider asks the runner for a fresh one each time it needs one.
- `session` (Boolean) Sign in as the person whose session `coffre login <url>` saved for this `url`, in `~/.coffre/credentials.json`: read, never written, and kept nowhere. The only sign-in `coffre_service_account` and `coffre_trust` take. Give this, `token` or `oidc`.

The provider reads no environment variable of its own. In GitHub Actions it
reads the runner's `ACTIONS_ID_TOKEN_REQUEST_URL` and
`ACTIONS_ID_TOKEN_REQUEST_TOKEN`, as coffre's CLI does.
