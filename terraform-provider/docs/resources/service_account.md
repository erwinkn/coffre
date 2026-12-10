---
page_title: "coffre_service_account Resource - coffre"
description: |-
  A service account and every grant it holds, applied by a person.
---

# coffre_service_account (Resource)

A service account, and every grant it holds. Applied by a person
(`session = true` in the provider block, after `coffre login <url>`): coffre
lets no service account set one up, so signing in with `token` or `oidc` is
refused at plan, refresh, apply, destroy, and import. Terraform never makes or
keeps a static token for it: CI and workloads sign in as it through a
`coffre_trust`.

```terraform
resource "coffre_service_account" "deploy" {
  name = "deploy"
  grants = {
    "billing"  = "maintainer"
    "web/prod" = "viewer"
  }
}
```

- **Create** admits the service account with its grants in one call, and only
  when it is not active in coffre already: one already there is refused and
  must be imported.
- **Update** reconciles `grants` (and clears any external `ends`) in one call,
  guarding every added or changed grant against what the plan saw: if anyone
  changed those grants after the plan was made, the apply is refused and
  changes nothing.
- **Drift:** `grants` owns every grant the service account holds, so a grant
  added outside Terraform is drift and revoked on apply, and an external expiry
  shown in `ends` is cleared so the grant is standing again. Do not manage the
  same service account's grants with standalone `coffre_grant` resources. If
  the signed-in person does not manage the service account (cannot see every
  grant it holds), refresh fails and keeps the state rather than planning to
  revoke unseen grants.
- **Destroy** removes the service account: its grants are revoked, and its
  tokens, trust bindings and sessions are ended.

## Schema

### Required

- `name` (String) The service account's bare name, such as `deploy`: the member is `token:deploy` (`token:<name>` fits in 256 UTF-16 code units, with no spaces or control characters, and cannot start with `:`). coffre has no rename, so a change replaces the resource.
- `grants` (Map of String) Every grant the service account holds, keyed by place (`project` or `project/environment`) to role id: `{ "billing" = "maintainer", "web/prod" = "viewer" }`. At least one grant is required, and null values are refused: coffre admits a service account with its grants.

### Read-Only

- `id` (String) `token:<name>`.
- `member` (String) `token:<name>`, as `coffre_trust` and `coffre_grant` name it.
- `ends` (Map of String) Grants found with an end someone set outside Terraform, keyed by place, as coffre lists it. Always planned empty (`{}`): apply makes them standing again.

## Import

```shell
terraform import coffre_service_account.deploy token:deploy
```

Import requires a person's session (`session = true`) who manages the service
account or runs the instance.
