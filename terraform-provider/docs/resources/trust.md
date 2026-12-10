---
page_title: "coffre_trust Resource - coffre"
description: |-
  One of a service account's trust bindings: which CI runs or workloads sign in as it.
---

# coffre_trust (Resource)

One of a service account's trust bindings: which CI runs, or which workloads,
sign in as it by the ID token their platform signs. Applied by a person
(`session = true` in the provider block, after `coffre login <url>`): signing
in with `token` or `oidc` is refused at plan, refresh, apply, destroy, and
import.

```terraform
resource "coffre_trust" "deploy_main" {
  service = coffre_service_account.deploy.member
  profile = "github"
  claims = {
    repository_owner_id = "9919"
    repository_id       = "41532"
    workflow_ref        = "acme/api/.github/workflows/deploy.yml@refs/heads/main"
    ref                 = "refs/heads/main"
  }
  events = ["push", "workflow_dispatch"]
  label  = "deploy on main"
}

resource "coffre_trust" "workload" {
  service = coffre_service_account.deploy.member
  profile = "custom"
  issuer  = "https://issuer.acme.example"
  claims  = { project = "2" }
  claim_prefixes = {
    sub = "org/1/project/2/"
  }
  policy = {
    repeats       = true
    session_hours = 4
    token_minutes = 120
  }
}
```

- **Create** binds the service account (which must already exist as a live
  service account, such as a `coffre_service_account`). coffre draws the
  binding's `id` and seals its `scope`.
- **Update:** coffre never edits a binding. Changing `service` replaces the
  resource (destroy, then create). Changing any other attribute makes a new
  binding in place of the old one in a single atomic call, so `id` changes and
  the old binding ends. If the old binding was removed or replaced in coffre
  after the plan was made, the apply is refused and changes nothing.
- **Refresh:** if the signed-in person does not manage the service account,
  refresh fails and keeps the state. If the binding or service account is gone,
  it is removed from state so the next plan makes it again. Refresh updates
  `scope` so a renamed project or environment appears under its current slug.
- **Destroy** removes the binding, and everything it issued ends.

## Schema

### Required

- `service` (String) The service account it signs in as, `token:<name>`: a `coffre_service_account`'s `member`. A change replaces the resource.
- `profile` (String) Whose tokens it takes: `github`, `github-reusable`, `github-reusable-organization`, `gitlab`, or `custom` (CI bearer profiles, or workload bindings when `policy` is set); or a workload platform: `kubernetes`, `gcp`, `azure`, `fly`, `vercel`, or `aws`.
- `claims` (Map of String) The claims a token must carry, each matched to its exact non-empty value, such as `{ repository_id = "41532", ref = "refs/heads/main" }` (no null values). Each profile requires specific claims (coffre says which). Put GitHub's `event_name` and GitLab's `pipeline_source` in `events`, not here, and do not repeat a key that is in `claim_prefixes`.

### Optional

- `issuer` (String) The issuer's URL (non-empty when given). Left out, uses the profile's default: `https://token.actions.githubusercontent.com` for `github`, `github-reusable`, and `github-reusable-organization`; `https://gitlab.com` for `gitlab`; `https://accounts.google.com` for `gcp`; `urn:coffre:aws` for `aws`. Required for `custom`, `kubernetes`, `azure`, `fly`, and `vercel`.
- `events` (Set of String) What may start the run, one or several values (non-empty set, no null values): GitHub's `event_name` (`push`, `workflow_dispatch`, …) on `github`, `github-reusable`, and `github-reusable-organization`, or GitLab's `pipeline_source` on `gitlab`. Refused on any other profile.
- `claim_prefixes` (Map of String) A `custom` binding's claims matched by their start, ending with `/`, `:`, `|`, or `.`: `{ sub = "org/1/project/2/" }`, for an issuer whose `sub` names each run (no null values, and no key also in `claims`). Refused on any profile other than `custom`.
- `scope` (Map of String) What its credentials reach, keyed by place (`project` or `project/environment`) to role id, within what the service account holds (at least one entry, no null values). coffre seals it on the binding when it makes it: left out on create, it seals what the account holds then; left out on an update that replaces the binding, it seals what the previous binding reached and the account still holds, so a change never widens scope. A grant given to the account later is not in it: set `scope` explicitly to reach it.
- `label` (String) A non-empty label shown beside the binding in coffre.
- `policy` (Attributes) Makes a `github`, `github-reusable`, `github-reusable-organization`, `gitlab`, or `custom` binding a workload binding, for key-bound sessions at `/api/auth/workload` (even as `{}`); left out, it is a CI run's bearer binding for the provider's and CLI's `oidc` sign-in. A workload platform's binding (`kubernetes`, `gcp`, `azure`, `fly`, `vercel`, `aws`) is always a workload binding: left out, its policy is coffre's defaults. An instance that issues no bearer credentials (`useOnly`) makes every binding a workload binding.
  - `audience` (String, Optional) An `azure` binding's audience (non-empty), the exact one Entra puts in its tokens (required by coffre on `azure`, refused on other profiles).
  - `key_audience` (Boolean, Optional) The token's audience must name the session's key. Always true for `github`, `github-reusable`, `github-reusable-organization`, `gcp`, `fly`, and `vercel` (setting `false` on those profiles is refused). Never set beside `repeats`.
  - `sources` (Set of String, Optional) Between 1 and 16 CIDRs a session's client address must be within, with no host bits set past the prefix length, such as `162.220.232.0/24` or `2001:db8::/32` (no null values).
  - `session_hours` (Number, Optional) A session's hard end after its proof, in hours: `1` to `168`, `24` unless set.
  - `unsigned_uploads` (Boolean, Optional) A streamed upload no digest binds may go through a credential that takes one.
  - `repeats` (Boolean, Optional) A `custom` issuer hands out the same token until it expires: none is spent, each lives `token_minutes` at most, and the session ends at its `exp`. Never set beside `key_audience`.
  - `token_minutes` (Number, Optional) How long a repeating token may live, from its `iat` to its `exp`, in minutes: `1` to `1440`, `60` unless set, and only allowed beside `repeats = true`. A copy of a repeating token signs in until its `exp`, so this is how long a copied token stays useful.

### Read-Only

- `id` (String) The binding's id, drawn by coffre. Changes whenever the binding is updated.

## Import

```shell
# token:<name>/<binding_id>
terraform import coffre_trust.deploy_main token:deploy/0195a3b4-7c8d-7e9f-a012-3456789abcde
```

Import requires a person's session (`session = true`) who manages the service
account or runs the instance. Bindings that `coffre_trust` cannot represent in
full are refused on import—unsupported profiles (such as `enrollment` or
`cloudflare`), non-event claims with multiple values, uploaded issuer keys, or
a policy with `reads`—so a later change cannot remake them without what was
left out.
