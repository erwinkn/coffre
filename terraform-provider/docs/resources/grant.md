---
page_title: "coffre_grant Resource - coffre"
description: |-
  One member's role at one place: a project or one of its environments.
---

# coffre_grant (Resource)

One member's role at one place—either a whole project or one of its
environments. coffre keeps one grant per member per place, so this manages that
grant and leaves every other grant alone.

```terraform
resource "coffre_grant" "deploy_prod" {
  member      = "token:deploy"
  project     = "billing"
  environment = "prod"
  role        = "maintainer"
}

resource "coffre_grant" "bo_billing" {
  member  = "user:bo@acme.example"
  project = "billing"
  role    = "viewer"
}
```

- **Create** grants the role only where the member holds none at that place: a
  grant made by hand is never taken over unseen and must be imported instead.
- **Update** changes `role` (or clears an external expiry) in place, and only
  over the grant the plan saw: if anyone changed or revoked the grant after the
  plan was made, the apply is refused and changes nothing.
- **Drift:** if an end (`until`) was set on the grant outside Terraform, the
  plan shows it and apply makes the grant standing again. If the caller cannot
  see the member's grants or does not manage access (`grant.manage`) at that
  place, refresh fails and keeps the state rather than treating an unseen grant
  as revoked.
- **Destroy** revokes the grant at that place.

## Schema

### Required

- `member` (String) Who holds the grant: `user:<email>`, in lowercase as coffre keeps it, or `token:<name>` (at most 256 UTF-16 code units, with no spaces or control characters, and the name after the prefix cannot start with `:`). Must already be a member: a person once let in, or a service account once set up. A change replaces the resource.
- `project` (String) The project's slug. A change replaces the resource.
- `role` (String) The role's id: one coffre ships, such as `viewer`, `developer`, `contributor` or `maintainer`, or a custom one (lowercase letter, then 1 to 31 lowercase letters, digits or `-`).

### Optional

- `environment` (String) The slug of one of the project's environments. Left out, the grant is on the whole project. A change replaces the resource.

### Read-Only

- `id` (String) `<project>/<member>` for a project grant, or `<project>/<environment>/<member>` for an environment grant, such as `billing/prod/token:deploy` or `billing/user:bo@acme.example`.
- `until` (String) An end someone set outside Terraform, as coffre lists it. A grant Terraform owns has none: the plan sets it to `null` and makes the grant standing again.

## Import

```shell
# Environment grant: project/environment/member
terraform import coffre_grant.deploy_prod billing/prod/token:deploy

# Project grant: project/member
terraform import coffre_grant.bo_billing billing/user:bo@acme.example
```
