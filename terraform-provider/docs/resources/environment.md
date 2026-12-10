---
page_title: "coffre_environment Resource - coffre"
description: |-
  One of a project's environments: one that holds nothing yet, or a fork that inherits another.
---

# coffre_environment (Resource)

One of a project's environments: one that holds nothing yet, or a fork that
inherits another environment of the same project.

```terraform
resource "coffre_environment" "prod" {
  project   = "billing"
  slug      = "prod"
  protected = true
}

resource "coffre_environment" "staging" {
  project = "billing"
  slug    = "staging"
  parent  = coffre_environment.prod.slug
}
```

- **Create** makes an environment only when its slug is not in coffre already:
  one already there—including an archived environment, whose slug coffre
  keeps—is refused; restore it in coffre if archived, then import it. When
  `parent` is set, the new environment inherits its keys until it holds its
  own (making a fork takes `secret.read` on the parent). If `protected = true`
  is set on a new unprotected environment, coffre makes it first and then
  protects it; if protecting fails, it is already saved in state—run
  `terraform untaint` rather than letting Terraform replace it.
- **Update** changes `protected` in place. `project`, `slug`, and `parent` are
  fixed once made and refused at plan rather than replaced: coffre keeps an
  archived environment's slug and has no call to change a parent. Taking
  protection off (`protected = false`) requires an Owner of the project signed
  in as themselves (`session = true`); a service account is refused at plan.
- **Refresh:** if the caller cannot see the project or only sees the
  environment by name (which does not say whether it is archived), refresh
  fails and keeps the state rather than dropping it. An archived or deleted
  environment is removed from state.
- **Destroy** archives the environment and its keys: coffre deletes one for
  good only for an Admin or Owner of the instance. Destroy is refused if
  another environment inherits from it or references its keys.

## Schema

### Required

- `project` (String) The project's slug (a lowercase letter or digit, then up to 62 more or `-`). Fixed once made: a change is refused at plan.
- `slug` (String) The environment's slug (a lowercase letter or digit, then up to 62 more or `-`; personal configs such as `dev@me` are not allowed). Fixed once made: rename it in coffre, then `terraform state rm` it and import it under the new slug, with the `coffre_secret` resources in it.

### Optional

- `parent` (String) The slug of another environment in the same project it inherits from: its keys are the parent's until it holds its own. Fixed once made: a change is refused at plan. Making one takes `secret.read` on the parent.
- `protected` (Boolean) Whether the environment is protected: in it, a person holds only their role's protected column; a service account holds its role as anywhere. Left out on create, it is as coffre makes it: a fork of a protected environment is protected, any other not (setting `protected = false` on a fork of a protected parent is refused). Left out on update, it stays as coffre has it. Only an Owner of the project, signed in as themselves (`session = true`), takes the protection off.

### Read-Only

- `id` (String) `project/slug`.

## Import

```shell
terraform import coffre_environment.prod billing/prod
```
