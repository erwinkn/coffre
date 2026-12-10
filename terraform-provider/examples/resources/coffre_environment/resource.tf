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
