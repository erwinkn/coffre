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
