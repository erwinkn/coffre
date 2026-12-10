resource "coffre_service_account" "deploy" {
  name = "deploy"
  grants = {
    "billing"  = "maintainer"
    "web/prod" = "viewer"
  }
}
