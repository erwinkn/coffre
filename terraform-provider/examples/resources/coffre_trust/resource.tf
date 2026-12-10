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
