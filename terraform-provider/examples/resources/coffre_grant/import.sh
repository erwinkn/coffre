# Environment grant: project/environment/member
terraform import coffre_grant.deploy_prod billing/prod/token:deploy

# Project grant: project/member
terraform import coffre_grant.bo_billing billing/user:bo@acme.example
