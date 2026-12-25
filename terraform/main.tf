# Reference setup from the central policy: identities with their one federation, the broker with one
# ABAC-limited assignment per scope, the custom roles and the two Policy safety nets.
# Not applied against a real tenant; `terraform validate` and the condition test run in CI.
#
# Order for a new tenant: first apply without registrations (the identities then exist), then put
# the principal IDs from `output.identities` in policy.yaml. The gate refuses a registration whose
# principal does not belong to the identity.

locals {
  policy = jsondecode(file("${path.module}/${var.policy_json}"))
}

resource "azurerm_resource_group" "identities" {
  name     = local.policy.identities_rg.name
  location = var.location
  tags     = { management = "pim", role = "identities" }
}

resource "azurerm_resource_group" "broker" {
  name     = local.policy.broker.rg.name
  location = var.location
  tags     = { management = "pim", role = "broker" }
}

# Work and read identities: no standing rights on work scopes. A work identity gets a lease from the
# broker per run; a read identity has read roles only (to be set up per repo).
resource "azurerm_user_assigned_identity" "work" {
  for_each            = toset(local.policy.work_identities)
  name                = each.key
  location            = var.location
  resource_group_name = azurerm_resource_group.identities.name
}

# Exactly one federation per identity, on the immutable subject with the central workflow.
# The Policy in policy.tf denies every other federation, also when someone creates it by hand.
resource "azurerm_federated_identity_credential" "central" {
  for_each                  = local.policy.federations
  name                      = "github-central"
  user_assigned_identity_id = azurerm_user_assigned_identity.work[each.key].id
  audience                  = ["api://AzureADTokenExchange"]
  issuer                    = each.value.issuer
  subject                   = each.value.subject
}
