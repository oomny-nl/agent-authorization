# Two safety nets that also apply to anyone who is Owner outside the broker:
# - fic-policy: a federation is only allowed if (identity, issuer, subject) is in the policy;
# - identity-types-policy: no compute may exist in the identities RG and the broker RG.
# The definitions are JSON files in policies/; src/authorization/azure_policy.py checks exactly
# that JSON.

locals {
  fic   = jsondecode(file("${path.module}/policies/fic-policy.json"))
  types = jsondecode(file("${path.module}/policies/identity-types-policy.json"))
}

resource "azurerm_policy_definition" "fic" {
  name         = "fic-policy"
  policy_type  = "Custom"
  mode         = local.fic.mode
  display_name = local.fic.displayName
  description  = local.fic.description
  parameters   = jsonencode(local.fic.parameters)
  policy_rule  = jsonencode(local.fic.policyRule)
}

resource "azurerm_policy_definition" "types" {
  name         = "identity-types-policy"
  policy_type  = "Custom"
  mode         = local.types.mode
  display_name = local.types.displayName
  description  = local.types.description
  parameters   = jsonencode(local.types.parameters)
  policy_rule  = jsonencode(local.types.policyRule)
}

resource "azurerm_subscription_policy_assignment" "fic" {
  for_each             = toset(local.policy.azure_policy.fic)
  name                 = "fic-policy"
  subscription_id      = each.key
  policy_definition_id = azurerm_policy_definition.fic.id
  parameters = jsonencode({
    allowedFederations = { value = local.policy.allowed_federations }
    effect             = { value = "Deny" }
  })
}

resource "azurerm_resource_group_policy_assignment" "types" {
  for_each             = toset(local.policy.azure_policy.types)
  name                 = "identity-types-policy"
  resource_group_id    = each.key
  policy_definition_id = azurerm_policy_definition.types.id
  parameters = jsonencode({
    allowedTypes = { value = local.policy.azure_policy.allowed_types }
    effect       = { value = "Deny" }
  })
  depends_on = [azurerm_resource_group.identities, azurerm_resource_group.broker]
}
