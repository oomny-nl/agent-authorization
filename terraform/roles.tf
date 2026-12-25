# Custom roles from the policy, such as Deployment Contributor: Contributor without the right to
# write federations.
resource "azurerm_role_definition" "custom" {
  for_each           = { for r in local.policy.roles : r.name => r }
  role_definition_id = each.value.id
  name               = each.key
  scope              = local.policy.subscriptions[0]
  assignable_scopes  = local.policy.subscriptions
  permissions {
    actions          = each.value.actions
    not_actions      = each.value.not_actions
    data_actions     = each.value.data_actions
    not_data_actions = []
  }
}
