# The broker has no rights on resources. Per scope it has one assignment of Role Based Access Control
# Administrator with an ABAC condition that allows exactly the pairs (principal, role) from the
# policy: writing checks the new assignment, deleting the existing one. So even with a bug in the
# broker's own code, Azure denies Owner or another identity.
#
# The condition is built from the groups here; tests/test_terraform.py compares the result per scope
# literally with `abac.condition` in Python.

locals {
  actions = {
    write  = "Microsoft.Authorization/roleAssignments/write"
    delete = "Microsoft.Authorization/roleAssignments/delete"
  }
  source = { write = "Request", delete = "Resource" }
  clause = join("", [
    "(@%[1]s[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ",
    "ForAnyOfAnyValues:GuidEquals {%[2]s} ",
    "AND @%[1]s[Microsoft.Authorization/roleAssignments:PrincipalId] ",
    "ForAnyOfAnyValues:GuidEquals {%[3]s} ",
    "AND @%[1]s[Microsoft.Authorization/roleAssignments:PrincipalType] ",
    "ForAnyOfAnyValues:StringEqualsIgnoreCase {'ServicePrincipal'})",
  ])
  parts = {
    for scope, d in local.policy.broker_assignments : scope => {
      for action, groups in { write = d.write, delete = d.delete } : action => (
        length(groups) == 0
        ? "(!(ActionMatches{'${local.actions[action]}'}))"
        : format(
          "((!(ActionMatches{'%s'})) OR (%s))",
          local.actions[action],
          join(" OR ", [
            for g in groups :
            format(local.clause, local.source[action], join(", ", g.roles), join(", ", g.principals))
          ])
        )
      )
    }
  }
  conditions = { for scope, d in local.parts : scope => "${d.write} AND ${d.delete}" }
}

resource "azurerm_user_assigned_identity" "broker" {
  name                = local.policy.broker.name
  location            = var.location
  resource_group_name = azurerm_resource_group.broker.name
  tags                = { role = "broker" }
}

resource "azurerm_role_assignment" "broker" {
  for_each             = local.conditions
  scope                = each.key
  role_definition_name = "Role Based Access Control Administrator"
  principal_id         = azurerm_user_assigned_identity.broker.principal_id
  principal_type       = "ServicePrincipal"
  condition            = each.value
  condition_version    = "2.0"
  description          = "authorization: broker, only the pairs (principal, role) from the policy"
}

# Read access under every subscription from the policy: the cleaner looks for expired leases there,
# also on scopes where the broker no longer has an assignment (retired registrations). Role
# assignments only; Reader would let the broker read all resources as well.
resource "azurerm_role_definition" "broker_read" {
  name              = "Role Assignment Reader"
  scope             = local.policy.broker_subscriptions[0]
  assignable_scopes = local.policy.broker_subscriptions
  description       = "authorization: read role assignments only, for the cleaner"
  permissions {
    actions = ["Microsoft.Authorization/roleAssignments/read"]
  }
}

resource "azurerm_role_assignment" "broker_read" {
  for_each           = toset(local.policy.broker_subscriptions)
  scope              = each.key
  role_definition_id = azurerm_role_definition.broker_read.role_definition_resource_id
  principal_id       = azurerm_user_assigned_identity.broker.principal_id
  principal_type     = "ServicePrincipal"
  description        = "authorization: the cleaner reads the leases under this subscription"
}
