output "identities" {
  description = "Principal and client ID per identity; put them in policy.yaml."
  value = {
    for name, i in azurerm_user_assigned_identity.work :
    name => { principal_id = i.principal_id, client_id = i.client_id }
  }
}

output "broker_principal_id" {
  value = azurerm_user_assigned_identity.broker.principal_id
}

output "conditions" {
  description = "The ABAC conditions on the broker's RBAC Administrator assignments."
  value       = local.conditions
}
