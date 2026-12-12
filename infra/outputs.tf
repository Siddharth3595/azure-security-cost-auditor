output "resource_group_name" {
  description = "Resource group holding all auditor resources."
  value       = azurerm_resource_group.main.name
}

output "function_app_name" {
  description = "Name of the deployed Flex Consumption Function App."
  value       = azurerm_function_app_flex_consumption.main.name
}

output "function_app_hostname" {
  description = "Default HTTPS hostname of the Function App."
  value       = azurerm_function_app_flex_consumption.main.default_hostname
}

output "storage_account_name" {
  description = "Storage account holding deployment packages and audit reports."
  value       = azurerm_storage_account.main.name
}

output "report_container_name" {
  description = "Private blob container receiving JSON and HTML reports."
  value       = azurerm_storage_container.reports.name
}

output "acs_endpoint" {
  description = "Azure Communication Services endpoint URL."
  value       = "https://${azurerm_communication_service.main.hostname}"
}

output "acs_sender_address" {
  description = "Azure-managed sender address configured for email delivery."
  value       = "DoNotReply@${azurerm_email_communication_service_domain.managed.mail_from_sender_domain}"
}

output "managed_identity_principal_id" {
  description = "Principal ID of the User-Assigned Managed Identity."
  value       = azurerm_user_assigned_identity.auditor.principal_id
}
