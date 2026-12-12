terraform {
  required_version = ">= 1.6.0"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

provider "azurerm" {
  features {}
  subscription_id = var.subscription_id
}

data "azurerm_client_config" "current" {}

# Ensure Microsoft.Communication is registered (not always part of azurerm "core").
resource "azurerm_resource_provider_registration" "communication" {
  name = "Microsoft.Communication"
}

# Short random suffix keeps globally unique Azure names deterministic per deployment.
resource "random_string" "suffix" {
  length  = 6
  special = false
  upper   = false
}

locals {
  # Map the chosen compute region to a matching Azure Communication Services data location.
  acs_data_location_map = {
    southeastasia = "Asia Pacific"
    eastasia      = "Asia Pacific"
    koreacentral  = "Korea"
    uaenorth      = "UAE"
    austriaeast   = "Europe"
  }
  acs_data_location  = local.acs_data_location_map[var.region]
  subscription_scope = "/subscriptions/${data.azurerm_client_config.current.subscription_id}"
}

resource "azurerm_resource_group" "main" {
  name     = var.resource_group_name
  location = var.region
}

# User-Assigned Managed Identity used by the Function App for:
# 1) Host storage (AzureWebJobsStorage & deployment container)
# 2) Read-only subscription scanning (Reader)
# 3) Writing reports to the private report container (Storage Blob Data Contributor)
# 4) Sending summary emails via ACS (custom least-privilege role)
resource "azurerm_user_assigned_identity" "auditor" {
  name                = "id-auditor-${random_string.suffix.result}"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
}

# ---------------------------------------------------------------------------
# Storage Account (Function deployment package + private audit-reports container)
# ---------------------------------------------------------------------------
resource "azurerm_storage_account" "main" {
  name                            = "stauditor${random_string.suffix.result}"
  resource_group_name             = azurerm_resource_group.main.name
  location                        = azurerm_resource_group.main.location
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  min_tls_version                 = "TLS1_2"
  allow_nested_items_to_be_public = false
}

resource "azurerm_storage_container" "deployments" {
  name                  = "deployments"
  storage_account_id    = azurerm_storage_account.main.id
  container_access_type = "private"
}

resource "azurerm_storage_container" "reports" {
  name                  = var.report_container_name
  storage_account_id    = azurerm_storage_account.main.id
  container_access_type = "private"
}

# ---------------------------------------------------------------------------
# Monitoring: Log Analytics Workspace + Application Insights (free 5 GB/mo tier)
# ---------------------------------------------------------------------------
resource "azurerm_log_analytics_workspace" "main" {
  name                = "law-auditor-${random_string.suffix.result}"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  sku                 = "PerGB2018"
  retention_in_days   = 30
}

resource "azurerm_application_insights" "main" {
  name                = "appi-auditor-${random_string.suffix.result}"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  workspace_id        = azurerm_log_analytics_workspace.main.id
  application_type    = "web"
}

# ---------------------------------------------------------------------------
# Azure Communication Services + Email (Azure-managed domain, global resource)
# ---------------------------------------------------------------------------
resource "azurerm_communication_service" "main" {
  name                = "acs-auditor-${random_string.suffix.result}"
  resource_group_name = azurerm_resource_group.main.name
  data_location       = local.acs_data_location

  depends_on = [azurerm_resource_provider_registration.communication]
}

resource "azurerm_email_communication_service" "main" {
  name                = "ecs-auditor-${random_string.suffix.result}"
  resource_group_name = azurerm_resource_group.main.name
  data_location       = local.acs_data_location

  depends_on = [azurerm_resource_provider_registration.communication]
}

resource "azurerm_email_communication_service_domain" "managed" {
  name              = "AzureManagedDomain"
  email_service_id  = azurerm_email_communication_service.main.id
  domain_management = "AzureManaged"
}

resource "azurerm_communication_service_email_domain_association" "main" {
  communication_service_id = azurerm_communication_service.main.id
  email_service_domain_id  = azurerm_email_communication_service_domain.managed.id
}

# ---------------------------------------------------------------------------
# Least-Privilege RBAC Assignments
# ---------------------------------------------------------------------------

# 1. Read-only scanning across the subscription (never modifies scanned resources).
resource "azurerm_role_assignment" "subscription_reader" {
  scope                = local.subscription_scope
  role_definition_name = "Reader"
  principal_id         = azurerm_user_assigned_identity.auditor.principal_id
}

# 2. Write reports ONLY to the private audit-reports container.
resource "azurerm_role_assignment" "reports_blob_contributor" {
  scope                = azurerm_storage_container.reports.id
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = azurerm_user_assigned_identity.auditor.principal_id
}

# 3. Narrowest custom role allowing the Managed Identity to send emails via ACS.
resource "azurerm_role_definition" "acs_email_sender" {
  name        = "ACS Email Sender (${random_string.suffix.result})"
  scope       = azurerm_resource_group.main.id
  description = "Least-privilege role allowing Azure Communication Services email dispatch only."

  permissions {
    actions = [
      "Microsoft.Communication/CommunicationServices/Read",
      "Microsoft.Communication/CommunicationServices/Write",
      "Microsoft.Communication/EmailServices/write",
    ]
    not_actions = []
  }

  assignable_scopes = [azurerm_resource_group.main.id]
}

resource "azurerm_role_assignment" "acs_email_sender" {
  scope              = azurerm_communication_service.main.id
  role_definition_id = azurerm_role_definition.acs_email_sender.role_definition_resource_id
  principal_id       = azurerm_user_assigned_identity.auditor.principal_id
}

# 4. Extra roles required by the Azure Functions host itself for identity-based
#    host storage (AzureWebJobsStorage) and Flex Consumption deployment blobs.
resource "azurerm_role_assignment" "host_blob_owner" {
  scope                = azurerm_storage_account.main.id
  role_definition_name = "Storage Blob Data Owner"
  principal_id         = azurerm_user_assigned_identity.auditor.principal_id
}

resource "azurerm_role_assignment" "host_account_contributor" {
  scope                = azurerm_storage_account.main.id
  role_definition_name = "Storage Account Contributor"
  principal_id         = azurerm_user_assigned_identity.auditor.principal_id
}

resource "azurerm_role_assignment" "host_queue_contributor" {
  scope                = azurerm_storage_account.main.id
  role_definition_name = "Storage Queue Data Contributor"
  principal_id         = azurerm_user_assigned_identity.auditor.principal_id
}

resource "azurerm_role_assignment" "host_table_contributor" {
  scope                = azurerm_storage_account.main.id
  role_definition_name = "Storage Table Data Contributor"
  principal_id         = azurerm_user_assigned_identity.auditor.principal_id
}

# ---------------------------------------------------------------------------
# Azure Functions (Python 3.12, Flex Consumption Plan FC1 - pay-per-execution)
# ---------------------------------------------------------------------------
resource "azurerm_service_plan" "flex" {
  name                = "asp-auditor-${random_string.suffix.result}"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  os_type             = "Linux"
  sku_name            = "FC1"
}

resource "azurerm_function_app_flex_consumption" "main" {
  name                = "func-auditor-${random_string.suffix.result}"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  service_plan_id     = azurerm_service_plan.flex.id

  storage_container_type            = "blobContainer"
  storage_container_endpoint        = "${azurerm_storage_account.main.primary_blob_endpoint}${azurerm_storage_container.deployments.name}"
  storage_authentication_type       = "UserAssignedIdentity"
  storage_user_assigned_identity_id = azurerm_user_assigned_identity.auditor.id

  runtime_name           = "python"
  runtime_version        = "3.12"
  maximum_instance_count = 40
  instance_memory_in_mb  = 2048

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.auditor.id]
  }

  site_config {
    application_insights_connection_string = azurerm_application_insights.main.connection_string
  }

  app_settings = {
    "AZURE_CLIENT_ID"                      = azurerm_user_assigned_identity.auditor.client_id
    "AzureWebJobsStorage__credential"      = "managedidentity"
    "AzureWebJobsStorage__accountName"     = azurerm_storage_account.main.name
    "AzureWebJobsStorage__clientId"        = azurerm_user_assigned_identity.auditor.client_id
    "AzureWebJobsStorage__blobServiceUri"  = azurerm_storage_account.main.primary_blob_endpoint
    "AzureWebJobsStorage__queueServiceUri" = azurerm_storage_account.main.primary_queue_endpoint
    "AzureWebJobsStorage__tableServiceUri" = azurerm_storage_account.main.primary_table_endpoint
    "AZURE_SUBSCRIPTION_ID"                = data.azurerm_client_config.current.subscription_id
    "REPORT_STORAGE_ACCOUNT_URL"           = azurerm_storage_account.main.primary_blob_endpoint
    "REPORT_CONTAINER_NAME"                = azurerm_storage_container.reports.name
    "ACS_ENDPOINT"                         = "https://${azurerm_communication_service.main.hostname}"
    "ACS_SENDER_ADDRESS"                   = "DoNotReply@${azurerm_email_communication_service_domain.managed.mail_from_sender_domain}"
    "RECIPIENT_EMAIL"                      = var.recipient_email
  }

  lifecycle {
    ignore_changes = [
      app_settings["AzureWebJobsStorage"],
    ]
  }

  depends_on = [
    azurerm_role_assignment.host_blob_owner,
    azurerm_role_assignment.host_account_contributor,
    azurerm_role_assignment.host_queue_contributor,
    azurerm_role_assignment.host_table_contributor,
    azurerm_communication_service_email_domain_association.main,
  ]
}
