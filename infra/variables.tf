variable "region" {
  description = "Azure region for all regional resources (must be allowed by Azure for Students policy)."
  type        = string
  default     = "southeastasia"

  validation {
    condition     = contains(["southeastasia", "eastasia", "koreacentral", "uaenorth", "austriaeast"], var.region)
    error_message = "Region must be one of the regions permitted by your Azure for Students subscription: southeastasia, eastasia, koreacentral, uaenorth, austriaeast."
  }
}

variable "recipient_email" {
  description = "Email address that receives the daily security and cost audit summary."
  type        = string
}

variable "subscription_id" {
  description = "Target Azure subscription ID to scan (falls back to ARM_SUBSCRIPTION_ID / az login when null)."
  type        = string
  default     = null
}

variable "resource_group_name" {
  description = "Name of the resource group created for the auditor."
  type        = string
  default     = "rg-azure-security-auditor"
}

variable "report_container_name" {
  description = "Private blob container name for JSON and HTML audit reports."
  type        = string
  default     = "audit-reports"
}
