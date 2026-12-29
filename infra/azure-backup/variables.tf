variable "storage_account_name" {
  description = "Globally unique lowercase Azure storage account name (3-24 characters)."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9]{3,24}$", var.storage_account_name))
    error_message = "Azure storage account names must contain 3-24 lowercase letters or numbers."
  }
}

variable "resource_group_name" {
  description = "Existing resource group; this template does not create subscriptions or resource groups."
  type        = string
}

variable "location" {
  description = "Azure region."
  type        = string
}

variable "replication_type" {
  description = "Approved storage replication tier."
  type        = string
  default     = "ZRS"
  validation {
    condition     = contains(["LRS", "ZRS", "GRS", "RAGRS"], var.replication_type)
    error_message = "Use an explicitly supported replication tier."
  }
}

variable "soft_delete_days" {
  description = "Blob and container soft-delete retention."
  type        = number
  default     = 30
  validation {
    condition     = var.soft_delete_days >= 1 && var.soft_delete_days <= 365
    error_message = "Soft-delete retention must be between 1 and 365 days."
  }
}

variable "tags" {
  description = "Non-sensitive ownership and environment tags."
  type        = map(string)
  default     = { purpose = "encrypted-application-backups" }
}
