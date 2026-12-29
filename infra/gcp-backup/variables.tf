variable "project_id" {
  description = "Dedicated non-production or approved backup project ID."
  type        = string
}

variable "region" {
  description = "Provider API region."
  type        = string
}

variable "location" {
  description = "Cloud Storage bucket location or multi-region."
  type        = string
}

variable "bucket_name" {
  description = "Globally unique, organization-approved bucket name."
  type        = string

  validation {
    condition     = length(var.bucket_name) >= 3 && length(var.bucket_name) <= 63 && can(regex("^[a-z0-9][a-z0-9._-]*[a-z0-9]$", var.bucket_name))
    error_message = "Cloud Storage bucket names must be 3-63 characters, start and end with a lowercase letter or number, and use only lowercase letters, numbers, periods, underscores or hyphens."
  }
}

variable "soft_delete_retention_seconds" {
  description = "Cloud Storage soft-delete retention in seconds."
  type        = number
  default     = 2592000

  validation {
    condition     = var.soft_delete_retention_seconds >= 604800 && var.soft_delete_retention_seconds <= 7776000
    error_message = "Cloud Storage soft-delete retention must be between 7 and 90 days, expressed in seconds."
  }
}

variable "labels" {
  description = "Non-sensitive ownership and environment labels."
  type        = map(string)
  default     = { purpose = "encrypted-application-backups" }
}
