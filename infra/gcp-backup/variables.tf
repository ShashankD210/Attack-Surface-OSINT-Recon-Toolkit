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
}

variable "soft_delete_retention_seconds" {
  description = "Cloud Storage soft-delete retention in seconds."
  type        = number
  default     = 2592000
}

variable "labels" {
  description = "Non-sensitive ownership and environment labels."
  type        = map(string)
  default     = { purpose = "encrypted-application-backups" }
}
