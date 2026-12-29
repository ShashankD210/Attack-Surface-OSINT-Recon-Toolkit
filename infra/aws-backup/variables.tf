variable "region" {
  description = "AWS region for the backup bucket."
  type        = string
}

variable "bucket_name" {
  description = "Globally unique, organization-approved S3 bucket name."
  type        = string
}

variable "tags" {
  description = "Non-sensitive ownership and environment tags."
  type        = map(string)
  default     = { purpose = "encrypted-application-backups" }
}
