variable "region" {
  description = "AWS region for the backup bucket."
  type        = string
}

variable "bucket_name" {
  description = "Globally unique, organization-approved S3 bucket name."
  type        = string

  validation {
    condition     = length(var.bucket_name) >= 3 && length(var.bucket_name) <= 63 && can(regex("^[a-z0-9][a-z0-9.-]*[a-z0-9]$", var.bucket_name)) && !strcontains(var.bucket_name, "..")
    error_message = "S3 bucket names must be 3-63 characters, use lowercase letters, numbers, periods or hyphens, start and end with a letter or number, and not contain consecutive periods."
  }
}

variable "tags" {
  description = "Non-sensitive ownership and environment tags."
  type        = map(string)
  default     = { purpose = "encrypted-application-backups" }
}
