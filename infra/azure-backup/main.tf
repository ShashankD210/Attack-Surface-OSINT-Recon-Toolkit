terraform {
  required_version = ">= 1.6.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }
}

provider "azurerm" {
  features {}
}

resource "azurerm_storage_account" "backup" {
  name                               = var.storage_account_name
  resource_group_name                = var.resource_group_name
  location                           = var.location
  account_tier                       = "Standard"
  account_replication_type           = var.replication_type
  min_tls_version                    = "TLS1_2"
  https_traffic_only_enabled         = true
  allow_nested_items_to_be_public    = false
  public_network_access_enabled      = false
  shared_access_key_enabled          = false
  infrastructure_encryption_enabled  = true

  blob_properties {
    versioning_enabled = true
    delete_retention_policy {
      days = var.soft_delete_days
    }
    container_delete_retention_policy {
      days = var.soft_delete_days
    }
  }

  tags = var.tags

  lifecycle {
    prevent_destroy = true
  }
}

resource "azurerm_storage_container" "backup" {
  name                  = "encrypted-postgres-backups"
  storage_account_id    = azurerm_storage_account.backup.id
  container_access_type = "private"
}

output "backup_storage_account_id" {
  value = azurerm_storage_account.backup.id
}
