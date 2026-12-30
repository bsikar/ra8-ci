# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
#
# Optional Tier-1 Azure Blob Storage LRS backing container for ra8-ci-cache
# (RFC 0002 section 5.2 / RA8CI-376). Opt-in via enable_ci_cache_storage=true
# so existing Azure lab state remains untouched until explicitly enabled.

variable "enable_ci_cache_storage" {
  description = "Whether to provision the Tier-1 Azure Blob Storage LRS account and container for ra8-ci-cache."
  type        = bool
  default     = false
}

variable "ci_cache_storage_account_name" {
  description = "Globally unique 3-24 lowercase alphanumeric Azure Storage Account name for Tier-1 ra8-ci-cache."
  type        = string
  default     = "ra8cicachestore"

  validation {
    condition     = can(regex("^[a-z0-9]{3,24}$", var.ci_cache_storage_account_name))
    error_message = "ci_cache_storage_account_name must be 3-24 lowercase alphanumeric characters."
  }
}

variable "ci_cache_container_name" {
  description = "Private Azure Blob container name holding Tier-1 3-layer zstd cache objects."
  type        = string
  default     = "ra8-ci-cache"
}

variable "ci_cache_retention_days" {
  description = "Azure Blob lifecycle deletion window (days after last modification) for Tier-1 cache objects."
  type        = number
  default     = 14
}

resource "azurerm_storage_account" "ci_cache" {
  count = var.enable_ci_cache_storage ? 1 : 0

  name                            = var.ci_cache_storage_account_name
  resource_group_name             = azurerm_resource_group.images.name
  location                        = var.image_location
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  account_kind                    = "StorageV2"
  access_tier                     = "Hot"
  min_tls_version                 = "TLS1_2"
  allow_nested_items_to_be_public = false
  https_traffic_only_enabled      = true
  shared_access_key_enabled       = false

  tags = merge(var.common_tags, {
    purpose = "ci-cache-tier1"
  })
}

resource "azurerm_storage_container" "ci_cache" {
  count = var.enable_ci_cache_storage ? 1 : 0

  name                  = var.ci_cache_container_name
  storage_account_id    = azurerm_storage_account.ci_cache[0].id
  container_access_type = "private"
}

resource "azurerm_storage_management_policy" "ci_cache_ttl" {
  count = var.enable_ci_cache_storage ? 1 : 0

  storage_account_id = azurerm_storage_account.ci_cache[0].id

  rule {
    name    = "expire-stale-ci-cache-objects"
    enabled = true
    filters {
      prefix_match = ["${var.ci_cache_container_name}/"]
      blob_types   = ["blockBlob"]
    }
    actions {
      base_blob {
        delete_after_days_since_modification_greater_than = var.ci_cache_retention_days
      }
    }
  }
}

resource "azurerm_role_assignment" "ci_cache_blob_contributor" {
  count = var.enable_ci_cache_storage && var.service_principal_object_id != "" ? 1 : 0

  scope                = azurerm_storage_account.ci_cache[0].id
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = var.service_principal_object_id
}

output "ci_cache_blob_endpoint" {
  description = "Primary HTTPS Azure Blob endpoint for Tier-1 ra8-ci-cache (when enabled)."
  value       = var.enable_ci_cache_storage ? azurerm_storage_account.ci_cache[0].primary_blob_endpoint : null
}

output "ci_cache_container_name" {
  description = "Private Azure Blob container name for Tier-1 ra8-ci-cache (when enabled)."
  value       = var.enable_ci_cache_storage ? azurerm_storage_container.ci_cache[0].name : null
}
