variable "state_encryption_passphrase" {
  description = "Per-environment OpenTofu state and plan key injected from protected operator storage."
  type        = string
  sensitive   = true
  nullable    = false
}

variable "subscription_id" {
  description = "Target Azure subscription UUID (e.g., Free Trial or Azure for Students)."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", var.subscription_id))
    error_message = "subscription_id must be a valid UUID."
  }
}

variable "subscription_display_name" {
  description = "Display name of the Azure subscription used in Portal Cost Analysis tiles."
  type        = string
  default     = "Azure subscription 1"
}

variable "image_rg_name" {
  description = "Resource group holding the Compute Gallery and Portal dashboard."
  type        = string
  default     = "rg-ra8ci-images"
}

variable "image_location" {
  description = "Azure region for rg-ra8ci-images, Compute Gallery, and Portal dashboard."
  type        = string
  default     = "centralus"
}

variable "runner_rg_prefix" {
  description = "Prefix for per-region ephemeral runner resource groups."
  type        = string
  default     = "rg-ra8ci-runners-"
}

variable "vnet_prefix" {
  description = "Prefix for per-region runner virtual networks."
  type        = string
  default     = "vnet-ra8ci-"
}

variable "nsg_prefix" {
  description = "Prefix for per-region runner network security groups."
  type        = string
  default     = "nsg-ra8ci-runners-"
}

variable "subnet_name" {
  description = "Subnet name inside each regional runner VNet."
  type        = string
  default     = "snet-runners"
}

variable "regions" {
  description = "Map of Azure region -> networking configuration for runner resource groups, VNets, subnets, and NSGs."
  type = map(object({
    cidr                            = string
    default_outbound_access_enabled = optional(bool, false)
  }))

  validation {
    condition     = length(var.regions) > 0
    error_message = "At least one runner region must be configured."
  }
}

variable "lab_ssh_source_cidr" {
  description = "Initial lab egress IPv4 CIDR (/32) allowed on AllowLabSSH (22/TCP). Managed dynamically at runtime by RA8CI-279; OpenTofu ignores post-creation drift."
  type        = string
  default     = "192.0.2.1/32"

  validation {
    condition     = can(cidrhost(var.lab_ssh_source_cidr, 0))
    error_message = "lab_ssh_source_cidr must be a valid CIDR block."
  }
}

variable "enable_gallery" {
  description = "Whether to manage the Azure Compute Gallery (ra8ci_gallery) in image_rg_name."
  type        = bool
  default     = true
}

variable "gallery_name" {
  description = "Azure Compute Gallery name (alphanumeric + underscore)."
  type        = string
  default     = "ra8ci_gallery"
}

variable "gallery_description" {
  description = "Description for the Azure Compute Gallery."
  type        = string
  default     = "RA8 CI ephemeral runner VM images (Gen2, NVMe, Accelerated Networking)"
}

variable "create_linux_image_definition" {
  description = "Whether to manage the Linux Gen2 gallery image definition."
  type        = bool
  default     = true
}

variable "create_windows_image_definition" {
  description = "Whether to manage the Windows Gen2 gallery image definition."
  type        = bool
  default     = true
}

variable "service_principal_object_id" {
  description = "Entra ID Service Principal object ID (not client_id) granted least-privilege RBAC on runner/image RGs and Cost Management Reader."
  type        = string
  default     = ""
}

variable "grant_cost_management_reader" {
  description = "Whether to assign Cost Management Reader at subscription scope to service_principal_object_id."
  type        = bool
  default     = true
}

variable "enable_budget" {
  description = "Whether to manage the monthly Azure Consumption budget."
  type        = bool
  default     = true
}

variable "budget_name" {
  description = "Subscription-scoped Azure Consumption budget resource name."
  type        = string
  default     = "ra8ci-free-trial-200"
}

variable "budget_amount" {
  description = "Monthly budget amount in USD."
  type        = number
  default     = 200
}

variable "budget_start_date" {
  description = "Budget time period start date in RFC3339 format (first of month)."
  type        = string
  default     = "2026-12-01T00:00:00Z"
}

variable "budget_end_date" {
  description = "Budget time period end date in RFC3339 format."
  type        = string
  default     = "2027-01-31T00:00:00Z"
}

variable "budget_alert_thresholds" {
  description = "Actual spend percentage thresholds triggering Owner budget notifications."
  type        = list(number)
  default     = [25, 50, 75, 90]
}

variable "enable_dashboard" {
  description = "Whether to manage the dynamic RA8-CI Command Center Azure Portal dashboard."
  type        = bool
  default     = true
}

variable "dashboard_name" {
  description = "Azure Portal dashboard resource name."
  type        = string
  default     = "ra8-ci-command-center"
}

variable "dashboard_title" {
  description = "Azure Portal dashboard display title (hidden-title tag)."
  type        = string
  default     = "RA8-CI Command Center"
}

variable "dashboard_subtitle" {
  description = "Subtitle displayed on the dashboard overview markdown tile."
  type        = string
  default     = "Free Account ($200) + Students Rollover ($100)"
}

variable "dashboard_spend_tile_title" {
  description = "Title for the Cost Analysis accumulated spend tile."
  type        = string
  default     = "Accumulated Spend (Free Account $200)"
}

variable "dashboard_warning_threshold_percent" {
  description = "Percentage of var.budget_amount used for the dashboard AI/spend cutoff cap display."
  type        = number
  default     = 85

  validation {
    condition     = var.dashboard_warning_threshold_percent > 0 && var.dashboard_warning_threshold_percent <= 100
    error_message = "dashboard_warning_threshold_percent must be in (0, 100]."
  }
}

variable "dashboard_budget_kpi_id" {
  description = "Budget resource name shown as the KPI line on the Cost Analysis spend tile (defaults to var.budget_name)."
  type        = string
  default     = ""
}

variable "max_vcpus_per_region" {
  description = "Per-region vCPU quota ceiling displayed on the Runner VNets & Capacity dashboard tile."
  type        = number
  default     = 4
}

variable "common_tags" {
  description = "Base tags applied to all managed Azure resources."
  type        = map(string)
  default = {
    "managed-by" = "ra8-ci"
  }
}
