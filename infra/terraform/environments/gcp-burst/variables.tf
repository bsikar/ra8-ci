variable "project_id" {
  description = "Target GCP project ID dedicated to RA8 CI and ephemeral Spot dev burst."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.project_id))
    error_message = "project_id must be 6-30 lowercase letters, digits, or hyphens."
  }
}

variable "project_name" {
  description = "Display name when creating the GCP project via OpenTofu (letters, digits, spaces, hyphens)."
  type        = string
  default     = "RA8 CI Dev Burst"
}

variable "create_project" {
  description = "Whether OpenTofu should create the GCP project (false when importing an existing project)."
  type        = bool
  default     = false
}

variable "billing_account_id" {
  description = "GCP Cloud Billing account ID (XXXXXX-XXXXXX-XXXXXX) linked to the burst project."
  type        = string

  validation {
    condition     = can(regex("^[0-9A-Z]{6}-[0-9A-Z]{6}-[0-9A-Z]{6}$", var.billing_account_id))
    error_message = "billing_account_id must match XXXXXX-XXXXXX-XXXXXX."
  }
}

variable "region" {
  description = "Primary GCP region for burst runners, kill-switch function, and optional cache bucket."
  type        = string
  default     = "us-central1"
}

variable "enable_killswitch" {
  description = "Deploy the Pub/Sub + Cloud Run function (Gen 2) billing kill-switch."
  type        = bool
  default     = true
}

variable "killswitch_topic_name" {
  description = "Pub/Sub topic receiving Cloud Billing net-spend budget alerts."
  type        = string
  default     = "ra8-billing-killswitch"
}

variable "killswitch_function_name" {
  description = "Cloud Run function (Gen 2) name enforcing the net-zero billing cutoff."
  type        = string
  default     = "ra8-billing-killswitch"
}

variable "enable_budgets" {
  description = "Manage the net-zero kill-switch budget and gross-spend warning budget."
  type        = bool
  default     = true
}

variable "net_killswitch_budget_amount" {
  description = "Net spend (USD, INCLUDE_ALL_CREDITS) budget ceiling triggering the kill-switch."
  type        = number
  default     = 1
}

variable "gross_warning_budget_amount" {
  description = "Gross spend (USD, EXCLUDE_ALL_CREDITS) early-warning budget before credits run out."
  type        = number
  default     = 80
}

variable "enable_cache_bucket" {
  description = "Create a regional GCS bucket in var.region for sccache/Zig caches."
  type        = bool
  default     = false
}

variable "cache_bucket_name" {
  description = "Globally unique GCS bucket name for ephemeral runner caches (defaults to <project_id>-cache)."
  type        = string
  default     = ""
}

variable "cache_retention_days" {
  description = "Lifecycle expiration in days for objects in the runner cache bucket."
  type        = number
  default     = 7
}

variable "common_labels" {
  description = "Labels applied to supported GCP resources."
  type        = map(string)
  default = {
    managed-by = "ra8-ci"
    purpose    = "ci-burst"
  }
}
