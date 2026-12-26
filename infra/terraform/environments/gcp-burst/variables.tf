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

variable "vpc_network" {
  description = "VPC network name or self_link for burst runner firewall rules and optional HIL upload overlay route."
  type        = string
  default     = "default"
}

variable "enable_hil_upload_egress" {
  description = "Manage the VPC egress firewall rule allowing tagged burst runners to reach the HIL artifact upload endpoint."
  type        = bool
  default     = true
}

variable "hil_upload_endpoint_cidr" {
  description = "IPv4 CIDR for the HIL artifact upload endpoint on ra8ci-plane (parity with PLANE_IP in ra8ci_plane_firewall.py)."
  type        = string
  default     = "198.51.100.10/32"

  validation {
    condition     = can(cidrhost(var.hil_upload_endpoint_cidr, 0))
    error_message = "hil_upload_endpoint_cidr must be a valid IPv4 CIDR (e.g. 198.51.100.10/32)."
  }
}

variable "hil_upload_port" {
  description = "TCP port for the HIL artifact upload endpoint (parity with PLANE_HIL_UPLOAD_PORT in ra8ci_plane_firewall.py)."
  type        = number
  default     = 8445

  validation {
    condition     = var.hil_upload_port >= 1 && var.hil_upload_port <= 65535 && floor(var.hil_upload_port) == var.hil_upload_port
    error_message = "hil_upload_port must be an integer TCP port in 1..65535."
  }
}

variable "hil_upload_target_tags" {
  description = "GCE network tags applied to ephemeral RA8 CI burst runners targeted by the HIL upload egress rule."
  type        = list(string)
  default     = ["ra8-ci-runner"]
}

variable "hil_upload_next_hop_ip" {
  description = "Optional internal IP of a WireGuard/Tailscale overlay peer VM routing var.hil_upload_endpoint_cidr. Empty uses the controller SSH reverse tunnel to guest loopback."
  type        = string
  default     = ""

  validation {
    condition     = var.hil_upload_next_hop_ip == "" || can(cidrhost("${var.hil_upload_next_hop_ip}/32", 0))
    error_message = "hil_upload_next_hop_ip must be empty or a valid IPv4 address."
  }
}
