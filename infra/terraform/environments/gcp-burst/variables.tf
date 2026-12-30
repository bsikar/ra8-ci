variable "state_encryption_passphrase" {
  description = "Per-environment OpenTofu state and plan key injected from protected operator storage."
  type        = string
  sensitive   = true
  nullable    = false
}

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

variable "create_vpc" {
  description = "Provision a dedicated custom-mode VPC and runner subnet (recommended; avoids the permissive default VPC)."
  type        = bool
  default     = true
}

variable "vpc_network" {
  description = "Dedicated custom-mode VPC network name (or existing VPC self_link when create_vpc = false). Never use default."
  type        = string
  default     = "ra8-ci-burst"

  validation {
    condition     = var.vpc_network != "default" && trimspace(var.vpc_network) != ""
    error_message = "vpc_network must name a dedicated custom VPC, never 'default'."
  }
}

variable "runner_subnet_name" {
  description = "Regional subnet name inside the dedicated burst runner VPC."
  type        = string
  default     = "ra8-ci-burst-runners"
}

variable "runner_subnet_cidr" {
  description = "Private IPv4 CIDR block for ephemeral burst runner VMs."
  type        = string
  default     = "10.210.0.0/24"

  validation {
    condition     = can(cidrhost(var.runner_subnet_cidr, 0))
    error_message = "runner_subnet_cidr must be a valid IPv4 CIDR block."
  }
}

variable "lab_ssh_source_cidrs" {
  description = "Explicit lab egress IPv4 CIDR(s) permitted to SSH (TCP 22) to tagged burst runners. World-open 0.0.0.0/0 is rejected."
  type        = list(string)
  default     = ["192.0.2.1/32"]

  validation {
    condition = (
      length(var.lab_ssh_source_cidrs) > 0 &&
      alltrue([for cidr in var.lab_ssh_source_cidrs : can(cidrhost(cidr, 0)) && cidr != "0.0.0.0/0"])
    )
    error_message = "lab_ssh_source_cidrs must contain one or more non-world IPv4 CIDRs (0.0.0.0/0 is forbidden)."
  }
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
