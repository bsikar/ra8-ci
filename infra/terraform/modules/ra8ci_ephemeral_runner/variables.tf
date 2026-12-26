variable "guest_os" {
  description = "Runner guest operating system profile (linux or windows)."
  type        = string
  default     = "linux"

  validation {
    condition     = contains(["linux", "windows"], var.guest_os)
    error_message = "guest_os must be linux or windows."
  }
}

variable "creation_operation_id" {
  description = "Exact durable ra8ci operation UUID embedded in the guest marker."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", var.creation_operation_id))
    error_message = "creation_operation_id must be a canonical lowercase UUID."
  }
}

variable "reservation_id" {
  description = "Durable ra8ci reservation UUID embedded in the guest marker."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", var.reservation_id))
    error_message = "reservation_id must be a canonical lowercase UUID."
  }
}

variable "run_id" {
  description = "Opaque 16-hex ra8ci run marker."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-f]{16}$", var.run_id))
    error_message = "run_id must be exactly 16 lowercase hexadecimal characters."
  }
}

variable "vm_id" {
  description = "Explicit disposable VMID from the reviewed runner allowlist."
  type        = number

  validation {
    condition     = var.vm_id >= 9020 && var.vm_id <= 9039 && floor(var.vm_id) == var.vm_id
    error_message = "vm_id must be an integer in the runner lifecycle range 9020-9039."
  }
}

variable "template_vm_id" {
  description = "Exact pre-created Linux (9001) or Windows (9012) runner template VMID."
  type        = number

  validation {
    condition     = var.guest_os == "windows" ? var.template_vm_id == 9012 : var.template_vm_id == 9001
    error_message = "template_vm_id must be 9001 for linux or 9012 for windows."
  }
}

variable "template_name" {
  description = "Exact protected template name matching the selected guest OS."
  type        = string

  validation {
    condition = (
      var.guest_os == "windows"
      ? (var.template_vm_id == 9012 && var.template_name == "ra8-lab-windows-template")
      : (var.template_vm_id == 9001 && var.template_name == "ra8-lab-debian-template")
    )
    error_message = "Runner guests may clone only the protected template matching guest_os."
  }
}

variable "node_name" {
  description = "Explicit Proxmox node approved for disposable CI capacity."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$", var.node_name))
    error_message = "node_name must be a simple explicit identifier."
  }
}

variable "pool_id" {
  description = "The dedicated disposable pool."
  type        = string
  default     = "ra8-tf-lab"

  validation {
    condition     = lower(trimspace(var.pool_id)) == "ra8-tf-lab"
    error_message = "Runner VMs must belong to the exact ra8-tf-lab pool."
  }
}

variable "datastore_id" {
  description = "The dedicated disposable datastore."
  type        = string
  default     = "ra8-tf-lab"

  validation {
    condition     = lower(trimspace(var.datastore_id)) == "ra8-tf-lab"
    error_message = "Runner VMs must use the exact ra8-tf-lab datastore."
  }
}

variable "bridge" {
  description = "Reviewed isolated Linux lab bridge."
  type        = string

  validation {
    condition     = lower(trimspace(var.bridge)) == "vmbr19"
    error_message = "Runner VMs may use only vmbr19."
  }
}

variable "cores" {
  description = "Bounded runner vCPU count."
  type        = number
  default     = 4

  validation {
    condition     = var.cores >= 4 && var.cores <= 8
    error_message = "Runner VMs must use between 4 and 8 vCPUs."
  }
}

variable "memory_mb" {
  description = "Bounded runner memory."
  type        = number
  default     = 8192

  validation {
    condition     = var.memory_mb == 8192
    error_message = "Runner VMs must use exactly 8192 MB."
  }
}

variable "ipv4_address" {
  description = "Static address on the isolated CI segment."
  type        = string

  validation {
    condition     = can(cidrhost(trimspace(var.ipv4_address), 0)) && endswith(trimspace(var.ipv4_address), "/24")
    error_message = "Runner VMs must use a valid /24 IPv4 CIDR address."
  }
}

variable "ipv4_gateway" {
  description = "Gateway on the isolated CI segment."
  type        = string

  validation {
    condition     = can(cidrhost("${trimspace(var.ipv4_gateway)}/32", 0))
    error_message = "Runner VMs must use a valid IPv4 gateway address."
  }
}

variable "ssh_public_keys" {
  description = "Ephemeral, server-controlled SSH key used only by the guest bootstrap channel."
  type        = list(string)

  validation {
    condition     = length(var.ssh_public_keys) == 1 && length(var.ssh_public_keys[0]) <= 1024 && can(regex("^(ssh-ed25519|ecdsa-sha2-nistp256) ", var.ssh_public_keys[0]))
    error_message = "Exactly one bounded Ed25519 or P-256 SSH public key is required."
  }
}

variable "user_name" {
  description = "Cloud-init bootstrap identity."
  type        = string
  default     = "ra8ci"

  validation {
    condition = (
      var.guest_os == "windows"
      ? var.user_name == "Administrator"
      : can(regex("^[a-z_][a-z0-9_-]{0,31}$", var.user_name))
    )
    error_message = "user_name must be Administrator for windows or a non-root Unix account name for linux."
  }
}

variable "started" {
  description = "Desired guest power state, changed only by the lifecycle controller."
  type        = bool
  default     = false
}

variable "network_enabled" {
  description = "Whether the isolated lab NIC is connected."
  type        = bool
  default     = false
}
