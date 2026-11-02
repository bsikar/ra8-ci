resource "proxmox_virtual_environment_vm" "control" {
  count = var.service_enabled ? 1 : 0

  name      = var.vm_name
  node_name = var.node_name
  vm_id     = var.vm_id
  # Pool is assigned/identity-checked by the bootstrap boundary.
  # PVE 8.4 config read does not return pool membership during import.

  description = "Persistent ra8ci control VM; database and control-plane only; no CI jobs"
  tags        = ["terraform", "ra8ci-control", "persistent"]
  protection  = true
  started     = var.start_after_review
  on_boot     = var.start_after_review

  # VM 9100 is provisioned once through the reviewed SSH boundary and imported.
  # Clone provenance is not returned by the API and would force replacement.
  boot_order = ["scsi0"]
  operating_system {
    type = "l26"
  }

  # Disabled agent defaults match bootstrap enabled=0,type=virtio.

  cpu {
    cores = var.cores
    type  = "host"
  }

  memory {
    dedicated = var.memory_mb
  }

  # Import reads every non-cloud-init disk. Keep scsi0 explicit to preserve it.
  disk {
    datastore_id = var.boot_datastore_id
    interface    = "scsi0"
    size         = var.boot_disk_gb
    file_format  = "raw"
    backup       = true
  }

  # Distinct persistent PostgreSQL/state disk. Never repurpose an existing disk.
  disk {
    datastore_id = var.data_datastore_id
    interface    = "scsi1"
    size         = var.data_disk_gb
    file_format  = "raw"
    serial       = "RA8CIDATA"
    backup       = true
  }

  network_device {
    bridge       = var.management_bridge
    firewall     = true
    disconnected = !var.start_after_review
  }

  initialization {
    datastore_id = var.boot_datastore_id
    interface    = "ide2"

    ip_config {
      ipv4 {
        address = var.ipv4_address
        gateway = var.ipv4_gateway
      }
    }

    dns {
      servers = var.dns_servers
    }

    user_account {
      username = var.admin_user
      keys     = var.ssh_public_keys
    }
  }

  lifecycle {
    prevent_destroy = true

    precondition {
      condition = (
        var.vm_id == 9100 && var.template_vm_id == 9101 &&
        var.network_approved && var.off_vm_backup_approved &&
        trimspace(var.off_vm_backup_target) != "" &&
        trimspace(var.openbao_kv_mount) != "" && trimspace(var.openbao_secret_path) != ""
      )
      error_message = "A persistent service VM requires explicit network/backup approval and dedicated runtime OpenBao credentials."
    }

    precondition {
      condition = (
        can(regex("^ra8ci-[a-z0-9-]+$", var.vm_name)) &&
        trimspace(var.node_name) != "" && trimspace(var.pool_id) != "" &&
        lower(trimspace(var.pool_id)) != "ra8-tf-lab" &&
        trimspace(var.boot_datastore_id) != "" && trimspace(var.data_datastore_id) != "" &&
        lower(trimspace(var.boot_datastore_id)) != "ra8-tf-lab" &&
        lower(trimspace(var.data_datastore_id)) != "ra8-tf-lab"
      )
      error_message = "Name, node, and persistent pool/datastores must be explicitly approved and must not reuse the disposable lab."
    }

    precondition {
      condition = (
        trimspace(var.management_bridge) != "" &&
        !contains(["vmbr0", "vmbr1", "vmbr8", "vmbr9"], lower(trimspace(var.management_bridge))) &&
        can(cidrhost(var.ipv4_address, 0)) &&
        can(cidrhost("${var.ipv4_gateway}/32", 0)) &&
        length(var.dns_servers) > 0 &&
        length(var.ssh_public_keys) > 0 &&
        can(regex("^[a-z_][a-z0-9_-]{0,31}$", var.admin_user))
      )
      error_message = "An approved private management bridge/address/gateway/DNS and SSH-only admin identity are required."
    }
  }
}
