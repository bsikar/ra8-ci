provider "proxmox" {
  endpoint      = var.service_enabled ? var.proxmox_endpoint : "https://127.0.0.1:8006"
  api_token     = var.service_enabled ? var.proxmox_api_token : "disabled@pve!none=00000000-0000-0000-0000-000000000000"
  insecure      = false
  random_vm_ids = false
}
