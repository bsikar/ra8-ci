output "project_id" {
  description = "Dedicated GCP burst project ID."
  value       = local.resolved_project_id
}

output "project_number" {
  description = "Dedicated GCP burst project number."
  value       = local.resolved_project_num
}

output "killswitch_topic_id" {
  description = "Pub/Sub topic ID receiving net-spend kill-switch alerts."
  value       = var.enable_killswitch ? google_pubsub_topic.billing_killswitch[0].id : null
}

output "killswitch_function_url" {
  description = "Deployed Gen 2 Cloud Function URL (null if disabled)."
  value       = var.enable_killswitch ? google_cloudfunctions2_function.billing_killswitch[0].url : null
}

output "ci_runner_service_account_email" {
  description = "Control-plane controller service account email (kept off runner VMs)."
  value       = google_service_account.ci_runner.email
}

output "ci_runner_vm_service_account_email" {
  description = "Zero-IAM runtime service account email optionally attached to ephemeral Spot runner VMs."
  value       = google_service_account.ci_runner_vm.email
}

output "cache_bucket_name" {
  description = "Optional regional GCS cache bucket name (null if disabled)."
  value       = var.enable_cache_bucket ? google_storage_bucket.ci_cache[0].name : null
}

output "hil_upload_endpoint" {
  description = "Configured HIL artifact upload endpoint (host:port) for burst runner parity checks."
  value       = "${split("/", var.hil_upload_endpoint_cidr)[0]}:${var.hil_upload_port}"
}

output "hil_upload_egress_firewall_name" {
  description = "VPC egress firewall rule allowing tagged burst runners to reach the HIL upload endpoint (null if disabled)."
  value       = var.enable_hil_upload_egress ? google_compute_firewall.hil_upload_egress[0].name : null
}

output "hil_upload_overlay_route_name" {
  description = "Optional overlay peer route name for direct L3 HIL upload reachability (null unless hil_upload_next_hop_ip is set)."
  value       = var.enable_hil_upload_egress && var.hil_upload_next_hop_ip != "" ? google_compute_route.hil_upload_overlay[0].name : null
}

output "vpc_network_name" {
  description = "Dedicated custom-mode VPC network name for burst runners."
  value       = var.create_vpc ? google_compute_network.runner_vpc[0].name : var.vpc_network
}

output "vpc_network_self_link" {
  description = "Dedicated custom-mode VPC network self_link for burst runners."
  value       = local.effective_vpc_network
}

output "runner_subnet_name" {
  description = "Dedicated regional subnet name for ephemeral burst runners (null if create_vpc is false)."
  value       = var.create_vpc ? google_compute_subnetwork.runner_subnet[0].name : null
}

output "runner_subnet_self_link" {
  description = "Dedicated regional subnet self_link for ephemeral burst runners (null if create_vpc is false)."
  value       = var.create_vpc ? google_compute_subnetwork.runner_subnet[0].self_link : null
}
