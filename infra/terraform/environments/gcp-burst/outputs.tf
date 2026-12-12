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
  description = "Least-privilege service account email for BenchCI / Spot dev runners."
  value       = google_service_account.ci_runner.email
}

output "cache_bucket_name" {
  description = "Optional regional GCS cache bucket name (null if disabled)."
  value       = var.enable_cache_bucket ? google_storage_bucket.ci_cache[0].name : null
}
