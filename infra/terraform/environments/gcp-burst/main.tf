locals {
  required_services = toset([
    "artifactregistry.googleapis.com",
    "billingbudgets.googleapis.com",
    "cloudbilling.googleapis.com",
    "cloudbuild.googleapis.com",
    "cloudfunctions.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "compute.googleapis.com",
    "eventarc.googleapis.com",
    "iam.googleapis.com",
    "logging.googleapis.com",
    "pubsub.googleapis.com",
    "run.googleapis.com",
    "storage.googleapis.com",
  ])

  killswitch_source_dir = "${path.module}/../../../gcp/killswitch"
  resolved_project_id   = var.create_project ? google_project.burst[0].project_id : data.google_project.existing[0].project_id
  resolved_project_num  = var.create_project ? google_project.burst[0].number : data.google_project.existing[0].number
  cache_bucket_name     = var.cache_bucket_name != "" ? var.cache_bucket_name : "${local.resolved_project_id}-cache"
  effective_vpc_network = var.create_vpc ? google_compute_network.runner_vpc[0].self_link : var.vpc_network
}

resource "google_project" "burst" {
  count = var.create_project ? 1 : 0

  name            = var.project_name
  project_id      = var.project_id
  billing_account = var.billing_account_id
  labels          = var.common_labels
}

data "google_project" "existing" {
  count = var.create_project ? 0 : 1

  project_id = var.project_id
}

resource "google_project_service" "required" {
  for_each = local.required_services

  project            = local.resolved_project_id
  service            = each.value
  disable_on_destroy = false
}

# --- Kill-switch Pub/Sub, IAM, Cloud Function (Gen 2) ---

resource "google_pubsub_topic" "billing_killswitch" {
  count = var.enable_killswitch ? 1 : 0

  project = local.resolved_project_id
  name    = var.killswitch_topic_name
  labels  = var.common_labels

  depends_on = [google_project_service.required["pubsub.googleapis.com"]]
}

resource "google_service_account" "billing_killswitch" {
  count = var.enable_killswitch ? 1 : 0

  project      = local.resolved_project_id
  account_id   = "billing-killswitch-sa"
  display_name = "RA8 Billing Kill-Switch SA"

  depends_on = [google_project_service.required["iam.googleapis.com"]]
}

resource "google_project_iam_member" "killswitch_roles" {
  for_each = var.enable_killswitch ? toset([
    "roles/billing.projectManager",
    "roles/compute.instanceAdmin.v1",
    "roles/compute.networkAdmin",
    "roles/eventarc.eventReceiver",
    "roles/logging.logWriter",
    "roles/run.invoker",
    "roles/serviceusage.serviceUsageConsumer",
  ]) : toset([])

  project = local.resolved_project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.billing_killswitch[0].email}"
}

resource "google_storage_bucket" "killswitch_source" {
  count = var.enable_killswitch ? 1 : 0

  project                     = local.resolved_project_id
  name                        = "${local.resolved_project_id}-killswitch-src"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = true
  labels                      = var.common_labels

  versioning {
    enabled = true
  }

  lifecycle_rule {
    condition {
      days_since_noncurrent_time = 7
      num_newer_versions         = 3
      with_state                 = "ARCHIVED"
    }
    action {
      type = "Delete"
    }
  }

  depends_on = [google_project_service.required["storage.googleapis.com"]]
}

data "archive_file" "killswitch_zip" {
  count = var.enable_killswitch ? 1 : 0

  type        = "zip"
  output_path = "${path.module}/.terraform/killswitch-source.zip"

  source {
    content  = file("${local.killswitch_source_dir}/main.py")
    filename = "main.py"
  }

  source {
    content  = file("${local.killswitch_source_dir}/requirements.txt")
    filename = "requirements.txt"
  }
}

resource "google_storage_bucket_object" "killswitch_zip" {
  count = var.enable_killswitch ? 1 : 0

  name   = "killswitch-${data.archive_file.killswitch_zip[0].output_md5}.zip"
  bucket = google_storage_bucket.killswitch_source[0].name
  source = data.archive_file.killswitch_zip[0].output_path
}

resource "google_cloudfunctions2_function" "billing_killswitch" {
  count = var.enable_killswitch ? 1 : 0

  project  = local.resolved_project_id
  name     = var.killswitch_function_name
  location = var.region
  labels   = var.common_labels

  build_config {
    runtime     = "python312"
    entry_point = "handle_budget_alert"
    source {
      storage_source {
        bucket = google_storage_bucket.killswitch_source[0].name
        object = google_storage_bucket_object.killswitch_zip[0].name
      }
    }
  }

  service_config {
    min_instance_count    = 0
    max_instance_count    = 2
    available_memory      = "256M"
    timeout_seconds       = 60
    ingress_settings      = "ALLOW_INTERNAL_ONLY"
    service_account_email = google_service_account.billing_killswitch[0].email
    environment_variables = {
      TARGET_PROJECT_ID = local.resolved_project_id
    }
  }

  event_trigger {
    trigger_region        = var.region
    event_type            = "google.cloud.pubsub.topic.v1.messagePublished"
    pubsub_topic          = google_pubsub_topic.billing_killswitch[0].id
    retry_policy          = "RETRY_POLICY_RETRY"
    service_account_email = google_service_account.billing_killswitch[0].email
  }

  depends_on = [
    google_project_service.required["artifactregistry.googleapis.com"],
    google_project_service.required["cloudbuild.googleapis.com"],
    google_project_service.required["cloudfunctions.googleapis.com"],
    google_project_service.required["eventarc.googleapis.com"],
    google_project_service.required["run.googleapis.com"],
    google_project_iam_member.killswitch_roles,
  ]
}

# --- Billing Budgets (Net-Zero Kill-Switch + Gross Warning) ---

resource "google_billing_budget" "net_zero_killswitch" {
  count = var.enable_budgets && var.enable_killswitch ? 1 : 0

  billing_account = var.billing_account_id
  display_name    = "${local.resolved_project_id}-net-zero-killswitch"

  budget_filter {
    projects               = ["projects/${local.resolved_project_num}"]
    calendar_period        = "MONTH"
    credit_types_treatment = "INCLUDE_ALL_CREDITS"
  }

  amount {
    specified_amount {
      currency_code = "USD"
      units         = tostring(var.net_killswitch_budget_amount)
    }
  }

  threshold_rules {
    threshold_percent = 0.01
    spend_basis       = "CURRENT_SPEND"
  }
  threshold_rules {
    threshold_percent = 0.10
    spend_basis       = "CURRENT_SPEND"
  }
  threshold_rules {
    threshold_percent = 0.50
    spend_basis       = "CURRENT_SPEND"
  }
  threshold_rules {
    threshold_percent = 1.00
    spend_basis       = "CURRENT_SPEND"
  }

  all_updates_rule {
    pubsub_topic   = google_pubsub_topic.billing_killswitch[0].id
    schema_version = "1.0"
  }

  depends_on = [google_project_service.required["billingbudgets.googleapis.com"]]
}

resource "google_billing_budget" "gross_warning" {
  count = var.enable_budgets ? 1 : 0

  billing_account = var.billing_account_id
  display_name    = "${local.resolved_project_id}-gross-warning"

  budget_filter {
    projects               = ["projects/${local.resolved_project_num}"]
    calendar_period        = "MONTH"
    credit_types_treatment = "EXCLUDE_ALL_CREDITS"
  }

  amount {
    specified_amount {
      currency_code = "USD"
      units         = tostring(var.gross_warning_budget_amount)
    }
  }

  threshold_rules {
    threshold_percent = 0.50
    spend_basis       = "CURRENT_SPEND"
  }
  threshold_rules {
    threshold_percent = 0.75
    spend_basis       = "CURRENT_SPEND"
  }
  threshold_rules {
    threshold_percent = 0.90
    spend_basis       = "CURRENT_SPEND"
  }
  threshold_rules {
    threshold_percent = 1.00
    spend_basis       = "CURRENT_SPEND"
  }

  depends_on = [google_project_service.required["billingbudgets.googleapis.com"]]
}

# --- Least-Privilege CI/Dev Burst Runner Service Account ---

resource "google_service_account" "ci_runner" {
  project      = local.resolved_project_id
  account_id   = "ra8-ci-runner"
  display_name = "RA8 CI & Dev Spot Runner SA"

  depends_on = [google_project_service.required["iam.googleapis.com"]]
}

resource "google_project_iam_member" "ci_runner_roles" {
  for_each = toset([
    "roles/billing.viewer",
    "roles/compute.instanceAdmin.v1",
    "roles/viewer",
  ])

  project = local.resolved_project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.ci_runner.email}"
}

# Dedicated zero-IAM runtime identity for ephemeral Spot runner VMs (optional;
# runner VMs default to no attached SA). Scoped actAs prevents the controller SA
# from impersonating billing-killswitch-sa or any other project service account.
resource "google_service_account" "ci_runner_vm" {
  project      = local.resolved_project_id
  account_id   = "ra8-ci-runner-vm"
  display_name = "RA8 Ephemeral Spot Runner VM SA (No Project IAM)"

  depends_on = [google_project_service.required["iam.googleapis.com"]]
}

resource "google_service_account_iam_member" "ci_runner_act_as_vm" {
  service_account_id = google_service_account.ci_runner_vm.name
  role               = "roles/iam.serviceAccountUser"
  member             = "serviceAccount:${google_service_account.ci_runner.email}"
}

# --- Optional Same-Region Cache Bucket ---

resource "google_storage_bucket" "ci_cache" {
  count = var.enable_cache_bucket ? 1 : 0

  project                     = local.resolved_project_id
  name                        = local.cache_bucket_name
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  labels                      = var.common_labels

  lifecycle_rule {
    condition {
      age = var.cache_retention_days
    }
    action {
      type = "Delete"
    }
  }

  depends_on = [google_project_service.required["storage.googleapis.com"]]
}

# Scope objectAdmin exclusively to the runner cache bucket so the controller SA
# cannot tamper with google_storage_bucket.killswitch_source.
resource "google_storage_bucket_iam_member" "ci_cache_object_admin" {
  count = var.enable_cache_bucket ? 1 : 0

  bucket = google_storage_bucket.ci_cache[0].name
  role   = "roles/storage.objectAdmin"
  member = "serviceAccount:${google_service_account.ci_runner.email}"
}

# --- Dedicated Custom-Mode VPC, Subnet, and Zero-Lateral-Movement Firewalls ---

resource "google_compute_network" "runner_vpc" {
  count = var.create_vpc ? 1 : 0

  project                 = local.resolved_project_id
  name                    = var.vpc_network
  auto_create_subnetworks = false
  routing_mode            = "REGIONAL"
  description             = "Dedicated custom-mode VPC for isolated RA8 CI Spot burst runners."

  depends_on = [google_project_service.required["compute.googleapis.com"]]
}

resource "google_compute_subnetwork" "runner_subnet" {
  count = var.create_vpc ? 1 : 0

  project                  = local.resolved_project_id
  name                     = var.runner_subnet_name
  region                   = var.region
  network                  = google_compute_network.runner_vpc[0].id
  ip_cidr_range            = var.runner_subnet_cidr
  private_ip_google_access = true
  description              = "Isolated subnet for ephemeral RA8 CI Spot burst runners."
}

resource "google_compute_firewall" "allow_lab_ssh" {
  project       = local.resolved_project_id
  name          = "ra8-ci-allow-lab-ssh-ingress"
  network       = local.effective_vpc_network
  direction     = "INGRESS"
  priority      = 1000
  source_ranges = var.lab_ssh_source_cidrs
  target_tags   = var.hil_upload_target_tags
  description   = "Allow SSH (TCP 22) to tagged burst runners strictly from reviewed lab egress CIDR(s)."

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  depends_on = [google_project_service.required["compute.googleapis.com"]]
}

resource "google_compute_firewall" "deny_all_ingress" {
  project       = local.resolved_project_id
  name          = "ra8-ci-deny-all-ingress"
  network       = local.effective_vpc_network
  direction     = "INGRESS"
  priority      = 65534
  source_ranges = ["0.0.0.0/0"]
  description   = "Explicit deny-all ingress blocking world SSH/RDP and inter-VM lateral movement."

  deny {
    protocol = "all"
  }

  depends_on = [google_project_service.required["compute.googleapis.com"]]
}

resource "google_compute_firewall" "deny_internal_egress" {
  project            = local.resolved_project_id
  name               = "ra8-ci-deny-internal-egress"
  network            = local.effective_vpc_network
  direction          = "EGRESS"
  priority           = 950
  destination_ranges = [var.runner_subnet_cidr]
  target_tags        = var.hil_upload_target_tags
  description        = "Block lateral egress between concurrent burst runner VMs on the runner subnet."

  deny {
    protocol = "all"
  }

  depends_on = [google_project_service.required["compute.googleapis.com"]]
}

resource "google_compute_firewall" "allow_runner_egress" {
  project            = local.resolved_project_id
  name               = "ra8-ci-allow-runner-public-egress"
  network            = local.effective_vpc_network
  direction          = "EGRESS"
  priority           = 1000
  destination_ranges = ["0.0.0.0/0"]
  target_tags        = var.hil_upload_target_tags
  description        = "Allow tagged burst runners explicit outbound DNS, NTP, HTTP, and HTTPS egress."

  allow {
    protocol = "tcp"
    ports    = ["53", "80", "443"]
  }

  allow {
    protocol = "udp"
    ports    = ["53", "123"]
  }

  depends_on = [google_project_service.required["compute.googleapis.com"]]
}

resource "google_compute_firewall" "deny_default_egress" {
  project            = local.resolved_project_id
  name               = "ra8-ci-deny-default-egress"
  network            = local.effective_vpc_network
  direction          = "EGRESS"
  priority           = 65534
  destination_ranges = ["0.0.0.0/0"]
  target_tags        = var.hil_upload_target_tags
  description        = "Explicit default-deny egress for tagged burst runners."

  deny {
    protocol = "all"
  }

  depends_on = [google_project_service.required["compute.googleapis.com"]]
}

# --- HIL Artifact Upload Egress & Optional Overlay Route (RA8CI-364) ---
# Zero-fixed-cost parity with infra/proxmox/plane/ra8ci_plane_firewall.py
# (PLANE_IP=<plane-hil-ip>, PLANE_HIL_UPLOAD_PORT=8445). No Cloud NAT, VPN GW,
# or static external IP is provisioned here.

resource "google_compute_firewall" "hil_upload_egress" {
  count = var.enable_hil_upload_egress ? 1 : 0

  project            = local.resolved_project_id
  name               = "ra8-ci-allow-hil-upload-egress"
  network            = local.effective_vpc_network
  direction          = "EGRESS"
  priority           = 900
  destination_ranges = [var.hil_upload_endpoint_cidr]
  target_tags        = var.hil_upload_target_tags
  description        = "Allow tagged RA8 CI burst runners to reach the HIL artifact upload endpoint (parity with ra8ci_plane_firewall.py PLANE_HIL_UPLOAD_PORT)."

  allow {
    protocol = "tcp"
    ports    = [tostring(var.hil_upload_port)]
  }

  depends_on = [google_project_service.required["compute.googleapis.com"]]
}

resource "google_compute_route" "hil_upload_overlay" {
  count = var.enable_hil_upload_egress && var.hil_upload_next_hop_ip != "" ? 1 : 0

  project     = local.resolved_project_id
  name        = "ra8-ci-hil-upload-overlay-route"
  network     = local.effective_vpc_network
  dest_range  = var.hil_upload_endpoint_cidr
  next_hop_ip = var.hil_upload_next_hop_ip
  priority    = 900
  tags        = var.hil_upload_target_tags
  description = "Optional WireGuard/Tailscale overlay peer route to the HIL artifact upload endpoint (leave hil_upload_next_hop_ip empty when using SSH reverse tunneling)."

  depends_on = [google_project_service.required["compute.googleapis.com"]]
}
