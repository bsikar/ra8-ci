# GCP Burst OpenTofu Environment (`gcp-burst`)

Declarative OpenTofu HCL for the isolated GCP CI and ephemeral Spot dev burst
project (`RA8CI-255`), including automated zero-card-spend billing guardrails.
See [`infra/gcp/README.md`](../../../gcp/README.md) for sizing and quota rules.

## Managed Resources

- **Minimal APIs**: `compute`, `storage`, `pubsub`, `cloudfunctions`, `run`,
  `cloudbuild`, `eventarc`, `artifactregistry`, `cloudbilling`,
  `billingbudgets`, `logging`, `cloudresourcemanager`, `iam`
- **Net-Zero Billing Kill-Switch**:
  - Pub/Sub topic `var.killswitch_topic_name`
  - Least-privilege `billing-killswitch-sa` service account
  - Gen 2 Cloud Function packaged from `infra/gcp/killswitch/` that deletes all
    Compute Engine instances across all zones and unlinks billing on
    `costAmount > 0`
- **Cloud Billing Budgets**:
  - `net_zero_killswitch` (`$1`, `INCLUDE_ALL_CREDITS`) publishing to Pub/Sub
  - `gross_warning` (`$80`, `EXCLUDE_ALL_CREDITS`) for email alerts only
- **Least-Privilege Runner SA**: `ra8-ci-runner` (`billing.viewer`,
  `compute.instanceAdmin.v1`, `iam.serviceAccountUser`, `storage.objectAdmin`,
  `viewer`)
- **Optional Cache Bucket**: Regional GCS bucket (`var.enable_cache_bucket`)
- **Optional VPC Egress Rule (`var.enable_hil_upload_egress`)**: Zero-cost VPC
  egress firewall rule (`ra8-ci-allow-hil-upload-egress`) and optional overlay
  peer route (`ra8-ci-hil-upload-overlay-route`, only created when
  `var.hil_upload_next_hop_ip` is set). No Cloud NAT Gateway, Cloud VPN Gateway,
  or static external IP is created (per `infra/gcp/README.md` cost rules). At
  runtime, `ra8-ci` enforces that remote cloud runners (Azure, GCP, AWS) are
  **EIL-only**: `hil_artifact_upload` is forbidden on remote cloud providers
  and HIL-publishing jobs route strictly to on-prem Proxmox (`vmbr19` ->
  `<plane-ip>:8445`); GCP Spot runners use SSH reverse tunnels only for the
  `:8082` Zig cache.

## Parity with `ra8ci_plane_firewall.py` (`RA8CI-364`)

| Setting / Contract | Proxmox Plane (`infra/proxmox/plane/ra8ci_plane_firewall.py`) | GCP Burst (`infra/terraform/environments/gcp-burst/`) |
| --- | --- | --- |
| HIL upload endpoint IP | `PLANE_IP` (production `<plane-ip>`, via host env file) | `var.hil_upload_endpoint_cidr` (optional HCL parity rule; disabled for live cloud HIL) |
| HIL upload TCP port | `PLANE_HIL_UPLOAD_PORT` (default `8445`) | `var.hil_upload_port` (default `8445`) |
| Source scope | `PLANE_RUNNER_BRIDGE` -> `PLANE_BRIDGE` (`oifname` accept before drop) | `var.hil_upload_target_tags` (default `["ra8-ci-runner"]`) |
| Runtime HIL policy | Direct bridge L2/L3 forwarding for on-prem Proxmox HIL jobs | Forbidden in `ra8-ci` controller config (`IsCloudProvider`); HIL jobs route strictly to on-prem Proxmox |
| Canary verification | `python3 -B -I infra/proxmox/plane/ra8ci_plane_firewall.py --selftest` | `python3 -B infra/images/canary_gate.py --selftest` (optional synthetic TCP/TLS probe) |

## Usage

1. Copy `gcp-burst.tfvars.example` to git-ignored `gcp-burst.tfvars`:
   ```bash
   cp gcp-burst.tfvars.example gcp-burst.tfvars
   ```
2. Authenticate `gcloud auth application-default login` and initialize OpenTofu:
   ```bash
   tofu init
   ```
3. Import existing live resources if already bootstrapped (`./import_existing.sh --var-file gcp-burst.tfvars`), then plan/apply:
   ```bash
   tofu plan -var-file=gcp-burst.tfvars
   ```

Never commit `*.tfstate*`, `*.tfvars`, or service account JSON keys.
