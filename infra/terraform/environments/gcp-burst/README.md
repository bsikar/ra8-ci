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
- **Least-Privilege Runner SA**: `ra8-ci-runner` (`compute.instanceAdmin.v1`,
  `iam.serviceAccountUser`, `storage.objectAdmin`, `viewer`)
- **Optional Cache Bucket**: Regional GCS bucket (`var.enable_cache_bucket`)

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
