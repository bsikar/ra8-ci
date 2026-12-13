# GCP Burst Runner & Zero-Card-Spend Guardrails

Infrastructure and billing safety automation for bursting RA8 CI and ephemeral
dev compute onto Google Cloud Platform (`RA8CI-255`) using **only active
promotional or subscription credits**, with automatic protection against direct
credit-card charges.

## Cloud Compute Hierarchy

- **Linux (`Azure -> GCP Spot -> Proxmox -> Hyper-V`):**
  1. **Azure (`priority 0`)** — use monthly expiring Azure credits first.
  2. **GCP Spot (`priority 5`)** — burst to the isolated GCP burst project only
     when active GCP credits cover usage and `billingEnabled == true`.
  3. **Proxmox (`priority 10`) / Hyper-V (`priority 20`)** — persistent
     self-hosted plane and local overflow.
- **Windows (`Azure -> Proxmox -> Hyper-V -> GCP Spot`, GCP strictly last):**
  1. **Azure (`priority 0`)** — primary Windows ephemeral runner pool.
  2. **Proxmox (`priority 10`) & Hyper-V (`priority 20`)** — always placed
     ahead of GCP for Windows workloads.
  3. **GCP Spot (`priority 30`, last)** — GCE Windows licensing fees make GCP
     Windows roughly 3× the hourly cost of Azure Windows; only use GCP for
     Windows overflow after Azure, Proxmox, and Hyper-V are saturated.

## 4-Layer Zero-Card-Spend Model

1. **Dedicated isolated project** (`infra/terraform/environments/gcp-burst`):
   Only minimal compute, storage, Pub/Sub, Cloud Functions, Cloud Run,
   Artifact Registry, and billing APIs are enabled. Vertex AI / Gemini / GKE /
   Cloud SQL remain disabled on this project.
2. **`INCLUDE_ALL_CREDITS` net-spend kill-switch (`$1` threshold)**:
   Because GCP subscription credits vary by plan tier (`$5` / `$40` / `$100`) and
   `gcloud`/Billing APIs do not expose live wallet balances, the kill-switch
   budget sets `credit_types_treatment = "INCLUDE_ALL_CREDITS"`. While credits
   cover usage, net `costAmount` stays `0.00`. The first `$0.01+` of net
   out-of-pocket spend triggers `infra/gcp/killswitch/main.py`, which deletes all
   Compute Engine VMs across all zones and unlinks billing from the project.
3. **Gross-spend early warning budget (`$80` default)**:
   A second budget with `EXCLUDE_ALL_CREDITS` sends email warnings before
   typical credit tiers run dry, without triggering the kill-switch.
4. **Hard VM sizing & auto-termination discipline**:
   - Note that GCP Cloud Billing alerts have a normal propagation delay (~15
     minutes to 2 hours). Keep every VM small, Spot-priced, and self-terminating
     so any delayed cutoff window costs cents, not dollars.
   - Approved Spot machine types (`us-central1`):
     - Dev / test box: `c3d-standard-4` Spot (4 vCPU, 16 GiB) or `e2-standard-4` Spot
     - Heavy CI runner: `c3d-standard-8` Spot (8 vCPU, 32 GiB)
   - Mandatory flags on every launched VM:
     `--provisioning-model=SPOT --instance-termination-action=DELETE --max-run-duration=90m --boot-disk-auto-delete`
   - Forbidden on the burst project: GPUs, Vertex AI, static external IPs,
     Cloud NAT Gateways, GKE clusters, Cloud SQL, or persistent non-auto-delete
     disks.

## Spot Quota Note (`PREEMPTIBLE_CPUS`)

Fresh GCP projects often start with `PREEMPTIBLE_CPUS = 0` in `us-central1`.
Before launching Spot VMs (`RA8CI-255`), request a `PREEMPTIBLE_CPUS` quota
increase (e.g., `32`–`64` vCPUs in `us-central1`) in Cloud Console under
**IAM & Admin -> Quotas**.

## Optional BigQuery Billing Export

To query historical credit drawdowns per SKU via SQL, enable **Standard usage
cost export to BigQuery** in Cloud Console Billing Export for your personal
billing account. Live remaining credit wallet balances are visible only in the
Cloud Console Billing Overview / Credits view.
