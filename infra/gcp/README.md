# GCP Burst Runner & Zero-Card-Spend Guardrails

Infrastructure and billing safety automation for bursting RA8 CI and ephemeral
dev compute onto Google Cloud Platform (`RA8CI-255`) using **only active
promotional or subscription credits**, with automatic protection against direct
credit-card charges.

## Placement in Compute Hierarchy

See [`docs/CI_FLEET.md`](../../docs/CI_FLEET.md#1-multi-tier-compute-hierarchy)
for the full priority table:

- **Linux (`priority 5`):** Burst tier immediately behind Azure (`0`) and ahead
  of local Proxmox (`10`) / Hyper-V (`20`), active only when GCP credits cover
  usage and `billingEnabled == true`.
- **Windows (`priority 30`, strictly last):** GCE Windows licensing fees make
  GCP Windows roughly 3x the hourly cost of Azure Windows; only use GCP for
  Windows overflow after Azure, Proxmox, and Hyper-V are saturated.

## 4-Layer Zero-Card-Spend Model

1. **Dedicated isolated project**
   ([`infra/terraform/environments/gcp-burst`](../terraform/environments/gcp-burst/README.md)):
   Only minimal compute, storage, Pub/Sub, Cloud Functions, Cloud Run,
   Artifact Registry, and billing APIs are enabled. Vertex AI / Gemini / GKE /
   Cloud SQL remain disabled.
2. **`INCLUDE_ALL_CREDITS` net-spend kill-switch (`$1` threshold):**
   Because GCP subscription credits vary by plan tier (`$5` / `$40` / `$100`)
   and Billing APIs do not expose live wallet balances, the kill-switch budget
   sets `credit_types_treatment = "INCLUDE_ALL_CREDITS"`. While credits cover
   usage, net `costAmount` stays `0.00`. The first `$0.01+` of net
   out-of-pocket spend triggers `infra/gcp/killswitch/main.py`, deleting all
   Compute Engine VMs across all zones and unlinking billing.
3. **Gross-spend early warning budget (`$80` default):**
   A second budget with `EXCLUDE_ALL_CREDITS` sends email warnings before
   credit tiers run dry without triggering the kill-switch.
4. **Hard VM sizing & auto-termination discipline:**
   - Cloud Billing alerts propagate with a ~15m to 2h delay, so every VM must
     remain small, Spot-priced, and self-terminating.
   - Approved Spot machine types (`us-central1`): `c3d-standard-4` or
     `e2-standard-4` Spot (dev/test), `c3d-standard-8` Spot (heavy CI).
   - Mandatory flags on every launched VM:
     `--provisioning-model=SPOT --instance-termination-action=DELETE --max-run-duration=90m --boot-disk-auto-delete`.
   - Forbidden on the burst project: GPUs, Vertex AI, static external IPs,
     Cloud NAT Gateways, GKE clusters, Cloud SQL, or persistent non-auto-delete
     disks.
   - Out-of-band reaper: `ra8ci-gcp-reap.timer` (`10m`, `ra8-ci github reap-orphans --config /etc/ra8-ci/controller-ra8-firmware-gcp.json --max-age 90m`).

## Spot Quota & Billing Export Notes

- **Spot Quota (`PREEMPTIBLE_CPUS`):** Fresh GCP projects often start at `0`
  in `us-central1`; request `32`-`64` vCPUs under **IAM & Admin -> Quotas**
  before launching Spot VMs.
- **BigQuery Billing Export (optional):** Enable **Standard usage cost export
  to BigQuery** for historical SKU credit drawdown queries; live remaining
  credit balances are visible only in Cloud Console Billing Overview.
