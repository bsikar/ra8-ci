# ra8-ci

Control plane, GitHub Actions scale-set controller, ephemeral VM provisioning, HIL bench orchestration, and quality gates for the RA8 firmware and emulator repositories.

## Overview

`ra8-ci` unifies three layers:

- **Control plane & GitHub scale-set controller (`engine/`)** — Go service (`ra8-ci.service`) and per-repository scale-set daemons (`ra8-ci-controller@<scale-set>.service`) backed by PostgreSQL, managing GitHub Actions runner leases, board locks, HIL artifact distribution, and budget guardrails.
- **Ephemeral cloud & lab adapters (`tools/ra8-ci-adapter/`)** — VM lifecycle drivers for Azure (`Standard_D4alds_v7` Linux / `Standard_D4ads_v7` Windows across multi-region pools) and Proxmox fallbacks.
- **Infrastructure, IaC & verification gates (`infra/`, `scripts/`, `justfile`)** — OpenTofu HCL, Ansible playbooks/roles, Azure Compute Gallery image builders, orphan reaper timer, and Go/Python/shell/Markdown policy checks.

### Repository Map

| Path | Purpose |
| :--- | :--- |
| [`engine/`](engine/) | Unified Go control plane, PostgreSQL store, CLI, and GitHub controller loop |
| [`tools/ra8-ci-adapter/`](tools/ra8-ci-adapter/) | Azure and Proxmox VM provisioning, NSG IP auto-sync, and budget tracking |
| [`catalog/`](catalog/) | Reviewed task catalog (`tasks.json`) and canonical SHA-256 digest |
| [`justfile`](justfile) | Task runner recipes (`check`, `check-integration`, `engine-build`, `infra::*`) |
| [`infra/README.md`](infra/README.md) | Fleet overview (`infra/fleet.yml` bootstrap, Proxmox plane, dev box, bench) |
| [`infra/azure/images/README.md`](infra/azure/images/README.md) | Pre-baked Linux and Windows Azure Compute Gallery image builders |
| [`infra/azure/CONNECTIVITY.md`](infra/azure/CONNECTIVITY.md) | NSG SSH access, `AutoSyncSSHCIDR`, Tailscale, and HIL artifact tunnel design |
| [`infra/azure/QUOTA_MATRIX.md`](infra/azure/QUOTA_MATRIX.md) | Azure VM SKU specs, Ephemeral NVMe disk sizing, and regional vCPU quotas |
| [`infra/azure/ROLLOVER_RUNBOOK.md`](infra/azure/ROLLOVER_RUNBOOK.md) | Subscription rollover procedure (`$200` Free Account → `$100` Students) |
| [`infra/terraform/environments/azure-lab/README.md`](infra/terraform/environments/azure-lab/README.md) | OpenTofu HCL for static Azure VNets, NSGs, RBAC, budgets, and Portal dashboard |
| [`infra/ansible/ra8ci-service/README.md`](infra/ansible/ra8ci-service/README.md) | Protected control-VM convergence, PostgreSQL, systemd units, and reaper timer |
| [`docs/CI_FLEET.md`](docs/CI_FLEET.md) | Fleet topology, SSH host generation, and workstation inventory |
| [`docs/INFRASTRUCTURE.md`](docs/INFRASTRUCTURE.md) | End-to-end architecture across control host, cache/state CT, and bench |

---

## Step-by-Step Installation

### 1. Prerequisites & Workstation Bootstrap

Install the required tooling on your admin/control workstation:

- **Core build & checks**: Go toolchain, `just`, `uv` (with Python 3.11+), and `podman` (optional, for `just check-integration`).
- **Infrastructure & cloud CLIs**: OpenTofu (`tofu`), Ansible, Azure CLI (`az`), and GitHub CLI (`gh`).

Bootstrap Python, pinned Ansible Galaxy collections, SSH host fragments, and git-ignored Ansible inventory:

```bash
# 1. Sync .venv from uv.lock and install pinned Ansible collections
just setup-python
just setup-ansible

# 2. Full workstation fleet bootstrap (writes ~/.ssh/ra8-fleet.config and inventory)
just infra::setup

# 3. Verify fleet inventory and host reachability
just infra::list
just infra::doctor
```

Set `RA8_FLEET_FILE` to point at an operator-managed fleet declaration outside the checkout (`~/.config/ra8ci/fleet.yml` by default; `infra/fleet.yml` is a non-routable sample):

```bash
export RA8_FLEET_FILE=/etc/ci/fleet.yml
just infra::list
```

### 2. Build & Verify Binaries

Build both the Go engine and adapter controller binary, cross-compile the Windows runner helper if targeting Windows runners, and run the full check suites:

```bash
# Build the standalone control-plane engine binary
just engine-build ./ra8-ci

# Build the Proxmox/Azure controller binary
just adapter-build ./ra8-ci-controller

# Cross-compile the Windows amd64 helper (served to ephemeral Windows runners)
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 GOWORK=off \
  go -C engine build -trimpath -o ./ra8-ci-windows-amd64.exe .

# Run Go (fmt/vet across linux,windows,darwin + tests) and all Python/infra checks
just check

# Run Postgres integration tests against a throwaway loopback container (needs podman)
just check-integration
```

When invoking `ra8-ci` standalone commands locally, set the reviewed catalog environment variables:

```bash
export RA8_CI_CATALOG_FILE="$PWD/catalog/tasks.json"
export RA8_CI_CATALOG_SHA256="$(cat catalog/sha256.txt)"
export RA8_CI_REPOSITORY="owner/repository"
```

### 3. Provision Static Azure Infrastructure & Runner Images

1. **Apply static Azure infrastructure with OpenTofu** (VNets, subnets, NSGs with `AllowLabSSH` + `DenyInternetInbound`, Compute Gallery, least-privilege SP RBAC, monthly consumption budget, and the dynamic `ra8-ci-command-center` Portal dashboard):

   ```bash
   cd infra/terraform/environments/azure-lab
   cp free-trial.tfvars.example free-trial.tfvars   # or students.tfvars.example
   # Edit free-trial.tfvars with your subscription_id, service_principal_object_id, alert email, and regions
   tofu init
   # Optional if resources already exist from prior bootstrap: bash import_existing.sh free-trial.tfvars
   tofu plan -var-file=free-trial.tfvars
   tofu apply -var-file=free-trial.tfvars
   ```

   See [`infra/terraform/environments/azure-lab/README.md`](infra/terraform/environments/azure-lab/README.md) for all variables and imported resources.

2. **Build and replicate pre-baked Azure Compute Gallery images** (`ra8ci-linux-ubuntu2404` and `ra8ci-win-2022`):

   ```bash
   # Build Linux runner image and capture version 0.1.0 into rg-ra8ci-images / ra8ci_gallery
   bash infra/azure/images/build_linux_image.sh

   # Build Windows Server 2022 runner image
   bash infra/azure/images/build_windows_image.sh

   # Replicate image version across target regions (example: 1 replica on Standard_LRS)
   az sig image-version update \
     -g rg-ra8ci-images --gallery-name ra8ci_gallery \
     -i ra8ci-linux-ubuntu2404 -e 0.1.0 \
     --target-regions eastus=1 southcentralus=1 westus=1 centralus=1 eastus2=1 \
     --storage-account-type Standard_LRS
   ```

   See [`infra/azure/images/README.md`](infra/azure/images/README.md) and [`infra/azure/QUOTA_MATRIX.md`](infra/azure/QUOTA_MATRIX.md) for SKU availability, `NvmeDisk` ephemeral OS sizing, and quota limits.

### 4. Deploy Control Plane & Scale-Set Controllers

Deploy the PostgreSQL cluster, `ra8-ci.service`, `ra8-ci-controller@<scale-set>.service` units, and `ra8ci-azure-reap.timer` on the control VM (`ra8ci-plane`) using the playbooks documented in [`infra/ansible/ra8ci-service/README.md`](infra/ansible/ra8ci-service/README.md):

- `infra/ansible/ra8ci-service/site.yml` — installs `/usr/local/bin/ra8-ci`, initializes/migrates PostgreSQL, and converges `ra8-ci.service`
- `infra/ansible/ra8ci-service/controller-units.yml` — deploys `/usr/local/share/ra8-ci/` runner bundles + Windows `.exe`, writes explicit provider-suffixed controller configs, and enables `ra8-ci-controller@<scale-set>.service`
- `infra/ansible/ra8ci-service/azure-reaper.yml` — installs `/usr/local/sbin/ra8ci-azure-reap.py` and enables the periodic `ra8ci-azure-reap.timer`

#### Controller Configuration Layout (`/etc/ra8-ci/`)

Controller configs use **explicit provider suffixes** (`0600`, owned by `ra8ci_service:ra8ci_service`):

| File Pattern | Role |
| :--- | :--- |
| `/etc/ra8-ci/controller-<scale-set>-azure.json` | Primary Azure configuration (Free Account or active subscription) |
| `/etc/ra8-ci/controller-<scale-set>-azure-students.json` | Azure for Students rollover profile |
| `/etc/ra8-ci/controller-<scale-set>-proxmox.json` | Local Proxmox VE fallback configuration (also referenced by `fallback_config_file`) |
| `/etc/ra8-ci/controller-<scale-set>-gcp.json` | GCP profile slot |
| `/etc/ra8-ci/controller-<scale-set>.env` | Systemd environment file setting `RA8_CI_CONTROLLER_CONFIG_FILE` to one of the explicit suffixed files |

Reference example JSONs live under [`infra/azure/configs/`](infra/azure/configs/) and templates under `infra/ansible/ra8ci-service/templates/`.

### 5. Board Repository Bindings (`RA8_CI_DEPLOYMENT_FILE`)

Set `RA8_CI_DEPLOYMENT_FILE` on the control-plane server (`ra8-ci.service`) to load a versioned YAML mapping of physical HIL boards to authorized repositories and debug probe serials:

```yaml
version: 1
board_repositories:
  board-a: example/firmware
  board-b: example/other-firmware
targets:
  board-a:
    emulator_target: example-board
    probe_serial: "EXAMPLE-001"
```

Each configured board uses its declared repository for grant checks; boards omitted from `board_repositories` are denied, and an empty map or unset variable disables board access. Each key in `targets` must appear in `board_repositories`, and the server validates declarations at startup. Keep real board identities and credentials in your private deployment only.

---

## Day-to-Day Maintenance

### Switching Runner Providers (`infra/azure/switch_provider.sh`)

Run `infra/azure/switch_provider.sh` on the control VM (or validate with `--dry-run`) to repoint controllers between `proxmox`, `azure`, `azure-students`, and `gcp`:

```bash
# Show the active provider for every discovered controller
sudo bash infra/azure/switch_provider.sh --status

# Dry-run switching all controllers to Proxmox (validates configs without mutating)
sudo bash infra/azure/switch_provider.sh --provider proxmox --dry-run

# Switch all controllers to Proxmox and restart services
sudo bash infra/azure/switch_provider.sh --provider proxmox

# Switch a single controller back to Azure
sudo bash infra/azure/switch_provider.sh --controller ra8-firmware --provider azure

# Stage Azure for Students without restarting systemd yet
sudo bash infra/azure/switch_provider.sh --provider azure-students --no-restart
```

When an Azure controller reaches `max_spend_usd`, `max_budget_percent`, or `daily_spend_limit_usd` in `provider_config.budget`, it automatically transitions to `fallback_config_file` (`controller-<scale-set>-proxmox.json`) without dropping jobs.

### Scaling Runner Concurrency & Tuning Azure Pools

- **Adjust parallel runner count cleanly**: Edit `max_runners` and `max_concurrent_vms` at the top level of the target `-azure.json` config (with `provider_config.auto_slots: true` so slots scale dynamically across available regions), then restart that controller (`sudo systemctl restart ra8-ci-controller@<scale-set>.service`). Keep `controller-<scale-set>-proxmox.json` capped separately for local host RAM/CPU limits (for example `4` Linux / `1` Windows).
- **Avoid disk exhaustion on large builds**: Set `"os_disk_size_gb": 128` on `Standard_D4alds_v7` region objects using `"ephemeral_os_placement": "NvmeDisk"` (backed by 220 GiB local NVMe at no extra compute charge).
- **Prevent premature idle reaping during wide fan-outs**: Set `"post_boot_idle_timeout_seconds": 300` on Azure controllers handling 10+ concurrent clones.
- **Keep lab SSH ingress synced automatically**: Keep `"auto_sync_ssh_cidr": true` in `provider_config` so the controller updates `AllowLabSSH` on `nsg-ra8ci-runners-<region>` whenever your lab egress IP changes.
- **Avoid sluggish regions by ordering `regions`**: Place consistently fast regions first in `provider_config.regions`; the controller claims regions in order with atomic in-flight reservation so normal runs stay on preferred regions while overflow reaches trailing regions.

### Checking Budget, Spend & Tool Staleness

```bash
# Check live tracked spend, daily limit, percent remaining, and fallback state
sudo -u ra8ci_service /usr/local/bin/ra8-ci github budget-status \
  --config /etc/ra8-ci/controller-ra8-firmware-azure.json

# Check pinned vs latest upstream tool versions in this repo
just staleness
```

For real-time multi-region VM, NIC/disk/PIP orphan, Compute Gallery replica, and NSG `AllowLabSSH` visibility in Azure, open the **`ra8-ci-command-center`** dashboard in resource group `rg-ra8ci-images`.

### Upgrading Binaries & Subscription Rollover

- **Rolling upgrade of `ra8-ci`**:
  1. Build and test locally (`just check`, `just adapter-build ./ra8-ci-controller`, and cross-compile `ra8-ci-windows-amd64.exe`).
  2. Install `/usr/local/bin/ra8-ci` (`chmod 0755`) and `/usr/local/share/ra8-ci/ra8-ci-windows-amd64.exe` on `ra8ci-plane`, verify SHA-256 checksums, and restart `ra8-ci.service` plus the three `ra8-ci-controller@*.service` units.
- **Credit subscription rollover (`$200` Free Account → `$100` Students)**: Follow [`infra/azure/ROLLOVER_RUNBOOK.md`](infra/azure/ROLLOVER_RUNBOOK.md) end-to-end (`tofu apply` on the Students subscription, gallery image capture/replication, SP credentials staging, and `switch_provider.sh --provider azure-students`).

---

## Health Checks & Debugging Playbook

### Quick Health Verification Commands

Run these checks on the control VM (`ra8ci-plane`) to verify the entire pipeline at a glance:

```bash
# 1. All control-plane and scale-set services must be active
systemctl is-active \
  ra8-ci.service \
  ra8-ci-controller@ra8-firmware.service \
  ra8-ci-controller@ra8-emulator.service \
  ra8-ci-controller@ra8-emulator-windows.service

# 2. Periodic Azure orphan reaper timer must be active
systemctl list-timers --all 'ra8*'

# 3. Inspect recent controller / control-plane logs (look for "status":"listening")
sudo journalctl -u ra8-ci-controller@ra8-firmware.service -n 40 --no-pager
sudo journalctl -u ra8-ci-controller@ra8-emulator.service -n 40 --no-pager
sudo journalctl -u ra8-ci.service -n 40 --no-pager

# 4. Inspect active VM reservations and pending GitHub inbox messages in Postgres
sudo -u postgres psql -d ra8ci -c \
  "SELECT scale_set_id, state, count(*) FROM runner_vms WHERE state <> 'released' GROUP BY scale_set_id, state;"
sudo -u postgres psql -d ra8ci -c \
  "SELECT scale_set_id, count(*) AS pending_inbox FROM github_scaleset_inbox WHERE processed_at IS NULL GROUP BY scale_set_id;"

# 5. Audit Azure subscriptions for zero leftover compute/network resources + dry-run reaper
az vm list --subscription <subscription-id> -o table
az resource list --subscription <subscription-id> --resource-type Microsoft.Compute/disks --query "length(@)" -o tsv
az resource list --subscription <subscription-id> --resource-type Microsoft.Network/networkInterfaces --query "length(@)" -o tsv
az resource list --subscription <subscription-id> --resource-type Microsoft.Network/publicIPAddresses --query "length(@)" -o tsv
sudo /usr/local/sbin/ra8ci-azure-reap.py --sp-file /etc/ra8-ci/azure-sp.json --dry-run
```

### Common Issues & Fixes

#### 1. Cancelling a Stuck Run or Fixing `started job lacks a running owned runner`

If a GitHub run is cancelled externally or crashes leaving stale inbox messages or `runner_vms` rows, clean up in this exact order so the controller does not enter a restart loop or collide with active clones:

1. **Stop the affected controller first** (and stop all Azure controllers before running the reaper with `--max-age-minutes 0`):
   ```bash
   sudo systemctl stop ra8-ci-controller@ra8-firmware.service
   ```
2. **Cancel the stuck GitHub Actions run**:
   ```bash
   gh run cancel -R owner/repo <run-id>
   ```
3. **Force-delete any stuck Azure VMs and run the reaper** (**never** run `--max-age-minutes 0 --apply` while any controller is running, or in-flight VMs under 1 minute old will be deleted mid-boot):
   ```bash
   az vm list --subscription <subscription-id> --query "[?starts_with(name, 'ra8-azfw-')].id" -o tsv \
     | xargs -r -P 8 -n 1 az vm delete --force-deletion true --yes --ids
   sudo /usr/local/sbin/ra8ci-azure-reap.py --sp-file /etc/ra8-ci/azure-sp.json --max-age-minutes 0 --apply
   ```
4. **Clear stale Postgres inbox entries and release active `runner_vms` rows** for that `scale_set_id`:
   ```bash
   sudo -u postgres psql -d ra8ci -v ON_ERROR_STOP=1 -c "
   UPDATE github_scaleset_inbox SET processed_at = clock_timestamp()
     WHERE scale_set_id = '<id>' AND processed_at IS NULL;
   UPDATE runner_vms SET state = 'released', ended_at = COALESCE(ended_at, clock_timestamp()), updated_at = clock_timestamp()
     WHERE scale_set_id = <id> AND state <> 'released';
   "
   ```
5. **Start the controller and wait 10 seconds**, confirming `status: "listening"` and zero delayed `JobStarted` replays in `journalctl` and `github_scaleset_inbox`.

#### 2. `System.IO.IOException: No space left on device` on Linux Azure Runners

- **Symptom**: Large firmware EIL/union builds (`eil-ek-ra8d2`) fail mid-job writing GitHub runner diagnostics or compiler caches (`32 GB` default OS disk filled).
- **Fix**: Ensure `"os_disk_size_gb": 128` is set on every region in `/etc/ra8-ci/controller-<scale-set>-azure.json` using `"ephemeral_os_placement": "NvmeDisk"`, restart the controller, and verify `storageProfile.osDisk.diskSizeGB` reports `128` on spawned VMs.

#### 3. SSH Timeout Waiting for Azure Runner Bootstrap (`AllowLabSSH` Drift)

- **Symptom**: New Azure VM reaches `Succeeded` but the controller times out waiting for SSH during runner registration after your lab ISP public IP rotates.
- **Fix**: Confirm `"auto_sync_ssh_cidr": true` in `provider_config`, inspect the controller log for `nsg_sync`, and verify the `AllowLabSSH` inbound rule on `nsg-ra8ci-runners-<region>` matches your current egress CIDR.

#### 4. Single Region Stuck `Updating` or Exhausted Quota

- **Symptom**: One region hangs in `provisioningState: Updating`, stalling parallel dispatch, or fails with vCPU quota errors.
- **Fix**: Move that region to the end of `provider_config.regions` (for example placing slower or shared-quota regions last), delete any stranded VM/NIC/PIP in that resource group, and verify quotas against [`infra/azure/QUOTA_MATRIX.md`](infra/azure/QUOTA_MATRIX.md).

#### 5. Premature `reap_unclaimed` (`400 Bad Request: job still running`) Under Heavy Fan-Out

- **Symptom**: Controller logs `reap_unclaimed` attempting to revoke a runner while GitHub reports `is currently running a job`.
- **Fix**: Increase `"post_boot_idle_timeout_seconds": 300` (and confirm `"unclaimed_lease_seconds": 900`) in the Azure controller JSON so runners booting concurrently across 10+ regions are not flagged before their claim settles.

#### 6. Orphaned Azure Disks, NICs, or Public IPs

- **Symptom**: VMs are gone (`az vm list` is empty) but Public IPs or NICs linger and accumulate small hourly charges.
- **Fix**: Check `sudo journalctl -u ra8ci-azure-reap.service -n 50 --no-pager`, inspect with `--dry-run`, then run:
  ```bash
  sudo /usr/local/sbin/ra8ci-azure-reap.py --sp-file /etc/ra8-ci/azure-sp.json --apply
  ```

#### 7. HIL Bench & Artifact Reverse-Tunnel Issues

- **Symptom**: `hil-*` jobs fail fetching ELFs from the lab artifact store or locking a board.
- **Fix**: Inspect `sudo journalctl -u ra8-ci.service -n 100 --no-pager` on `ra8ci-plane`, verify the `ra8ci-plane` reverse-tunnel key (`/etc/ra8-ci/hil-upload.key`) and `ra8-ci.service` health, and inspect bench/lease commands under `just hil`.

---

## License

[MIT](LICENSE)
