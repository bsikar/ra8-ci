# ra8-ci

Self-hosted GitHub Actions scale-set control plane, multi-provider ephemeral VM autoscaler, physical hardware-in-the-loop (HIL) bench orchestrator, and repository quality gates for the RA8 firmware and emulator ecosystem.

## What It Does

- **Control plane & live dashboard (`engine/`)** — PostgreSQL-backed Go service (`ra8-ci.service`) and per-repository GitHub Actions scale-set controllers (`ra8-ci-controller@<scale-set>.service`) with a live fleet web dashboard, runner lease tracking, and spend guardrails.
- **Multi-provider ephemeral runners (`tools/ra8-ci-adapter/`)** — Dispatches short-lived, single-job Linux and Windows VMs across ordered priority tiers with automatic budget and quota failover:
  1. **Azure** — Multi-region Ephemeral NVMe Linux & Windows VMs with automatic NSG SSH CIDR sync and consumption budget caps.
  2. **GCP Spot** — Spot Compute Engine burst VMs with an armed billing kill-switch.
  3. **Proxmox VE** — Local linked-clone lab VMs over an isolated bridge network.
  4. **Windows Hyper-V** — Local differencing-disk Linux overflow VMs on Windows Pro/Server hosts.
- **Physical HIL bench orchestration** — Exclusive mTLS-authenticated board leases, debug-probe isolation, and bounded ELF artifact handoff for bare-metal microcontroller tests.
- **Quality & policy gates (`scripts/`, `catalog/`)** — Reviewed task catalog plus Go, Python, shell, Ansible, and Markdown verification gates.

```text
GitHub Actions
      │
      ▼
ra8-ci-controller (per scale-set) ──► PostgreSQL + Fleet Dashboard (ra8-ci.service)
      │
      ├──► Tier 1: Azure (multi-region ephemeral NVMe)
      ├──► Tier 2: GCP Spot (burst + billing kill-switch)
      ├──► Tier 3: Proxmox VE (local lab linked clones)
      ├──► Tier 4: Hyper-V (local Windows differencing clones)
      └──► HIL Bench (mTLS board leases + artifact staging)
```

## Quick Start

### Prerequisites

- **Build & checks:** Go, `just`, `uv` (Python 3.11+), and `podman` (optional, for Postgres integration tests).
- **Infrastructure (optional):** OpenTofu (`tofu`), Ansible, Azure CLI (`az`), Google Cloud CLI (`gcloud`), and GitHub CLI (`gh`).

### Build & Test

```bash
# 1. Install pinned Python tooling
just setup-python

# 2. Run all Go, adapter, Python, shell, and Markdown checks
just check

# 3. Build the control-plane and multi-provider controller binaries
just engine-build ./ra8-ci
just adapter-build ./ra8-ci-controller

# 4. Optional: run PostgreSQL store integration tests (requires podman)
just check-integration
```

To cross-compile the Windows runner helper binary:

```bash
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 GOWORK=off \
  go -C engine build -trimpath -o ./ra8-ci-windows-amd64.exe .
```

## Repository Layout

| Path | Description |
| :--- | :--- |
| [`engine/`](engine/) | Go control plane, PostgreSQL store, CLI, web dashboard, and scale-set loop ([`engine/README.md`](engine/README.md)) |
| [`tools/ra8-ci-adapter/`](tools/ra8-ci-adapter/) | Provider drivers for Azure, GCP Spot, Proxmox VE, and Windows Hyper-V |
| [`catalog/`](catalog/) | Reviewed task catalog (`tasks.json`) and canonical SHA-256 digest |
| [`infra/azure/`](infra/azure/images/README.md) | Azure image builders, connectivity, quota matrix, rollover runbook, and example configs |
| [`infra/gcp/`](infra/gcp/README.md) | GCP Spot burst setup, image baker, billing kill-switch, and orphan reaper |
| [`infra/hyperv/`](infra/hyperv/README.md) | Windows Hyper-V golden VHDX template builder, sandbox, and smoke tests |
| [`infra/proxmox/`](infra/proxmox/plane/README.md) | Proxmox control-plane VM design, state backup, firewall, and lab cache |
| [`infra/terraform/`](infra/terraform/README.md) | OpenTofu environments and modules for Azure, GCP, and Proxmox |
| [`infra/ansible/ra8ci-service/`](infra/ansible/ra8ci-service/README.md) | Ansible playbooks for control-plane convergence, systemd units, and reapers |
| [`docs/`](docs/INFRASTRUCTURE.md) | End-to-end architecture ([`INFRASTRUCTURE.md`](docs/INFRASTRUCTURE.md)), fleet inventory ([`CI_FLEET.md`](docs/CI_FLEET.md)), and Hyper-V design ([`HYPERV_BACKING.md`](docs/HYPERV_BACKING.md)) |
| [`justfile`](justfile) | Task runner entrypoints (`just --list` for all recipes) |

## Configuration & Deployment

Live host inventory, cloud credentials, and board serials are kept **outside Git**:

- **Fleet inventory (`RA8_FLEET_FILE`)** — Point `RA8_FLEET_FILE` to your private fleet YAML (defaults to `~/.config/ra8ci/fleet.yml`). [`infra/fleet.yml`](infra/fleet.yml) is a non-routable sample used only for repository checks.
- **Controller configs (`/etc/ra8-ci/`)** — Each scale-set unit (`ra8-ci-controller@<scale-set>.service`) loads a `0600` provider-suffixed JSON config (`-azure.json`, `-gcp.json`, `-proxmox.json`, or multi-tier) selected by `/etc/ra8-ci/controller-<scale-set>.env`.
- **HIL board bindings (`RA8_CI_DEPLOYMENT_FILE`)** — Maps physical board IDs to authorized GitHub repositories and debug-probe serials; any board omitted from the deployment file is denied at startup.

### Workstation Bootstrap & Deployment

```bash
# Install Ansible collections and generate local SSH/inventory fragments
just setup-ansible
just infra::setup
just infra::doctor
```

See the dedicated deployment guides for each layer:

- **Control plane & systemd units:** [`infra/ansible/ra8ci-service/README.md`](infra/ansible/ra8ci-service/README.md)
- **Azure IaC & images:** [`infra/terraform/environments/azure-lab/README.md`](infra/terraform/environments/azure-lab/README.md) and [`infra/azure/images/README.md`](infra/azure/images/README.md)
- **GCP Spot burst & images:** [`infra/gcp/README.md`](infra/gcp/README.md) and [`infra/gcp/images/README.md`](infra/gcp/images/README.md)
- **Windows Hyper-V overflow:** [`infra/hyperv/README.md`](infra/hyperv/README.md)

## Common Operations

Run on the control-plane host (`ra8ci-plane`):

```bash
# Check control plane, scale-set controllers, and orphan reaper timers
systemctl is-active \
  ra8-ci.service \
  ra8-ci-controller@ra8-firmware.service \
  ra8-ci-controller@ra8-emulator.service \
  ra8-ci-controller@ra8-emulator-windows.service
systemctl list-timers --all 'ra8*'

# Inspect active provider routing or switch providers
sudo bash infra/azure/switch_provider.sh --status
sudo bash infra/azure/switch_provider.sh --provider proxmox --dry-run

# Check tracked cloud budget status and tool version staleness
sudo -u ra8ci_service /usr/local/bin/ra8-ci github budget-status \
  --config /etc/ra8-ci/controller-ra8-firmware-azure.json
just staleness

# Dry-run cloud orphan reapers
sudo /usr/local/sbin/ra8ci-azure-reap.py --sp-file /etc/ra8-ci/azure-sp.json --dry-run
sudo /usr/local/sbin/ra8ci-gcp-reap.py --project <gcp-project-id> --credentials-file /etc/ra8-ci/gcp-sa.json --dry-run
```

## License

[MIT](LICENSE)
