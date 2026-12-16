# ra8-ci

Self-hosted GitHub Actions scale-set control plane, multi-provider ephemeral VM autoscaler, shared remote Zig build cache, commit-level telemetry dashboard, physical hardware-in-the-loop (HIL) bench orchestrator, and repository quality gates for the RA8 firmware and emulator ecosystem.

## What It Does

- **Control plane & live dashboard (`engine/`)** — PostgreSQL-backed Go service (`ra8-ci.service`) and per-repository GitHub Actions scale-set controllers (`ra8-ci-controller@<scale-set>.service`) with a live fleet web dashboard, runner lease tracking, budget-staleness alerts, and spend guardrails.
- **Multi-provider ephemeral runners (`tools/ra8-ci-adapter/`)** — Dispatches short-lived, single-job Linux and Windows VMs across ordered priority tiers with automatic budget and quota failover:
  1. **Azure** — Multi-region Ephemeral NVMe Linux & Windows VMs with automatic NSG SSH CIDR sync and consumption budget caps.
  2. **GCP Spot** — Spot Compute Engine burst VMs with an armed billing kill-switch.
  3. **Proxmox VE** — Local linked-clone lab VMs over an isolated bridge network.
  4. **Windows Hyper-V** — Local differencing-disk Linux overflow VMs on Windows Pro/Server hosts.
- **Shared remote Zig build cache (`ra8-ci cache-server`)** — Content-addressed, fail-open HTTP cache (`local`, S3/SeaweedFS, or Azure Blob) with HMAC-SHA256 tokens, bounded LRU eviction, SHA-256 verification, and ephemeral VM prefetch/sync hooks.
- **Telemetry, nightly QA & bisect** — PostgreSQL commit-by-commit flash/RAM, emulator MIPS, MC/DC coverage, and cloud cost-per-PR trend charts; scheduled nightly fuzzing/HIL soak with YouTrack crash triage; PR delta comments; and `ra8-ci bisect`.
- **Unified golden VM image factory (`infra/images/`)** — Single pinned toolchain manifest across Azure, GCP Spot, Proxmox, and Hyper-V with candidate rebuilds, 1-VM-per-tier canary gates, and stale-image GC.
- **Physical HIL bench orchestration** — Exclusive mTLS-authenticated board leases, debug-probe isolation, and bounded ELF artifact handoff for bare-metal microcontroller tests.
- **Quality & policy gates (`scripts/`, `catalog/`)** — Reviewed task catalog plus Go, Python, shell, Ansible, and Markdown verification gates.

```text
GitHub Actions
      │
      ▼
ra8-ci-controller (per scale-set) ──► PostgreSQL + Fleet/Telemetry Dashboard (ra8-ci.service)
      │                                       └──► Shared Zig Cache (ra8-ci-cache.service)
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

# 3. Build the unified control-plane & multi-provider binary
just adapter-build ./ra8-ci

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
| [`engine/`](engine/) | Go control plane, PostgreSQL store, Zig cache server, telemetry/bisect/nightly CLI, and web dashboard ([`engine/README.md`](engine/README.md)) |
| [`tools/ra8-ci-adapter/`](tools/ra8-ci-adapter/) | Provider drivers for Azure, GCP Spot, Proxmox VE, and Windows Hyper-V |
| [`catalog/`](catalog/) | Reviewed task catalog (`tasks.json`) and canonical SHA-256 digest |
| [`infra/azure/`](infra/azure/images/README.md) | Azure image builders, connectivity, quota matrix, rollover runbook, and example configs |
| [`infra/gcp/`](infra/gcp/README.md) | GCP Spot burst setup, image baker, billing kill-switch, and orphan reaper |
| [`infra/hyperv/`](infra/hyperv/README.md) | Windows Hyper-V golden VHDX template builder, sandbox, and smoke tests |
| [`infra/proxmox/`](infra/proxmox/plane/README.md) | Proxmox control-plane VM design, state backup, firewall, and lab cache |
| [`infra/images/`](infra/images/manifest.json) | Unified multi-tier golden image toolchain manifest, candidate rebuild, canary gate, and GC |
| [`infra/terraform/`](infra/terraform/README.md) | OpenTofu environments and modules for Azure, GCP, and Proxmox |
| [`infra/ansible/ra8ci-service/`](infra/ansible/ra8ci-service/README.md) | Ansible playbooks for control-plane convergence, systemd units, and reapers |
| [`docs/`](docs/INFRASTRUCTURE.md) | [`INFRASTRUCTURE.md`](docs/INFRASTRUCTURE.md), [`CI_FLEET.md`](docs/CI_FLEET.md), [`CI_CACHE.md`](docs/CI_CACHE.md), [`IMAGE_FACTORY.md`](docs/IMAGE_FACTORY.md), [`NIGHTLY_AND_BISECT.md`](docs/NIGHTLY_AND_BISECT.md), [`HYPERV_BACKING.md`](docs/HYPERV_BACKING.md), [`PRODUCTION_READINESS.md`](docs/PRODUCTION_READINESS.md) |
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
# Check control plane, Zig cache, scale-set controllers, and orphan reaper timers
systemctl is-active \
  ra8-ci.service \
  ra8-ci-cache.service \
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

## RA8 Ecosystem

| Repository | Description |
| :--- | :--- |
| [`bsikar/ra8-firmware`](https://github.com/bsikar/ra8-firmware) | Pure-Zig bare-metal firmware for Renesas RA MCUs (`EK-RA8D2`, `FPB-RA8E1`, `FPB-RA4T1`, `RA8P1`): register-level HAL, first-party RTOS/USB/TCP-IP/BLE/TLS stacks, EIL & HIL |
| [`bsikar/ra8-emulator`](https://github.com/bsikar/ra8-emulator) | Cortex-M85/M55/M33 emulator & time-travel debugger in Zig (Ethos-U55 NPU, GDB/DAP, Angular PWA workbench) |
| [`bsikar/ra8-ci`](https://github.com/bsikar/ra8-ci) | Self-hosted multi-tier GitHub Actions scale-set plane (Azure, GCP Spot, Proxmox, Hyper-V), shared Zig cache, telemetry dashboard & leased HIL bench |
| [`bsikar/ra8-hardware`](https://github.com/bsikar/ra8-hardware) | *(Private)* Rev 1 RA8P1 e-reader & portable/desktop audiophile DAP hardware design (KiCad schematics, PCB, math checks & `ngspice` sims) |

## License

[MIT](LICENSE)
