# ra8-ci

Self-hosted GitHub Actions scale-set control plane (`ra8-ci.service`), multi-provider ephemeral VM autoscaler (Azure, GCP Spot, Proxmox VE, Windows Hyper-V), shared remote Zig build cache, commit-level telemetry dashboard, nightly fuzzing/HIL soak & `bisect` tooling, unified golden image factory, leased physical HIL bench orchestrator, and repository quality gates for the RA8 ecosystem.

![RA8 CI Fleet Topology](docs/diagrams/ci_fleet_topology.svg)

## Quick Start

**Prerequisites:** Go, `just`, `uv` (Python 3.11+); optional: `podman` (Postgres integration tests), `tofu`, `ansible`, `az`, `gcloud`, `gh`.

```bash
# Build & verify
just setup-python
just check  # Go, adapter, Python, shell, and Markdown gates
just adapter-build ./ra8-ci  # unified control-plane + multi-provider binary
just check-integration  # optional: PostgreSQL store tests (requires podman)

# Cross-compile Windows runner helper binary (optional)
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 GOWORK=off \
  go -C engine build -trimpath -o ./ra8-ci-windows-amd64.exe .

# Workstation Ansible & fleet bootstrap (optional)
just setup-ansible && just infra::setup && just infra::doctor
```

Live fleet inventory (`RA8_FLEET_FILE`, default `~/.config/ra8ci/fleet.yml`; non-routable sample in [`infra/fleet.yml`](infra/fleet.yml)), provider-suffixed controller configs (`/etc/ra8-ci/controller-<scale-set>.env`), HIL board bindings (`RA8_CI_DEPLOYMENT_FILE`), and cloud credentials stay **outside Git**.

## Repository Layout & Guides

| Path | Scope & Guides |
| :--- | :--- |
| [`engine/`](engine/README.md) | Go control plane, PostgreSQL store, Zig cache server, telemetry/bisect/nightly CLI, fleet web dashboard, and project integration contract ([`INTEGRATION.md`](engine/docs/INTEGRATION.md)) |
| [`tools/ra8-ci-adapter/`](tools/ra8-ci-adapter/) | Ephemeral VM provider drivers for Azure, GCP Spot, Proxmox VE, and Windows Hyper-V |
| [`catalog/`](catalog/) | Reviewed task catalog (`tasks.json`) and canonical SHA-256 digest |
| [`infra/`](infra/README.md) | Host Ansible roles, control-plane convergence ([`ra8ci-service`](infra/ansible/ra8ci-service/README.md)), OpenTofu ([`terraform`](infra/terraform/README.md), [`azure-lab`](infra/terraform/environments/azure-lab/README.md)), dashboard ingress ([`k8s/dashboard`](infra/k8s/dashboard/README.md)), and bench network ([`network`](infra/network/README.md)) |
| `infra/{azure,gcp,hyperv,proxmox}/` | Provider scripts & images: [`azure/images`](infra/azure/images/README.md), [`gcp`](infra/gcp/README.md) ([`images`](infra/gcp/images/README.md)), [`hyperv`](infra/hyperv/README.md), [`proxmox/plane`](infra/proxmox/plane/README.md) ([`cache`](infra/proxmox/cache/README.md)) |
| [`infra/images/`](infra/images/manifest.json) | Single pinned multi-tier toolchain manifest, candidate rebuilds, 1-VM-per-tier canary gate, and stale-image GC ([`docs/IMAGE_FACTORY.md`](docs/IMAGE_FACTORY.md)) |
| `docs/` | [`INFRASTRUCTURE.md`](docs/INFRASTRUCTURE.md) (estate & HIL bench), [`CI_FLEET.md`](docs/CI_FLEET.md) (multi-tier hierarchy & failover), [`CI_CACHE.md`](docs/CI_CACHE.md) (remote Zig cache), [`HOISTED_PLAN_AND_TEST_ONLY.md`](docs/HOISTED_PLAN_AND_TEST_ONLY.md) (hoisted plan & test-only dispatch), [`PIN_BOT.md`](docs/PIN_BOT.md) (2-wave lockstep pin propagation), [`MCP_HOSTING.md`](docs/MCP_HOSTING.md) (hosted MCP Streamable HTTP), [`NIGHTLY_AND_BISECT.md`](docs/NIGHTLY_AND_BISECT.md) (fuzzing, HIL soak & bisect), [`HYPERV_BACKING.md`](docs/HYPERV_BACKING.md) (Hyper-V backing), [`PRODUCTION_READINESS.md`](docs/PRODUCTION_READINESS.md) (release gates & plane runbook) |
| [`justfile`](justfile) & `scripts/` | Task entrypoints (`just --list`) and Go, Python, shell, Ansible, and Markdown quality gates |

## Architecture Diagrams

| Diagram | Scope |
| :--- | :--- |
| [`ci_fleet_topology.svg`](docs/diagrams/ci_fleet_topology.svg) | Control plane (`ra8ci-plane`), multi-tier ephemeral runners (Proxmox, GCP Spot, Azure, Hyper-V), OpenBao, and HIL bench |
| [`runner_lifecycle_failover.svg`](docs/diagrams/runner_lifecycle_failover.svg) | `runner_vms` reservation lifecycle, partial unique failover, stale-reservation reaping, and 10m orphan timers |
| [`provisioning_secrets.svg`](docs/diagrams/provisioning_secrets.svg) | OpenBao AppRole (30d TTL & doctor), OpenTofu (`proxmox`, `gcp-burst`, `azure-lab`), golden image factory, Ansible, and runner bootstrap |
| [`hil_bench_artifacts.svg`](docs/diagrams/hil_bench_artifacts.svg) | Multi-tier `:8445` HIL artifact upload, `branch_isolation_stale_reservation`, mTLS board leases, `dev-hil`, `star`, and `EK-RA8D2` |
| [`ci_cache_storage.svg`](docs/diagrams/ci_cache_storage.svg) | Distributed Zig & Proxmox lab build cache, offline `spool`/`syncclient`, PostgreSQL 17, `STATE_STORE` (`CT 9102`), and recovery |
| [`engine_architecture.svg`](docs/diagrams/engine_architecture.svg) | Reviewed SHA-256 task catalog, Go `cli`/`demand`/`scaler`/`store`, typed `TerraformError`, `ra8-ci-adapter`, `runnerclock`, dashboard, and telemetry |

## RA8 Ecosystem

| Repository | Description |
| :--- | :--- |
| [`bsikar/ra8-firmware`](https://github.com/bsikar/ra8-firmware) | Pure-Zig bare-metal firmware for Renesas RA MCUs (`EK-RA8D2`, `FPB-RA8E1`, `FPB-RA4T1`, `RA8P1`): register-level HAL, first-party RTOS/USB/TCP-IP/BLE/TLS stacks, EIL & HIL |
| [`bsikar/ra8-emulator`](https://github.com/bsikar/ra8-emulator) | Cortex-M85/M55/M33 emulator & time-travel debugger in Zig (Ethos-U55 NPU, GDB/DAP, WebSocket RPC, MCP) |
| [`bsikar/ra8-hardware`](https://github.com/bsikar/ra8-hardware) | Rev 1.1 RA8P1 6" E-Ink e-reader, audiophile DAP & 12 MP camera open-hardware design (23 KiCad sheets, 16-layer PCB, `ngspice` sims, CNC enclosure) |
| [`bsikar/ra8-dap-ereader`](https://github.com/bsikar/ra8-dap-ereader) | Dual-core RA8P1 e-reader & audiophile DAP product firmware, board BSP, first-party `fw_os` apps, and 25-IC `ra8-emulator` virtual twin |
| [`bsikar/ra8-ci`](https://github.com/bsikar/ra8-ci) | Self-hosted multi-tier GitHub Actions scale-set plane (Azure, GCP Spot, Proxmox, Hyper-V), shared Zig cache, telemetry dashboard & leased HIL bench |
| [`bsikar/ra8-vscode`](https://github.com/bsikar/ra8-vscode) | Lean VS Code companion extension for `ra8-emulator` (DAP debugger, live GLCDC/e-paper board panel, target UART) |
| [`bsikar/ra8-target-model`](https://github.com/bsikar/ra8-target-model) | Pure-Zig zero-dependency Renesas RA (RA8/RA4) target memory map, bus, device & seam symbol model |
| [`bsikar/fw-rpc`](https://github.com/bsikar/fw-rpc) | Freestanding zero-heap Zig RPC core shared by `ra8-firmware`, `ra8-emulator`, and `ra8-dap-ereader` |
| [`bsikar/zig-mcp`](https://github.com/bsikar/zig-mcp) | Zero-dependency pure-Zig Model Context Protocol (MCP 2025-11-25) server SDK (stdio & Streamable HTTP/SSE) |
| [`bsikar/fw-pdf`](https://github.com/bsikar/fw-pdf) | Standalone freestanding zero-heap Zig PDF 1.7/2.0 & DjVu rendering engine |
| [`bsikar/fw-translate`](https://github.com/bsikar/fw-translate) | Standalone freestanding zero-heap Zig offline manga/comic translation runtime (Cortex-M85 / Ethos-U55) & model/eval tools |

## License

[MIT](LICENSE)
