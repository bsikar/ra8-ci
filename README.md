# ra8-ci

[![CI](https://github.com/bsikar/ra8-ci/actions/workflows/ci.yml/badge.svg)](https://github.com/bsikar/ra8-ci/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Self-hosted GitHub Actions scale-set control plane and ephemeral runner autoscaler for the RA8 ecosystem. Supports the built-in `container` driver (`podman`/`docker`) for single-node Linux self-hosting, plus multi-tier burst across Azure, GCP Spot, Proxmox VE, Windows Hyper-V, a shared Zig build cache, telemetry dashboard, and leased HIL benches.

![RA8 CI Fleet Topology](docs/diagrams/ci_fleet_topology.svg)

## Quick Start

**Prerequisites:** Go `1.27.1` (see `engine/go.mod`), `just`, `uv` (Python 3.11+); optional: `podman` (Postgres integration tests), `tofu`, `ansible`, `az`, `gcloud`, `gh`.

```bash
# Build & verify
just setup-python
just check                   # Go, adapter, and Python/script checks (`just ci` for full suite)
just adapter-build ./ra8-ci  # unified control-plane + multi-provider binary
just check-integration       # optional: PostgreSQL store tests (requires podman)

# Cross-compile Windows runner helper binary (optional)
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 GOWORK=off   go -C engine build -trimpath -o ./ra8-ci-windows-amd64.exe .

# Workstation Ansible & fleet bootstrap (optional, multi-tier lab)
just setup-ansible && just infra::setup && just infra::doctor
```

Live fleet inventory (`RA8_FLEET_FILE`, sample in [`infra/fleet.yml`](infra/fleet.yml)), controller configs (`/etc/ra8-ci/controller-<scale-set>-<provider>.json`), HIL board bindings (`RA8_CI_DEPLOYMENT_FILE`), and cloud credentials stay outside Git.

## Guides & Layout

- [`engine/`](engine/README.md) -- Go control plane, built-in `container` quickstart, Zig cache, CLI, dashboard, and [`INTEGRATION.md`](engine/docs/INTEGRATION.md)
- [`tools/ra8-ci-adapter/`](tools/ra8-ci-adapter/) -- Ephemeral VM drivers (Azure, GCP Spot, Proxmox VE, Hyper-V)
- [`infra/`](infra/README.md) -- Ansible, OpenTofu, image scripts, and [`docs/IMAGE_FACTORY.md`](docs/IMAGE_FACTORY.md)
- [`docs/`](docs/) -- [`INFRASTRUCTURE.md`](docs/INFRASTRUCTURE.md), [`CI_FLEET.md`](docs/CI_FLEET.md), [`CI_CACHE.md`](docs/CI_CACHE.md), [`PIN_BOT.md`](docs/PIN_BOT.md), [`MCP_HOSTING.md`](docs/MCP_HOSTING.md), [`NIGHTLY_AND_BISECT.md`](docs/NIGHTLY_AND_BISECT.md), [`PRODUCTION_READINESS.md`](docs/PRODUCTION_READINESS.md)
- [`catalog/`](catalog/), [`justfile`](justfile), and `scripts/` -- Task catalog (`just --list`) and repo quality gates

## Architecture Diagrams

| Diagram | Scope |
| :--- | :--- |
| [`ci_fleet_topology.svg`](docs/diagrams/ci_fleet_topology.svg) | Control plane, multi-tier ephemeral runners, secrets management, and HIL bench |
| [`runner_lifecycle_failover.svg`](docs/diagrams/runner_lifecycle_failover.svg) | VM reservation lifecycle, failover, stale-reservation reaping, and orphan cleanup |
| [`provisioning_secrets.svg`](docs/diagrams/provisioning_secrets.svg) | OpenBao AppRole auth, OpenTofu provisioning, golden image factory, and Ansible bootstrap |
| [`hil_bench_artifacts.svg`](docs/diagrams/hil_bench_artifacts.svg) | Multi-tier HIL artifact upload, mTLS board leases, and physical bench execution |
| [`ci_cache_storage.svg`](docs/diagrams/ci_cache_storage.svg) | Distributed Zig build cache, offline spool sync, PostgreSQL state store, and recovery |
| [`engine_architecture.svg`](docs/diagrams/engine_architecture.svg) | Task catalog, Go engine packages, provider adapters, dashboard, and telemetry |

## RA8 Ecosystem

| Repository | Description |
| :--- | :--- |
| [`bsikar/ra8-firmware`](https://github.com/bsikar/ra8-firmware) | Bare-metal Zig firmware for Renesas RA MCUs (`EK-RA8D2`, `FPB-RA8E1`, `FPB-RA4T1`, `RA8P1`): register-level HAL, RTOS/USB/TCP-IP/BLE/TLS stacks, EIL & HIL |
| [`bsikar/ra8-emulator`](https://github.com/bsikar/ra8-emulator) | Cortex-M85/M55/M33 emulator & time-travel debugger in Zig (Ethos-U55 NPU, GDB/DAP, WebSocket RPC, MCP) |
| [`bsikar/ra8-hardware`](https://github.com/bsikar/ra8-hardware) | Rev 1.1 RA8P1 6" E-Ink e-reader, DAP & 12 MP camera open-hardware design (23 KiCad sheets, 16-layer PCB, `ngspice` sims, CNC enclosure) |
| [`bsikar/ra8-dap-ereader`](https://github.com/bsikar/ra8-dap-ereader) | Dual-core RA8P1 e-reader & DAP product firmware, board BSP, `fw_os` apps, and 25-IC `ra8-emulator` virtual twin |
| [`bsikar/ra8-espresso-controller`](https://github.com/bsikar/ra8-espresso-controller) | Dual-core `EK-RA8D2` espresso controller firmware, PID/profiling UI, and `ra8-emulator` virtual twin |
| [`bsikar/ra8-ci`](https://github.com/bsikar/ra8-ci) | Self-hosted multi-tier GitHub Actions scale-set plane (Azure, GCP Spot, Proxmox, Hyper-V), shared Zig cache, telemetry dashboard & leased HIL bench |
| [`bsikar/ra8-vscode`](https://github.com/bsikar/ra8-vscode) | VS Code companion extension for `ra8-emulator` (DAP debugger, live GLCDC/e-paper board panel, target UART) |
| [`bsikar/ra8-target-model`](https://github.com/bsikar/ra8-target-model) | Zero-dependency Zig Renesas RA (RA8/RA4) target memory map, bus, device, peripheral, IRQ & seam symbol model |
| [`bsikar/fw-rpc`](https://github.com/bsikar/fw-rpc) | Freestanding zero-heap Zig RPC core shared by `ra8-firmware`, `ra8-emulator`, and `ra8-dap-ereader` |
| [`bsikar/zig-mcp`](https://github.com/bsikar/zig-mcp) | Zero-dependency Zig Model Context Protocol (MCP 2025-11-25) server SDK (stdio & Streamable HTTP/SSE) |
| [`bsikar/fw-pdf`](https://github.com/bsikar/fw-pdf) | Standalone freestanding zero-heap Zig PDF 1.7/2.0 & DjVu rendering engine |
| [`bsikar/fw-translate`](https://github.com/bsikar/fw-translate) | Standalone freestanding zero-heap Zig offline manga/comic translation runtime (Cortex-M85 / Ethos-U55) & model/eval tools |

## License

[MIT](LICENSE)
