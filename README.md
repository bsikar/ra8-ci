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

## Repository Layout & Guides

| Path | Scope |
| :--- | :--- |
| [`engine/`](engine/README.md) | Go control plane, built-in `container` quickstart, Postgres store, Zig cache, CLI, dashboard, and [`INTEGRATION.md`](engine/docs/INTEGRATION.md) |
| [`tools/ra8-ci-adapter/`](tools/ra8-ci-adapter/) | Ephemeral VM provider drivers for Azure, GCP Spot, Proxmox VE, and Windows Hyper-V |
| [`catalog/`](catalog/) | Reviewed task catalog (`tasks.json`) and canonical SHA-256 digest |
| [`infra/`](infra/README.md) | Ansible roles, OpenTofu modules, dashboard ingress, provider image scripts, and [`docs/IMAGE_FACTORY.md`](docs/IMAGE_FACTORY.md) |
| `docs/` | Fleet & lab guides: [`INFRASTRUCTURE.md`](docs/INFRASTRUCTURE.md), [`CI_FLEET.md`](docs/CI_FLEET.md), [`CI_CACHE.md`](docs/CI_CACHE.md), [`HOISTED_PLAN_AND_TEST_ONLY.md`](docs/HOISTED_PLAN_AND_TEST_ONLY.md), [`PIN_BOT.md`](docs/PIN_BOT.md), [`MCP_HOSTING.md`](docs/MCP_HOSTING.md), [`NIGHTLY_AND_BISECT.md`](docs/NIGHTLY_AND_BISECT.md), [`HYPERV_BACKING.md`](docs/HYPERV_BACKING.md), [`PRODUCTION_READINESS.md`](docs/PRODUCTION_READINESS.md) |
| [`justfile`](justfile) & `scripts/` | Task entrypoints (`just --list`) and repository quality gates |

## Architecture Diagrams

| Diagram | Scope |
| :--- | :--- |
| [`ci_fleet_topology.svg`](docs/diagrams/ci_fleet_topology.svg) | Control plane, multi-tier ephemeral runners, secrets management, and HIL bench |
| [`runner_lifecycle_failover.svg`](docs/diagrams/runner_lifecycle_failover.svg) | VM reservation lifecycle, failover, stale-reservation reaping, and orphan cleanup |
| [`provisioning_secrets.svg`](docs/diagrams/provisioning_secrets.svg) | OpenBao AppRole auth, OpenTofu provisioning, golden image factory, and Ansible bootstrap |
| [`hil_bench_artifacts.svg`](docs/diagrams/hil_bench_artifacts.svg) | Multi-tier HIL artifact upload, mTLS board leases, and physical bench execution |
| [`ci_cache_storage.svg`](docs/diagrams/ci_cache_storage.svg) | Distributed Zig build cache, offline spool sync, PostgreSQL state store, and recovery |
| [`engine_architecture.svg`](docs/diagrams/engine_architecture.svg) | Task catalog, Go engine packages, provider adapters, dashboard, and telemetry |

## License

[MIT](LICENSE)
