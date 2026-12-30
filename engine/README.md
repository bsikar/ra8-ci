# ra8-ci

`ra8-ci` runs reviewed, digest-pinned CI tasks, manages job attempts, and
coordinates exclusive leases over shared test hardware.

![RA8 CI Go Engine & Provider Adapter Architecture](../docs/diagrams/engine_architecture.svg)

## Install

Use the Go version specified in `go.mod` (`1.27.1`). Install the full
multi-provider `ra8-ci` binary (includes the built-in `container` driver plus
Azure, GCP Spot, Proxmox VE, and Windows Hyper-V adapters):

```sh
go install github.com/bsikar/ra8-ci/tools/ra8-ci-adapter/ra8-ci@latest
# or build from a local checkout:
just adapter-build ./ra8-ci
```

To build only the minimal adapter-free `engine` binary (local tasks, server,
and built-in `container` provider only):

```sh
go build -trimpath -o ra8-ci . && go test -race ./...
```

## 2-Minute Quickstart

Inside any Git repository:

```sh
ra8-ci init          # creates .ra8-ci/tasks.json, sha256.txt, deployment.yaml, controller.example.json
ra8-ci doctor        # verifies checkout, catalog SHA-256 pin, providers, and tooling
ra8-ci tasks         # lists reviewed tasks in the pinned catalog
ra8-ci smoke         # runs the scaffolded 'smoke' task locally and records a spool receipt
```

Interactive local commands (`init`, `doctor`, `tasks`, `<task>`) auto-detect the
checkout root (`git rev-parse --show-toplevel`), repository slug (`origin`), and
digest-pinned catalog (`.ra8-ci/` or `catalog/`). Strict service commands
(`server`, `agent`, `github listen`) require explicit `RA8_CI_CATALOG_FILE` +
`RA8_CI_CATALOG_SHA256` and fail closed when omitted.

## Layout

- `main.go` — CLI entrypoint delegating `os.Args` to `engine/internal/cli`.
- `internal/` — Engine packages (`catalog`, `server`, `agent`, `boardagent`, `containerdriver`, `store`, and built-in gates).
- `labsupply/` & `scaleset/` — Public provider registry & runner scale-set interfaces.
- `migrations/` — PostgreSQL schema migrations for `ra8-ci db migrate`.
- [`docs/INTEGRATION.md`](docs/INTEGRATION.md) & `examples/` — Project integration contract and minimal worked example.

The controller service is Linux-only; unit checks vet cleanly across `linux`, `windows`, and `darwin`.

## Configuration (`RA8_CI_*`)

- **Catalog & checkout:** `RA8_CI_CATALOG_FILE`, `RA8_CI_CATALOG_SHA256` (canonical JSON SHA-256), `RA8_CI_CHECKOUT`, `RA8_CI_REPOSITORY` (`owner/repo`).
- **Hardware bindings:** `RA8_CI_DEPLOYMENT_FILE` (optional YAML mapping `board_repositories`, `version: 1`).
- **Server & database:** `RA8_CI_DATABASE_URL`, `RA8_CI_MIGRATION_DATABASE_URL`, `RA8_CI_LISTEN_ADDR`, `RA8_CI_TLS_*`.
- **GitHub scale-set controller:** `RA8_CI_GITHUB_*`.

## Ephemeral Runner Providers (`labsupply`)

Controllers select a provider via `"provider"` and `"provider_config"` registered with `labsupply.Register`:

- **Built-in `"container"` driver** (`podman` or `docker`, zero custom Go code):
  ```json
  "provider": "container",
  "provider_config": {
    "runtime": "podman",
    "image": "docker.io/library/debian:bookworm-slim",
    "network": "none",
    "allowed_slots": ["slot-1", "slot-2"],
    "cpus": 2,
    "memory_mb": 2048
  }
  ```
- **Downstream adapters:** Import `github.com/bsikar/ra8-ci/engine/labsupply`
  and `github.com/bsikar/ra8-ci/engine/scaleset`, register via
  `labsupply.Register`, and build with `github.com/bsikar/ra8-ci/engine/cli`
  (`cli.Main`; use `go work init` or `RA8_CI_SOURCE_DIR` during co-development).

## Shared Hardware Leasing (HIL)

Attach physical benches with `ra8-ci board-agent` on the probe host. Operators
and CI jobs acquire exclusive, heartbeat-tracked leases via `ra8-ci board` /
`ra8-ci hil` or catalog tasks declaring `board_policy`.
