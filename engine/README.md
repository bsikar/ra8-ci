# ra8-ci

ra8-ci runs reviewed, digest-pinned CI tasks, manages job attempts, and
coordinates exclusive leases over shared test hardware.

![RA8 CI Go Engine & Provider Adapter Architecture](../docs/diagrams/engine_architecture.svg)

## Install

Use the Go version specified in `go.mod`:

```sh
go install github.com/bsikar/ra8-ci/engine@latest
```

Or build from a local checkout:

```sh
go build -trimpath -o ra8-ci .
go test ./...
```

## 2-Minute Quickstart

Inside any Git repository:

```sh
ra8-ci init          # creates .ra8-ci/tasks.json, sha256.txt, deployment.yaml, controller.example.json
ra8-ci doctor        # verifies checkout, catalog SHA-256 pin, providers, and tooling
ra8-ci tasks         # lists reviewed tasks in the pinned catalog
ra8-ci smoke         # runs the scaffolded 'smoke' task locally and records a spool receipt
```

When run inside a Git repository, interactive local commands (`init`, `doctor`,
`tasks`, and `<task>`) auto-detect:

- the checkout root (`git rev-parse --show-toplevel`, override with `RA8_CI_CHECKOUT`),
- the local repository slug from `origin` (override with `RA8_CI_REPOSITORY`),
- a digest-pinned catalog at `.ra8-ci/tasks.json` + `.ra8-ci/sha256.txt` (or `catalog/tasks.json` + `catalog/sha256.txt`).

Strict service commands (`ra8-ci server`, `ra8-ci agent`, `ra8-ci github listen`)
continue to require explicit `RA8_CI_CATALOG_FILE` + `RA8_CI_CATALOG_SHA256`
configuration and fail closed when omitted.

## Layout

- `main.go`: CLI entry handing `os.Args` to `github.com/bsikar/ra8-ci/engine/internal/cli`.
- `internal/`: engine packages (`catalog`, `server`, `agent`, `boardagent`, `containerdriver`, `store`, and built-in gates).
- `labsupply/` and `scaleset/`: public provider registry & runner scale-set interfaces.
- `migrations/`: PostgreSQL schema migrations for `ra8-ci db migrate`.
- `docs/` and `examples/`: protocol and deployment reference documentation.

The controller service is Linux-only; unit checks vet cleanly across `linux`, `windows`, and `darwin`.

## Configuration

Environment variables use the `RA8_CI_*` prefix:

- `RA8_CI_CATALOG_FILE` & `RA8_CI_CATALOG_SHA256`: absolute path and canonical JSON SHA-256 digest of the task manifest.
- `RA8_CI_CHECKOUT`: absolute path of the Git checkout to run or submit tasks against.
- `RA8_CI_REPOSITORY`: `owner/repository` slug when verified local receipts or server dispatch are needed.
- `RA8_CI_DEPLOYMENT_FILE`: optional YAML file mapping hardware boards to repositories (`version: 1`, `board_repositories`).
- Server/DB settings: `RA8_CI_DATABASE_URL`, `RA8_CI_MIGRATION_DATABASE_URL`, `RA8_CI_LISTEN_ADDR`, and `RA8_CI_TLS_*`.
- GitHub scale-set controller settings: `RA8_CI_GITHUB_*`.

## Ephemeral Runner Providers (`labsupply`)

ra8-ci selects an infrastructure provider by `"provider"` and `"provider_config"`
in the controller configuration via `labsupply.Register`.

- **Built-in `"container"` driver**: ra8-ci ships a batteries-included local
  `"container"` driver (`podman` or `docker`) requiring zero custom Go code:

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

- **Custom downstream drivers**: External infrastructure (for example, Proxmox VE)
  imports `github.com/bsikar/ra8-ci/engine/labsupply` and `github.com/bsikar/ra8-ci/engine/scaleset`,
  registers its driver via `labsupply.Register`, and builds with `ra8-ci/cli.Main`.
  During co-development of ra8-ci and a downstream adapter repo, use `go work init`
  or `RA8_CI_SOURCE_DIR` instead of requiring a fixed sibling checkout layout.

## Shared Hardware Leasing (HIL)

Attach physical benches with `ra8-ci board-agent` running on the host connected
to your probes/boards. Operators and CI jobs acquire exclusive, heartbeat-tracked
leases cleanly through `ra8-ci board` / `ra8-ci hil` or catalog tasks declaring
`board_policy`.
