# BenchCI

BenchCI runs reviewed, digest-pinned CI tasks, manages job attempts, and
coordinates exclusive leases over shared test hardware.

## Install

Use the Go version specified in `go.mod`:

```sh
go install github.com/bsikar/benchci@latest
```

Or build from a local checkout:

```sh
go build -trimpath -o benchci .
go test ./...
```

## 2-Minute Quickstart

Inside any Git repository:

```sh
benchci init          # creates .benchci/tasks.json, sha256.txt, deployment.yaml, controller.example.json
benchci doctor        # verifies checkout, catalog SHA-256 pin, providers, and tooling
benchci tasks         # lists reviewed tasks in the pinned catalog
benchci smoke         # runs the scaffolded 'smoke' task locally and records a spool receipt
```

When run inside a Git repository, interactive local commands (`init`, `doctor`,
`tasks`, and `<task>`) auto-detect:

- the checkout root (`git rev-parse --show-toplevel`, override with `BENCHCI_CHECKOUT`),
- the local repository slug from `origin` (override with `BENCHCI_REPOSITORY`),
- a digest-pinned catalog at `.benchci/tasks.json` + `.benchci/sha256.txt` (or `catalog/tasks.json` + `catalog/sha256.txt`).

Strict service commands (`benchci server`, `benchci agent`, `benchci github listen`)
continue to require explicit `BENCHCI_CATALOG_FILE` + `BENCHCI_CATALOG_SHA256`
configuration and fail closed when omitted.

## Layout

- `main.go`: CLI entry handing `os.Args` to `github.com/bsikar/benchci/internal/cli`.
- `internal/`: engine packages (`catalog`, `server`, `agent`, `boardagent`, `containerdriver`, `store`, and built-in gates).
- `labsupply/` and `scaleset/`: public provider registry & runner scale-set interfaces.
- `migrations/`: PostgreSQL schema migrations for `benchci db migrate`.
- `docs/` and `examples/`: protocol and deployment reference documentation.

The controller service is Linux-only; unit checks vet cleanly across `linux`, `windows`, and `darwin`.

## Configuration

Environment variables use the `BENCHCI_*` prefix (accepting `RA8CI_*` as a deprecated alias):

- `BENCHCI_CATALOG_FILE` & `BENCHCI_CATALOG_SHA256`: absolute path and canonical JSON SHA-256 digest of the task manifest.
- `BENCHCI_CHECKOUT`: absolute path of the Git checkout to run or submit tasks against.
- `BENCHCI_REPOSITORY`: `owner/repository` slug when verified local receipts or server dispatch are needed.
- `BENCHCI_DEPLOYMENT_FILE`: optional YAML file mapping hardware boards to repositories (`version: 1`, `board_repositories`).
- Server/DB settings: `BENCHCI_DATABASE_URL`, `BENCHCI_MIGRATION_DATABASE_URL`, `BENCHCI_LISTEN_ADDR`, and `BENCHCI_TLS_*`.
- GitHub scale-set controller settings: `BENCHCI_GITHUB_*`.

## Ephemeral Runner Providers (`labsupply`)

BenchCI selects an infrastructure provider by `"provider"` and `"provider_config"`
in the controller configuration via `labsupply.Register`.

- **Built-in `"container"` driver**: BenchCI ships a batteries-included local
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
  imports `github.com/bsikar/benchci/labsupply` and `github.com/bsikar/benchci/scaleset`,
  registers its driver via `labsupply.Register`, and builds with `benchci/cli.Main`.
  During co-development of BenchCI and a downstream adapter repo, use `go work init`
  or `BENCHCI_SOURCE_DIR` instead of requiring a fixed sibling checkout layout.

## Shared Hardware Leasing (HIL)

Attach physical benches with `benchci board-agent` running on the host connected
to your probes/boards. Operators and CI jobs acquire exclusive, heartbeat-tracked
leases cleanly through `benchci board` / `benchci hil` or catalog tasks declaring
`board_policy`.
