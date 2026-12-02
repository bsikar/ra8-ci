# BenchCI

BenchCI runs reviewed CI tasks, manages job attempts, and coordinates access to
shared test hardware.

## Layout

The repository root holds the build entry and the module: `main.go` hands
`os.Args` to the command surface and nothing else. The command surface
(dispatch table, usage line, and every top-level command, including the local
task path) lives in `internal/cli`. The engine packages it dispatches to
(catalog, server, agent, store, and the gates and helpers) live in
`internal/`, database migrations in `migrations/`, and reference material in
`docs/` and `examples/`. The command surface is Linux-only.

## Build

Use the Go version specified in `go.mod`. From the checkout, run:

```sh
go build -trimpath -o benchci .
go test ./...
```

## Configuration

Environment names are `BENCHCI_*`: `internal/envnames` reads `BENCHCI_<NAME>`
first and accepts the pre-rename `RA8CI_<NAME>` spelling as a deprecated
alias. Name a configuration knob by its `BENCHCI_` spelling:

- `BENCHCI_CATALOG_FILE`: the absolute path of a reviewed task manifest, and
  `BENCHCI_CATALOG_SHA256`: the SHA-256 of its canonical JSON. Supply the same
  manifest and pin to the server, workers, and operator commands.
- `BENCHCI_CHECKOUT`: the absolute path of the Git checkout to run or submit
  tasks against. `BENCHCI_REPOSITORY`: its owner and repository name, when
  verified local results or server dispatch are needed.
- `BENCHCI_DEPLOYMENT_FILE`: the optional YAML file the server reads
  board-to-repository bindings from.

- Server and migration settings use `BENCHCI_DATABASE_URL`,
  `BENCHCI_MIGRATION_DATABASE_URL`, `BENCHCI_LISTEN_ADDR`, and the
  `BENCHCI_TLS_*` certificate settings. Scale-set controller and check-run
  settings use `BENCHCI_GITHUB_*`. Existing runtime files may still use
  the same setting names with the `RA8CI_` prefix.

The staleness report accepts a pin inventory through `--inventory`.

## Downstream integration

The engine is generic; an integration checkout supplies the project-specific
side. A downstream integration (for RA8, the `ra8-ci` checkout) supplies:

- its task catalog, pinned through `BENCHCI_CATALOG_FILE` and
  `BENCHCI_CATALOG_SHA256`;
- its deployment file, the board-to-repository bindings, through
  `BENCHCI_DEPLOYMENT_FILE`;
- its lab scripts and OpenTofu environment, located by the controller
  configuration's `repository_root`.

The GitHub ephemeral-runner listener and reaper select a named infrastructure
driver from `"provider"` and `"provider_config"` in the controller
configuration file via the `labsupply.Register` registry. The RA8 integration
registers its `"proxmox"` driver in a downstream controller binary built with
`just adapter-build` against the pinned BenchCI source. The standalone BenchCI
binary serves the API and runs workers without bundled provider drivers.

In the scale-set controller JSON, give each `policy.workflow_rules` entry a
full `workflow_ref`, its allowed `events`, and its exact `job_names`. For
example, allow `pull_request` on a trusted `dev` workflow ref with the PR job,
and `push` on the trusted `main` ref with the merge job. The enclosing
`policy.repository` names the repository without its owner, and
`policy.labels` applies to every entry. Keep legacy `workflow_refs`, `events`
and `job_names` out of the policy when using `workflow_rules`.
