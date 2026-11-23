# ra8ci

Control plane, CI dispatch, test orchestration, and fleet infrastructure for the RA8 firmware platform.

## Overview

`ra8ci` provides:
- **Control plane**: Standalone Go control-plane service, agent daemon, and task execution engine (`tools/ra8ci`).
- **Fleet infrastructure**: Private fleet declarations, Ansible automation, and Proxmox lab orchestration.
- **Verification gates**: Hermetic and live-tree repository quality gates.

## Quick Start

### Fleet Management

```bash
# List declared fleet hosts
just infra::list

# Check environment health
just infra::doctor
```

Set `RA8_FLEET_FILE` to an absolute path to read an operator-managed fleet
declaration outside the checkout. For example, run
`RA8_FLEET_FILE=/etc/ci/fleet.yml just infra::list` on the control host.
Fleet commands default to `~/.config/ra8ci/fleet.yml`. Repository checks
default to the non-routable sample in `infra/fleet.yml`; set `RA8_FLEET_FILE`
when running them against your private inventory.

### Building and Testing the Control Plane

```bash
cd tools/ra8ci
go build -o ra8ci .
go test ./...
```

For live-tree gate verification against an `ra8-firmware` checkout, set `RA8CI_FIRMWARE_ROOT`:

```bash
RA8CI_FIRMWARE_ROOT=/path/to/ra8-firmware go test ./...
```

### Repository checks

For a self-managed deployment, set `RA8CI_CATALOG_FILE` to the absolute
path of a reviewed task manifest and `RA8CI_CATALOG_SHA256` to the SHA-256
of its canonical JSON. Set the same catalog and digest on the server,
workers, and operator commands. The GitHub listener copies its configured
manifest to ephemeral Linux runners and pins it in the runner service
environment. Workflow jobs on those runners can read the manifest. The
existing embedded catalog is the default. An external manifest follows the
same task validation rules.

Build with `go build -tags externalcatalog -o benchci .` from `tools/ra8ci` to
produce an engine binary that requires an external manifest. This build
omits the bundled firmware catalog and the default toolchain pin inventory.
Pass an inventory file when using its staleness reporter.
Use the same build and catalog pin
across the control plane and its workers.

The local Go module is `benchci`. Existing RA8 deployments build with
`-o ra8ci` to keep their installed executable name.

Run `just engine-source benchci-source.tar` to export the committed
production Go source, database migrations, and license. Extract the
archive and build from its `tools/ra8ci` directory with the
`externalcatalog` tag.

On Linux, `just engine-build /path/to/benchci ./benchci` builds the pinned
revision from a local clone of the private BenchCI repository. The recipe
builds a temporary clean checkout of that revision. The integration still
supplies its task catalog and any required lab scripts.

Set `RA8CI_REPOSITORY` to `owner/repository` for local run submission,
reporting, and verified local results. GitHub Actions supplies
`GITHUB_REPOSITORY` automatically. For a manual runner-clock scan,
`--repo` can also select the repository.

```bash
just check
```

Runs gofmt, `go vet` (linux, windows, darwin) and `go test` for `tools/ra8ci`, then the file-size, line-citation, shebang and ruff checks, each with its selftest first. It is the merge gate: a change goes in only when `just check` passes on the Linux dev box. Set `RA8CI_FIRMWARE_ROOT` to an `ra8-firmware` checkout to also run the live-tree Go tests. It first runs `just setup-python`, which needs `uv` on PATH and creates `.venv` from `uv.lock`.

`just check-integration` runs the store integration tests (`go test -tags integration`) against a throwaway `postgres:17-alpine` started with podman on 127.0.0.1. It needs podman and removes the container when it finishes.

## License

MIT

### Board repository bindings

Set `RA8CI_DEPLOYMENT_FILE` on the server to load a versioned YAML file:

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

Each configured board uses its declared repository for grant checks. Boards
omitted from the map are denied. An empty map or an unset variable disables
board access. Before upgrading a deployment that uses boards, supply a mapping
for each existing board ID and its current repository grant.
Keep real board identities and credentials in your private deployment.

The optional `targets` map records the emulator target and pinned debug
probe serial for each enrolled board. Each key must also appear in
`board_repositories`. The server validates the declarations at startup.
Physical probe verification and test dispatch require a separate integration.
