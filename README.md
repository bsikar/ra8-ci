# ra8ci

Control plane, CI dispatch, test orchestration, and fleet infrastructure for the RA8 firmware platform.

## Overview

`ra8ci` provides:
- **Control plane**: Standalone Go control-plane service, agent daemon, and task execution engine supplied by BenchCI.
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

### Build and check the integration

Keep a local clone of BenchCI alongside this repository, or set
`BENCHCI_SOURCE_DIR` to its absolute path for the check recipes.

```bash
just engine-build /path/to/benchci ./benchci
just adapter-build /path/to/benchci ./benchci-controller
BENCHCI_SOURCE_DIR=/path/to/benchci just check
BENCHCI_SOURCE_DIR=/path/to/benchci just check-integration
```

These recipes use the BenchCI commit pinned in the justfile from a clean
temporary worktree. Use the controller build for the GitHub listener and
reaper that manage Proxmox workers. The integration supplies the external task catalog and
lab scripts. Set `BENCHCI_CATALOG_FILE` and `BENCHCI_CATALOG_SHA256` to the
reviewed catalog path and canonical digest on the server and workers. Set
`BENCHCI_REPOSITORY` to `owner/repository` for verified local results.

`just check` runs the pinned engine's Go checks and this repository's
script and infrastructure checks. `just check-integration` runs the
tagged engine tests with a temporary loopback PostgreSQL container.

## License

MIT

### Board repository bindings

Set `BENCHCI_DEPLOYMENT_FILE` on the server to load a versioned YAML file:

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
