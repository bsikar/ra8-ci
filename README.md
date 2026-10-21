# ra8ci

Control plane, CI dispatch, test orchestration, and fleet infrastructure for the RA8 firmware platform.

## Overview

`ra8ci` provides:
- **Control plane**: Standalone Go control-plane service, agent daemon, and task execution engine (`tools/ra8ci`).
- **Fleet infrastructure**: Declarative fleet topology (`infra/fleet.yml`), Ansible automation, and Proxmox lab orchestration.
- **Verification gates**: Hermetic and live-tree repository quality gates.

## Quick Start

### Fleet Management

```bash
# List declared fleet hosts
just infra::list

# Check environment health
just infra::doctor
```

### Building and Testing the Control Plane

```bash
cd tools/ra8ci
go build ./...
go test ./...
```

For live-tree gate verification against an `ra8-firmware` checkout, set `RA8CI_FIRMWARE_ROOT`:

```bash
RA8CI_FIRMWARE_ROOT=/path/to/ra8-firmware go test ./...
```

## License

MIT
