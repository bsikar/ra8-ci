<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (c) 2026 Brighton Sikarskie -->

# 3-Wave Lockstep `ra8-pin-bot`, Diamond Coherence Gate & `ra8-dev`

This document describes the RFC 0002 Rev 2 (§1.3–1.4) tooling shipped in
`bsikar/ra8-ci` to keep the Zig `0.17.0` dependency DAG diamond-consistent
across Level-0 leaves, `ra8-emulator`, `ra8-firmware`, and downstream product
repositories with zero multi-repo pin churn and zero local `build.zig.zon` edits.

## 1. Canonical DAG Topology

| Level | Repository | Zig Dep Name | Fingerprint | Wave 1 (`ra8-emulator`) | Wave 2 (`ra8-firmware`) | Wave 3 (Product Repos) |
| --- | --- | --- | --- | --- | --- | --- |
| Level 0 | `bsikar/fw-rpc` | `fw_rpc` | `0x1b029be59dd8b316` | Eager pin (`dev`) | Atomic lockstep in root `build.zig.zon`, `tools/eil_harness/build.zig.zon`, `tests/eil/build.zig.zon` | Lockstep in consumer `build.zig.zon` |
| Level 0 | `bsikar/ra8-target-model` | `ra8_target_model` | `0xe926d4588da5df3d` | Eager pin (`dev`) | Atomic lockstep across all three `ra8-firmware` ZONs + PR silicon parity gate | Lockstep in consumer `build.zig.zon` |
| Level 0 | `bsikar/zig-mcp` | `zig_mcp` | `0x1c29ab0b7cd289da` | **Lazy pin** (`.lazy = true`) | **Terminates at Wave 1 (never touches `ra8-firmware`)** | — |
| Level 1 | `bsikar/ra8-emulator` | `ra8_emulator` | `0xd7a6ec1532845ea` | — | Isolated pin in `tools/eil_harness/build.zig.zon` + `tests/eil/build.zig.zon` | Preserves `.lazy = true` pins |
| Level 2 | `bsikar/ra8-firmware` | `ra8_firmware` | `0x44ffd43a8d30a81d` | — | Consumer root + `tools/eil_harness/` + `tests/eil/` | Propagated to Wave 3 product repos |
| Level 3 | `bsikar/ra8-dap-ereader`, `bsikar/ra8-espresso-controller` | — | — | — | — | Rolling PR on `main` (`wave3`) |

## 2. GitHub App (`ra8-pin-bot`) & Reusable Workflow

Bot PRs MUST be opened with a GitHub App installation token (never
`GITHUB_TOKEN`) so GitHub Actions CI triggers automatically on bot PRs.

Required repository permissions for `ra8-pin-bot`:
- `bsikar/ra8-emulator`: `contents: write`, `pull_requests: write`
- `bsikar/ra8-firmware`: `contents: write`, `pull_requests: write`, `actions: write`
- `bsikar/ra8-dap-ereader`, `bsikar/ra8-espresso-controller`: `contents: write`, `pull_requests: write`

Required Actions secrets (provisioned from OpenBao / GitHub Org Secrets):
- `RA8_PIN_BOT_APP_ID`
- `RA8_PIN_BOT_PRIVATE_KEY`
- `RA8_PIN_BOT_INSTALLATION_ID`

### Reusable Workflow

The reusable workflow lives at `.github/workflows/pin-propagate.yml` (backed by
`ra8-ci pin-bot` in `engine/internal/pinbot/`).

### Wave 1 Caller Snippet (in `fw-rpc`, `ra8-target-model`, `zig-mcp`)

```yaml
on:
  release:
    types: [published]

jobs:
  wave1:
    uses: bsikar/ra8-ci/.github/workflows/pin-propagate.yml@main
    with:
      wave: wave1
      leaf_repo: ${{ github.repository }}
      tag: ${{ github.event.release.tag_name }}
    secrets: inherit
```

### Wave 2 Caller Snippet (in `bsikar/ra8-emulator` on `dev` push)

```yaml
on:
  push:
    branches: [dev]

jobs:
  wave2:
    uses: bsikar/ra8-ci/.github/workflows/pin-propagate.yml@main
    with:
      wave: wave2
      emulator_sha: ${{ github.sha }}
    secrets: inherit
```

### Wave 3 Caller Snippet (downstream product repos: `ra8-dap-ereader`, `ra8-espresso-controller`)

```yaml
jobs:
  wave3:
    uses: bsikar/ra8-ci/.github/workflows/pin-propagate.yml@main
    with:
      wave: wave3
      consumer_repo: bsikar/ra8-dap-ereader  # or bsikar/ra8-espresso-controller
      firmware_sha: ${{ github.sha }}
      emulator_sha: ${{ inputs.emulator_sha }}
    secrets: inherit
```

### Cross-Repo Silicon Parity PR Hook (in `bsikar/ra8-target-model`)

Dispatches `bsikar/ra8-firmware`'s `target-model-parity.yml` workflow, which
materializes the PR commit with cryptographic Zig hash verification and runs
`tests/zig_build_graph/target_model_parity.zig` via `--fork`:

```yaml
on:
  pull_request:
    branches: [main]

jobs:
  silicon-parity:
    uses: bsikar/ra8-ci/.github/workflows/pin-propagate.yml@main
    with:
      wave: silicon-parity
      target_model_sha: ${{ github.event.pull_request.head.sha }}
      target_model_zig_hash: ${{ needs.hash.outputs.zig_hash }}
      pr_number: ${{ github.event.pull_request.number }}
    secrets: inherit
```

## 3. Diamond Coherence Gate (`check_diamond_pins`)

Both the Go CLI (`ra8-ci pin-bot check-diamond`) and the standalone zero-dep
Python gate ([check_diamond_pins.py](../scripts/ci/check_diamond_pins.py))
enforce:
1. Identical `fw_rpc` and `ra8_target_model` `.hash` and `.url` across
   `ra8-firmware/build.zig.zon` and `ra8-emulator/build.zig.zon`.
2. Root `ra8-firmware/build.zig.zon` never pins `ra8_emulator` or `zig_mcp`.
3. `ra8-emulator/build.zig.zon` declares `.lazy = true` on `zig_mcp`.
4. `tools/eil_harness/build.zig.zon` and `tests/eil/build.zig.zon` pin
   `ra8_emulator` identically, never pin `zig_mcp`, and never diverge from
   root shared leaf pins.
5. Level-0 leaf manifests declare `.dependencies = .{}` and canonical
   fingerprints.

```bash
python3 scripts/ci/check_diamond_pins.py --selftest
python3 scripts/ci/check_diamond_pins.py \
  --firmware-zon ../ra8-firmware/build.zig.zon \
  --emulator-zon ../ra8-emulator/build.zig.zon \
  --harness-zon ../ra8-firmware/tools/eil_harness/build.zig.zon
```

## 4. Local Multi-Repo Dev Wrapper (`ra8-dev.sh`)

[ra8-dev.sh](../scripts/dev/ra8-dev.sh) inspects the active repository's
`build.zig.zon` (plus `tools/eil_harness/build.zig.zon` when `-Deil=true` or an
EIL target is invoked) and automatically appends `--fork=<sibling>` only for
referenced sibling checkouts present under `--work-root` (default: `..` or
`~/work`), avoiding Zig `0.17.0`'s unmatched-fork error (`Maker.zig`).

```bash
# Firmware unit tests (forks ONLY fw-rpc + ra8-target-model)
/path/to/ra8-ci/scripts/dev/ra8-dev.sh zig build test

# Firmware EIL build (forks fw-rpc + ra8-target-model + ra8-emulator, never zig-mcp)
/path/to/ra8-ci/scripts/dev/ra8-dev.sh zig build eil -Deil=true

# Preview exact command without executing
/path/to/ra8-ci/scripts/dev/ra8-dev.sh --dry-run zig build eil -Deil=true
```
