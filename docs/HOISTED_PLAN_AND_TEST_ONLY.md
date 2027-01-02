# Hoisted `plan` VM Pruning, Compile-Once `eil-harness` & Two-Stage `--test-only` (`RA8CI-377`)

This document describes the `ra8-ci` control-plane, catalog, and CLI components implementing **RFC 0002 Rev 2** sections 1.4 and 5.1-5.3 (`RA8CI-377`).

---

## 1. Hoisted `plan` Job (`ubuntu-latest`) — Zero Wasted VMs

- Previously, unaffected PR jobs in `bsikar/ra8-firmware` provisioned ephemeral Azure VMs only to exit 0 inside `run_affected_gate.sh`.
- `scripts/ci/hoisted_plan.sh` runs inside the GitHub-hosted `ubuntu-latest` `plan` job (delegating to `ra8_verify affected` when built) and emits per-board and per-shard booleans:
  - `arm_build_dirty`, `eil_harness_dirty`, `run_eil_ek_ra8d2`, `run_eil_fpb_ra8e1`, `run_eil_fpb_ra4t1`, `run_eil_ra8p1`
  - `run_host_builds`, `run_build_examples_pr`, `run_test_suites`, `host_shards`, `run_emu_cli_canary`, `is_test_only_dispatch`, `emu_optimize`
- Downstream `ra8-ci-linux` jobs gate on `needs.plan.outputs.*` so unaffected boards and shards **never provision an ephemeral VM**.
- Edits solely inside `tools/eil_harness/build.zig.zon` set `arm_build_dirty=false`, `eil_harness_dirty=true`, `run_emu_cli_canary=true`, and skip `test-suites`, `host-builds`, and `build-examples-pr` while running all EIL boards.

---

## 2. Compile-Once `eil-harness` & `emu-cli-canary`

- **Fast Path (`eil_harness_dirty == false`, 95%+ of firmware PRs):** `eil-harness` is skipped completely; affected `eil-*` jobs pull prebuilt `ra8_eil.zst` from Layer-2 `ra8-ci-cache` (`/v1/cache/bsikar/ra8-firmware/artifacts/ra8_eil/<content_key>.zst`) in under 0.5 seconds.
- **Cold Path (`eil_harness_dirty == true` or `--test-only`):** `eil-harness` builds `ra8_eil` once (never 3x), runs self-tests, and publishes `ra8_eil.zst` to Layer-2 cache; all affected `eil-*` jobs pull and run in parallel.
- **Catalog & Policy Integration:**
  - `catalog/tasks.json` and `catalog/github-correspondence-firmware.json` register `eil-harness-build` and `emu-cli-canary` alongside `eil-ek-ra8d2`, `eil-fpb-ra8e1`, `eil-fpb-ra4t1`, and `eil-ra8p1` (preserving `ra8ci:eil-digest` for `star-hil` and `.eil-report/*.json` telemetry via `ra8ci:telemetry-emit`).
  - Controller workflow rules (`infra/ansible/ra8ci-service/templates/controller-ra8-firmware-*.json.j2` and example configs) admit `eil-harness` and `emu-cli-canary`.

---

## 3. Two-Stage Hash-Verified `--test-only` via Zig `0.17.0` `--fork`

### Stage 1 — Online Materializer (`ra8-ci deps materialize`)

Implemented in `engine/internal/materialize/` and exposed via `ra8-ci deps materialize`:

1. Regex-validates every candidate commit as a 40-character lowercase hex SHA (`^[0-9a-f]{40}$`) and restricts repositories strictly to `{ra8-emulator, fw-rpc, ra8-target-model}`.
2. Fetches each candidate archive from Layer-1 `ra8-ci-cache` (`/v1/cache/shared/zig-pkg/<expected_zig_hash>.tar.zst`) first, falling back strictly to `https://github.com/bsikar/<repo>/archive/<sha>.tar.gz`.
3. Computes the Zig `0.17.0` package multihash in an isolated temporary cache (`zig fetch`) and **hard-fails (`ErrZigHashMismatch`) before extracting anything** if the computed hash does not match `expected_zig_hash`.
4. Safely extracts verified archives (rejecting `..`, symlinks, NUL bytes, and oversized entries) stripping the top-level `<repo>-<sha>/` directory into `/tmp/ra8-candidates/<name>` and emits `dep-receipt.json`.

### Stage 2 — Strictly Offline Build (Zero Git Mutation)

```bash
zig build --build-file tools/eil_harness/build.zig \
  --system "${ZIG_SYSTEM_DIR}/p" \
  --fork=/tmp/ra8-candidates/emu-candidate \
  -Demu-optimize=ReleaseSafe
```

- Zero working-tree edits (`git status` stays clean).
- `emu_optimize` defaults to `ReleaseSafe` on `--test-only` dispatches to catch emulator undefined behavior under real firmware workloads.

---

## 4. Security Guardrail — Cloud-Only `workflow_dispatch` Routing

- Untrusted candidate overrides (`workflow_dispatch` / `--test-only`) must **never** run on home-lab Tier 2 (Proxmox) or Tier 3 (Hyper-V) infrastructure.
- `hybridControllerHandler` (`engine/internal/cli/github_controller_runtime.go`) enforces `buildOverflowJobEligibility`: whenever the primary controller is a cloud provider (`azure`/`gcp`), non-cloud overflow tiers (`proxmox`/`hyperv`) reject `EventName == "workflow_dispatch"` by default unless `allow_non_cloud_dispatch_overflow: true` is explicitly configured.
