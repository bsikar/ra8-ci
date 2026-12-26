# Nightly Fuzzing, HIL Soak, Budget Guardrails, Git Bisect, and PR Reporting

This document describes the **RA8CI-334** nightly QA, endurance, regression bisection, and PR reporting capabilities in `ra8-ci`.

## 1. Nightly Fuzzing & Corpus Sync (`RA8CI-335`)

`ra8-ci nightly fuzz` orchestrates nightly fuzzing across:
- **Firmware:** `zig build test --fuzz` (`TargetFirmwareZig`)
- **Emulator:** `ra8_emulator fuzz` (`TargetEmulator`)

Before each target runs, `fuzz.LocalCorpusStore` pulls content-addressed SHA-256 seeds from `--corpus-root` (default `/var/lib/ra8-ci/fuzz-corpus`). After execution -- even if a crash occurs -- newly discovered seeds are pushed back atomically. Reference systemd units live in `infra/nightly/ra8ci-nightly-fuzz.{service,timer}`.

```sh
ra8-ci nightly fuzz \
  --firmware-dir /path/to/ra8-firmware \
  --emulator-dir /path/to/ra8-emulator \
  --corpus-root /var/lib/ra8-ci/fuzz-corpus \
  --duration 45m \
  --youtrack-url https://youtrack.example.com \
  --youtrack-project RA8EMU
```

## 2. Automated Crash Triage & YouTrack Bug Filing (`RA8CI-336`)

`engine/internal/fuzz/triage.go` and `engine/internal/fuzz/youtrack.go` normalize fault output (stripping volatile hex addresses, timestamps, PIDs, and temp paths), compute a deterministic deduplication token (`ra8fuzz-<16hex>`), and file or update YouTrack bugs:
- If an open issue matching `[fuzz-sig:<hash>]` exists in the target project, a recurrence comment is posted and new artifacts are attached.
- Otherwise, a new `Bug` issue is created and the minimized reproducer and `.ra8trace` file are uploaded as attachments.

Standalone triage CLI:

```sh
ra8-ci nightly triage \
  --target ra8_emulator --kind emulator --repo bsikar/ra8-emulator \
  --log crash.log --reproducer minimized.bin --trace fault.ra8trace \
  --youtrack-url https://youtrack.example.com --project RA8EMU
```

## 3. Nightly Multi-Hour HIL Endurance Soak (`RA8CI-337`)

`engine/internal/hilsoak` cycles through `ek-ra8d2` (`EK-RA8D2`), `fpb-ra8e1` (`FPB-RA8E1`), and `fpb-ra4t1` (`FPB-RA4T1`) on the `star` HIL bench via `boardclient.Client` leases:
- Acquires `ClassCI` leases (`2h` window) and extends them automatically (`Extend`) across multi-hour runs while sending `Heartbeat` and `Checkpoint` updates.
- Cooperatively yields (`YieldRequested`) between iterations if higher-priority human or PR work arrives, always releasing the board neutrally (`Free`).
- Reference systemd units live in `infra/nightly/ra8ci-nightly-soak.{service,timer}`.

## 4. Daily Cloud Budget Guardrails for Nightly Jobs (`RA8CI-340`)

`engine/internal/cli/nightly_budget.go` enforces an `80%` daily cloud spend threshold (`nightly_budget_threshold_percent` in controller JSON config, default `80`) for scheduled/nightly jobs (`event_name == "schedule"` or `nightly` workflow/job/label markers):
- When rolling 24h cloud spend exceeds `80%` of `daily_spend_cap_usd` (or live `BudgetSnapshot` daily spend exceeds `80%`), `hybridControllerHandler` emits a `nightly_budget_reroute` event and routes nightly jobs directly to local `proxmox` / `hyperv` overflow tiers.
- Normal PR jobs continue using cloud capacity up to 100% of configured caps.

```sh
ra8-ci nightly route-check --provider azure --daily-spend 21.0 --daily-cap 25.0 --proxmox-slots 4 --hyperv-slots 2
```

## 5. Automated Git Bisect Dispatcher (`RA8CI-338`)

`ra8-ci bisect` performs binary search over `(good..bad]` using `engine/internal/bisect`:

```sh
ra8-ci bisect \
  --repo bsikar/ra8-firmware \
  --good v1.2.0 \
  --bad HEAD \
  --task test-suites \
  --target vm \
  --verify-endpoints \
  --json
```

Use `--target hil --board-id ek-ra8d2` to bisect HIL tasks, or `--dry-run` to inspect candidate commits without submitting runs.

## 6. PR Comment Reporter (`RA8CI-339`)

`ra8-ci github comment-pr` renders a deterministic Markdown report (`<!-- ra8-ci-pr-report -->`) summarizing test failures, Flash (`.text + .rodata + .data`) and RAM (`.data + .bss`) binary-size deltas, and benchmark regressions, updating any existing bot comment in place:

```sh
ra8-ci github comment-pr --repo bsikar/ra8-firmware --pr 42 --input pr-report.json
```
