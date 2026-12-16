# Production Readiness Checklist (`ra8-ci`)

Turnkey verification checklist for validating a clean checkout of `bsikar/ra8-ci`
before building/deploying control-plane (`ra8-ci`) and multi-provider
controller (`ra8-ci-controller`) binaries.

## 1. Environment Bootstrap & Toolchain Alignment

1. **Pinned Python & Ansible environment:**
   ```sh
   just setup-python
   just setup-ansible
   ```
   On Linux, `just setup-python` binds `.venv/bin/python3` to `/usr/bin/python3`
   so `scripts/dev/infra.sh` and `just infra::doctor` verify the fixed system
   Python authority cleanly.
2. **Low-memory guard (`dev` LXC):**
   Always constrain Go test parallelism (`GOMAXPROCS=2`) on hosts with `earlyoom`
   or bounded swap.

## 2. Repository Quality & Integration Gates

Run all three gates on a clean worktree before promotion:

| Gate | Command | Coverage |
| --- | --- | --- |
| Full repo suite | `GOMAXPROCS=2 just check` | `uv sync --locked`, `gofmt`, `go vet` (linux/windows/darwin), `engine/` unit tests, `tools/ra8-ci-adapter` (`azure`, `gcp`, `proxmox`, `hyperv`, `ra8-ci`) tests, Python/shell/Ansible/file-size/Ruff gates |
| Store Postgres integration | `GOMAXPROCS=2 just check-integration` | Throwaway loopback `postgres:17-alpine` container in `podman` running `go test -tags integration ./...` (migrations, leases, inbox isolation, cloud spend, demand store) |
| Fleet readiness doctor | `just infra::doctor` | Strictly read-only control-node sanity check: `.venv` Python authority, `ansible` / `ssh`, `infra/fleet.yml` validation, and reachability to `k3s-pve`, `dev`, `star`, and Proxmox |

## 3. Binary Build & Runtime Pre-Deployment Checks

1. **Build binaries from clean checkout:**
   ```sh
   just engine-build ./ra8-ci
   just adapter-build ./ra8-ci-controller
   ```
2. **Verify controller demand & budget config:**
   - Enable `demand_adapters: ["actions-scale-set"]` only on controllers where
     scale-set demand observation is desired; startup logs emit
     `demand_adapters` from `Registry.Adapters()`.
   - Ensure Azure controllers configure `budget.local_ledger_file` (mode `0600`
     under `0700` dir) so `last_updated` and `azure_reported_usd` persist on
     every poll and `/dashboard/api/overview` surfaces `budget_stale` warnings if
     refreshes stop.
3. **Verify HIL bench lease & disconnect health:**
   - Confirm `ra8-ci-board-agent` units on `star` (`ek-ra8d2`, `fpb-ra8e1`,
     `fpb-ra4t1`) are active and check `/dashboard/api/overview` `boards` /
     `alerts` (`board_heartbeat_overdue`, `board_recovery`,
     `board_quarantined`) for clean state prior to cutover.
