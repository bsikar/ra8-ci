# Production Readiness Checklist (`ra8-ci`)

Turnkey verification checklist for validating a clean checkout of `bsikar/ra8-ci`
before building/deploying control-plane (`ra8-ci`) and multi-provider
controller (`ra8-ci-controller`) binaries, plus common control-plane runtime
operations.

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

1. **Build the unified adapter-enabled binary from clean checkout:**
   ```sh
   just adapter-build ./ra8-ci
   ```
   `/usr/local/bin/ra8-ci` must be built via `just adapter-build`
   (`tools/ra8-ci-adapter/ra8-ci`), which registers the Azure, GCP, Proxmox, and
   Hyper-V provider adapters required by `ra8-ci github listen`.
   (`just engine-build` produces an adapter-free `engine/` binary only and is
   not suitable for controller units.)
2. **Sync `agent_binary_sha256` on upgrade:**
   After replacing `/usr/local/bin/ra8-ci`, compute its `sha256sum` and update
   `runner_package.agent_binary_sha256` across all 8 Linux
   `/etc/ra8-ci/controller-*.json` files, then restart the
   `ra8-ci-controller@*.service` units.
3. **Verify controller demand & budget config:**
   - Enable `demand_adapters: ["actions-scale-set"]` only on controllers where
     scale-set demand observation is desired; startup logs emit
     `demand_adapters` from `Registry.Adapters()`.
   - Ensure Azure controllers configure `budget.local_ledger_file` (mode `0600`
     under `0700` dir) so `last_updated` and `azure_reported_usd` persist on
     every poll and `/dashboard/api/overview` surfaces `budget_stale` warnings if
     refreshes stop.
4. **Verify HIL bench lease & disconnect health:**
   - Confirm `ra8-ci-board-agent` units on `star` (`ek-ra8d2`, `fpb-ra8e1`,
     `fpb-ra4t1`) are active and check `/dashboard/api/overview` `boards` /
     `alerts` (`board_heartbeat_overdue`, `board_recovery`,
     `board_quarantined`) for clean state prior to cutover.


5. **Verify RFC 0002 pipeline & hosted MCP observability (read-only):**
   - Query `GET /dashboard/api/pipeline-health` (or `/dashboard/api/overview`
     `pipeline_health` / `mcp`) to inspect 14-day `eil-harness-build` and
     `emu-cli-canary` telemetry health and hosted MCP Streamable HTTP status.
   - Configure `RA8_CI_DASHBOARD_MCP_URL` (e.g. `https://mcp.example.com`) on the
     control plane to enable cached 30s read-only probing of RFC 9728 OAuth
     metadata, zero Authentik ForwardAuth interception, fail-closed `/mcp` auth,
     and Cloudflare orange-cloud SSE headers (`Cache-Control: no-cache`,
     `X-Accel-Buffering: no`).
   - Run `ra8-ci doctor --mcp-url https://mcp.example.com` locally or on operators
     to verify both RFC 0002 catalog tasks (`eil-harness-build`, `emu-cli-canary`)
     and hosted MCP endpoint hygiene without mutating plane state.

## 4. Control-Plane Runtime Operations

Run on the control-plane host (`ra8ci-plane`):

```bash
# Check control plane, Zig cache, scale-set controllers, and orphan reaper timers
systemctl is-active \
  ra8-ci.service \
  ra8-ci-cache.service \
  ra8-ci-controller@ra8-firmware.service \
  ra8-ci-controller@ra8-emulator.service \
  ra8-ci-controller@ra8-emulator-windows.service
systemctl list-timers --all 'ra8*'

# Inspect active provider routing or switch providers
sudo bash infra/azure/switch_provider.sh --status
sudo bash infra/azure/switch_provider.sh --provider proxmox --dry-run

# Check tracked cloud budget status and tool version staleness
sudo -u ra8ci_service /usr/local/bin/ra8-ci github budget-status \
  --config /etc/ra8-ci/controller-ra8-firmware-azure.json
just staleness

# Run cloud orphan reapers (Go CLI via provider adapter)
sudo -u ra8ci_service /usr/local/bin/ra8-ci github reap-orphans \
  --config /etc/ra8-ci/controller-ra8-firmware-azure.json --max-age 90m
sudo -u ra8ci_service /usr/local/bin/ra8-ci github reap-orphans \
  --config /etc/ra8-ci/controller-ra8-firmware-gcp.json --max-age 90m
```
