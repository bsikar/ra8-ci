# The CI fleet: declared, not hand-built

Every static machine this project's CI and HIL tooling touches is declared in
**one private file** (default `~/.config/ra8ci/fleet.yml`, overridden via
`RA8_FLEET_FILE`). Inventory, playbook selection, transport, and role variables
are derived from it; the tracked [example](../infra/fleet.yml) uses
non-routable hostnames for repository checks. For the estate narrative and host
sizing constraints see [`INFRASTRUCTURE.md`](INFRASTRUCTURE.md).

For a managed bench, set `board_agent.id`, `board_agent.url` (HTTPS origin),
and `board_agent.probe_serial` (quoted decimal). For the worker and bench, set
`route_guard.protected_cidrs`, `route_guard.accept_routes`, and
`firmware_repository` (`owner/repo`).

The declared static fleet has no general-purpose runner pool: `k3s-pve` hosts
OpenBao and the dashboard ingress (`ra8ci-dashboard`), `dev` carries the
`ra8-firmware`-scoped native HIL listener (`dev-hil`), and `star` hosts the
physical boards and `ra8-ci-board-agent.service`.

---

## 1. Multi-tier compute hierarchy

CI dispatch, authoritative board leases, and ephemeral single-job runner
autoscaling are owned by `ra8-ci` (`ra8ci-plane`, `<plane-ip>`, PostgreSQL 17)
and `ra8-ci-controller@<scale-set>` across four priority-ordered tiers with
automatic budget, quota, and drain failover:

| OS | Priority order |
|---|---|
| **Linux** | **Azure** (`0`) -> **GCP Spot** (`5`) -> **Proxmox VE** (`10`) -> **Hyper-V** (`20`) |
| **Windows** | **Azure** (`0`) -> **Proxmox VE** (`10`) -> **Hyper-V** (`20`) -> **GCP Spot** (`30`, strictly last due to ~3x GCE Windows licensing cost) |

- **Azure (`tools/ra8-ci-adapter/azure/`):** Multi-region Ephemeral NVMe Linux
  (`Standard_D4alds_v7`) and Windows Server 2025 (`Standard_D4ads_v7`) VMs with
  consumption budget caps and automatic NSG `AllowLabSSH` CIDR sync.
- **GCP Spot (`tools/ra8-ci-adapter/gcp/`):** Spot Compute Engine burst VMs
  (`infra/terraform/environments/gcp-burst/`) protected by a `$1` net-spend
  `INCLUDE_ALL_CREDITS` billing kill-switch and `ra8ci-gcp-reap.timer`.
- **Proxmox VE (`tools/ra8-ci-adapter/proxmox/`):** Local lab linked-clone VMs
  on `pve1` (`vmbr19`, templates `9001` Linux / `9012` Windows Server 2025),
  authenticating via OpenBao AppRole `secret_id` -> privilege-separated Proxmox
  API token.
- **Windows Hyper-V (`tools/ra8-ci-adapter/hyperv/`):** Local Gen-2
  differencing-disk overflow VMs on Windows hosts behind a two-layer
  `Default Switch` sandbox with desktop/Apollo drain preemption
  ([`HYPERV_BACKING.md`](HYPERV_BACKING.md)).

The Windows emulator suite (`ra8-ci-windows`) runs on Azure `ra8ci-win-2025`
primary with Proxmox `9012` / Hyper-V overflow. Both disposable guest profiles
run configuration self-tests under `just check`.

**Windows Cutover Receipt (`RA8CI-322`):** Verified on `2026-12-14` via
`bsikar/ra8-emulator` workflow run `49379525434` (`job/151974118752`, branch
`main`, commit `032933b7de429accc9ca6a0ea6b9a80b315fd000`) on provisioned
Azure Windows guest (`runner-01`, label `ra8-ci-windows`), running
`C:\Program Files\ra8-ci\ra8-ci.exe emulator-windows` (`windows-sr2` host
camera regression + `ReleaseFast` host history session suites, receipt
`ra8-ci: local run c783cf1a456228718ee9c76c9378e422 unsynced`). Hosted
`windows-latest` fallback in `bsikar/ra8-emulator` `.github/workflows/ci.yml`
is retired.

---

## 2. Runner lifecycle, failover, and stale-reservation reaping

![RA8 CI Runner Lifecycle and Failover](diagrams/runner_lifecycle_failover.svg)

Every ephemeral VM is tracked in PostgreSQL `runner_vms` and
`runner_vm_operations` before any provider mutation occurs:

- **Partial unique indexes (`WHERE state <> 'released'`):** Migration `0038`
  scopes `runner_vms_one_job_idx` and
  `runner_vms_repo_scale_set_attempt_job_key` to active rows
  (`WHERE state <> 'released'`). When a primary provision fails (quota, budget,
  drain, or capacity race) and marks its row `released` (`ended_at IS NOT NULL`),
  the audit row is preserved while an overflow tier can immediately reserve and
  retry the same `(repository, scale_set_id, job_id)`.
- **Unclaimed reservation reaper (`runner_vms_unclaimed_idx`):** Each
  reservation sets `unclaimed_deadline` (+30m). Once a job starts running,
  `claimed_at` is stamped once and permanently exempts the VM from unclaimed
  reaping; unclaimed reservations past deadline are reaped and released.
- **Branch-isolation stale-reservation guard:** While a non-`main` VM is active,
  `main` jobs wait (`branch_isolation_deferred`). If a stale `reserved` ghost
  row or an `unknown_outcome=true` row blocks `main`, the controller emits a
  deduplicated `branch_isolation_stale_reservation` event (`vmid`,
  `unknown_outcome`, `age_seconds`, `branch`), wakes the reaper, and unblocks
  `main` once cleared. Unresolved intents (`unknown_outcome=true`) are never
  silently retried without verified provider absence.
- **Out-of-band systemd reaper timers (`10m`):** Defense-in-depth host timers
  sweep leaked provider resources even if a controller crashes:
  - `ra8ci-proxmox-reap.timer` -> `proxmox_lab_orphans.py` (`.tfstate`-free Proxmox lab VMs; `--dry-run` default)
  - `ra8ci-gcp-reap.timer` -> `ra8-ci github reap-orphans --config /etc/ra8-ci/controller-ra8-firmware-gcp.json --max-age 90m` (Spot VMs + unattached disks)
  - `ra8ci-azure-reap.timer` -> `ra8-ci github reap-orphans --config /etc/ra8-ci/controller-ra8-firmware-azure.json --max-age 90m` (`managed-by=ra8-ci` VMs/NICs/PIPs/disks)

---

## 3. Fleet declaration & commands

```sh
just infra::ssh_config              # turn THIS machine into a control node
just infra::list                    # what is declared, and what each host runs
just infra::show k3s-pve            # one machine in full, with its derived vars
just infra::status                  # what every host is running, right now
just infra::check k3s-pve           # DRY RUN -- report, change nothing
just infra::apply k3s-pve           # converge that machine to the declaration
```

```yaml
hosts:
  <name>:
    class: k8s_node | dev_box | hil_bench   # models in scripts/dev/fleet_runner_model.py
    summary: "one line"
    connect:
      address: ci.example.net               # IP or resolvable name -- NEVER an ~/.ssh/config alias
      user: ci-admin                        # optional login account
      jump: bastion                         # optional ProxyJump through another fleet host
    provisions: [play, play]                # plays in PLAYS (scripts/dev/fleet_model.py)
```

- **Disallowed static-pool keys:** `check_fleet_declaration.py` rejects
  `runners:`, `budget:`, `quiet_hours:`, and `sizing_note:`.
- **Native HIL listener (`hil_runner:`):** A `dev_box` may declare one
  `hil_runner:` block (`name`, `repository`, `labels`, `bench.host`,
  `bench.aliases`); `fleet_model.role_vars()` derives `dev_box_hil_runner_*`.
  First registration uses the mode-0600 vars-file procedure in
  [`infra/README.md`](../infra/README.md#the-dev-box).
- **Structural facts (`host_vars/`):** Optional per-host facts live under
  `infra/ansible/inventory/host_vars/<host>.yml` (empty by default);
  `check_fleet_declaration.py` rejects any variable already owned by `fleet.yml`.
- **Add or retune a host:** Edit the private fleet declaration -> run
  `python3 scripts/checks/check_fleet_declaration.py` and `just infra::list` ->
  review `just infra::check <host>` -> run `just infra::apply <host>`.
- **Outside `fleet.yml`:** Vault init/unseal & Proxmox utility guests
  ([`INFRASTRUCTURE.md`](INFRASTRUCTURE.md#5-what-is-still-not-codified));
  control-plane & cloud burst tiers (`infra/{proxmox/plane,terraform,ansible/ra8ci-service,azure,gcp,hyperv}/`);
  one-time HIL registration tokens & SSH authorized keys (`just infra::doctor`
  flags missing SSH access as `MISS`).

---

## 4. Runner clock discipline audit (`runner-clock`)

Multi-provider Linux and Windows runners must slew host clocks rather than
stepping wall time underneath a running job. `ra8ci:runner-clock`
(`engine/internal/runnerclock`, CLI `ra8-ci runner-clock`) audits completed
GitHub Actions runs for four impossible timestamp orderings:

1. Step finished before it started (`completed_at < started_at`).
2. Step started >5s before the preceding step finished (in step `number` order).
3. Step began >5s before GitHub dispatched its workflow run (`jobBeganWithinItsRun`).
4. Completed run's step stamped >2m ahead of the scan host's clock (`stampedAheadOfTheScan`).

The reviewed `runner-clock` catalog task (`catalog/tasks.json`, `tier: "nightly"`,
`scope: "safe-local-read-only"`) runs `--selftest` followed by `--ci-scan`
(`RA8_CLOCK_SCAN_RUNS`, default `60`, max `1000`; target repo from
`RA8_CI_REPOSITORY` or `GITHUB_REPOSITORY`; auth via `GH_TOKEN` / `GITHUB_TOKEN`
/ `gh auth token`).

```sh
ra8-ci runner-clock --selftest
ra8-ci runner-clock --repo bsikar/ra8-firmware --runs 60 --hours 24
```
