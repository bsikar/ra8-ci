# The CI fleet: declared, not hand-built

Every static machine this project's CI and HIL tooling touches is declared in
**one private file** (default `~/.config/ra8ci/fleet.yml`, overridden via
`RA8_FLEET_FILE`). Inventory, playbook selection, transport, and role variables
are derived from that declaration; the tracked [example](../infra/fleet.yml)
uses non-routable hostnames for repository checks.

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
autoscaling are owned by `ra8-ci` (`VM 9100` `ra8ci-plane`, `10.250.20.10`,
PostgreSQL 17) and `ra8-ci-controller@<scale-set>` across four priority-ordered
provider tiers with automatic budget, quota, and drain failover:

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
Windows guest `ra8azwin-01` (`runner-01`, label `ra8-ci-windows`), running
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
  reaping. Reservations that remain unclaimed past `unclaimed_deadline` are
  reaped and released.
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
  - `ra8ci-gcp-reap.timer` -> `ra8ci-gcp-reap.py --max-age-minutes 90 --apply` (Spot VMs + unattached disks)
  - `ra8ci-azure-reap.timer` -> `ra8ci-azure-reap.py --max-age-minutes 90 --apply` (`managed-by=ra8-ci` VMs/NICs/PIPs/disks)

---

## 3. Fleet declaration & commands

```sh
just infra::ssh_config              turn THIS machine into a control node
just infra::list                    what is declared, and what each host runs
just infra::show k3s-pve            one machine in full, with its derived vars
just infra::status                  what every host is running, right now
just infra::check k3s-pve           DRY RUN -- report, change nothing
just infra::apply k3s-pve           converge that machine to the declaration
```

```yaml
hosts:
  <name>:
    class: k8s_node | dev_box | hil_bench
    summary: "one line"
    connect:
      address: ci.example.net    # an IP or resolvable name -- NEVER an ssh alias
      user: ci-admin             # optional login account
      jump: bastion              # optional ProxyJump through ANOTHER FLEET HOST
    provisions: [play, play]     # from `just infra::list`
```

No host may declare `runners:`, `budget:`, `quiet_hours:` or `sizing_note:`;
`check_fleet_declaration.py` rejects them because there is no static runner
pool.

- **`connect.address`:** Always an IP or resolvable name (never an
  `~/.ssh/config` alias). `just infra::ssh_config` generates convenience aliases
  from the same fields.
- **`class`:** `k8s_node` (single-node k3s + OpenBao), `dev_box` (shared
  verification box + native HIL listener), `hil_bench` (bench Pi). Classes live
  in `scripts/dev/fleet_runner_model.py`; plays live in `PLAYS` in
  `scripts/dev/fleet_model.py`.
- **Native HIL listener (`hil_runner:`):** A `dev_box` may declare one
  `hil_runner:` block (`name`, `repository`, `labels`, `bench.host`,
  `bench.aliases`). `fleet_model.role_vars()` derives `dev_box_hil_runner_*`
  from it. First registration uses the mode-0600 vars-file procedure in
  [`infra/README.md`](../infra/README.md#the-dev-box).
- **Structural facts (`host_vars/`):** Optional per-host structural facts live
  under `infra/ansible/inventory/host_vars/<host>.yml` (empty by default).
  `check_fleet_declaration.py` rejects any variable already owned by `fleet.yml`.

### Add or retune a host

1. Edit its block in the private fleet declaration.
2. Run `python3 scripts/checks/check_fleet_declaration.py` and `just infra::list`.
3. Run `just infra::check <host>`, review the diff, then `just infra::apply <host>`.

### Outside the fleet declaration

- **Vault init/unseal & Proxmox utility guests (`VM 300`, `CT 107`):** see
  [`INFRASTRUCTURE.md`](INFRASTRUCTURE.md#5-what-is-still-not-codified).
- **Control plane & cloud burst tiers:** codified under `infra/proxmox/plane/`,
  `infra/terraform/`, `infra/ansible/ra8ci-service/`, `infra/azure/`,
  `infra/gcp/`, and `infra/hyperv/`.
- **One-time HIL registration tokens & SSH authorized keys:** never stored in
  `fleet.yml`; `just infra::doctor` flags missing SSH access as `MISS`.

---

## 4. Runner clock discipline audit (`runner-clock`)

Multi-provider Linux and Windows runners (Azure, GCP, Proxmox, and Hyper-V)
must slew their host clocks rather than stepping wall time underneath a running
job; a sudden wall-clock jump invalidates time-budgeted CI gates.

`ra8ci:runner-clock` (`engine/internal/runnerclock`, CLI `ra8-ci runner-clock`)
audits completed GitHub Actions workflow runs for four impossible timestamp
orderings:

1. A step that finished before it started (`completed_at < started_at`).
2. A step that started more than 5 seconds before the preceding step finished
   (evaluated in runner step `number` order).
3. A step that began more than 5 seconds before GitHub dispatched its workflow
   run (`jobBeganWithinItsRun`).
4. A completed run's step stamped more than 2 minutes ahead of the scan host's
   clock (`stampedAheadOfTheScan`).

The reviewed `runner-clock` catalog task (`catalog/tasks.json`, `tier: "nightly"`,
`scope: "safe-local-read-only"`) runs `ra8ci:runner-clock --selftest` followed
by `ra8ci:runner-clock --ci-scan` (reading `RA8_CLOCK_SCAN_RUNS`, default `60`,
max `1000`, target repo from `RA8_CI_REPOSITORY` or `GITHUB_REPOSITORY`, auth
via `GH_TOKEN` / `GITHUB_TOKEN` / `gh auth token`).

```sh
ra8-ci runner-clock --selftest
ra8-ci runner-clock --repo bsikar/ra8-firmware --runs 60 --hours 24
```

---

## See also

- [`infra/fleet.yml`](../infra/fleet.yml) -- example declaration
- [`INFRASTRUCTURE.md`](INFRASTRUCTURE.md) -- estate narrative and topology
- [`infra/README.md`](../infra/README.md) -- per-role index
- `just infra` -- command surface
