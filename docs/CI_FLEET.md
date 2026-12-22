# The CI fleet: declared, not hand-built

Every machine this project's CI and HIL tooling touches is declared in **one
private file**. Fleet commands use `~/.config/ra8ci/fleet.yml` by default.
Set `RA8_FLEET_FILE` to an absolute path to use a different file. The
inventory, playbook selection, transport and role variables are derived
from that declaration. The tracked [example](../infra/fleet.yml) uses
non-routable hostnames and is used by repository checks.

For a managed bench, set `board_agent.id`, `board_agent.url` (HTTPS
origin), and `board_agent.probe_serial` (quoted decimal) in the private
bench block. These values enable the board agent and its custodian.
For the worker and bench, set `route_guard.protected_cidrs` to the local
IPv4 networks that must stay reachable and `route_guard.accept_routes`
to the host's Tailscale route acceptance policy.
Set `firmware_repository` to the GitHub owner and repository used by each
worker or bench checkout.

The declared static fleet is intentionally small and has no general-purpose
runner pool. `k3s-pve` is the single-node k3s cluster hosting OpenBao (used by
`ra8-ci` via AppRole) and the dashboard ingress (`ra8ci-dashboard`). The `dev`
box carries the `ra8-firmware`-scoped native HIL listener (`dev-hil`) metadata,
while `star` is the bench Pi hosting the physical hardware and
`ra8-ci-board-agent.service`.

CI dispatch, authoritative board leases, and ephemeral runner autoscaling are
owned by `ra8-ci` (`VM 9100` `ra8ci-plane` + PostgreSQL state) and
`ra8-ci-controller` across four ordered provider tiers with automatic budget
and quota failover:

1. **Tier 1 — Azure (`tools/ra8-ci-adapter/azure/`):** Multi-region Ephemeral
   NVMe Linux and Windows VMs with consumption budget caps and automatic NSG
   SSH CIDR sync.
2. **Tier 2 — GCP Spot (`tools/ra8-ci-adapter/gcp/`):** Spot Compute Engine
   burst VMs (`infra/terraform/environments/gcp-burst/`) protected by a billing
   kill-switch and orphan reaper.
3. **Tier 3 — Proxmox VE (`tools/ra8-ci-adapter/proxmox/`):** Local lab
   linked-clone VMs on `pve1` (`vmbr20`, templates `9001` Linux / `9012`
   Windows).
4. **Tier 4 — Windows Hyper-V (`tools/ra8-ci-adapter/hyperv/`):** Local
   differencing-disk overflow VMs on Windows hosts.

The Windows emulator suite uses the disposable Windows guest profile for lab
acceptance (`ra8-ci-windows` backed by Azure `ra8ci-win-2025` primary and
Proxmox `9012` / Hyper-V overflow). Both disposable guest profiles run their
configuration self-tests under `just check`.

**Windows Cutover Receipt (`RA8CI-322`):** Verified on `2026-12-14` via
`bsikar/ra8-emulator` workflow run `49379525434` (`job/151974118752`, branch
`main`, commit `032933b7de429accc9ca6a0ea6b9a80b315fd000`) on provisioned
Windows guest `ra8azwin-01` (`runner-01`, label `ra8-ci-windows`), running
`C:\Program Files\ra8-ci\ra8-ci.exe emulator-windows` (`windows-sr2` host
camera regression + `ReleaseFast` host history session suites, receipt
`ra8-ci: local run c783cf1a456228718ee9c76c9378e422 unsynced`). Hosted
`windows-latest` fallback in `bsikar/ra8-emulator` `.github/workflows/ci.yml`
is retired.

```sh
just infra::ssh_config              turn THIS machine into a control node
just infra::list                    what is declared, and what each host runs
just infra::show k3s-pve            one machine in full, with its derived vars
just infra::status                  what every host is running, right now
just infra::check k3s-pve           DRY RUN -- report, change nothing
just infra::apply k3s-pve           converge that machine to the declaration
```

---

## 1. The declaration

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
`check_fleet_declaration.py` rejects them, because there is no static runner
pool for them to describe.

### `connect` carries an ADDRESS, and that is what makes a control node

`connect.address` is an IP or a name a resolver can answer, never an
`~/.ssh/config` alias. Every ssh and Ansible invocation is built from
`address`, `user` and `jump`, so any machine with ansible and an accepted key
can drive the fleet. `just infra::ssh_config` GENERATES the friendly aliases
from the same fields.

### `class` picks the plays and the variable mapping

| class | what it is |
|---|---|
| `k8s_node` | the single-node k3s cluster that hosts the vault |
| `dev_box` | shared verification box + dedicated HIL listener |
| `hil_bench` | the hardware-in-the-loop bench Pi |

The classes live in `scripts/dev/fleet_runner_model.py`; the plays live in
`PLAYS` in `scripts/dev/fleet_model.py`.

### The native HIL listener

A `dev_box` may carry one `hil_runner:` block. It owns the repo-scoped
registration identity, custom labels, and relationship to a declared
`hil_bench` host:

```yaml
hil_runner:
  name: <repository runner name>
  repository: https://github.com/<owner>/<repository>
  labels: [<custom-label>, <board-label>]
  bench:
    host: <hil-bench fleet host>
    aliases: [<other accepted spelling>]
```

`fleet_model.role_vars()` resolves the bench's declared address and derives
the `dev_box_hil_runner_*` inputs consumed by the Ansible role. The role's
identity/topology defaults are intentionally empty so a direct playbook run
cannot recreate a second declaration by accident. First registration is the
sole converge that needs an ephemeral GitHub registration token; follow the
mode-0600 procedure in [`infra/README.md`](../infra/README.md#the-dev-box).

### What is NOT in the declaration

Optional per-host structural facts belong under
`infra/ansible/inventory/host_vars/<host>.yml` (empty by default). Those are properties of the
machine, not knobs. `check_fleet_declaration.py` fails a `host_vars` file that
re-declares any variable the declaration owns: extra-vars beat `host_vars`, so
a duplicate would look authoritative and do nothing.

---

## 2. Add or retune a host

1. Add or edit its block in the private fleet declaration.
2. `python3 scripts/checks/check_fleet_declaration.py` and `just infra::list`.
3. `just infra::check <host>`, read the diff, then `just infra::apply <host>`.

---

## 3. What is not declarative, and why

- **Vault initialisation and unsealing.** Manual by design: both produce
  secrets, and a playbook that handles a root token can log one. See
  `scripts/secrets/openbao_unseal.sh` and [`docs/INFRASTRUCTURE.md`](INFRASTRUCTURE.md).
- **The Proxmox utility-guest topology and cloud burst tiers.** The `ra8ci-plane`
  control plane (`VM 9100`, `CT 9102`, `vmbr20`) and lab runner templates
  (`9001` / `9012`) are codified under `infra/terraform/`,
  `infra/proxmox/plane/`, and `infra/ansible/ra8ci-service/` alongside the
  Azure (`infra/azure/`), GCP Spot (`infra/gcp/`), and Hyper-V
  (`infra/hyperv/`) runner builders, while `VM 300` and `CT 107` remain live
  guest config.
- **The HIL listener's registration token.** Minted once for first
  registration and passed in a mode-0600 vars file, never stored.
- **Which keys a host authorises.** The declaration says where a machine is and
  which account you enter it as; it deliberately does not carry key material.
  `just infra::doctor` reports a refused key as `MISS`; adding one is an
  `ssh-copy-id` from a machine that already has access.

---

## 4. Runner clock discipline audit (`runner-clock`)

Multi-provider Linux and Windows runners (Azure, GCP, Proxmox, and Hyper-V)
must slew their host clocks rather than stepping wall time underneath a running
job; a sudden wall-clock jump invalidates time-budgeted CI gates.

`ra8ci:runner-clock` (`engine/internal/runnerclock`, dispatched by
`executor.gateDispatch` and exposed on the CLI as `ra8-ci runner-clock`) audits
completed GitHub Actions workflow runs for four impossible timestamp orderings:

1. A step that finished before it started (`completed_at < started_at`).
2. A step that started more than 5 seconds before the preceding step finished
   (evaluated in runner step `number` order).
3. A step that began more than 5 seconds before GitHub dispatched its workflow
   run (`jobBeganWithinItsRun`).
4. A completed run's step stamped more than 2 minutes ahead of the scan host's
   clock (`stampedAheadOfTheScan`).

The reviewed `runner-clock` catalog task (`catalog/tasks.json`, `tier: "nightly"`,
`scope: "safe-local-read-only"`) runs `ra8ci:runner-clock --selftest` followed
by `ra8ci:runner-clock --ci-scan`.

- `--ci-scan` keeps the catalog task static while reading `RA8_CLOCK_SCAN_RUNS`
  (default `60`, max `1000`) from the workflow environment and resolving the
  target repository from `RA8_CI_REPOSITORY` or `GITHUB_REPOSITORY`.
- GitHub API authentication uses `GH_TOKEN`, `GITHUB_TOKEN`, or `gh auth token`.
- Ad-hoc operator scans use the CLI directly:

```sh
ra8-ci runner-clock --selftest
ra8-ci runner-clock --repo bsikar/ra8-firmware --runs 60 --hours 24
```

---

## See also

- [`infra/fleet.yml`](../infra/fleet.yml) -- the example declaration
- [`docs/INFRASTRUCTURE.md`](INFRASTRUCTURE.md) -- the whole estate, machine by machine
- [`infra/README.md`](../infra/README.md) -- per-role index
- `just infra` -- the command surface
