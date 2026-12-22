# Project infrastructure

The infrastructure roles used by this project, how they relate, and how to
rebuild them. Deployment-specific inventory belongs in the operator's private
configuration, not in this public repository.

This document is the narrative overview -- [`infra/README.md`](../infra/README.md)
is the per-role index, and [`CI_FLEET.md`](CI_FLEET.md) is the runbook for
declaring/changing hosts and managing ephemeral runner lifecycle and failover.

**One command orients you:**

```sh
just infra::status     # what is deployed across the estate, right now (read-only)
just infra::list       # what machines are declared, and what each runs
just infra::doctor     # can THIS machine drive any of it?
```

---

## 1. The shape of it

![RA8 CI Fleet Topology](diagrams/ci_fleet_topology.svg)

The static estate has three logical roles: a single-node k3s cluster hosting
OpenBao (`k3s-pve`), a shared Linux verification host carrying the native HIL
listener (`dev`), and an isolated physical HIL bench (`star`). There is no
static general-purpose runner pool; CI dispatch and multi-tier ephemeral VMs
are owned by `ra8ci-plane` (control-plane VM, `<plane-ip>`). Some roles share
physical hardware, so load on one guest is load on its neighbours.
`infra/fleet.yml` is the machine-readable sample schema; keep live coordinates
outside Git.

### The single most load-bearing fact

**`k3s-pve` and the `dev` box are both guests on the same 10-core / 16-thread
i5-12600K, and together they are allocated 28 vCPU on a 16-thread part.**

That is roughly 1.75x oversubscribed before anything runs. In practice it is far
worse under load: the k3s node alone has been measured at load average 68-110
against its own 16 vCPU while agents were simultaneously running gates in the
`dev` box guest beside it.

This is *the* reason local work feels slow, and almost every "runner timed out"
investigation on `pve1` eventually lands back here. Real capacity comes from
machines outside `pve1` (cloud burst or Hyper-V overflow), never from piling
more work onto guests already sharing it. Re-check total physical vCPU
commitment on `pve1` before raising any single guest's allocation.

---

## 2. The machines, one at a time

### Hypervisor

Consult the private operator inventory for hypervisor addresses, accounts,
bridges, and storage.

**Partially codified.** The `ra8ci-plane` control-plane VM, SeaweedFS
state store (`CT 9102`), `vmbr20` plane firewall, and disposable lab runner
infrastructure (Linux template `9001` and Windows Server 2025 template `9012`)
are codified under [`infra/proxmox/plane/`](../infra/proxmox/plane/README.md),
[`infra/terraform/`](../infra/terraform/README.md), and
[`infra/ansible/ra8ci-service/`](../infra/ansible/ra8ci-service/README.md).
Persistent utility guests `VM 300` (`k3s-pve`) and `CT 107` (`dev`) remain
live-only Proxmox guest definitions (section 5).

### VM 300 `k3s` -- the vault node

Runs single-node **k3s** (`just infra::apply k3s-pve k3s-node`), **OpenBao**
(the vault everything else reads credentials from), and the read-only fleet
dashboard ingress ([`infra/k8s/dashboard/README.md`](../infra/k8s/dashboard/README.md)).

### CT 107 `dev` -- the shared verification box

Runs the pinned verification toolchain with nested container support (`podman`
for `just ci`) and hosts the dedicated native HIL listener (`dev-hil`).
`just infra::apply dev` converges the host toolchain, including `gcc-14` /
`g++-14` built from source (Debian 12 does not package it), pinned Arm GNU
Toolchain, Unicorn, LLVM/clang tools, isolated Python gate venv,
`/etc/profile.d/ra8-ci.sh`, shared ccache at `/var/cache/ccache-ra8` (kept
strictly separate from `/var/cache/ccache-ra8-hil`), `~/ra8-ws` agent
workspaces, and the workspace reaper unit.

**Never work directly in `~/ra8-firmware` on this box.** Use linked agent
worktrees under `~/ra8-ws`; improvised checkouts in the base object store can
clobber linked branches.

### HIL bench controller (`star`)

![RA8 CI Physical HIL Bench, Branch Isolation & Artifact Handoff](diagrams/hil_bench_artifacts.svg)

A Raspberry Pi 5 controls the attached physical hardware:

- **EK-RA8D2** (plus `fpb-ra8e1`, `fpb-ra4t1`) over SEGGER J-Link, with `rfp-cli` for DLM recovery
- **ESP32-C6** co-processor on PMOD1 with its ESP-IDF toolchain
- **Analog Discovery 2** logic analyser probing the RA8 <-> C6 SPI lines
- Tapo smart plugs for power-cycling the board and Pi

`just infra::apply star` provisions the bench. Digilent WaveForms (`libdwf`)
sits behind a click-through licence gate, so `ad2_tools` fails with download
instructions rather than silently skipping (see
[`infra/README.md`](../infra/README.md#vendor-artifacts-that-cannot-be-fetched-unattended)).

The GitHub workflow does not run on `star`: `dev-hil` connects as the isolated
`ra8-hil` account with a pinned SSH identity and receives only narrow
privileged `ip`, `uhubctl`, and USB-authorisation commands (no access to
mode-0600 Tapo/OpenBao config). Authoritative board lease ownership and neutral
custody live with `ra8-ci` (`ra8-ci-board-agent.service` on `star`, plus
forced-SSH helpers under `infra/bench/`). Before converging `star`, confirm
live readiness and no active holder:

```sh
just infra::check star
ra8-ci board status --board ek-ra8d2
```

Drive mutations through `just infra::apply star` (which acquires the fleet
mutation lock).

### The bench LAN

Configured through an operator-managed declaration kept outside Git. The
FortiGate serial console cable attaches to the operator's Windows workstation
during planned maintenance windows; `infra/network/fg_bringup.py` is run
manually using OpenBao credentials. See
[`infra/network/README.md`](../infra/network/README.md).

---

## 3. Credentials -- all in OpenBao, none in this repo

Consumers reach OpenBao through `BAO_ADDR` using read-only AppRoles and
mode-0600 credential files (for example `~/.config/hil/openbao.env`). Keep
vault paths, CI registration tokens, HIL power-control credentials, and device
recovery identifiers outside Git. Rotate AppRole `secret_id` values before the
30-day TTL drops below 7 days per
[`scripts/secrets/OPENBAO_APPROLE_ROTATION.md`](../scripts/secrets/OPENBAO_APPROLE_ROTATION.md).

### The vault's own keys

`bao operator init` emits the Shamir unseal keys and root token once. They live
at `~/.openbao/init.json` on `k3s-pve` (mode 0600, outside every checkout), and
**their loss is unrecoverable** -- no backup of vault data substitutes for
Shamir keys.

Deployment is codified; init and unseal are manual **by design** so no playbook
can log a root token. The `openbao` role deploys the vault, reports seal state,
and stops. Because a Shamir-sealed OpenBao starts **sealed after every
restart**, check `just infra::status` first if credential reads fail, then run:

```sh
/bin/bash -p scripts/secrets/openbao_unseal.sh
```

---

## 4. Rebuilding from nothing

Order matters because each step is the next one's prerequisite:

```sh
just infra::doctor                      # can this machine drive any of it?
just infra::ssh_config                  # fleet host aliases from the declaration
just infra::setup                       # inventory + credentials (git-ignored)
just infra::check <host>                # ALWAYS dry-run first (`just infra::list`)
just infra::apply <host>
```

| # | Rebuild | Command | Notes |
|---|---|---|---|
| 1 | the Proxmox host | -- | **manual, not codified** (section 5) |
| 2 | VM 300 + CT 107 | -- | **manual, not codified** (section 5) |
| 3 | k3s + helm + vault | `just infra::apply k3s-pve k3s-node` | then init + unseal by hand |
| 4 | `ra8ci-plane` control plane | `infra/proxmox/plane/`, `infra/terraform/`, `infra/ansible/ra8ci-service/` | `vmbr20`, `CT 9102`, control-plane VM, lab templates |
| 5 | the dev box | `just infra::apply dev` | slow first run: gcc-14 source build |
| 6 | the HIL bench | `just infra::apply star` | needs the board attached |

Any host with `just setup-python` (Ansible core from `uv.lock`),
`just setup-ansible` (Galaxy collections from `infra/ansible/requirements.yml`),
and accepted SSH keys can act as a control node because `infra/fleet.yml`
carries real endpoints rather than workstation-local SSH aliases. Re-runs after
the initial converge skip pinned tool builds and cost only version probes.

---

## 5. What is still NOT codified

- **Proxmox utility-guest definitions:** `VM 300` (`k3s-pve`) and `CT 107`
  (`dev`) remain live Proxmox guest config (unlike the control-plane VM, `CT 9102`,
  `vmbr20`, and runner templates `9001`/`9012`, which are codified).
- **Vault init and unseal:** manual *by design* (section 3).
- **`k3s-runner-maintenance.sh`:** hand-installed weekly housekeeping timer on
  `k3s-pve` (image prune + journald work; its legacy `/home/ubuntu/actions-runner*/_work`
  loop is now a harmless `nullglob` no-op after legacy runner-pool retirement).
- **Network appliance state:** managed separately outside Git; see
  [`infra/network/README.md`](../infra/network/README.md).

The legacy bare-systemd `k3s-runner-*` pool on `k3s-pve` was retired only after
verifying that `docs-publish`, `fuzz-nightly`, and `osv-scan` ran cleanly on
`ra8-ci`; see the per-workflow dependency record in
[`infra/README.md`](../infra/README.md#the-legacy-k3s-runner--pool-is-retired).

---

## See also

- [`CI_FLEET.md`](CI_FLEET.md) -- fleet declaration, multi-tier compute hierarchy, and runner lifecycle/failover
- [`infra/README.md`](../infra/README.md) -- per-role index and `dev_box` HIL cache boundary
- [`infra/ansible/ra8ci-service/README.md`](../infra/ansible/ra8ci-service/README.md) -- control VM, PostgreSQL, and controller deployment
- [`infra/network/README.md`](../infra/network/README.md) -- network tooling and private declaration boundary
- `scripts/secrets/openbao_unseal.sh` -- operator OpenBao unseal helper
- `just infra` -- the command surface
