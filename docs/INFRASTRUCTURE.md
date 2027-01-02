# Project infrastructure (optional reference home-lab deployment)

> **Self-hosting note:** This document describes the RA8 project's optional
> multi-host home-lab reference deployment. For a standalone single-node Linux
> installation without Proxmox, k3s, OpenBao, or physical HIL hardware, start
> with [`SELF_HOSTING.md`](SELF_HOSTING.md) and
> [`engine/docs/INTEGRATION.md`](../engine/docs/INTEGRATION.md).

Overview of the reference static lab estate, how roles relate, and how to rebuild them.
Deployment-specific inventory belongs in private operator configuration, never
in this repository. For the per-role index see [`infra/README.md`](../infra/README.md);
for host declarations and ephemeral runner lifecycle/failover see [`CI_FLEET.md`](CI_FLEET.md).

```sh
just infra::status     # what is deployed across the estate, right now (read-only)
just infra::list       # what machines are declared, and what each runs
just infra::doctor     # can THIS machine drive any of it?
just infra             # full command surface
```

---

## 1. The shape of it

![RA8 CI Fleet Topology](diagrams/ci_fleet_topology.svg)

The static estate has three declared roles (`k3s-pve`, `dev`, `star`) with no
static general-purpose runner pool; CI dispatch and multi-tier ephemeral VMs are
owned by `ra8ci-plane` (`<plane-ip>`). `infra/fleet.yml` is the sample schema;
keep live coordinates outside Git.

### The single most load-bearing fact

**`k3s-pve` and `dev` share the same shared hypervisor host (`pve1`, 10 cores / 16 threads) and
are allocated 28 vCPU combined (~1.75x oversubscribed before any load).**
`k3s-pve` alone has been measured at load average 68-110 on its 16 vCPU while
agents simultaneously ran gates on `dev`. Almost every "runner timed out"
investigation on `pve1` lands here: real capacity comes from off-box cloud burst
or Hyper-V overflow, never from raising guest allocations on `pve1` without
re-checking total physical vCPU commitment.

---

## 2. The machines, one at a time

### Hypervisor (`pve1`)

Consult private operator inventory for hypervisor addresses, accounts, bridges,
and storage. The `ra8ci-plane` control-plane VM, SeaweedFS state store
(`CT 9102`), `vmbr20` plane firewall, and disposable runner templates (`9001`
Linux, `9012` Windows Server 2025) are codified under
[`infra/proxmox/plane/`](../infra/proxmox/plane/README.md),
[`infra/terraform/`](../infra/terraform/README.md), and
[`infra/ansible/ra8ci-service/`](../infra/ansible/ra8ci-service/README.md).

### `VM 300` (`k3s-pve`) -- vault & dashboard ingress

Runs single-node **k3s** (`just infra::apply k3s-pve k3s-node`), **OpenBao**,
and the read-only fleet dashboard ingress
([`infra/k8s/dashboard/README.md`](../infra/k8s/dashboard/README.md)).

### `CT 107` (`dev`) -- shared verification box & native HIL listener

Runs the pinned verification toolchain with nested container support (`podman`
for `just ci`) and hosts the dedicated native HIL listener (`dev-hil`).
`just infra::apply dev` converges `gcc-14`/`g++-14` (built from source on
Debian 12), pinned Arm GNU Toolchain, LLVM/clang tools, isolated Python
gate venv, `/etc/profile.d/ra8-ci.sh`, shared `/var/cache/ccache-ra8` (kept
strictly separate from `/var/cache/ccache-ra8-hil`), `~/ra8-ws` agent
workspaces, and the workspace reaper unit.

**Never work directly in `~/ra8-firmware` on `dev`.** Use linked worktrees under
`~/ra8-ws` so linked branches in the base object store are not clobbered.

### HIL bench controller (`star`)

![RA8 CI Physical HIL Bench, Branch Isolation & Artifact Handoff](diagrams/hil_bench_artifacts.svg)

A Raspberry Pi 5 controls the attached physical hardware:

- **EK-RA8D2** (plus `fpb-ra8e1`, `fpb-ra4t1`) flashed and probed natively via `ra8_probe` over J-Link OB / CMSIS-DAP USB debug probes (zero SEGGER software binaries required), with `rfp-cli` for DLM recovery
- **ESP32-C6** co-processor on PMOD1 with its ESP-IDF toolchain
- **Analog Discovery 2** logic analyser probing the RA8 <-> C6 SPI lines
- Tapo smart plugs for power-cycling the board and Pi

`just infra::apply star` provisions the bench (acquiring the fleet mutation
lock). Digilent WaveForms (`libdwf`) sits behind a click-through licence gate,
so `ad2_tools` fails with download instructions rather than silently skipping
([`infra/README.md`](../infra/README.md#vendor-artifacts-that-cannot-be-fetched-unattended)).

GitHub workflows do not run on `star`: `dev-hil` connects as the isolated
`ra8-hil` account with a pinned SSH key and narrow privileged `ip`, `uhubctl`,
and USB-authorisation commands (no access to mode-0600 Tapo/OpenBao config).
Authoritative board lease ownership and neutral custody live with `ra8-ci`
(`ra8-ci-board-agent.service` on `star`, plus forced-SSH helpers under
`infra/bench/`). Before converging `star`, confirm live readiness and no active
lease holder:

```sh
just infra::check star
ra8-ci board status --board ek-ra8d2
```

### The bench LAN

Configured via an operator-managed declaration kept outside Git. The FortiGate
serial console cable attaches to the operator's Windows workstation during
maintenance windows; `infra/network/fg_bringup.py` is run manually using OpenBao
credentials ([`infra/network/README.md`](../infra/network/README.md)).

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
can log a root token. Because a Shamir-sealed OpenBao starts **sealed after
every restart**, check `just infra::status` first if credential reads fail, then
unseal:

```sh
/bin/bash -p scripts/secrets/openbao_unseal.sh
```

---

## 4. Rebuilding from nothing

Any host with `just setup-python` (Ansible core from `uv.lock`),
`just setup-ansible` (Galaxy collections from `infra/ansible/requirements.yml`),
and accepted SSH keys can drive rebuilds because `fleet.yml` carries real
endpoints rather than workstation-local aliases. Re-runs skip pinned tool builds
and cost only version probes.

```sh
just infra::doctor                      # control-node check
just infra::ssh_config                  # fleet host aliases from the declaration
just infra::setup                       # inventory + credentials (git-ignored)
just infra::check <host>                # ALWAYS dry-run first (`just infra::list`)
just infra::apply <host>
```

| # | Rebuild | Command / Path | Notes |
|---|---|---|---|
| 1 | Proxmox host (`pve1`) | -- | **manual, not codified** (section 5) |
| 2 | `VM 300` + `CT 107` | -- | **manual, not codified** (section 5) |
| 3 | k3s + helm + OpenBao | `just infra::apply k3s-pve k3s-node` | then init + unseal by hand |
| 4 | `ra8ci-plane` control plane | `infra/proxmox/plane/`, `infra/terraform/`, `infra/ansible/ra8ci-service/` | `vmbr20`, `CT 9102`, control-plane VM, templates `9001`/`9012` |
| 5 | `dev` box | `just infra::apply dev` | slow first run: `gcc-14` source build |
| 6 | `star` HIL bench | `just infra::apply star` | needs physical board attached |

---

## 5. What is still NOT codified

- **Proxmox host & utility-guest definitions:** `pve1`, `VM 300` (`k3s-pve`),
  and `CT 107` (`dev`) remain live Proxmox guest config (unlike `ra8ci-plane`,
  `CT 9102`, `vmbr20`, and runner templates `9001`/`9012`).
- **Vault init and unseal:** manual *by design* (section 3).
- **`k3s-runner-maintenance.sh`:** hand-installed weekly housekeeping timer on
  `k3s-pve` (image prune + journald cleanup; its legacy `/home/ubuntu/actions-runner*/_work`
  loop is a harmless `nullglob` no-op after retiring the legacy `k3s-runner-*`
  pool -- see [`infra/README.md`](../infra/README.md#the-legacy-k3s-runner--pool-is-retired)).
- **Network appliance state:** managed outside Git
  ([`infra/network/README.md`](../infra/network/README.md)).
