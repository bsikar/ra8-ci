# Project infrastructure

The infrastructure roles used by this project, how they relate, and how to
rebuild them. Deployment-specific inventory belongs in the operator's private
configuration, not in this public repository.

This is the document to read when you have forgotten how any of it works. It is
deliberately narrative rather than a role-by-role reference -- the roles
document themselves, and `infra/README.md` is the per-role index.

**One command orients you:**

```sh
just infra::status     # what is deployed across the estate, right now (read-only)
just infra::list       # what machines are declared, and what each runs
just infra::doctor     # can THIS machine drive any of it?
```

**The machines themselves are declared in `infra/fleet.yml`** -- one block per
host, and everything downstream is derived from it. This document is the
narrative; [`CI_FLEET.md`](CI_FLEET.md) is the runbook for *changing* the
fleet: adding a host, retuning one, and removing one.

---

## 1. The shape of it

The deployment has three logical roles: a single-node k3s cluster that hosts
the vault, a shared Linux verification host carrying the HIL listener, and an
isolated HIL bench. There is no runner pool; CI is ra8-ci. Some roles
share physical hardware, so load on one guest is load on its neighbours. `infra/fleet.yml` is the machine-readable deployment
declaration; do not copy its live coordinates into narrative documentation.

### The single most load-bearing fact

**`k3s-pve` and the `dev` box are both guests on the same 10-core / 16-thread
i5-12600K, and together they are allocated 28 vCPU on a 16-thread part.**

That is roughly 1.75x oversubscribed before anything runs. In practice it is far
worse under load: the k3s node alone has been measured at load average 68-110
against its own 16 vCPU while agents were simultaneously running gates in the
`dev` box guest beside it.

This is *the* reason CI feels slow, and almost every "the runner timed out"
investigation eventually lands back here. Real capacity comes from machines
that are not pve1, never from more work on the guests already sharing it.

If pve1's headroom ever genuinely improves, the number to re-check first is
total vCPU commitment on the physical host -- not any single guest's setting.

---

## 2. The machines, one at a time

### Hypervisor

The hypervisor and guest definitions are deployment-specific. Consult the
private operator inventory for addresses, accounts, bridges, and storage.

**Partially codified.** The `ra8ci-plane` control plane (`VM 9100`), SeaweedFS state
store (`CT 9102`), `vmbr20` plane firewall, and disposable lab runner
infrastructure (Linux template `9001` and Windows Server 2025 template `9012`)
are codified under `infra/proxmox/plane/`, `infra/terraform/`, and
`infra/ansible/ra8ci-service/`. Persistent utility guests `VM 300` (`k3s-pve`)
and `CT 107` (`dev`) remain live-only Proxmox guest definitions -- see
section 5.

### VM 300 `k3s` -- the vault node

Its endpoint is declared in `infra/fleet.yml`; generated SSH
configuration provides any local convenience alias.

Runs:

- **k3s**, single node. `just infra::apply k3s-pve`
  (or `just infra::apply k3s-pve k3s-node` for that play alone).
- **OpenBao** -- the vault everything else reads credentials from.

### CT 107 `dev` -- the shared verification box

This Linux host runs the pinned verification toolchain and supports nested
containers so `just ci` can run podman inside it.

This is where firmware verification gates and the dedicated native HIL listener
run. Its host toolchain is codified (`just infra::apply dev`), including
`gcc-14` / `g++-14` compiled from source because Debian 12 does not package that
release.

Also: the pinned Arm GNU Toolchain and Unicorn, the pinned LLVM/clang tools and
isolated Python tool venv, `/etc/profile.d/ra8-ci.sh`, the shared ccache at
`/var/cache/ccache-ra8`, `~/ra8-ws` agent workspaces, and the workspace reaper
unit.

**Never work directly in `~/ra8-firmware` on this box.** Use linked agent
worktrees under `~/ra8-ws`; improvised checkouts in the base object store can
clobber linked branches.

### HIL bench controller

A Linux single-board computer controls the attached bench hardware:

- the **EK-RA8D2** board over J-Link, plus `rfp-cli` for DLM recovery
- the **ESP32-C6** co-processor on PMOD1, with its own ESP-IDF toolchain
- the **Analog Discovery 2** logic analyser that probes the RA8 <-> C6 SPI lines
- Tapo smart plugs for power-cycling the board and the Pi

`just infra::apply star` provisions all of it. One package cannot be
fetched unattended -- Digilent WaveForms sits behind a click-through licence
gate -- so the role **fails with download instructions** rather than skipping,
because a bench reporting success without `libdwf` would be a lie.

The GitHub workflow does not run on this Pi. Its dedicated dev-box listener
connects as the role-owned `ra8-hil` account with a single pinned SSH identity.
That account has no access to `star`'s mode-0600 TAPO/OpenBao configuration and
receives only the narrow privileged `ip`, `uhubctl`, and USB-authorisation
operations required by the existing HIL scripts.

Authoritative board lease ownership and neutral hardware custody live with
`ra8-ci` (`ra8-ci-board-agent.service` on `star`, and forced-SSH
custodian helpers under `infra/bench/`). Verify deployment readiness and live
board state without touching firmware:

```sh
just infra::check star
ra8-ci board status --board ek-ra8d2
```

Provisioning must preserve exclusive bench custody: run `just infra::check star`
first, confirm `ra8-ci board status` reports `ready` with no active holder, and
drive mutations through `just infra::apply star` (which acquires the fleet
mutation lock).

### The bench LAN

The bench network is configured through an operator-managed declaration kept
outside the repository. The tracked example fixture contains documentation-only
addresses and placeholder hardware identifiers.

Not Ansible -- the FortiGate serial console cable is connected to the operator's
Windows workstation (not permanently wired to `star`), and
`infra/network/fg_bringup.py` is run manually during planned maintenance
windows when a serial console is attached, reading credentials from OpenBao.
See `infra/network/README.md`.

---

## 3. Credentials -- all in OpenBao, none in this repo

The vault endpoint is supplied through `BAO_ADDR`. Consumers authenticate with a read-only AppRole and a
`~/.config/hil/openbao.env` (mode 0600).

Vault paths are configurable and must not be copied into public documentation.
They contain CI registration credentials, HIL power-control credentials, and
bench-network credentials. Treat device identifiers that participate in
recovery authentication as secrets as well.

### The vault's own keys

`bao operator init` emits the Shamir unseal keys and the root token once. They
live in `~/.openbao/init.json` on the k3s node at mode 0600, outside every
checkout, and **their loss is unrecoverable** -- that is what a Shamir seal
means, and no backup of the vault's data substitutes for it.

Deployment is codified; initialising and unsealing are deliberately not, because
both produce secrets and a playbook that handles a root token can log one. The
`openbao` role deploys the vault, reports its seal state, and stops. The operator
steps are manual `bao operator init` and `bao operator unseal` using
`scripts/secrets/openbao_unseal.sh`.

A Shamir-sealed OpenBao comes up **sealed after every restart, by design**. If
something that reads a credential suddenly cannot, check
`just infra::status` first -- then
`/bin/bash -p scripts/secrets/openbao_unseal.sh`.

---

## 4. Rebuilding from nothing

Order matters, because each step is the next one's prerequisite.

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
| 4 | the `ra8ci-plane` control plane | `infra/proxmox/plane/`, `infra/terraform/`, `infra/ansible/ra8ci-service/` | `vmbr20`, `CT 9102`, `VM 9100`, lab templates |
| 5 | the dev box | `just infra::apply dev` | slow: gcc-14 source build |
| 6 | the HIL bench | `just infra::apply star` | needs the board attached |

**Where do you run these from?** Any machine with ansible and a key the hosts
accept. It used to be *nowhere*: every host was addressed by an `~/.ssh/config`
alias that existed on the Mac, which had no ansible, while the dev box had
ansible and could resolve none of them. `infra/fleet.yml` now carries
each machine's real address, `fleet.py` builds every command from it, and
`just infra::ssh_config` generates the friendly aliases -- so becoming a control
node is `just setup-python` followed by `just setup-ansible`; Ansible core comes from `uv.lock` and
Galaxy collections come from `infra/ansible/requirements.yml`.
`just infra::doctor` says
which half you are missing.

The first run against a host takes far longer than later ones. `just infra::apply
dev` compiles gcc-14 from source; re-runs skip the build once the
pinned versions are present and cost a handful of version probes.

---

## 5. What is still NOT codified

Being honest about this is the point of the section.

- **The Proxmox utility-guest topology.** While the `ra8ci-plane` control plane
  (`VM 9100`, `CT 9102`, `vmbr20`) and disposable runner templates (`9001` /
  `9012`) are codified, `VM 300` (`k3s-pve`) and `CT 107` (`dev`) guest
  definitions still exist only as live config.
- **Vault init and unseal.** Manual *by design*, not by omission -- see
  section 3.
- **`k3s-runner-maintenance.sh`** on the k3s node (weekly image / journal /
  build-dir housekeeping, on a systemd timer) is hand-installed and in no repo.
  Part of it is now dead: its build-dir step walks
  `/home/ubuntu/actions-runner*/_work`, and the runner-pool cleanup removed those trees with the
  legacy runner pool. The loop is `nullglob`, so it reports "0 stale build/
  dir(s)" rather than failing, and the image-prune and journald steps are
  unaffected -- but a hand-installed script that silently lost a third of its
  job is the argument for codifying it, not against.
- **Network appliance state.** Network appliance configuration is managed
  separately from the repository. See `infra/network/README.md` for the private
  declaration boundary and offline validation commands.

### Known cruft, cleaned up

`just infra::status` used to show a pool of `k3s-runner*` runners registered
and online -- pre-ARC leftovers from before the repository was renamed,
carrying the bare `self-hosted,Linux,X64` labels.

They were **load-bearing, not dead**, which is why "confirm before removing"
was the right instinct: `docs-publish`, `fuzz-nightly` and `osv-scan` were
still scheduled against exactly those labels, so deregistering the pool would
have left those workflows with no runner that could serve them. That was the
unfinished half of the ARC migration, which moved the core workflows to
`ra8-ci` but left the stragglers behind "until their tools are confirmed in
the image" and never revisited the condition.

The condition was checked against a live pod, the stragglers were moved to
`ra8-ci`, and only then was the pool retired -- registrations deleted, units
stopped and removed with their drop-in directories, and the runner installs
reclaimed from disk. The per-workflow dependency evidence is in
`infra/README.md` under "The legacy `k3s-runner-*` pool is retired".

---

## See also

- [`infra/README.md`](../infra/README.md) -- per-role index and `dev_box` HIL cache boundary
- [`infra/ansible/ra8ci-service/README.md`](../infra/ansible/ra8ci-service/README.md) -- control VM and PostgreSQL deployment
- [`infra/network/README.md`](../infra/network/README.md) -- network tooling and the private declaration boundary
- `scripts/secrets/openbao_unseal.sh` -- operator OpenBao unseal helper
- `just infra` -- the command surface
