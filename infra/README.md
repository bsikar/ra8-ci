# infra/ -- reproducible rig as code

Provisions and configures every machine the project runs on -- dev boxes, CI
control plane/runners, and the hardware-in-the-loop (HIL) bench -- from code.

![RA8 CI Provisioning, OpenBao Secrets, Image Factory & Ansible](../docs/diagrams/provisioning_secrets.svg)

## Quick start (clone -> deploy)

```sh
just infra::setup          # or: /bin/bash -p infra/bootstrap.sh
```

Bootstrap checks prerequisites, syncs `.venv` and pinned Ansible Galaxy
collections, writes git-ignored `infra/ansible/inventory/hosts.ini`, and
installs `~/.ssh/ra8-fleet.config` derived from the private fleet declaration
([`docs/CI_FLEET.md`](../docs/CI_FLEET.md)). Live topology, OpenBao secrets,
and `ansible/private/secrets.yml` (such as `ad2_tools_device_serial`) stay
outside Git.

## Layout

```text
fleet.yml    Non-routable sample declaration (live file lives outside Git; see docs/CI_FLEET.md)
ansible/     Host roles (dev_box, k3s_node, openbao, hil_bench, c6_toolchain, ad2_tools)
             and control-plane playbooks (ra8ci-service/)
azure/       Azure runner bootstrap, image builders, orphan reaper, rollover runbook, switch_provider.sh
gcp/         GCP Spot burst guardrails, image builder, billing kill-switch, orphan reaper
hyperv/      Windows Hyper-V golden VHDX builder, Default Switch sandbox, drain probe
images/      Unified multi-tier golden image manifest, rebuild, canary gate, and GC
bench/       Neutral-profile fixtures and forced-SSH custodian helpers
network/     FortiGate bench tooling and Pi provisioning notes
proxmox/     ra8ci-plane bridge firewall, SeaweedFS state store, lab cache, orphan reaper
terraform/   OpenTofu environments (`lab`, `ra8ci-service`, `azure-lab`, `gcp-burst`)
```

`ansible/inventory/hosts.ini` is regenerated from the fleet declaration on every
`just infra::*` run. Provider-suffixed controller configs
(`/etc/ra8-ci/controller-<scale-set>-<provider>.json`) and `switch_provider.sh`
routing are documented in
[`ansible/ra8ci-service/README.md`](ansible/ra8ci-service/README.md#provider-suffixed-controllers--azure-burst-deployment).

## Codification status

Anything hand-installed is lost at the next re-provision:

| Role / service | Status |
|---|---|
| `dev_box` (dev / verification box) | codified |
| `k3s_node` (cluster + `helm`) | codified |
| `openbao` (vault deployment) | codified |
| `hil_bench`, `c6_toolchain`, `ad2_tools` (bench Pi) | codified |
| `ra8ci-service/`, `proxmox/plane/`, `terraform/` (control-plane VM, `CT 9102`, lab templates `9001`/`9012`) | codified |
| `network/` (FortiGate + AP) | partially codified; replay blocked pending topology reconciliation |
| vault init / unseal (`scripts/secrets/openbao_unseal.sh`) | manual **by design** ([`docs/INFRASTRUCTURE.md`](../docs/INFRASTRUCTURE.md#3-credentials----all-in-openbao-none-in-this-repo)) |
| Utility guests (`VM 300`, `CT 107`) | **live guest config** ([`docs/INFRASTRUCTURE.md`](../docs/INFRASTRUCTURE.md#5-what-is-still-not-codified)) |

### Bare-cluster order of operations

`k3s_node` builds the cluster and installs `helm`; `openbao` deploys the vault
(`just infra::apply k3s-pve`, or `just infra::check k3s-pve k3s-node`). k3s is
pinned by release version and binary SHA-256 (fetched to disk and checksummed,
never piped to a shell). After deploy, run manual `bao operator init` and unseal
via `scripts/secrets/openbao_unseal.sh`.

## The dev box

`dev` runs `just ci` / `just quality::native` and hosts one repo-scoped native
HIL listener (`dev-hil`). It stays in its own inventory group and playbook
(`just infra::apply dev`), never general runner capacity.

- **Listener isolation:** Runs as dedicated `ra8-hil:ra8-hil` with
  `ProtectHome=true`, a private runner root, and a single SSH key accepted only
  by an isolated bench account (no access to human GitHub, SSH, TAPO, or OpenBao
  credentials).
- **Compiler cache trust boundary:** Uses private `/var/cache/ccache-ra8-hil`
  (`ra8-hil:ra8-hil`, mode `0700`) with zero ACL/write access to shared
  `/var/cache/ccache-ra8`.
- **Shell boundary:** All HIL-owned shell entrypoints and the generated CI
  monitor enter through `/bin/bash -p` to block inherited `BASH_ENV` and
  exported shell functions.
- **Standalone private HIL cache repair:** To create or repair only
  `/var/cache/ccache-ra8-hil` on an already-provisioned `dev` box without
  loading root/module Justfiles or widening Ansible scope:

```sh
just --justfile infra/hil-cache.just check
just --justfile infra/hil-cache.just apply
```

  - The standalone Justfile has no imports, exports, or backticks (`dotenv-load := false`).
  - Its integrity gate runs a two-view (live Git index + non-ignored worktree)
    raw-byte census across UTF-8, UTF-16LE, and UTF-16BE outside vendor/build/cache
    trees, failing closed on symlinks or Git warnings.
  - The repair driver copies only the cache-only playbook and generated inventory
    into a private temp dir with minimal `ansible.cfg` (`host_key_checking=True`),
    rejects all inherited `ANSIBLE_*` vars, targets only fleet `dev` / existing
    `ra8-hil` (rejecting UID 0, symlinks, or non-directories), probes with a
    throwaway file on apply, and never installs packages, contacts the bench, or
    restarts the service.

### Listener convergence & first registration

`hosts.dev.hil_runner` in `fleet.yml` is the single source for registration
name, repository, custom labels, owned workflow, and bench relationship (kept
in sync with workflow labels by `check_fleet_declaration.py`).

```sh
# Dry-run may select hil-runner; real converge must run the complete dev-box transaction
just infra::check dev dev-box hil-runner
just --yes infra::apply dev dev-box
```

Real applies reject public tag selectors so the dispatcher previews the full
play, authenticates the bench hold, and stops only an idle listener before
mutating `dev`. Only **first** registration needs a short-lived GitHub
repository registration token in a mode-0600 temporary vars file outside the
checkout (never passed to already-registered listeners or written into units/env):

```sh
hil_registration_vars="$(mktemp /tmp/ra8-hil-registration.XXXXXX)"
trap 'rm -f -- "${hil_registration_vars}"' EXIT
${EDITOR:-vi} "${hil_registration_vars}"
# Add: dev_box_hil_runner_registration_token: "<ephemeral registration token>"
just infra::register_hil "${hil_registration_vars}"
```

On Debian 12, `dev_box` builds the second host-tool GCC major from a URL +
SHA-256-pinned source tarball on first run (skipped on re-runs), reads other
tool pins from `infra/images/manifest.json`, and ends with
`check_tool_versions.py --all` (matching `toolchain-parity`).

## The legacy `k3s-runner-*` pool is retired

Before ARC and `ra8-ci`, CI ran on hand-registered bare-systemd GitHub runners
on `k3s-pve`. Live verification confirmed `docs-publish` (`dot` + SHA-256
doxygen), `fuzz-nightly` (`clang -fsanitize=fuzzer`), and `osv-scan` (pinned
`osv-scanner` per job) needed no static host dependencies. All three now target
`ra8-ci`, legacy `actions.runner.*` registrations/units are deleted, and the
only static GitHub runner left is `dev-hil` (`[self-hosted, hil, ra8d2]`).

## Vendor artifacts that cannot be fetched unattended

Every role download is pinned by version and SHA-256 and asserted afterwards.
Click-through artifacts fail with download instructions rather than silently
skipping:

- **Digilent WaveForms (`libdwf` in `ad2_tools`):** Download once to `/tmp` or
  `~/Downloads` and re-run; adopted into `/var/cache/ra8-bench/`, verified by
  SHA-256 + version, extracted headlessly (verified via `objdump`), and
  smoke-tested.
- **`rfp-cli` (`hil_bench`):** Asserted present rather than auto-installed
  (Renesas Flash Programmer for DLM recovery and option bytes). SWD flashing
  and probing default to the native `ra8_probe` binary (`/usr/local/bin/ra8_probe`,
  staged via `hil_bench_ra8_probe_binary_src` + SHA-256 verification;
  `JLinkExe` is no longer required).

## Toolchain source of truth

[`infra/images/manifest.json`](images/manifest.json) is the sole canonical pin
source for native host and cross toolchains consumed by golden image builders,
`dev_box`, and `toolchain-parity` (with Python tools locked in
`pyproject.toml`/`uv.lock`). On Debian `dev`, Ansible owns apt packages and the
GCC source build, then calls `scripts/dev/provision_dev_box_toolchain.sh` for
pinned release binaries and the isolated Python venv (`/opt/ra8-python-tools`).

`dev_box` stages its reviewed worktree inputs (`infra/`, `scripts/`,
`pyproject.toml`, `uv.lock`, `docs/CI_FLEET.md`) from the control node into an
atomic root-private release under `/usr/local/libexec` switched via
`/usr/local/bin/ra8-stage-worktree-context` (verified by exact two-file census,
ownership, modes, and SHA-256 digests; `scripts/dev/stage_worktree_context.py` <!-- PATHREF-OK: retired helper -->
was the earlier standalone helper).
