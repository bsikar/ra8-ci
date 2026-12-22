# infra/ -- reproducible rig as code

Provisions and configures every machine the project runs on -- dev boxes, CI
control plane/runners, and the hardware-in-the-loop (HIL) bench -- from code.

![RA8 CI Provisioning, OpenBao Secrets, Image Factory & Ansible](../docs/diagrams/provisioning_secrets.svg)

## Quick start (clone -> deploy)

```sh
just infra::setup          # or: /bin/bash -p infra/bootstrap.sh
```

The bootstrap checks prerequisites, syncs `.venv` and pinned Ansible Galaxy
collections, writes git-ignored `infra/ansible/inventory/hosts.ini`, and
installs `~/.ssh/ra8-fleet.config` derived from the private fleet declaration
([`docs/CI_FLEET.md`](../docs/CI_FLEET.md)). Private vars and tokens remain in
git-ignored `infra/ansible/private/` or OpenBao.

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

`ansible/inventory/hosts.ini` is **generated** from the fleet declaration on
every `just infra::*` run. Provider-suffixed controller configs
(`/etc/ra8-ci/controller-<scale-set>-<provider>.json`) and `switch_provider.sh`
routing are documented in
[`ansible/ra8ci-service/README.md`](ansible/ra8ci-service/README.md#provider-suffixed-controllers--azure-burst-deployment).
For which hosts exist and how to add/retune them, see
[`docs/CI_FLEET.md`](../docs/CI_FLEET.md).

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
| vault init / unseal (`scripts/secrets/openbao_unseal.sh`) | manual **by design** (see [`docs/INFRASTRUCTURE.md`](../docs/INFRASTRUCTURE.md#3-credentials----all-in-openbao-none-in-this-repo)) |
| Utility guests (`VM 300`, `CT 107`) | **live guest config** (see [`docs/INFRASTRUCTURE.md`](../docs/INFRASTRUCTURE.md#5-what-is-still-not-codified)) |

### Order of operations on a bare cluster

`k3s_node` builds the cluster and installs `helm`; `openbao` deploys the vault
onto it (`just infra::apply k3s-pve`, or `just infra::check k3s-pve k3s-node`
for focused debugging). k3s is pinned by release version and binary sha256;
the upstream installer is fetched to disk and checksummed rather than piped
into a shell. After deploy, run manual `bao operator init` and unseal via
`scripts/secrets/openbao_unseal.sh`.

## The dev box

The machine agents run `just ci` / `just quality::native` on. It also carries
one repo-scoped native HIL listener; that listener builds firmware here and
uses the existing SSH drivers to operate the bench declared in `fleet.yml`.
The listener runs as a dedicated system account with `ProtectHome=true`, a
private runner root, and a single SSH key accepted only by an equally isolated
bench account; it cannot read the normal users' GitHub, SSH, TAPO or OpenBao
credentials. It is not general runner capacity, so the machine remains in its
own inventory group and playbook:

```sh
just infra::apply dev
```

The listener uses its own `/var/cache/ccache-ra8-hil` compiler cache, owned by
`ra8-hil:ra8-hil` with mode 0700. It never receives ACL or write access to the
interactive and general-CI cache at `/var/cache/ccache-ra8`. This separation is
a trust boundary: firmware checkout content running as the HIL service cannot
replace compiler objects later consumed by a human or a general CI job, and
those users cannot replace objects consumed by HIL.

Every HIL-owned shell entry and the generated CI monitor service enter through
the fixed `/bin/bash -p` interpreter. The absolute privileged-mode boundary is
deliberate on the supported Mac/Linux/WSL/bench hosts: it prevents inherited
`BASH_ENV` and exported shell functions from executing before the reviewed
entrypoint, and nested HIL callers preserve the same boundary.

To create or repair only the private cache on an already-provisioned listener, use the
fixed standalone front door from the repository root:

```sh
just --justfile infra/hil-cache.just check
just --justfile infra/hil-cache.just apply
```

This explicit Justfile has no imports, variable exports, or backticks; its only
setting disables dotenv loading. The repository's ordinary root and module
files are therefore not parsed before the repair driver starts.

The integrity checker treats repair entrypoint ownership as a first-party
Git-authored token census, not as command-file classification. It validates the
inherited live index's modes and blob bytes, then independently validates the
present tracked and non-ignored untracked worktree bytes. Thus staged content
cannot be hidden by replacing or deleting its worktree file, while unstaged
content cannot be hidden behind a safe staged blob. A staged deletion disappears
only from the index view; retained non-ignored worktree bytes remain in scope.
Ignored build output does not enter either view. Regardless of filename, suffix,
or executable mode, every file outside explicit vendor, generated, build, cache,
and dependency trees is checked as raw bytes for alternate references in UTF-8,
UTF-16LE, and UTF-16BE. First-party symbolic links and any Git warning or
file-inspection error fail closed. Its selftest pins the two-view inventory,
mismatched index/worktree bytes and modes, raw encodings, staged deletions,
failure behavior, and every excluded tree boundary.

The repair playbook is deliberately separate from the broad `dev_box` role and
accepts no host, play, tag, or extra-variable argument. It targets only the
fleet-declared `dev` machine, uses the literal `/var/cache/ccache-ra8-hil` path
and existing literal `ra8-hil` account, and rejects UID 0, a symlink, or any
non-directory cache root before setting owner `ra8-hil:ra8-hil` and mode 0700.
It then creates and removes one cache-local throwaway file as `ra8-hil`. It
refuses to bootstrap a missing identity and cannot stage the toolchain, install
packages, create accounts, contact the bench, register/restart the Actions
listener, or touch hardware because none of those roles or tasks is present in
the standalone playbook.

The driver copies only that playbook and the generated inventory into a
private temporary directory and supplies its own minimal Ansible config. This
prevents `host_vars`, `group_vars`, role tags, special `always` tags, or dynamic
include inheritance from widening the repair. The checker integrity-pins the
declared `dev` connection without printing its private endpoint, and the driver
refuses every inherited `ANSIBLE_*` control variable before it starts Ansible;
its private config is the only source allowed to set Ansible controls.
Host-key checking remains on. The dry run does not create the throwaway file.
If the cache root is absent, the dry run reports its pending creation and skips
the child config whose parent intentionally does not exist in check mode; apply
creates the root and its private config before the acceptance probe. The
standalone repair does not update or restart the service. Use the complete
listener converge below to migrate its environment to the private cache.

After registration, inspect the focused listener slice with a dry run. A real
converge must enter the complete authenticated dev-box transaction:

```sh
just infra::check dev dev-box hil-runner
just --yes infra::apply dev dev-box
```

The dry run may select `hil-runner` because it changes nothing. The real apply
deliberately rejects public tag selectors: the dispatcher previews the complete
play, authenticates the whole-bench hold, and stops only an idle listener
before any dev-box mutation. First registration uses the separately typed
`infra::register_hil` path.

The `hosts.dev.hil_runner` block is the single source for its registration
name, repository, custom labels, owned workflow, and bench relationship. The
fleet dispatcher derives the corresponding `dev_box_hil_runner_*` role inputs,
and the declaration checker rejects both a workflow-side and a
declaration-side label change that is not made at the other end.

An already registered listener converges with the ordinary command above and
must not be given another token. Only its first registration needs a short-lived
GitHub repository runner-registration token in a mode-0600 temporary vars file
outside the checkout:

```sh
hil_registration_vars="$(mktemp /tmp/ra8-hil-registration.XXXXXX)"
trap 'rm -f -- "${hil_registration_vars}"' EXIT
${EDITOR:-vi} "${hil_registration_vars}"
# Add one YAML mapping in the editor:
# dev_box_hil_runner_registration_token: "<ephemeral registration token>"
just infra::register_hil "${hil_registration_vars}"
```

This narrowly typed recipe accepts only the mode-0600 registration vars file;
delete the file once registration succeeds. The role fails loudly without it
only when no `.runner` registration exists and never writes the token into the
runner environment, systemd unit, or repository.

Debian 12 does not package the second host-tool GCC major, so the role builds
it from a URL + sha256-pinned source tarball on the first run (re-runs skip it).
Other lint/format pins are read from `.devcontainer/Dockerfile`, and the play
finishes on `check_tool_versions.py --all` (matching the `toolchain-parity`
gate).

## The legacy `k3s-runner-*` pool is retired

Before ARC and `ra8-ci`, CI ran on hand-registered bare-systemd GitHub runners
on `k3s-pve`. The ARC migration left `docs-publish`, `fuzz-nightly`, and
`osv-scan` on `[self-hosted, Linux, X64]` until their tools were confirmed.
Live pod verification established that nothing needed adding (`docs-publish`
uses `dot` + sha256-verified doxygen from the tool cache; `fuzz-nightly` uses
clang `-fsanitize=fuzzer`; `osv-scan` fetches pinned `osv-scanner` per job).
All three now target `ra8-ci`, the legacy `actions.runner.*` registrations and
units are deleted, and the only static GitHub runner left is `dev-hil`
(`[self-hosted, hil, ra8d2]`).

## Vendor artifacts that cannot be fetched unattended

Every downloadable a role installs is pinned by version *and* sha256 and
asserted afterwards. Artifacts behind click-through gates fail the play with
download instructions rather than silently skipping:

- **Digilent WaveForms (`libdwf` in `ad2_tools`):** download once to `/tmp` or
  `~/Downloads` and re-run; the role adopts it into `/var/cache/ra8-bench/`,
  verifies sha256 + version, installs by extraction (its Qt GUI glibc
  dependency does not apply to the headless library, verified via `objdump` in
  role defaults), and smoke-tests the instrument.
- **`JLinkExe` and `rfp-cli` (`hil_bench`):** asserted present rather than
  auto-installed.

## Toolchain source of truth

In the firmware checkout, `.devcontainer/Dockerfile` pins host tools consumed
by `just ci`, `dev_box`, and `toolchain-parity`. On Debian `dev`, Ansible owns
apt packages and the GCC source build, then calls
`scripts/dev/provision_dev_box_toolchain.sh` for pinned release binaries
(including x86_64 doxygen; arm64 keeps apt's) and the isolated Python venv.

The `dev_box` role stages `.devcontainer` input from the control node's
candidate worktree (excluding ignored caches and worktree-deleted paths) into
an atomic root-private release under `/usr/local/libexec` switched via
`/usr/local/bin/ra8-stage-worktree-context` (verified by exact two-file census,
ownership, modes, and SHA-256 digests; `scripts/dev/stage_worktree_context.py` <!-- PATHREF-OK: retired helper -->
was the earlier standalone helper).

`scripts/ci/devcontainer_image.sh` labels the `just ci` container image with a
sha256 of `.devcontainer/` so stale images rebuild automatically. On a managed
dev box, image builds serialize on `/var/cache/ra8-devcontainer-image-lock`
(`root:<dev-user-gid>` `0750`, pre-created single-link lock `0660`, root-owned
`0444` gid marker) opened without `O_CREAT` (respecting Linux
`fs.protected_regular=2`); outside managed boxes it uses a `0700` per-user
cache directory.

## Secrets

Live fleet topology, OpenBao secrets, and `ansible/private/secrets.yml` (such
as `ad2_tools_device_serial` for USB instrument selection) stay outside Git.
See [`docs/INFRASTRUCTURE.md`](../docs/INFRASTRUCTURE.md#3-credentials----all-in-openbao-none-in-this-repo).
