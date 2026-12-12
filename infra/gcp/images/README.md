# GCP Compute Engine Runner Images

Pre-baked Ubuntu 24.04 LTS (`noble`) GCE VM images for ephemeral `ra8-ci`
GitHub Actions Spot runners on Google Cloud Platform, published into image
family `ra8ci-linux-ubuntu2404` (`ra8ci-linux-ubuntu2404-vYYYYMMDD`).

## Image Family & Builder Defaults

| Property | Value |
|---|---|
| Image Family | `ra8ci-linux-ubuntu2404` |
| Image Naming | `ra8ci-linux-ubuntu2404-vYYYYMMDD` |
| Base Image | `ubuntu-os-cloud` / `ubuntu-2404-lts-amd64` (Ubuntu 24.04 LTS) |
| Builder Region / Zone | `us-central1` / `us-central1-a` |
| Builder Machine Type | `c3d-standard-4` (`SPOT`, `DELETE` on termination, `max-run-duration=90m`) |
| Boot Disk | `40 GB` `pd-balanced` (`--boot-disk-auto-delete`) |

## Pre-baked Guest Layout (`setup_linux_image.sh`)

- **SSH & Sudo:** `openssh-server`, `systemd-resolved` (`1.1.1.1`, `1.0.0.1`),
  passwordless sudo for `ra8ci` (`/etc/sudoers.d/90-ra8ci-nopasswd`), and
  `apt-daily*` / `unattended-upgrades` disabled so ephemeral runners never hit
  `dpkg` lock contention.
- **Rootless Podman:** `podman`, `uidmap`, `fuse-overlayfs`, `slirp4netns`,
  `catatonit`, `dbus-user-session`, `/etc/subuid` & `/etc/subgid` range for
  `ra8ci`, systemd `user@.service` cgroup delegation, and `/etc/containers/{containers,storage}.conf`.
- **Toolchains (SHA-256 verified where applicable):**
  - Arm GNU Toolchain `15.2.rel1` (`/opt/arm-gnu-toolchain-15.2`, symlinked at `/opt/arm-gnu-toolchain-13.3` and `/usr/local/bin/arm-none-eabi-*`)
  - LLVM `22` (`clang-22`, `clang-format-22`, `lld-22`, symlinked as `clang`, `clang++`, `clang-format`, `lld`, `ld.lld`)
  - Zig `0.17.0` (`/usr/local/zig/zig` -> `/usr/local/bin/zig`)
  - Rust `1.89.0` (`RUSTUP_HOME=/usr/local/rustup`, `CARGO_HOME=/usr/local/cargo`, `rust-docs`, `rustfmt`, `clippy`, target `thumbv8m.main-none-eabihf`)
  - Go `1.27.1` (`/usr/local/go/bin/{go,gofmt}`)
  - `just 1.58.0`, `shellcheck 0.11.0`, `shfmt 3.13.1`, `uv 0.12.5`
  - GitHub Actions Runner `2.336.0` (`/opt/ra8-ci-runner`)
  - `gcc-14`, `g++-14`, `cmake`, `ninja-build`, `ccache`, `gdb-multiarch`, `git-lfs`, `python3-venv`, `jq`, `libicu74` / `libicu*`, `tailscale` (disabled by default).

## Building & Capturing

`build_linux_image.sh` enforces a pre-flight `billingEnabled == True` check on
the target project, creates an ephemeral Spot builder VM with
`--provisioning-model=SPOT --instance-termination-action=DELETE --max-run-duration=90m --boot-disk-auto-delete`,
runs `setup_linux_image.sh` (which generalizes the guest for GCE capture),
stops the VM, captures `ra8ci-linux-ubuntu2404-vYYYYMMDD` in family
`ra8ci-linux-ubuntu2404`, and **always deletes** the builder VM and boot disk
via an `EXIT`/`INT`/`TERM` trap (verifying zero leftovers remain).

```bash
./infra/gcp/images/build_linux_image.sh --project ra8-ci-burst-example
```

- Reference Linux cloud-init template: `cloud-init-linux.cfg`.
