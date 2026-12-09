# Azure Compute Gallery Runner Images

Pre-baked Gen2 VM images for ephemeral `ra8-ci` GitHub Actions runners on Azure,
stored in Azure Compute Gallery `ra8ci_gallery` under resource group
`rg-ra8ci-images` (`centralus`).

## Gallery & Image Definitions

| Image Definition | OS / Gen | Features | Base Marketplace Image (Free) | Runtime VM SKU |
|---|---|---|---|---|
| `ra8ci-linux-ubuntu2404` | Linux / V2 | `SecurityType=TrustedLaunchSupported`, `IsAcceleratedNetworkSupported=true`, `DiskControllerTypes=SCSI,NVMe` | `Canonical:ubuntu-24_04-lts:server:latest` | `Standard_D4alds_v7` (`NvmeDisk` ephemeral OS) |
| `ra8ci-win-2022` | Windows / V2 | `SecurityType=TrustedLaunchAndConfidentialVmSupported`, `IsAcceleratedNetworkSupported=true`, `DiskControllerTypes=SCSI,NVMe` | `MicrosoftWindowsServer:WindowsServer:2022-datacenter-g2:latest` | `Standard_D4ads_v7` (`NvmeDisk` ephemeral OS) |

### Why `DiskControllerTypes=SCSI,NVMe` and `V2`?

The AMD `v7` SKUs (`Standard_D4alds_v7`, `Standard_D4ads_v7`) expose only `V2`
Hyper-V generation and `NVMe` disk controllers (with `225280 MiB` local NVMe
for ephemeral OS disks). Defining both gallery images with `HyperVGeneration=V2`
and `DiskControllerTypes=SCSI,NVMe` is required so ephemeral `NvmeDisk`
deployments succeed on `v7` VMs.

## Pre-baked Guest Layout

### Linux (`setup_linux_image.sh`)

- **SSH & Sudo:** `openssh-server`, `systemd-resolved` (`1.1.1.1`, `1.0.0.1`),
  passwordless sudo for `ra8ci` (`/etc/sudoers.d/90-ra8ci-nopasswd`), and
  `apt-daily*` / `unattended-upgrades` disabled so ephemeral runners never hit
  `dpkg` lock contention.
- **Rootless Podman:** `podman`, `uidmap`, `fuse-overlayfs`, `slirp4netns`,
  `catatonit`, `dbus-user-session`, `/etc/subuid` & `/etc/subgid` range for
  `ra8ci`, systemd `user@.service` cgroup delegation, and `/etc/containers/{containers,storage}.conf`.
- **Toolchains (SHA-256 verified):**
  - Arm GNU Toolchain `15.2.rel1` (`/opt/arm-gnu-toolchain-15.2`, symlinked at `/opt/arm-gnu-toolchain-13.3` and `/usr/local/bin/arm-none-eabi-*`)
  - Zig `0.17.0` (`/usr/local/zig/zig` -> `/usr/local/bin/zig`)
  - Rust `1.89.0` (`RUSTUP_HOME=/usr/local/rustup`, `CARGO_HOME=/usr/local/cargo`, `rust-docs`, `rustfmt`, `clippy`, target `thumbv8m.main-none-eabihf`)
  - Go `1.27.1` (`/usr/local/go/bin/{go,gofmt}`)
  - `just 1.58.0`, `shellcheck 0.11.0`, `shfmt 3.13.1`, `gcc-14`, `g++-14`, `cmake`, `ninja-build`, `ccache`, `clang-format`, `gdb-multiarch`, `git-lfs`, `python3-venv`, `jq`, `libicu74` / `libicu*`, `tailscale` (disabled by default).

### Windows (`setup_windows_image.ps1`)

- **Clock & Filesystem:** UTC timezone with `RealTimeIsUniversal=1` and NTFS `LongPathsEnabled=1`.
- **OpenSSH Server:** `OpenSSH.Server` enabled, firewall TCP/22 allowed, PowerShell configured as default shell, and `Match Group administrators` commented in `sshd_config` so per-user `authorized_keys` works for admin accounts.
- **Azure CustomData Boot Task:** `RA8CIAzureCustomData` scheduled task (`AtStartup` as `SYSTEM`) executes `C:\AzureData\CustomData.bin` so per-reservation SSH keys injected via `osProfile.customData` are installed automatically before `sshd` accepts connections.
- **Toolchains:** `PortableGit 2.55.0.3` (`C:\ProgramData\ra8\mingit`), `Zig 0.17.0` (`C:\ProgramData\ra8\zig`), `Git LFS 3.6.1`, `just 1.40.0`, `CMake 3.31.6`, `Ninja 1.12.1`, `Go 1.27.1`, `jq 1.7.1`, `shellcheck 0.11.0`, `shfmt 3.13.1`, and `Python 3.12.10` (`C:\Python312`) with pinned CI packages (`PyYAML`, `cmakelang`, `libclang`, `ruff`, `yamllint`, `Pillow`, `pyserial`, `pyusb`, `python-dotenv`, `python-kasa`).

## Building & Capturing

Both scripts use an `EXIT`/`INT`/`TERM` `trap` that deletes the ephemeral
builder VM, NIC, OS disk, Public IP (Linux), NSG, and VNet, then verifies
that **zero** builder resources remain in `rg-ra8ci-images`. Builder VMs are
created with `--ephemeral-os-disk false` (`StandardSSD_LRS`) because Azure
requires a managed OS disk to generalize and capture an image version; runtime
CI runners spawned from the captured gallery image use `NvmeDisk` ephemeral OS
disks.

```bash
# Build and capture Linux 0.1.0 replicated to centralus and eastus2:
./infra/azure/images/build_linux_image.sh --version 0.1.0 --regions centralus,eastus2

# Build and capture Windows 0.1.0 replicated to centralus and eastus2:
./infra/azure/images/build_windows_image.sh --version 0.1.0 --regions centralus,eastus2
```

- Reference Linux cloud-init template: `cloud-init-linux.cfg`.
