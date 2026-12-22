# Azure Compute Gallery Runner Images

Pre-baked Gen2 VM images for ephemeral `ra8-ci` GitHub Actions runners on Azure,
stored in Azure Compute Gallery `ra8ci_gallery` under resource group
`rg-ra8ci-images` (`centralus`).

## Gallery & Image Definitions

| Image Definition | OS / Gen | Features | Base Marketplace Image (Free) | Runtime VM SKU |
|---|---|---|---|---|
| `ra8ci-linux-ubuntu2404` | Linux / V2 | `SecurityType=TrustedLaunchSupported`, `IsAcceleratedNetworkSupported=true`, `DiskControllerTypes=SCSI,NVMe` | `Canonical:ubuntu-24_04-lts:server:latest` | `Standard_D4alds_v7` (`NvmeDisk` ephemeral OS) |
| `ra8ci-win-2025` | Windows / V2 | `SecurityType=TrustedLaunchSupported`, `IsAcceleratedNetworkSupported=true`, `DiskControllerTypes=SCSI,NVMe` | `MicrosoftWindowsServer:WindowsServer:2025-datacenter-g2:latest` | `Standard_D4ads_v7` (`NvmeDisk` ephemeral OS) |

The AMD `v7` SKUs (`Standard_D4alds_v7`, `Standard_D4ads_v7`) expose only `V2`
Hyper-V generation and `NVMe` disk controllers (`225280 MiB` local NVMe), so
defining both gallery images with `HyperVGeneration=V2` and
`DiskControllerTypes=SCSI,NVMe` is required for ephemeral `NvmeDisk`
deployments.

## Pre-baked Guest Layout

Pinned toolchain versions and checksums are governed by
[`infra/images/manifest.json`](../../images/manifest.json) (see
[`docs/IMAGE_FACTORY.md`](../../../docs/IMAGE_FACTORY.md)):

- **Linux (`setup_linux_image.sh`):** Ubuntu 24.04 LTS with OpenSSH,
  `systemd-resolved` (`1.1.1.1`, `1.0.0.1`), passwordless sudo for `ra8ci`,
  `apt-daily*` / `unattended-upgrades` disabled, rootless Podman
  (`uidmap`, `fuse-overlayfs`, `slirp4netns`, `subuid`/`subgid`, cgroup
  delegation), `tailscale` (disabled by default), `ZIG_GLOBAL_CACHE_DIR`
  (`/home/ra8ci/.cache/zig`), and the full manifest-pinned Linux toolchain.
  Reference cloud-init template: `cloud-init-linux.cfg`.
- **Windows (`setup_windows_image.ps1`):** Windows Server 2025 with UTC clock
  (`RealTimeIsUniversal=1`), NTFS `LongPathsEnabled=1`,
  `AllowDevelopmentWithoutDevLicense=1`, `OpenSSH.Server` (TCP/22, PowerShell
  default shell, `administrators_authorized_keys`), `ZIG_GLOBAL_CACHE_DIR`
  (`C:\ProgramData\ra8\zig-cache`), the `RA8CIAzureCustomData` `AtStartup`
  `SYSTEM` task (runs `C:\AzureData\CustomData.bin` to install per-reservation
  SSH keys before `sshd` accepts connections), and manifest-pinned Windows
  toolchains (`PortableGit`, `Zig`).

## Building & Capturing

Both scripts use an `EXIT`/`INT`/`TERM` `trap` that deletes the ephemeral
builder VM, NIC, OS disk, Public IP (Linux), NSG, and VNet, verifying **zero**
builder resources remain in `rg-ra8ci-images`. Builder VMs use
`--ephemeral-os-disk false` (`StandardSSD_LRS`) because Azure requires a managed
OS disk to generalize and capture; runtime CI runners use `NvmeDisk` ephemeral
OS disks. Pass `--candidate` for non-disruptive canary builds (see
[`docs/IMAGE_FACTORY.md`](../../../docs/IMAGE_FACTORY.md)).

```bash
# Build and capture Linux 0.1.0 replicated to centralus and eastus2:
./infra/azure/images/build_linux_image.sh --version 0.1.0 --regions centralus,eastus2

# Build and capture Windows 0.1.0 replicated to centralus and eastus2:
./infra/azure/images/build_windows_image.sh --version 0.1.0 --regions centralus,eastus2
```
