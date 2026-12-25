# Hyper-V Host Scripts (`infra/hyperv/`)

Reusable Windows PowerShell 5.1 host utilities and Linux guest toolchain baker
for the `ra8-ci` distributed Hyper-V runner backing
([`docs/HYPERV_BACKING.md`](../../docs/HYPERV_BACKING.md)). All host scripts
run natively on Windows 10/11 Pro (`desktop_pro`) and Windows Server
(`windows_server`) with the Hyper-V PowerShell module -- no WSL, `qemu-img`, or
`mkisofs` required.

## Host Directory Layout

```text
D:\Hyper-V\
+-- Templates\                  # ReadOnly golden parent .vhdx + .sha256 sidecar
|   +-- ra8-debian12-base.vhdx
|   `-- ra8-debian12-base.vhdx.sha256
+-- VHDs\                       # Ephemeral differencing .vhdx disks
|   `-- seeds\                  # Ephemeral NoCloud cidata seed .iso images
+-- VMs\                        # Hyper-V VM config directories
+-- scripts\                    # Deployed copy of infra/hyperv/*
`-- .drain                      # Optional manual drain sentinel file
```

## Scripts

Invoke host `.ps1` scripts under `D:\Hyper-V\scripts\` with
`powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File <script> [args]`:

```powershell
$dir = 'D:\Hyper-V\scripts'
$psArgs = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File')

# 1. Build/verify ReadOnly golden parent VHDX + .sha256 sidecar
powershell.exe @psArgs "$dir\prepare-template.ps1" -OutputPath D:\Hyper-V\Templates\ra8-debian12-base.vhdx

# 2. Generate a NoCloud cidata seed ISO
powershell.exe @psArgs "$dir\new-nocloud-iso.ps1" -OutputPath D:\Hyper-V\VHDs\seeds\ra8-hv-01-seed.iso `
  -InstanceId ra8-hv-01 -LocalHostname ra8-hv-01 -UserName ra8ci `
  -SshPublicKeyFile "$env:USERPROFILE\.ssh\id_ed25519.pub"

# 3. Probe desktop/Apollo drain state or run an E2E differencing-disk smoke test
powershell.exe @psArgs "$dir\check-desktop-drain.ps1"
powershell.exe @psArgs "$dir\smoke-test-e2e.ps1" -SwitchName "Default Switch"

# 4. Apply Layer 1 (host firewall) and Layer 2 (per-VM Port ACLs) Default Switch sandbox
powershell.exe @psArgs "$dir\configure-default-switch-sandbox.ps1"
powershell.exe @psArgs "$dir\apply-guest-sandbox.ps1" -VMName ra8-hv-01 -SwitchName "Default Switch"
```

- **`prepare-template.ps1`:** Builds, fetches (`-PrebuiltVhdxUrl` + `-ExpectedSha256`),
  or verifies (`-VerifyOnly` + `-ExpectedSha256`) a Gen-2 dynamic golden `.vhdx`.
  Default Debian 12 `genericcloud` `.tar.xz` path verifies upstream `SHA512SUMS`,
  extracts `disk.raw` via `tar.exe`, appends a 512-byte Fixed VHD footer in pure
  PowerShell, clears the NTFS sparse flag, converts via `Convert-VHD -VHDType Dynamic`,
  resizes to `-VirtualSizeGB` (`50` GiB), runs a sandboxed NoCloud bake (`4` vCPU,
  `4096` MB RAM, `1800`s timeout, Layer 2 `apply-guest-sandbox.ps1`) executing
  `bake-ci-toolchain.sh` (skip with `-SkipToolchain`), compacts via
  `Optimize-VHD -Mode Full`, sets `IsReadOnly = $true`, and writes the 3-field
  `<vhdx>.sha256` sidecar (`<64-hex-sha256> <size_bytes> <last_write_utc_ticks>`).
- **`bake-ci-toolchain.sh`:** Runs inside the Debian 12 Bookworm Gen-2 builder
  VM via cloud-init `write_files`. Installs `hyperv-daemons` (`hv-kvp-daemon`,
  `hv-vss-daemon`, `hv-fcopy-daemon`), `systemd-resolved`, `cloud-guest-utils`,
  OpenSSH + passwordless sudo for `ra8ci`, disabled `apt-daily*`, rootless
  Podman, `ZIG_GLOBAL_CACHE_DIR` (`/home/ra8ci/.cache/zig`), and the
  manifest-pinned Linux toolchain ([`infra/images/manifest.json`](../images/manifest.json),
  [`docs/IMAGE_FACTORY.md`](../../docs/IMAGE_FACTORY.md)), then generalizes
  (`/etc/ra8-ci-template-manifest.json`, strips SSH host keys & `/etc/machine-id`,
  `cloud-init clean`, `fstrim`).
- **`new-nocloud-iso.ps1`:** Pure PowerShell NoCloud `cidata` ISO builder
  (ISO9660 + Joliet, UTF-8 without BOM) using `IMAPI2FS.MsftFileSystemImage` +
  C# `ComTypes.IStream` helper.
- **`check-desktop-drain.ps1`:** Prints compact JSON matching the `hyperv`
  driver `HostStatus` contract (`draining: true` on `D:\Hyper-V\.drain`,
  Apollo/Sunshine on `47989`/`47998-48000`, active Steam/game processes, free
  RAM `< -MinFreeMemoryMB` (`4096`), or free disk `< -MinFreeDiskGB` (`20`)).
- **`smoke-test-e2e.ps1`:** End-to-end ephemeral differencing-disk VM test
  (`New-VHD -Differencing` -> Gen-2 `New-VM` -> `cidata` ISO -> `Start-VM` ->
  KVP IPv4 -> SSH probe -> teardown -> zero-leak verification) with JSON timing.
- **`configure-default-switch-sandbox.ps1` (Layer 1) & `apply-guest-sandbox.ps1` (Layer 2):**
  Two-layer defense-in-depth sandbox for `Default Switch` guests:
  - *Layer 1:* Idempotent Windows Defender Firewall rules (`RA8-CI-HyperV-Sandbox`)
    on `vEthernet (Default Switch)` blocking guest access to all host TCP/UDP
    ports except DNS (`53`), DHCP (`67`), and ICMPv4 echo while keeping stateful
    host-to-guest SSH.
  - *Layer 2:* Per-VM Hyper-V Extended Port ACLs (15 rules, fail-closed in
    `vmswitch.sys` before WinNAT) resolving the live gateway, blocking RFC1918
    (`10.0.0.0/8`, `192.168.0.0/16`, `172.16.0.0/12`), CGNAT (`100.64.0.0/10`),
    and link-local (`169.254.0.0/16`) egress, permitting gateway DHCP/DNS and
    public internet egress, and allowing inbound SSH (`22`) only from the host
    gateway.

## Ansible Provisioning

Use `infra/ansible/playbooks/hyperv-host.yml` over Windows OpenSSH to create
the directory tree, sync `infra/hyperv/*`, apply Layer 1 Default Switch
firewall rules, optionally build/fetch and SHA-256-verify the ReadOnly 50 GiB
golden `.vhdx` (`-e hyperv_template_ensure=true`,
`-e hyperv_template_expected_sha256=<sha256>`), install the controller SSH
public key into `C:\ProgramData\ssh\administrators_authorized_keys`, and
validate `check-desktop-drain.ps1`.
