# Hyper-V Host Scripts (`infra/hyperv/`)

Reusable Windows PowerShell 5.1 host utilities and Linux guest toolchain baker
for the `ra8-ci` distributed Hyper-V runner backing
([`docs/HYPERV_BACKING.md`](../../docs/HYPERV_BACKING.md)). All host scripts
run natively on Windows 10/11 Pro (`desktop_pro`) and Windows Server
(`windows_server`) with the Hyper-V PowerShell module — no WSL, `qemu-img`, or
`mkisofs` required.

## Host Directory Layout

```text
D:\Hyper-V\
├── Templates\                  # ReadOnly golden parent .vhdx + .sha256 sidecar
│   ├── ra8-debian12-base.vhdx
│   └── ra8-debian12-base.vhdx.sha256
├── VHDs\                       # Ephemeral differencing .vhdx disks
│   └── seeds\                  # Ephemeral NoCloud cidata seed .iso images
├── VMs\                        # Hyper-V VM config directories
├── scripts\                    # Deployed copy of infra/hyperv/*
└── .drain                      # Optional manual drain sentinel file
```

## Scripts

### `prepare-template.ps1`

Builds, fetches, or verifies a Gen-2 dynamic golden `.vhdx` parent image:

- **Build from Debian 12 `genericcloud` `.tar.xz`** (default): verifies
  upstream `SHA512SUMS`, extracts `disk.raw` via `tar.exe`, appends a 512-byte
  Fixed VHD footer in pure PowerShell, clears the NTFS sparse flag, converts
  via `Convert-VHD -VHDType Dynamic`, resizes to `-VirtualSizeGB` (default
  `50` GiB), runs a sandboxed NoCloud bake (`4` vCPU, `4096` MB RAM, `1800`s
  timeout, Layer 2 `apply-guest-sandbox.ps1` on `Default Switch`) executing
  `bake-ci-toolchain.sh`, compacts with `Optimize-VHD -Mode Full`, sets
  `IsReadOnly = $true`, and writes the 3-field `<vhdx>.sha256` sidecar
  (`<64-hex-sha256> <size_bytes> <last_write_utc_ticks>`). Pass
  `-SkipToolchain` for base daemons/utilities only.
- **Fetch prebuilt `.vhdx`** (`-PrebuiltVhdxUrl` + `-ExpectedSha256`) or
  **verify existing template** (`-VerifyOnly` + `-ExpectedSha256`).

```powershell
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass `
  -File D:\Hyper-V\scripts\prepare-template.ps1 `
  -OutputPath D:\Hyper-V\Templates\ra8-debian12-base.vhdx
```

### `bake-ci-toolchain.sh`

Executed inside the temporary Debian 12 Bookworm Gen-2 builder VM via
cloud-init `write_files`. Installs `hyperv-daemons` (`hv-kvp-daemon`,
`hv-vss-daemon`, `hv-fcopy-daemon`), `systemd-resolved`, `cloud-guest-utils`,
OpenSSH + passwordless sudo for `ra8ci`, disabled `apt-daily*`, rootless
Podman, `ZIG_GLOBAL_CACHE_DIR` (`/home/ra8ci/.cache/zig`), and the full
manifest-pinned Linux toolchain (see
[`infra/images/manifest.json`](../images/manifest.json) and
[`docs/IMAGE_FACTORY.md`](../../docs/IMAGE_FACTORY.md)). Generalizes the guest
(`/etc/ra8-ci-template-manifest.json`, strips SSH host keys &
`/etc/machine-id`, `cloud-init clean`, `fstrim`) prior to `Optimize-VHD`.

### `new-nocloud-iso.ps1`

Generates a cloud-init NoCloud seed `.iso` (ISO9660 + Joliet, volume label
`cidata`, UTF-8 without BOM) using Windows built-in
`IMAPI2FS.MsftFileSystemImage` and a C# `ComTypes.IStream` helper.

```powershell
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass `
  -File D:\Hyper-V\scripts\new-nocloud-iso.ps1 `
  -OutputPath D:\Hyper-V\VHDs\seeds\ra8-hv-01-seed.iso `
  -InstanceId ra8-hv-01 `
  -LocalHostname ra8-hv-01 `
  -UserName ra8ci `
  -SshPublicKeyFile "$env:USERPROFILE\.ssh\id_ed25519.pub"
```

### `check-desktop-drain.ps1`

Probes a Windows Hyper-V host and prints compact JSON matching the `hyperv`
driver `HostStatus` contract (`draining: true` if `D:\Hyper-V\.drain` exists,
Apollo/Sunshine is streaming on `47989`/`47998-48000`, Steam/game processes are
active, free RAM `< -MinFreeMemoryMB` (`4096`), or free disk `< -MinFreeDiskGB`
(`20`)).

```powershell
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass `
  -File D:\Hyper-V\scripts\check-desktop-drain.ps1
```

### `smoke-test-e2e.ps1`

Runs an end-to-end ephemeral differencing-disk VM smoke test (`New-VHD
-Differencing` -> Gen-2 `New-VM` -> `cidata` ISO -> `Start-VM` -> KVP IPv4 ->
SSH probe -> teardown -> zero-leak verification) and prints JSON timing metrics.

```powershell
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass `
  -File D:\Hyper-V\scripts\smoke-test-e2e.ps1 `
  -SwitchName "Default Switch"
```

### `configure-default-switch-sandbox.ps1` & `apply-guest-sandbox.ps1`

Two-layer defense-in-depth network sandbox for guests on `Default Switch`:

- **Layer 1 (`configure-default-switch-sandbox.ps1`):** Idempotent Windows
  Defender Firewall rules (`RA8-CI-HyperV-Sandbox`) on `vEthernet (Default
  Switch)` blocking guest access to all host TCP/UDP ports except DNS (`53`)
  and DHCP (`67`) plus ICMPv4 echo, while preserving stateful host-to-guest SSH.
- **Layer 2 (`apply-guest-sandbox.ps1`):** Per-VM Hyper-V Extended Port ACLs
  (15 rules, verified fail-closed in `vmswitch.sys` before WinNAT) dynamically
  resolving the current `Default Switch` gateway, blocking RFC1918
  (`10.0.0.0/8`, `192.168.0.0/16`, `172.16.0.0/12`), CGNAT (`100.64.0.0/10`),
  and link-local (`169.254.0.0/16`) egress, allowing gateway DHCP/DNS and
  public internet egress, and allowing inbound SSH (`22`) only from the host
  gateway.

```powershell
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass `
  -File D:\Hyper-V\scripts\configure-default-switch-sandbox.ps1
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass `
  -File D:\Hyper-V\scripts\apply-guest-sandbox.ps1 `
  -VMName ra8-hv-01 -SwitchName "Default Switch"
```

## Ansible Provisioning

Use `infra/ansible/playbooks/hyperv-host.yml` over Windows OpenSSH to create
the directory tree, sync `infra/hyperv/*`, apply Layer 1 Default Switch
firewall rules, optionally build/fetch and SHA-256-verify the ReadOnly 50 GiB
golden `.vhdx` (`-e hyperv_template_ensure=true`,
`-e hyperv_template_expected_sha256=<sha256>`), install the controller SSH
public key into `C:\ProgramData\ssh\administrators_authorized_keys`, and
validate `check-desktop-drain.ps1`.
