# Hyper-V Host Scripts (`infra/hyperv/`)

Reusable Windows PowerShell 5.1 host utilities and Linux guest toolchain baker
for the `ra8-ci` distributed Hyper-V runner backing (`docs/HYPERV_BACKING.md`).
All host scripts run natively on Windows 10/11 Pro (`desktop_pro`) and Windows
Server (`windows_server`) with the Hyper-V PowerShell module — no WSL,
`qemu-img`, or `mkisofs` required.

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

- **Build from official Debian 12 `genericcloud` `.tar.xz`** (default):
  downloads and verifies upstream `SHA512SUMS`, extracts `disk.raw` via
  `tar.exe`, appends a standard 512-byte Fixed VHD footer in pure PowerShell,
  clears the NTFS sparse flag (`fsutil sparse setflag`), converts via Hyper-V
  `Convert-VHD -VHDType Dynamic`, resizes to `-VirtualSizeGB` (default `50`
  GiB), performs a sandboxed one-time NoCloud bake (`4` vCPUs, `4096` MB RAM,
  `1800`s timeout, Layer 2 `apply-guest-sandbox.ps1` on `Default Switch`) that
  runs `bake-ci-toolchain.sh` with fail-closed poweroff verification, compacts
  with `Optimize-VHD -Mode Full`, sets `IsReadOnly = $true`, and writes the
  `<vhdx>.sha256` sidecar (`<64-hex-sha256> <size_bytes> <last_write_utc_ticks>`).
  Pass `-SkipToolchain` to bake only `hyperv-daemons` + base utilities.
- **Fetch prebuilt `.vhdx`** (`-PrebuiltVhdxUrl` + `-ExpectedSha256`): for
  fast multi-host template distribution across Windows Server / Pro fleets.
- **Verify existing template** (`-VerifyOnly` + `-ExpectedSha256`): asserts
  existence, `ReadOnly` parent protection, and SHA-256 integrity.

```powershell
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass `
  -File D:\Hyper-V\scripts\prepare-template.ps1 `
  -OutputPath D:\Hyper-V\Templates\ra8-debian12-base.vhdx
```

### `bake-ci-toolchain.sh`

Executed inside the temporary Debian 12 Bookworm Gen-2 builder VM by
`prepare-template.ps1` via cloud-init `write_files` (base64-encoded). Installs,
SHA-256-verifies, and generalizes the full Linux CI toolchain:

- **Hyper-V & System Base:** `hyperv-daemons` (`hv-kvp-daemon`, `hv-vss-daemon`,
  `hv-fcopy-daemon`), `systemd-resolved` (`1.1.1.1` / `1.0.0.1`), `cloud-guest-utils`,
  `openssh-server`, `libfribidi0`, `libharfbuzz0b`, `libicu72`, `git-lfs`, `jq`,
  `en_US.UTF-8` locale, passwordless sudo for the configured guest user (`ra8ci`),
  and `apt-daily*` / `unattended-upgrades` disabled.
- **Rootless Podman:** `podman`, `uidmap`, `fuse-overlayfs`, `slirp4netns`,
  `catatonit`, `dbus-user-session`, `/etc/subuid` & `/etc/subgid` ranges
  (`ra8ci:100000:65536`), systemd `user@.service` cgroup delegation, and
  `/etc/containers/{containers,storage}.conf`.
- **Pinned Toolchains (SHA-256 / GPG verified):**
  - LLVM `22` (`clang-22`, `clang-format-22`, `lld-22` from signed
    `apt.llvm.org/bookworm/` `llvm-toolchain-bookworm-22`, symlinked to
    `/usr/bin/{clang,clang++,clang-format,lld,ld.lld}` for C23 and
    `clang-format-22` gate parity)
  - Zig `0.17.0` (`/usr/local/zig/zig` -> `/usr/local/bin/zig`)
  - Arm GNU Toolchain `15.2.rel1` (`/opt/arm-gnu-toolchain-15.2`, compatibility
    symlink `/opt/arm-gnu-toolchain-13.3`, `/usr/local/bin/arm-none-eabi-*`)
  - Go `1.27.1` (`/usr/local/go/bin/{go,gofmt}` -> `/usr/local/bin/`)
  - Rust `1.89.0` (`RUSTUP_HOME=/usr/local/rustup`, `CARGO_HOME=/usr/local/cargo`,
    `rust-docs`, `rustfmt`, `clippy`, target `thumbv8m.main-none-eabihf`)
  - `just 1.58.0`, `shellcheck 0.11.0`, `shfmt 3.13.1`
  - C/C++/Python build stack: `build-essential`, `cmake`, `ninja-build`,
    `ccache`, `gdb-multiarch`, `python3`, `python3-full`, `python3-pip`,
    `python3-venv`.
- **Generalization:** writes `/etc/ra8-ci-template-manifest.json`, cleans apt
  caches, strips SSH host keys and `/etc/machine-id`, runs `cloud-init clean`,
  and trims free blocks (`fstrim`) prior to `Optimize-VHD`.

### `new-nocloud-iso.ps1`

Generates a cloud-init NoCloud seed `.iso` (ISO9660 + Joliet, volume label
`cidata`, UTF-8 without BOM) using Windows built-in `IMAPI2FS.MsftFileSystemImage`
and a C# `ComTypes.IStream` helper.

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

Probes a Windows Hyper-V host and prints compact JSON matching the `ra8-ci`
`hyperv` driver `HostStatus` contract. Sets `draining: true` if any of the
following triggers fire:

1. Manual drain sentinel file exists (`D:\Hyper-V\.drain` by default)
2. Active Apollo/Sunshine streaming session (`http://127.0.0.1:47989/serverinfo`
   reports `SUNSHINE_SERVER_BUSY` / non-zero `currentgame`, or `sunshine` binds
   active UDP streaming ports `47998-48000`)
3. Active game process (`HKCU:\Software\Valve\Steam` `RunningAppID > 0`,
   processes launched from `\steamapps\common\`, or `-ExtraProcessNames`)
4. Free physical memory below `-MinFreeMemoryMB` (default `4096`)
5. Free Hyper-V disk space below `-MinFreeDiskGB` (default `20`)

```powershell
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass `
  -File D:\Hyper-V\scripts\check-desktop-drain.ps1
```

### `smoke-test-e2e.ps1`

Runs an end-to-end ephemeral differencing-disk VM test against the local
Hyper-V host (`New-VHD -Differencing` -> `New-VM` Gen-2 -> attach `cidata`
seed ISO -> `Start-VM` -> KVP IPv4 discovery via `Get-VMNetworkAdapter` ->
SSH command inside guest -> `Stop-VM -TurnOff` -> `Remove-VM` -> delete diff
`.vhdx` & seed `.iso` -> zero-leak verification) and outputs structured JSON
timing metrics.

```powershell
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass `
  -File D:\Hyper-V\scripts\smoke-test-e2e.ps1 `
  -SwitchName "Default Switch"
```

### `configure-default-switch-sandbox.ps1`

Idempotently configures Layer 1 Windows Defender Firewall host-port isolation
on `vEthernet (Default Switch)` (firewall group `RA8-CI-HyperV-Sandbox`),
blocking guest access to all host TCP/UDP ports except DNS (`53`) and DHCP
(`67`) and blocking ICMPv4 echo requests while preserving stateful host-to-guest
SSH (`ssh -L`), and asserts all 3 rules are present.

```powershell
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass `
  -File D:\Hyper-V\scripts\configure-default-switch-sandbox.ps1
```

### `apply-guest-sandbox.ps1`

Applies Layer 2 per-VM Hyper-V Extended Port ACLs (15 rules, verified
fail-closed) inside `vmswitch.sys` (before WinNAT forwarding) right after
`New-VM` and before `Start-VM`. Dynamically resolves the current `Default Switch`
IPv4 gateway so Windows ICS subnet rotations never break isolation, blocks all
RFC1918 (`10.0.0.0/8`, `192.168.0.0/16`, `172.16.0.0/12`), CGNAT
(`100.64.0.0/10`), and link-local (`169.254.0.0/16`) egress, allows DHCP/DNS to
the gateway and public internet TCP/UDP, and allows inbound SSH (`22`) only from
the host gateway.

```powershell
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass `
  -File D:\Hyper-V\scripts\apply-guest-sandbox.ps1 `
  -VMName ra8-hv-01 `
  -SwitchName "Default Switch"
```

## Ansible Provisioning

Use `infra/ansible/playbooks/hyperv-host.yml` over Windows OpenSSH to create
the directory tree, sync `infra/hyperv/*` (including `bake-ci-toolchain.sh`),
apply and verify Layer 1 Default Switch firewall rules, optionally build or
fetch the ReadOnly baked 50 GiB golden `.vhdx` template
(`-e hyperv_template_ensure=true`), verify the template SHA-256 and minimum
50 GiB virtual size (`-e hyperv_template_expected_sha256=<sha256>`), optionally
install the controller SSH public key into
`C:\ProgramData\ssh\administrators_authorized_keys`, and validate
`check-desktop-drain.ps1`.
