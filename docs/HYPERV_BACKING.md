# Distributed Windows Hyper-V Runner Backing (`hyperv`)

Architecture, configuration contract, host-pool scheduling design, and security
model for the `hyperv` infrastructure driver in `ra8-ci`.

Deployment-specific host addresses, SSH identities, and vault paths belong in
the operator's private configuration, never in this public repository. Examples
below use documentation-only addresses and placeholder account names.

---

## 1. Problem Statement & Goals

Unlike **Proxmox VE** (clustered multi-node API with shared templates) or
**Azure** (regional cloud VM APIs), standalone Windows Hyper-V machines do not
form an out-of-the-box distributed compute fabric without heavyweight enterprise
infrastructure (Active Directory, Windows Server Failover Clustering / WSFC,
Storage Spaces Direct, and System Center VMM).

The `hyperv` driver (`tools/ra8-ci-adapter/hyperv`, registered as `"hyperv"`)
provides a lightweight, `ra8-ci`-native way to schedule ephemeral Linux and
Windows CI runners across **one or many independent Windows Hyper-V hosts**
behind the engine's provider-agnostic `engine/labsupply` (`Driver`, `Runtime`)
and `engine/scaleset` (`Controller`, `Provider`) seams -- with zero AD/WSFC
dependency.

### Supported Topologies

| Topology | Host Roles | Primary Use Case | Transport |
|---|---|---|---|
| **Single Consumer Desktop** | `desktop_pro` | Opportunistic CI on a dual-purpose workstation (e.g., 12C/24T Ryzen 9 7900X, 32 GB RAM, RTX 5070) when not gaming/streaming | `ssh` (OpenSSH + PowerShell) |
| **Dedicated Server Pool (2+)** | `windows_server` | Always-on multi-node on-prem Hyper-V cluster without AD or WSFC | `ssh` (or optional `pull_agent`) |
| **Mixed Fleet** | `windows_server` + `desktop_pro` | Dedicated servers take base load; consumer desktops burst when idle and drain automatically when interactive use starts | `ssh` |
| **Peer Contributor Pool** | `peer` | Opt-in contributor machines donating spare capacity for untrusted/PR workloads without administrator SSH trust | `pull_agent` (required; `ssh` rejected) |

---

## 2. Architecture Decision: Control Transport (`HostExecutor`)

Three control transports were evaluated for federating standalone Hyper-V hosts:

1. **Agentless OpenSSH + PowerShell (zero-stdin `-EncodedCommand`)**: Windows 11
   Pro and Windows Server ship built-in OpenSSH Server (`sshd`) and the `Hyper-V`
   PowerShell module. Zero custom host daemon is required on trusted personal or
   dedicated lab hardware. Commands run over `ssh -T -n` (zero stdin, avoiding
   Windows OpenSSH `cmd.exe` stdin drop/EOF races) via
   `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand`.
   Small scripts are UTF-16LE Base64 encoded directly; large scripts (such as
   `CreateDiffVM`) are automatically compressed with Go `compress/gzip` into a
   compact PowerShell `GZipStream` decompression wrapper so the encoded command
   line stays well below Windows `cmd.exe`'s 8,191-character limit while
   eliminating quoting ambiguity and shell injection vectors.
2. **Outbound Pull-Based Node Agent (`ra8-hyperv-agent`)**: A lightweight Go
   daemon running on the Hyper-V host makes outbound mTLS/token-authenticated
   long-polls to `ra8ci-plane` for VM leases, verifies local template digests,
   enforces local resource caps, detects interactive user activity, and runs an
   autonomous local orphan reaper. Peers never grant inbound Administrator SSH
   keys to `ra8ci-plane`.
3. **WinRM / PowerShell JEA**: Requires Kerberos/AD or complex HTTPS certificate
   and TrustedHosts management across non-domain hosts, with weaker cross-OS Go
   tooling than OpenSSH or HTTPS pull agents. Rejected.

### Decision

Decouple all scheduling, capacity accounting, lifecycle state transitions, and
reaping in `tools/ra8-ci-adapter/hyperv` behind a single **`HostExecutor`**
interface:

- **Trusted personal & lab hosts (`windows_server`, `desktop_pro`)** default to
  `SSHPowerShellExecutor` (`transport: "ssh"`), enabling immediate rollout on
  existing Windows Hyper-V hosts with zero daemon installation.
- **Peer contributor hosts (`peer`)** MUST use `PeerAgentExecutor`
  (`transport: "pull_agent"`). Config validation strictly rejects
  `transport: "ssh"` on `role: "peer"` so a misconfiguration can never accept
  inbound peer Administrator SSH credentials.
- Both transports return identical structured Go types (`HostStatus`, `HostVM`,
  `TemplateInfo`), so multi-host placement, drain awareness, and orphan reaping
  are completely transport-agnostic.

---

## 3. Multi-Host Scheduling Without AD or WSFC

Because standalone Hyper-V hosts share no cluster state, `ra8-ci-controller`
acts as the authoritative coordinator across the configured host pool, backed
by its existing Postgres reservation ledger (`engine/internal/store`) and live
host probes.

### Host Roles & Default Priority Tiers

Each entry in `provider_config.hosts` declares a `role` and optional integer
`priority` (lower value = higher placement preference):

| Role | Default Priority | Intended Policy |
|---|---|---|
| `windows_server` | `10` | Dedicated always-on capacity; preferred first for all workloads; no interactive desktop preemption unless explicitly configured. |
| `desktop_pro` | `50` | Dual-purpose consumer Windows 10/11 Pro workstation; probed for gaming/Apollo streaming and memory/disk headroom before every placement; skipped immediately when draining. |
| `peer` | `100` | Untrusted contributor host; restricted to `transport: "pull_agent"` and `allow_privileged_hil: false`; rejected entirely when `trusted_only: true`. |

### Placement & Capacity Accounting Algorithm

When `Client.Clone` or `Client.AvailableSlots` runs:

1. **Snapshot live usage across all enabled hosts**:
   - Probe each enabled, non-cooled-down host (`ProbeHost` + `ListManagedVMs`).
   - Count active managed VMs, allocated vCPUs, and allocated RAM per host, plus
     controller-local in-flight `pending` reservations (guarded by a mutex,
     mirroring `tools/ra8-ci-adapter/azure` concurrent fan-out accounting).
   - If a host is unreachable (`ErrUnavailable`), skip it for placement and place
     it on per-host cooldown (`cooldown_seconds`, default `60s`) rather than
     failing the entire pool.
2. **Filter ineligible hosts**:
   - Skip hosts with `disabled: true`, active cooldown, `HostStatus.Draining == true`,
     or template SHA-256 mismatch.
   - Enforce per-host ceilings:
     - `activeVMs + pendingVMs + 1 <= host.MaxConcurrentVMs`
     - `activeVCPUs + pendingVCPUs + profile.Cores <= host.MaxVCPUs`
     - `activeMemoryMB + pendingMemoryMB + profile.MemoryMB <= host.MaxMemoryMB`
     - `hostStatus.FreeMemoryMB >= profile.MemoryMB + reserveMemoryMB` (when reported)
     - `hostStatus.FreeDiskGB >= host.MaxDiskGB` (minimum free disk floor, default `20 GB`)
   - Enforce pool-wide caps: `provider_config.max_concurrent_vms` and
     `provider_config.max_total_vcpus`.
3. **Rank eligible candidates**:
   - Sort by `(host.Priority ASC, utilizationRatio ASC, host.Name ASC)` where
     `utilizationRatio` is `max(usedVCPUs/maxVCPUs, usedMemMB/maxMemMB)`.
   - Within the same priority tier (e.g., 2+ `windows_server` nodes), this
     spreads load evenly across servers while strictly preferring dedicated
     servers over `desktop_pro` workstations and `peer` nodes.
4. **Failover on transient host error**:
   - Reserve pending capacity on the top candidate and run `CreateDiffVM`.
   - On failure, roll back any partial VM/VHD/ISO artifacts on that host using
     `context.WithoutCancel(ctx)`, place that host in cooldown, release its
     pending reservation, and automatically try the next eligible host.
   - If all hosts fail or are draining/full, return `scaleset.ErrUnavailable`
     (wrapping `labsupply.ErrQuotaExhausted` when all candidates are exhausted
     or in cooldown), allowing `ra8-ci`'s hybrid controller to overflow to
     another provider if configured.

### Windows Pro vs. Windows Server Operational Differences

| Aspect | `windows_server` | `desktop_pro` (Windows 10/11 Pro) |
|---|---|---|
| Live Migration / WSFC | Optional (not used by `ra8-ci`) | Unsupported; VMs are strictly ephemeral and host-pinned |
| Interactive Contention | None | High (gaming, Apollo/Moonlight streaming, desktop apps); guarded by drain probe |
| Windows Update Reboots | Scheduled maintenance windows | Aggressive consumer reboot heuristics; `ReapOrphans` + `Reconcile` recover cleanly after unexpected host reboot |
| Resource Headroom | Can allocate up to ~80-85% of host cores/RAM | Conservative caps (e.g., on 12C/24T + 32 GB RAM `win`: cap at `max_vcpus: 12`, `max_memory_mb: 16384`, `max_concurrent_vms: 2`) so the host OS stays responsive |
| GPU-P Potential | Server GPU-P if GPU installed | Consumer RTX GPUs can later expose Hyper-V GPU-P partitions (Section 9) |

---

## 4. Fast Ephemeral Differencing-Disk Lifecycle & Image Distribution

### Host Storage Layout

Dedicated non-OS storage volume (example on `win` using `D:`):

```text
D:\Hyper-V\
├── Templates\                    # Golden base parent .vhdx images (ReadOnly = $true)
│   ├── ra8-debian12-base.vhdx
│   └── ra8-debian12-base.vhdx.sha256
├── VHDs\                         # Ephemeral per-VM differencing .vhdx disks
│   ├── ra8-hv-01.vhdx
│   └── seeds\                    # Ephemeral per-VM NoCloud / unattend .iso images
│       └── ra8-hv-01-seed.iso
├── VMs\                          # Hyper-V VM configuration XML / VMCX state
└── .drain                        # Optional operator manual drain sentinel file
```

### Golden `.vhdx` Distribution & SHA-256 Verification

Standalone Hyper-V hosts have no shared clustered storage, so each host caches
its golden parent `.vhdx` locally under `Templates\`:

1. **Canonical digest pinning**: `provider_config.template_sha256` pins the
   exact 64-char lowercase hex SHA-256 of the reviewed golden base `.vhdx`.
2. **Multi-host distribution (`infra/hyperv/prepare-template.ps1`)**:
   - Pulls the versioned image (e.g., Debian 12 / Ubuntu 24.04 cloud image or
     prebuilt golden `.vhdx` from SeaweedFS / internal HTTP / GCS via
     `template_source_url`), verifies its SHA-256, converts to Gen-2 dynamic
     `.vhdx` if needed, writes a strict 3-field `<template>.sha256` sidecar in
     the format `<64-hex-sha256> <size_bytes> <last_write_utc_ticks>`, and sets
     the **ReadOnly** file attribute (`Set-ItemProperty -Name IsReadOnly -Value $true`)
     so Hyper-V differencing disks can safely share the parent concurrently
     without mutating it.
3. **Runtime verification (`VerifyTemplate`)**:
   - `GetTemplate` verifies across enabled hosts that the golden `.vhdx` exists,
     is marked `ReadOnly`, and matches `expectedSHA256`. A `<template>.sha256`
     sidecar is trusted **only** when all three fields (`<64-hex> <size_bytes> <last_write_utc_ticks>`)
     are present and both size and UTC ticks match the live `.vhdx`; otherwise
     the host falls back to computing `Get-FileHash -Algorithm SHA256`.
   - Returns `scaleset.Template` with `Status: "stopped"`, `Template: true`, and
     a deterministic 40-char lowercase hex `ConfigDigest` derived from
     `(templateName, templateSHA256, guestOS, vmGeneration, secureBootTemplate)`
     to satisfy the engine's `digestHexPattern` (`^[0-9a-f]{40}$`).
   - Any host whose local template is missing or has a mismatched SHA-256 is
     excluded from scheduling rather than booting an unreviewed image.

### Differencing-Disk Ephemeral VM Lifecycle

Because differencing disks copy zero base blocks up front, VM creation takes
seconds instead of minutes:

1. **`Clone` (leaves VM in `Off` / `"stopped"` state)**:
   - Validate `action.ID`, `spec.Target`, template digest, and ephemeral SSH
     public key handed off via `SetReservationSSHPublicKey`.
   - If the VM already exists with matching `reservation_id` and
     `creation_operation_id`, return `AlreadySatisfied: true` (idempotent).
   - Select an eligible host via the scheduler and run `CreateDiffVM`:
     1. Create differencing disk:
        `New-VHD -Path <vhd_dir>\<vm>.vhdx -ParentPath <template_path> -Differencing`
     2. Generate NoCloud `cidata` seed ISO (`<seed_dir>\<vm>-seed.iso`) with
        `meta-data` (`instance-id`, `local-hostname`) and `user-data` (creates
        `user_name`, injects `ssh_authorized_keys`, enables `sshd`, disables
        password auth) using Windows built-in `IMAPI2FS.MsftFileSystemImage`
        COM with a PowerShell 5.1-safe `Add-Type` C# `ComTypes.IStream` helper
        (`Ra8CiIsoWriter`, matching `infra/hyperv/new-nocloud-iso.ps1` because
        PowerShell 5.1 exposes `ImageStream` as an untyped `System.__ComObject`
        without a callable `.Read` method), or a Windows unattend/SSH bootstrap
        ISO for `guest_os: "windows"`.
     3. Create Gen-2 VM:
        `New-VM -Name <vm> -Generation <2> -MemoryStartupBytes <mem> -VHDPath <diff.vhdx> -Path <vm_dir> -SwitchName <vswitch>`
     4. Configure CPU, static memory, Secure Boot, and ownership metadata:
        - `Set-VMProcessor -VMName <vm> -Count <cores>`
        - `Set-VMMemory -VMName <vm> -DynamicMemoryEnabled $false -StartupBytes <mem>`
        - `Set-VMFirmware -VMName <vm> -EnableSecureBoot Off` or
          `Set-VMFirmware -VMName <vm> -EnableSecureBoot On -SecureBootTemplate MicrosoftUEFICertificateAuthority`
          (both `MicrosoftUEFICertificateAuthority` and `Off` are verified live
          on Gen-2 Debian 12; `MicrosoftWindows` and `OpenSourceShieldedVM` are
          also supported via `secure_boot_template`)
        - `Set-VM -VMName <vm> -AutomaticStartAction Nothing -AutomaticStopAction TurnOff -CheckpointType Disabled -Notes <json>`
        - `Add-VMDvdDrive -VMName <vm> -Path <seed.iso>`
   - Verify VM state is `Off` (`"stopped"`) and return `scaleset.Result`.
2. **`Start`**:
   - Look up host hosting `identity.Name`, verify `VM.Notes` ownership tags,
     call `Start-VM -Name <vm>`, and return `obs.Status == "running"`.
3. **`PrepareGuestSSH` (`ResolveGuestSSH`)**:
   - Discover the guest's reachable IPv4 address via
     `Get-VMNetworkAdapter -VMName <vm>` (filtering out link-local `169.254.*`
     and loopback addresses, waiting/retrying until Hyper-V KVP/guest reports an
     IPv4 address).
   - **Networking note**:
     - On `External-2.5GbE` (External vSwitch), the guest receives a routable
       LAN DHCP IP directly reachable over the LAN or Tailscale subnet router.
     - On `Default Switch` (Internal NAT), the guest IP is reachable directly
       from the Hyper-V host; when `ra8-ci-controller` runs remotely (e.g., on
       `ra8ci-plane`), `PrepareGuestSSH` can either connect directly to the
       routable External IP or open a loopback SSH forward (`ssh -L`) through
       the Hyper-V host and tear it down via `GuestSSHTarget.Close`.
4. **`Stop`**:
   - Validate fresh cooperative `scaleset.IdleProof` (`Drained && NoActiveJob`,
     `ObservedAt` within 30s).
   - Verify `VM.Notes` has `managed_by == "ra8-ci"` and matching reservation
     markers.
   - Execute `Stop-VM -Name <vm> -TurnOff -Force` (instant power-off;
     differencing disks are ephemeral and discarded immediately).
5. **`Destroy`**:
   - Validate `scaleset.DestroyProof` (fresh `IdleProof`, `ApprovalID`,
     `RunnerDeregistered`, `StateReconciled`, `ExpectedConfigDigest`, and
     `obs.Status == "stopped"`).
   - Verify `VM.Notes` ownership tags (NEVER touch non-`ra8-ci` VMs).
   - Execute `Remove-VM -Name <vm> -Force`, delete `<vhd_dir>\<vm>.vhdx`,
     delete `<seed_dir>\<vm>-seed.iso`, and remove `<vm_dir>\<vm>` if empty.
   - Evict cached VM-to-host mapping and delete the reservation's SSH key.

### VM Ownership Metadata (`VM.Notes`)

Hyper-V does not have arbitrary key-value tags like Azure ARM, so the driver
persists compact canonical JSON in `VM.Notes`:

```json
{
  "managed_by": "ra8-ci",
  "scale_set": "ra8ci-linux-hv",
  "reservation_id": "0195a3f1-7b4d-7000-8000-000000000001",
  "creation_operation_id": "0195a3f1-7b4d-7000-8000-000000000002",
  "run_id": "48226704809",
  "job_id": "147754119990",
  "instance_id": "hv-1",
  "config_digest": "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
  "created_at": "2026-12-11T18:40:00Z",
  "template_sha256": "<64-hex-sha256>",
  "host": "win"
}
```

**Hard safety invariant**: `Stop`, `Destroy`, `Reconcile`, `ReapOrphans`, and
`ReapByJobID` MUST parse `VM.Notes` and verify `managed_by == "ra8-ci"`. Any VM
missing that marker returns `scaleset.ErrConflict` and is never mutated.

---

## 5. Desktop Gaming & Apollo/Moonlight Drain Preemption Policy

Consumer `desktop_pro` hosts (such as `win`) must never cause frame-time drops
or audio stutter during interactive gaming or Moonlight/Apollo game streaming.

### Drain Detection Signals (`infra/hyperv/check-desktop-drain.ps1` & `buildInlineProbeScript`)

Both the standalone host script (`infra/hyperv/check-desktop-drain.ps1`) and the
driver's inline fallback (`buildInlineProbeScript` in `ssh_executor.go`) evaluate
five signals and set `draining: true` with structured reason codes if **any**
trigger fires:

1. **Manual Operator Drain Sentinel (`drain_sentinel`)**:
   - Presence of `D:\Hyper-V\.drain` (or `<vhd_dir>\..\.drain`) lets the user
     immediately pause new CI placements with a single command/file touch.
2. **Active Apollo / Moonlight Streaming Session (`apollo_streaming`)**:
   - Queries Apollo's local XML endpoint (`http://127.0.0.1:47989/serverinfo`)
     for `state == SUNSHINE_SERVER_BUSY` or non-zero `currentgame`, and checks
     active `sunshine` / `apollo` UDP stream endpoints on ports `47998-48000`.
3. **Active Game Process (`active_game`)**:
   - Checks Steam's registry key `HKCU:\Software\Valve\Steam` (`RunningAppID > 0`)
     and inspects running processes whose executable path resides under any
     `\steamapps\common\` directory (e.g., `SteamLibrary\steamapps\common\`,
     `Steam\steamapps\common\`) or matches `host.drain_processes`
     (case-insensitive).
4. **Memory Headroom Guard (`low_free_memory`)**:
   - Available physical RAM (`free_memory_mb`) below the host's configured
     minimum reserve (`MinFreeMemoryMB`, default `4096 MB`) prevents host
     paging/stutter.
5. **Disk Headroom Guard (`low_free_disk`)**:
   - Free space on the VHD volume (`free_disk_gb`) below `host.max_disk_gb`
     (default `20 GB`) prevents filling the host drive.

### Drain-Check JSON Output Contract

```json
{
  "host": "win",
  "role": "desktop_pro",
  "draining": false,
  "reasons": [],
  "apollo_streaming": false,
  "active_games": [],
  "free_memory_mb": 24500,
  "free_disk_gb": 294,
  "running_vm_count": 0,
  "checked_at": "2026-12-11T18:40:00Z"
}
```

### Scheduler Behavior on Drain

- **Admission control**: When `draining == true`, `AvailableSlots` counts `0`
  slots for that host, and `Clone` excludes it from candidate placement while
  continuing to schedule normally on all non-draining hosts (`windows_server` or
  other idle `desktop_pro` nodes).
- **Non-destructive preemption**: Existing in-flight CI VMs on the draining
  desktop are allowed to complete (or are cooperatively drained via the engine's
  scaler drain loop) unless the operator explicitly forces termination; other
  hosts in the pool are completely unaffected.
- **Anti-thrashing cooldown**: When a `desktop_pro` host transitions into
  draining or fails an allocation, the scheduler caches its cooldown window
  (`cooldown_seconds`) before re-admitting new VMs.

---

## 6. Zero-Trust Peer Contributor Architecture (`role: "peer"`)

Allowing a peer/contributor Windows machine to donate spare CI capacity must
never expand the blast radius of `ra8ci-plane` or expose production/HIL secrets.

### Network & Authentication Boundary

- **No inbound Admin SSH**: Peer hosts NEVER run inbound SSH accessible to
  `ra8ci-plane` and NEVER share Administrator keys. `ResolveConfig` rejects
  `role: "peer"` with `transport: "ssh"`.
- **Outbound pull agent (`ra8-hyperv-agent`)**:
  - Connects outbound over HTTPS (mTLS client cert or scoped short-lived bearer
    token issued per peer) to a dedicated peer-broker endpoint on `ra8ci-plane`.
  - Tailscale ACL tags (`tag:ra8-peer-runner`) restrict peer nodes to reaching
    ONLY the peer-broker HTTPS port and GitHub Actions endpoints -- denying
    access to OpenBao (`k3s-pve`), Proxmox (`pve`), `dev`, `star` (HIL bench),
    and `ra8ci-plane` Postgres/admin ports.
- **Local Hyper-V privilege scoping**: The peer agent operates exclusively on
  VMs prefixed with `ra8-hv-` carrying `managed_by: "ra8-ci"` inside the peer's
  configured `vhd_dir`/`vm_dir`, and verifies golden `.vhdx` SHA-256 digests
  pinned by `ra8-ci` before cloning.

### Credential & Workload Isolation

Repo-scoped scale sets (`0034_repo_scoped_scale_sets.sql`) established
repository isolation alongside workflow-ref HIL credential scrubbing (`/run/ra8-ci-hil` and
`/etc/ra8-ci/hil-upload-ca.crt`) in `engine/internal/cli/github_controller_bootstrap.go`.
The `hyperv` driver enforces two additional defense-in-depth guards:

| Guard | Enforcement |
|---|---|
| `host.allow_privileged_hil` | Forced `false` on every `role: "peer"` host; `ResolveConfig` returns `ErrInvalid` if set `true` on a peer. |
| `provider_config.trusted_only` | Set `true` on any scale set carrying `main`, release, or HIL upload secrets; `ResolveConfig` returns `ErrInvalid` if any `role: "peer"` host is present in `hosts`. |
| Dedicated peer scale set | Peer pools register as a separate GitHub scale set (e.g., `ra8ci-linux-peer`) targeted only by unprivileged PR build/test jobs, never `main` release or HIL artifact-publishing workflows. |

### Peer Local Safety Guardrails

1. **Peer-enforced caps**: The peer's local agent config independently caps
   `max_vcpus`, `max_memory_mb`, `max_disk_gb`, and `max_concurrent_vms`; the
   broker cannot override local ceilings.
2. **Automatic pause on user activity**: Same drain detector as `desktop_pro`
   (interactive full-screen app/game, high host CPU/RAM pressure, or local
   `.drain` sentinel).
3. **Hard `maxRunDuration` + autonomous local reaper**: Even if the peer loses
   connectivity to `ra8ci-plane`, the local agent forcefully powers off and
   destroys any `managed_by: "ra8-ci"` VM whose `created_at` exceeds
   `max_run_duration` (default `60m`) and cleans up orphaned differencing
   `.vhdx` / seed `.iso` files.

---

## 7. Failure Modes, Cancel Reaping, & Reconciliation

### Mid-Provision Cancel Reaping

Engine cancellation handling ensures `JobCompleted(cancelled)`
immediately expires in-flight unclaimed reservations matched by `job_id`
(including runner-bound stolen cancellations) and enforced a short post-boot
online-idle timeout (`DefaultPostBootIdleTimeout = 2m`).

The `hyperv` driver complements this at the hypervisor layer:

- **`job_id` & `reservation_id` tagging**: Every VM's `VM.Notes` records
  `reservation_id`, `creation_operation_id`, `run_id`, and `job_id` (from
  `identity.Labels["job_id"]` when supplied).
- **`ReapByJobID(ctx, jobID)`**: Scans managed VMs across all hosts; any
  `managed_by: "ra8-ci"` VM matching `job_id` is immediately turned off,
  removed, and has its differencing `.vhdx` and seed `.iso` deleted so
  cancelled jobs never linger or hold desktop RAM.
- **Cancellation during `CreateDiffVM`**: If `ctx` is cancelled mid-clone, the
  driver executes rollback cleanup via `context.WithoutCancel(ctx)` to delete
  any partially created VM, differencing `.vhdx`, and seed `.iso`.

### Crash, Reboot, & Orphan Recovery

- **`Reconcile(ctx, operationID, identity, kind, providerTaskID)`**:
  - `"clone"`: Verifies VM exists with matching `reservation_id` and
    `creation_operation_id`; turns it off if left running; returns
    `AlreadySatisfied: true`.
  - `"start"`: If VM is `"stopped"` (e.g., after an unexpected Windows Update
    reboot), starts it idempotently; returns `ErrSettling`
    if transitioning.
  - `"stop"`: Returns `AlreadySatisfied: true` if VM is absent or `"stopped"`;
    turns it off idempotently when interrupted without a provider task ID.
  - `"destroy"`: Returns `ErrSettling` if VM still exists; if absent, sweeps
    any leftover differencing `.vhdx` and seed `.iso` files for that VM name
    and clears cached host/SSH state.
- **`ReapOrphans(ctx, maxAge)`**:
  - Scans all configured hosts for:
    1. `managed_by: "ra8-ci"` VMs whose `created_at` is older than `maxAge`
       (default `orphan_max_age_seconds: 1800`).
    2. Unattached differencing `.vhdx` files in `vhd_dir` matching `name_prefix`
       and older than `maxAge` (not referenced by any existing Hyper-V VM).
    3. Unattached seed `.iso` files in `seed_dir` matching `name_prefix` and
       older than `maxAge`.
  - Never deletes golden parent `.vhdx` files under `Templates\` or any VM/file
    outside the configured managed prefix and `managed_by: "ra8-ci"` tag.

---

## 8. Go Interface & Provider Config Contract

### Registration & `labsupply.Driver` Seam

- Package path: `github.com/bsikar/ra8-ci/tools/ra8-ci-adapter/hyperv`
- Registry key: `"hyperv"` via `labsupply.Register("hyperv", Driver{})` in `init()`
- Wired into `tools/ra8-ci-adapter/ra8-ci/main.go` via blank import:
  `_ "github.com/bsikar/ra8-ci/tools/ra8-ci-adapter/hyperv"`
- `Driver.Gather` returns `labsupply.Runtime` with:
  - `DirectProvision: true` (no OpenTofu wrapper required; identical pattern to
    `tools/ra8-ci-adapter/azure`)
  - `OperationTimeout`: from `operation_timeout_seconds` (default `300s`)
  - `InstanceAllowed`: closure checking configured `AllowedSlots`
  - `SetReservationSSHPublicKey`: stores per-reservation ephemeral SSH public key
  - `PrepareGuestSSH`: calls `Client.ResolveGuestSSH`
  - `AvailableSlots`: calls `Client.AvailableSlots` (accounts for per-host
    caps, pool caps, cooldowns, and `desktop_pro` drain state)
  - `Network`: `Present` delegates to `Client.NetworkPresent`, `Up`/`Down` are
    no-ops (vSwitches are pre-provisioned on each Hyper-V host)
- `Client` implements `scaleset.Controller` (`Get`, `Clone`, `Start`, `Stop`,
  `Destroy`, `Reconcile`, `GetTemplate`, `OccupiedInstances`, `NetworkPresent`,
  `ClearInheritedProtection`).

### Exact Go Config Structs

```go
type HostRole string

const (
	RoleWindowsServer HostRole = "windows_server"
	RoleDesktopPro    HostRole = "desktop_pro"
	RolePeer          HostRole = "peer"
)

type TransportKind string

const (
	TransportSSH       TransportKind = "ssh"
	TransportPullAgent TransportKind = "pull_agent"
)

type HostConfig struct {
	Name               string   `json:"name"`
	Role               string   `json:"role"`
	Transport          string   `json:"transport,omitempty"`
	SSHHost            string   `json:"ssh_host,omitempty"`
	SSHPort            int      `json:"ssh_port,omitempty"`
	SSHUser            string   `json:"ssh_user,omitempty"`
	SSHIdentityFile    string   `json:"ssh_identity_file,omitempty"`
	AgentEndpoint      string   `json:"agent_endpoint,omitempty"`
	AgentTokenFile     string   `json:"agent_token_file,omitempty"`
	VSwitch            string   `json:"vswitch"`
	TemplatePath       string   `json:"template_path"`
	TemplateSHA256     string   `json:"template_sha256,omitempty"`
	VHDDir             string   `json:"vhd_dir"`
	VMDir              string   `json:"vm_dir,omitempty"`
	SeedDir            string   `json:"seed_dir,omitempty"`
	MaxVCPUs           int      `json:"max_vcpus"`
	MaxMemoryMB        int      `json:"max_memory_mb"`
	MaxDiskGB          int      `json:"max_disk_gb,omitempty"`
	MaxConcurrentVMs   int      `json:"max_concurrent_vms"`
	Priority           int      `json:"priority,omitempty"`
	DrainCheckScript   string   `json:"drain_check_script,omitempty"`
	DrainProcesses     []string `json:"drain_processes,omitempty"`
	AllowPrivilegedHIL bool     `json:"allow_privileged_hil,omitempty"`
	Disabled           bool     `json:"disabled,omitempty"`
}

type InstanceOverride struct {
	Name       string `json:"name,omitempty"`
	RunnerName string `json:"runner_name,omitempty"`
	UserName   string `json:"user_name,omitempty"`
	Cores      int    `json:"cores,omitempty"`
	MemoryMB   int    `json:"memory_mb,omitempty"`
}

type ProviderConfig struct {
	PoolName                string                      `json:"pool_name,omitempty"`
	GuestOS                 string                      `json:"guest_os"`
	TemplateName            string                      `json:"template_name"`
	TemplateSHA256          string                      `json:"template_sha256"`
	TemplateSourceURL       string                      `json:"template_source_url,omitempty"`
	UserName                string                      `json:"user_name"`
	Cores                   int                         `json:"cores,omitempty"`
	MemoryMB                int                         `json:"memory_mb,omitempty"`
	GuestSSHPort            int                         `json:"guest_ssh_port,omitempty"`
	VMGeneration            int                         `json:"vm_generation,omitempty"`
	SecureBootTemplate      string                      `json:"secure_boot_template,omitempty"`
	NamePrefix              string                      `json:"name_prefix,omitempty"`
	ScaleSet                string                      `json:"scale_set,omitempty"`
	MaxConcurrentVMs        int                         `json:"max_concurrent_vms,omitempty"`
	MaxTotalVCPUs           int                         `json:"max_total_vcpus,omitempty"`
	AllowedSlots            []string                    `json:"allowed_slots,omitempty"`
	AutoSlots               bool                        `json:"auto_slots,omitempty"`
	SlotPrefix              string                      `json:"slot_prefix,omitempty"`
	CooldownSeconds         int                         `json:"cooldown_seconds,omitempty"`
	OperationTimeoutSeconds int                         `json:"operation_timeout_seconds,omitempty"`
	OrphanMaxAgeSeconds     int                         `json:"orphan_max_age_seconds,omitempty"`
	TrustedOnly             bool                        `json:"trusted_only,omitempty"`
	Hosts                   []HostConfig                `json:"hosts"`
	Labels                  map[string]string           `json:"labels,omitempty"`
	Instances               map[string]InstanceOverride `json:"instances,omitempty"`
}
```

### Exact `HostExecutor` & Data Types Contract

```go
type HostStatus struct {
	Host            string    `json:"host"`
	Role            string    `json:"role"`
	Draining        bool      `json:"draining"`
	Reasons         []string  `json:"reasons"`
	ApolloStreaming bool      `json:"apollo_streaming"`
	ActiveGames     []string  `json:"active_games"`
	FreeMemoryMB    int       `json:"free_memory_mb"`
	FreeDiskGB      int       `json:"free_disk_gb"`
	RunningVMCount  int       `json:"running_vm_count"`
	CheckedAt       time.Time `json:"checked_at"`
}

type TemplateInfo struct {
	Path      string `json:"path"`
	Exists    bool   `json:"exists"`
	ReadOnly  bool   `json:"read_only"`
	SizeBytes int64  `json:"size_bytes"`
	SHA256    string `json:"sha256"`
}

type HostVM struct {
	Name           string   `json:"name"`
	ID             string   `json:"id"`
	State          string   `json:"state"`
	ProcessorCount int      `json:"processor_count"`
	MemoryMB       int      `json:"memory_mb"`
	Notes          string   `json:"notes"`
	VHDPaths       []string `json:"vhd_paths"`
	DVDPaths       []string `json:"dvd_paths"`
	IPv4Addresses  []string `json:"ipv4_addresses"`
}

type CreateVMRequest struct {
	Name               string
	Generation         int
	Cores              int
	MemoryMB           int
	VSwitch            string
	ParentVHDPath      string
	DiffVHDPath        string
	VMDir              string
	SeedISOPath        string
	GuestOS            string
	UserName           string
	SSHPublicKey       string
	SecureBootTemplate string
	NotesJSON          string
}

type VMArtifacts struct {
	DiffVHDPath string
	SeedISOPath string
	VMDir       string
}

type OrphanFile struct {
	Path       string    `json:"path"`
	ModifiedAt time.Time `json:"modified_at"`
	SizeBytes  int64     `json:"size_bytes"`
}

type HostExecutor interface {
	ProbeHost(ctx context.Context, host HostConfig) (HostStatus, error)
	VerifyTemplate(ctx context.Context, host HostConfig, expectedSHA256 string) (TemplateInfo, error)
	SwitchPresent(ctx context.Context, host HostConfig, switchName string) (bool, error)
	ListManagedVMs(ctx context.Context, host HostConfig) ([]HostVM, error)
	GetVM(ctx context.Context, host HostConfig, vmName string) (HostVM, error)
	CreateDiffVM(ctx context.Context, host HostConfig, req CreateVMRequest) (HostVM, error)
	StartVM(ctx context.Context, host HostConfig, vmName string) (HostVM, error)
	StopVM(ctx context.Context, host HostConfig, vmName string, turnOff bool) (HostVM, error)
	DestroyVM(ctx context.Context, host HostConfig, vmName string, artifacts VMArtifacts) error
	GetVMIPv4(ctx context.Context, host HostConfig, vmName string) (string, error)
	ListOrphanVHDs(ctx context.Context, host HostConfig) ([]OrphanFile, error)
	RemoveFile(ctx context.Context, host HostConfig, path string) error
}
```

### PowerShell Command Safety Contract

All commands emitted by `SSHPowerShellExecutor` MUST adhere to:

1. **Zero-stdin transport framing**: Invoke
   `ssh -T -n -o BatchMode=yes -o ConnectTimeout=10 ...` with
   `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand <UTF16LE-Base64>`.
   Passing `-n` avoids Windows OpenSSH `cmd.exe` stdin drop/EOF hangs; scripts
   whose encoded length would exceed the direct threshold (such as `CreateDiffVM`
   with the embedded `Ra8CiIsoWriter` C# `ComTypes.IStream` helper) are
   automatically `compress/gzip` wrapped in a compact `IO.Compression.GZipStream`
   + `[ScriptBlock]::Create(...)` stub so the final command stays well below
   `cmd.exe`'s 8,191-character limit.
2. **Strict input validation & path confinement**: Reject any VM name failing
   `scaleset.ValidVMName`, any Windows path containing shell/traversal
   characters (`..`, `;`, `|`, `&`, `` ` ``, `$`, quotes, control characters),
   any SSH key failing `validSSHPublicKey`, or any invalid switch/user/SHA-256
   string before script construction. `DestroyVM` and `RemoveFile` enforce
   strict child-path confinement under `host.VHDDir\`, `host.SeedDir\`, and
   `host.VMDir\` and refuse to touch `host.TemplatePath`.
3. **Single-quoted escaping inside encoded scripts**: Embed validated string
   values and structured payloads (`NotesJSON`, cloud-init `meta-data`, and
   `user-data`) strictly inside PowerShell single-quoted literals (`'` doubled
   to `''`) within the UTF-16LE Base64 (or gzip+Base64) encoded script body, so
   no untrusted token is ever parsed by `cmd.exe` or PowerShell expression
   expansion.
4. **Deterministic JSON stdout**: Every PowerShell probe/mutation ends with
   `ConvertTo-Json -Compress -Depth 6` and sets `$ErrorActionPreference = 'Stop'`
   and `$ProgressPreference = 'SilentlyContinue'` so stdout contains clean JSON
   without progress banners.

### Example `provider_config` Blocks

#### A. Single Consumer Windows 11 Pro Host (`desktop_pro`)

```json
{
  "pool_name": "hyperv-win-desktop",
  "guest_os": "linux",
  "template_name": "ra8-hv-debian12",
  "template_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "user_name": "ra8ci",
  "cores": 4,
  "memory_mb": 8192,
  "vm_generation": 2,
  "secure_boot_template": "Off",
  "name_prefix": "ra8-hv-",
  "scale_set": "ra8ci-linux-hv",
  "auto_slots": true,
  "slot_prefix": "hv-",
  "max_concurrent_vms": 2,
  "max_total_vcpus": 8,
  "trusted_only": true,
  "hosts": [
    {
      "name": "win",
      "role": "desktop_pro",
      "transport": "ssh",
      "ssh_host": "198.51.100.12",
      "ssh_user": "ci-admin",
      "vswitch": "External-2.5GbE",
      "template_path": "D:\\Hyper-V\\Templates\\ra8-debian12-base.vhdx",
      "vhd_dir": "D:\\Hyper-V\\VHDs",
      "vm_dir": "D:\\Hyper-V\\VMs",
      "seed_dir": "D:\\Hyper-V\\VHDs\\seeds",
      "max_vcpus": 12,
      "max_memory_mb": 16384,
      "max_disk_gb": 30,
      "max_concurrent_vms": 2,
      "drain_check_script": "D:\\Hyper-V\\scripts\\check-desktop-drain.ps1"
    }
  ]
}
```

#### B. Mixed Fleet (2 Windows Servers + 1 Consumer Desktop)

```json
{
  "pool_name": "hyperv-mixed-fleet",
  "guest_os": "linux",
  "template_name": "ra8-hv-debian12",
  "template_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "template_source_url": "https://artifacts.example.invalid/hyperv/ra8-debian12-base.vhdx",
  "user_name": "ra8ci",
  "cores": 4,
  "memory_mb": 8192,
  "auto_slots": true,
  "slot_prefix": "hv-",
  "max_concurrent_vms": 10,
  "max_total_vcpus": 40,
  "trusted_only": true,
  "hosts": [
    {
      "name": "hv-srv-01",
      "role": "windows_server",
      "transport": "ssh",
      "ssh_host": "198.51.100.21",
      "ssh_user": "ci-admin",
      "vswitch": "External-10GbE",
      "template_path": "D:\\Hyper-V\\Templates\\ra8-debian12-base.vhdx",
      "vhd_dir": "D:\\Hyper-V\\VHDs",
      "max_vcpus": 16,
      "max_memory_mb": 32768,
      "max_concurrent_vms": 4,
      "priority": 10
    },
    {
      "name": "hv-srv-02",
      "role": "windows_server",
      "transport": "ssh",
      "ssh_host": "198.51.100.22",
      "ssh_user": "ci-admin",
      "vswitch": "External-10GbE",
      "template_path": "D:\\Hyper-V\\Templates\\ra8-debian12-base.vhdx",
      "vhd_dir": "D:\\Hyper-V\\VHDs",
      "max_vcpus": 16,
      "max_memory_mb": 32768,
      "max_concurrent_vms": 4,
      "priority": 10
    },
    {
      "name": "win",
      "role": "desktop_pro",
      "transport": "ssh",
      "ssh_host": "198.51.100.12",
      "ssh_user": "ci-admin",
      "vswitch": "External-2.5GbE",
      "template_path": "D:\\Hyper-V\\Templates\\ra8-debian12-base.vhdx",
      "vhd_dir": "D:\\Hyper-V\\VHDs",
      "max_vcpus": 8,
      "max_memory_mb": 16384,
      "max_concurrent_vms": 2,
      "priority": 50
    }
  ]
}
```

#### C. Zero-Trust Peer Contributor Pool (PR / Untrusted Scale Set Only)

```json
{
  "pool_name": "hyperv-peer-pool",
  "guest_os": "linux",
  "template_name": "ra8-hv-debian12",
  "template_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "user_name": "ra8ci",
  "cores": 4,
  "memory_mb": 8192,
  "auto_slots": true,
  "slot_prefix": "peer-",
  "max_concurrent_vms": 2,
  "max_total_vcpus": 8,
  "trusted_only": false,
  "hosts": [
    {
      "name": "peer-contrib-01",
      "role": "peer",
      "transport": "pull_agent",
      "agent_endpoint": "https://broker.example.invalid/v1/peers/peer-contrib-01",
      "agent_token_file": "/run/ra8-ci/peer-broker.token",
      "vswitch": "Default Switch",
      "template_path": "D:\\Hyper-V\\Templates\\ra8-debian12-base.vhdx",
      "vhd_dir": "D:\\Hyper-V\\VHDs",
      "max_vcpus": 8,
      "max_memory_mb": 16384,
      "max_concurrent_vms": 2,
      "allow_privileged_hil": false
    }
  ]
}
```

---

## 9. Future Extensions

1. **Hyper-V GPU-P (GPU Partitioning)**: On consumer RTX hosts (`desktop_pro`),
   a future optional `gpu_partition` host setting can attach a fractional GPU
   partition (`Add-VMGpuPartitionAdapter` + `Set-VMGpuPartitionAdapter`) for
   Windows/Linux GPU-accelerated emulator rendering or modeling jobs while
   preserving Apollo/gaming drain preemption.
2. **Windows Ephemeral Runner Templates**: Extend `infra/hyperv/` with a
   Sysprep'd Windows Server 2025 / Windows 11 golden `.vhdx` and unattended
   OpenSSH bootstrap seed ISO to run Windows toolchain jobs alongside Linux.
3. **`ra8-hyperv-agent` Broker Implementation**: Implement the outbound pull
   broker server on `ra8ci-plane` and corresponding `PeerAgentExecutor` HTTP
   client without modifying any scheduler, capacity, or lifecycle code in
   `tools/ra8-ci-adapter/hyperv`.

---

## See Also

- [`docs/INFRASTRUCTURE.md`](INFRASTRUCTURE.md) -- overall lab infrastructure and private inventory boundary
- [`docs/CI_FLEET.md`](CI_FLEET.md) -- fleet declaration model
- `engine/labsupply/labsupply.go` -- `Driver`, `Runtime`, and `ResolvedTopology` seam
- `engine/scaleset/controller.go` and `engine/scaleset/provider.go` -- `Controller` and `Provider` lifecycle contracts
- `tools/ra8-ci-adapter/hyperv/` -- Go Hyper-V driver implementation
- `infra/hyperv/` -- Windows Hyper-V host scripts:
  - `infra/hyperv/prepare-template.ps1` -- golden Gen-2 `.vhdx` download/conversion, ReadOnly protection, and 3-field `.sha256` sidecar generation
  - `infra/hyperv/new-nocloud-iso.ps1` -- pure PowerShell IMAPI2FS + `ComTypes.IStream` NoCloud `cidata` seed ISO builder
  - `infra/hyperv/check-desktop-drain.ps1` -- desktop gaming / Apollo streaming / sentinel / RAM & disk drain probe
  - `infra/hyperv/smoke-test-e2e.ps1` -- live differencing-disk clone, boot, KVP IPv4 discovery, SSH, teardown, and cleanup verification script

## Multi-Tier Priority Overflow & Default Switch Sandboxing

### Priority-Ordered Provider Chain (`azure -> proxmox -> hyperv`)

A controller JSON config can declare an ordered priority list of overflow tiers
using `overflow_tiers` (with explicit ascending `priority` and optional per-tier
`max_concurrent_vms` caps) or `fallback_config_files` (ordered path array),
while remaining 100% backward compatible with a single `fallback_config_file`:

```json
"overflow_tiers": [
  { "config_file": "/etc/ra8-ci/controller-ra8-firmware-proxmox.json", "priority": 10, "max_concurrent_vms": 4 },
  { "config_file": "/etc/ra8-ci/controller-ra8-firmware-hyperv.json",  "priority": 20, "max_concurrent_vms": 2 }
]
```

Dispatch probes tiers strictly in priority order, honors each driver's live
`AvailableSlots` (skipping draining or unreachable Hyper-V hosts automatically),
cascades seamlessly on runtime capacity races, isolates privileged HIL workflow
refs away from non-HIL tiers, and fans out lifecycle/reconcile/unclaimed-reap
passes across every configured tier.

### Two-Layer `Default Switch` Network Sandbox & SSH Tunneling

CI guests on a Windows desktop host must run on `Default Switch` (Internal NAT)
with two defense-in-depth layers:

1. **Layer 1 (host-persistent Windows Firewall):** `infra/hyperv/configure-default-switch-sandbox.ps1`
   blocks inbound traffic on `vEthernet (Default Switch)` to all host TCP/UDP
   ports except DNS (`53`) and DHCP (`67`) plus ICMPv4 echo.
2. **Layer 2 (per-VM `vmswitch.sys` Extended Port ACLs):** `infra/hyperv/apply-guest-sandbox.ps1`
   (invoked via host `sandbox_script`, or applied inline automatically by
   `CreateDiffVM` for `Default Switch` VMs) blocks RFC1918 (`10.0.0.0/8`,
   `192.168.0.0/16`, `172.16.0.0/12`), CGNAT (`100.64.0.0/10`), and link-local
   (`169.254.0.0/16`) before WinNAT forwarding while allowing gateway DHCP/DNS,
   outbound internet TCP/UDP, and stateful host-gateway SSH (`22`).
3. **Bootstrap SSH Tunneling:** Setting `"ssh_tunnel": true` and pinning
   `"ssh_known_hosts_file"` on a `HostConfig` opens a local `ssh -N -L` tunnel
   through the Hyper-V host so an isolated controller plane reaches guests on
   `Default Switch` without exposing guests onto the LAN.

### Reproducible Host & Plane Firewall Provisioning

- Run `infra/ansible/playbooks/hyperv-host.yml` to create directories, sync
  `infra/hyperv/*.ps1`, apply Layer 1 firewall rules, verify the ReadOnly golden
  `.vhdx` template, and authorize the controller SSH public key with strict
  `SYSTEM` / `Administrators` ACLs.
- Configure `PLANE_HYPERV_SSH_ENDPOINTS` in the root-only `0600`
  `/etc/ra8-ci/plane-network.env` read by `infra/proxmox/plane/ra8ci_plane_firewall.py`
  to allow narrow plane-to-Hyper-V TCP/22 egress without committing private IPs.
