# Distributed Windows Hyper-V Runner Backing (`hyperv`)

Architecture, configuration contract, host-pool scheduling design, and security
model for the `hyperv` infrastructure driver in `ra8-ci`
(`tools/ra8-ci-adapter/hyperv`, registered as `"hyperv"`).

Deployment-specific host addresses, SSH identities, and vault paths belong in
private operator configuration, never in this public repository. Examples below
use documentation-only addresses and placeholder account names.

---

## 1. Problem Statement & Supported Topologies

Unlike **Proxmox VE** (clustered multi-node API with shared templates) or
**Azure** (regional cloud VM APIs), standalone Windows Hyper-V hosts do not form
a distributed compute fabric without Active Directory, WSFC, Storage Spaces
Direct, and SCVMM. The `hyperv` driver schedules ephemeral Linux and Windows CI
runners across one or many standalone Hyper-V hosts behind `engine/labsupply`
(`Driver`, `Runtime`) and `engine/scaleset` (`Controller`, `Provider`) with zero
AD/WSFC dependency.

| Role / Topology | Default Priority | Transport | Resource & Preemption Policy |
|---|---|---|---|
| `windows_server` (Dedicated server pool, 2+) | `10` | `ssh` (or optional `pull_agent`) | Always-on primary on-prem capacity; up to ~80-85% host cores/RAM; no interactive preemption unless configured; scheduled maintenance reboots. |
| `desktop_pro` (Consumer Win 10/11 Pro workstation, single or mixed-fleet burst) | `50` | `ssh` (OpenSSH + PowerShell) | Dual-purpose host (e.g., 12C/24T desktop workstation, 32 GB RAM, discrete GPU); conservative caps (e.g., `max_vcpus: 12`, `max_memory_mb: 16384`, `max_concurrent_vms: 2`); probed for gaming/Apollo streaming & headroom before every placement; no live migration; `ReapOrphans` + `Reconcile` recover from Windows Update reboots. |
| `peer` (Opt-in contributor pool) | `100` | `pull_agent` (**required**; `ssh` rejected) | Untrusted/PR workloads only; `allow_privileged_hil: false` enforced; rejected when `trusted_only: true`; zero inbound Admin SSH trust. |

---

## 2. Control Transport Architecture (`HostExecutor`)

Three control transports were evaluated:

1. **Agentless OpenSSH + PowerShell (zero-stdin `-EncodedCommand`)**: Built-in
   `sshd` and the `Hyper-V` module on Windows 11 Pro / Windows Server require
   zero host daemon on trusted hosts. Commands run via `ssh -T -n` (zero stdin,
   avoiding Windows OpenSSH `cmd.exe` stdin drop/EOF races) invoking
   `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand`.
   Small scripts use UTF-16LE Base64 directly; large scripts (such as
   `CreateDiffVM`) are `compress/gzip` wrapped in a compact `GZipStream`
   decompression stub so the command stays well under `cmd.exe`'s 8,191-char
   limit without quoting/injection ambiguity.
2. **Outbound Pull-Based Node Agent (`ra8-hyperv-agent`)**: Lightweight Go
   daemon making outbound mTLS/token-authenticated long-polls to `ra8ci-plane`
   for VM leases, verifying template digests, enforcing local caps, detecting
   interactive use, and running a local orphan reaper.
3. **WinRM / PowerShell JEA**: Requires Kerberos/AD or complex TrustedHosts/HTTPS
   management with weaker cross-OS Go tooling. Rejected.

**Decision:** Decouple scheduling, capacity accounting, lifecycle transitions,
and reaping behind a single **`HostExecutor`** interface:

- Trusted hosts (`windows_server`, `desktop_pro`) default to
  `SSHPowerShellExecutor` (`transport: "ssh"`).
- Peer hosts (`peer`) MUST use `PeerAgentExecutor` (`transport: "pull_agent"`);
  `ResolveConfig` rejects `transport: "ssh"` on `role: "peer"`.
- Both transports return identical Go types (`HostStatus`, `HostVM`,
  `TemplateInfo`), keeping placement, drain awareness, and reaping
  transport-agnostic.

---

## 3. Multi-Host Scheduling Without AD or WSFC

`ra8-ci-controller` coordinates standalone hosts via its PostgreSQL reservation
ledger (`engine/internal/store`) and live probes. When `Client.Clone` or
`Client.AvailableSlots` runs:

1. **Snapshot live usage across enabled hosts**:
   - Probe each enabled, non-cooled-down host (`ProbeHost` + `ListManagedVMs`).
   - Count active managed VMs, vCPUs, and RAM per host plus mutex-guarded
     in-flight `pending` reservations (mirroring `tools/ra8-ci-adapter/azure`).
   - On `ErrUnavailable`, skip the host and place it on per-host cooldown
     (`cooldown_seconds`, default `60s`) rather than failing the pool.
2. **Filter ineligible hosts**:
   - Skip hosts with `disabled: true`, active cooldown, `Draining == true`, or
     template SHA-256 mismatch.
   - Enforce per-host ceilings:
     - `activeVMs + pendingVMs + 1 <= host.MaxConcurrentVMs`
     - `activeVCPUs + pendingVCPUs + profile.Cores <= host.MaxVCPUs`
     - `activeMemoryMB + pendingMemoryMB + profile.MemoryMB <= host.MaxMemoryMB`
     - `hostStatus.FreeMemoryMB >= profile.MemoryMB + reserveMemoryMB` (when reported)
     - `hostStatus.FreeDiskGB >= host.MaxDiskGB` (minimum free disk floor, default `20 GB`)
   - Enforce pool-wide caps: `max_concurrent_vms` and `max_total_vcpus`.
3. **Rank eligible candidates**:
   - Sort by `(host.Priority ASC, utilizationRatio ASC, host.Name ASC)` where
     `utilizationRatio = max(usedVCPUs/maxVCPUs, usedMemMB/maxMemMB)`.
   - Spreads load evenly within a priority tier while preferring
     `windows_server` (`10`) over `desktop_pro` (`50`) and `peer` (`100`).
4. **Failover on transient host error**:
   - Reserve pending capacity on the top candidate and run `CreateDiffVM`.
   - On failure, roll back partial VM/VHD/ISO artifacts with
     `context.WithoutCancel(ctx)`, cool down that host, release pending
     capacity, and try the next candidate.
   - If all hosts fail or are full/draining, return `scaleset.ErrUnavailable`
     (wrapping `labsupply.ErrQuotaExhausted`) so hybrid overflow tiers can take
     over.

---

## 4. Ephemeral Differencing-Disk Lifecycle & Image Distribution

### Host Storage & Golden `.vhdx` Verification

Each host stores ReadOnly parents (`Templates\`), differencing disks (`VHDs\`),
NoCloud seed ISOs (`VHDs\seeds\`), VM configs (`VMs\`), scripts (`scripts\`),
and optional `.drain` on a dedicated non-OS volume (see
[`infra/hyperv/README.md`](../infra/hyperv/README.md#host-directory-layout)).

1. **Canonical digest pinning**: `provider_config.template_sha256` pins the
   64-char lowercase hex SHA-256 of the reviewed golden base `.vhdx`.
2. **Distribution (`infra/hyperv/prepare-template.ps1`)**: Fetches/converts the
   image (Debian 12 / Ubuntu 24.04 cloud image or prebuilt `.vhdx` via
   `template_source_url`), verifies SHA-256, writes a strict 3-field
   `<template>.sha256` sidecar (`<64-hex-sha256> <size_bytes> <last_write_utc_ticks>`),
   and marks the parent `IsReadOnly = $true` for concurrent differencing sharing.
3. **Runtime verification (`VerifyTemplate`)**: `GetTemplate` checks across
   enabled hosts that the parent exists, is `ReadOnly`, and matches
   `expectedSHA256` (trusting the sidecar only when all 3 fields match live size
   and UTC ticks; otherwise running `Get-FileHash -Algorithm SHA256`). Returns
   `scaleset.Template` (`Status: "stopped"`, `Template: true`) with a
   deterministic 40-char lowercase hex `ConfigDigest` derived from
   `(templateName, templateSHA256, guestOS, vmGeneration, secureBootTemplate)`
   matching `digestHexPattern` (`^[0-9a-f]{40}$`). Hosts with missing/mismatched
   templates are excluded from scheduling.

### Differencing-Disk Ephemeral VM Lifecycle

1. **`Clone` (leaves VM `Off` / `"stopped"`)**:
   - Validates `action.ID`, `spec.Target`, template digest, and ephemeral SSH
     public key (`SetReservationSSHPublicKey`). Returns `AlreadySatisfied: true`
     if a matching `(reservation_id, creation_operation_id)` VM already exists.
   - Selects an eligible host and runs `CreateDiffVM`:
     1. `New-VHD -Path <vhd_dir>\<vm>.vhdx -ParentPath <template_path> -Differencing`
     2. Builds NoCloud `cidata` seed ISO (`<seed_dir>\<vm>-seed.iso`) with
        `meta-data` and `user-data` (`user_name`, `ssh_authorized_keys`, `sshd`,
        no password auth) via `IMAPI2FS.MsftFileSystemImage` + PowerShell
        5.1-safe C# `ComTypes.IStream` helper (`Ra8CiIsoWriter`, matching
        `infra/hyperv/new-nocloud-iso.ps1`), or a Windows unattend/SSH bootstrap
        ISO for `guest_os: "windows"`.
     3. `New-VM -Name <vm> -Generation <2> -MemoryStartupBytes <mem> -VHDPath <diff.vhdx> -Path <vm_dir> -SwitchName <vswitch>`
     4. Configures static CPU/memory (`Set-VMProcessor`, `Set-VMMemory -DynamicMemoryEnabled $false`),
        Secure Boot (`Off`, `MicrosoftUEFICertificateAuthority`, `MicrosoftWindows`,
        or `OpenSourceShieldedVM` via `secure_boot_template`),
        `Set-VM -AutomaticStartAction Nothing -AutomaticStopAction TurnOff -CheckpointType Disabled -Notes <json>`,
        and `Add-VMDvdDrive -Path <seed.iso>`.
   - Verifies VM is `Off` (`"stopped"`) and returns `scaleset.Result`.
2. **`Start`**: Verifies `VM.Notes` ownership, calls `Start-VM -Name <vm>`, and
   returns `obs.Status == "running"`.
3. **`PrepareGuestSSH` (`ResolveGuestSSH`)**: Discovers guest IPv4 via
   `Get-VMNetworkAdapter -VMName <vm>` (filtering `169.254.*` and loopback,
   retrying until Hyper-V KVP reports an IPv4). Connects directly on External
   vSwitches (`External-2.5GbE`) or opens a local `ssh -N -L` tunnel through the
   Hyper-V host for `Default Switch` NAT (`ssh_tunnel: true`, torn down via
   `GuestSSHTarget.Close`).
4. **`Stop`**: Validates fresh `scaleset.IdleProof` (`Drained && NoActiveJob`,
   `ObservedAt` within 30s) and `VM.Notes` ownership, then executes
   `Stop-VM -Name <vm> -TurnOff -Force`.
5. **`Destroy`**: Validates `scaleset.DestroyProof` (fresh `IdleProof`,
   `ApprovalID`, `RunnerDeregistered`, `StateReconciled`, `ExpectedConfigDigest`,
   `obs.Status == "stopped"`) and `VM.Notes` ownership, then runs
   `Remove-VM -Name <vm> -Force`, deletes differencing `.vhdx`, seed `.iso`, and
   empty `<vm_dir>\<vm>`, and evicts cached host/SSH state.

### VM Ownership Metadata (`VM.Notes`)

Hyper-V lacks ARM-style tags, so the driver writes canonical JSON in `VM.Notes`:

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

**Hard safety invariant:** `Stop`, `Destroy`, `Reconcile`, `ReapOrphans`, and
`ReapByJobID` MUST parse `VM.Notes` and verify `managed_by == "ra8-ci"`. Any VM
missing that marker returns `scaleset.ErrConflict` and is never mutated.

---

## 5. Desktop Gaming & Apollo/Moonlight Drain Preemption Policy

Both `infra/hyperv/check-desktop-drain.ps1` and the driver's inline fallback
(`buildInlineProbeScript` in `ssh_executor.go`) evaluate five signals and set
`draining: true` with structured reason codes if **any** fires:

1. **`drain_sentinel`**: Presence of `D:\Hyper-V\.drain` (or `<vhd_dir>\..\.drain`).
2. **`apollo_streaming`**: Apollo XML endpoint (`http://127.0.0.1:47989/serverinfo`)
   reports `SUNSHINE_SERVER_BUSY` or non-zero `currentgame`, or active
   `sunshine`/`apollo` UDP endpoints exist on ports `47998-48000`.
3. **`active_game`**: `HKCU:\Software\Valve\Steam` `RunningAppID > 0`, or a
   running process path under `\steamapps\common\` or matching
   `host.drain_processes` (case-insensitive).
4. **`low_free_memory`**: `free_memory_mb` below `MinFreeMemoryMB` (default `4096 MB`).
5. **`low_free_disk`**: `free_disk_gb` on VHD volume below `host.max_disk_gb` (default `20 GB`).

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

**Scheduler behavior on drain:** `AvailableSlots` counts `0` for draining hosts
and `Clone` skips them while scheduling normally on healthy peers. Existing
in-flight VMs finish cooperatively (non-destructive preemption) unless
force-terminated; draining/failed hosts enter `cooldown_seconds` to prevent
thrashing.

---

## 6. Zero-Trust Peer Contributor Architecture (`role: "peer"`)

- **No inbound Admin SSH:** `ResolveConfig` rejects `role: "peer"` with
  `transport: "ssh"`.
- **Outbound pull agent (`ra8-hyperv-agent`):** Connects outbound over HTTPS
  (mTLS or scoped short-lived bearer token) to a peer-broker endpoint on
  `ra8ci-plane`. Tailscale ACLs (`tag:ra8-peer-runner`) restrict peers to the
  peer-broker HTTPS port and GitHub Actions only -- denying OpenBao (`k3s-pve`),
  Proxmox (`pve`), `dev`, `star` (HIL), and `ra8ci-plane` Postgres/admin ports.
- **Local privilege scoping:** Agent touches only `ra8-hv-`-prefixed VMs with
  `managed_by: "ra8-ci"` under its configured `vhd_dir`/`vm_dir`, verifies
  pinned `.vhdx` SHA-256 digests, enforces local caps (`max_vcpus`,
  `max_memory_mb`, `max_disk_gb`, `max_concurrent_vms`), pauses on user
  activity, and runs an autonomous local reaper at `max_run_duration` (default
  `60m`).

### Credential & Workload Isolation

Complementing repo-scoped scale sets (`0034_repo_scoped_scale_sets.sql`) and
workflow-ref HIL scrubbing (`/run/ra8-ci-hil`, `/etc/ra8-ci/hil-upload-ca.crt`
in `engine/internal/cli/github_controller_bootstrap.go`):

| Guard | Enforcement |
|---|---|
| `host.allow_privileged_hil` | Forced `false` on every `role: "peer"` host (`ErrInvalid` if `true`). |
| `provider_config.trusted_only` | Set `true` on `main`, release, or HIL scale sets (`ErrInvalid` if any `role: "peer"` host is configured). |
| Dedicated peer scale set | Register peers as a separate scale set (e.g., `ra8ci-linux-peer`) targeted only by unprivileged PR jobs. |

---

## 7. Failure Modes, Cancel Reaping, & Reconciliation

- **Mid-provision cancel reaping:** Complementing engine `JobCompleted(cancelled)`
  expiration and `DefaultPostBootIdleTimeout = 2m`, every VM's `VM.Notes`
  carries `reservation_id`, `creation_operation_id`, `run_id`, and `job_id`.
  `ReapByJobID(ctx, jobID)` immediately powers off and deletes matching
  `managed_by: "ra8-ci"` VMs and disk/ISO artifacts; context cancellation during
  `CreateDiffVM` rolls back partial artifacts via `context.WithoutCancel(ctx)`.
- **`Reconcile(ctx, operationID, identity, kind, providerTaskID)`:**
  - `"clone"`: Verifies matching `(reservation_id, creation_operation_id)`,
    turns off if running, returns `AlreadySatisfied: true`.
  - `"start"`: Starts idempotently if `"stopped"` (e.g., after Windows Update
    reboot); returns `ErrSettling` if transitioning.
  - `"stop"`: Returns `AlreadySatisfied: true` if absent/`"stopped"`; powers off
    idempotently when interrupted without a provider task ID.
  - `"destroy"`: Returns `ErrSettling` if still present; when absent, sweeps
    leftover differencing `.vhdx` and seed `.iso` and clears cached state.
- **`ReapOrphans(ctx, maxAge)`:** Scans all configured hosts for
  `managed_by: "ra8-ci"` VMs older than `maxAge` (default
  `orphan_max_age_seconds: 1800`) and unattached `name_prefix`-matching `.vhdx`
  / `.iso` files older than `maxAge`. Never touches `Templates\` or non-`ra8-ci`
  VMs/files.

---

## 8. Go Interface, Config Contract & PowerShell Safety

### Registration & `labsupply.Driver` Seam

- Package: `github.com/bsikar/ra8-ci/tools/ra8-ci-adapter/hyperv` (registered via
  `labsupply.Register("hyperv", Driver{})` and blank-imported in
  `tools/ra8-ci-adapter/ra8-ci/main.go`).
- `Driver.Gather` returns `labsupply.Runtime` with `DirectProvision: true`,
  `OperationTimeout` (default `300s`), `InstanceAllowed`,
  `SetReservationSSHPublicKey`, `PrepareGuestSSH` (`Client.ResolveGuestSSH`),
  `AvailableSlots`, and no-op `Network` `Up`/`Down` (`Present` delegates to
  `Client.NetworkPresent`).
- `Client` implements `scaleset.Controller` (`Get`, `Clone`, `Start`, `Stop`,
  `Destroy`, `Reconcile`, `GetTemplate`, `OccupiedInstances`, `NetworkPresent`,
  `ClearInheritedProtection`).

### Config & `HostExecutor` Contract

```go
type HostConfig struct {
	Name               string   `json:"name"`
	Role               string   `json:"role"`                // windows_server | desktop_pro | peer
	Transport          string   `json:"transport,omitempty"` // ssh | pull_agent
	SSHHost            string   `json:"ssh_host,omitempty"`
	SSHPort            int      `json:"ssh_port,omitempty"`
	SSHUser            string   `json:"ssh_user,omitempty"`
	SSHIdentityFile    string   `json:"ssh_identity_file,omitempty"`
	SSHKnownHostsFile  string   `json:"ssh_known_hosts_file,omitempty"`
	SSHTunnel          bool     `json:"ssh_tunnel,omitempty"`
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
	SandboxScript      string   `json:"sandbox_script,omitempty"`
	DrainProcesses     []string `json:"drain_processes,omitempty"`
	AllowedGuestOS     []string `json:"allowed_guest_os,omitempty"`
	AllowPrivilegedHIL bool     `json:"allow_privileged_hil,omitempty"`
	Disabled           bool     `json:"disabled,omitempty"`
}

type ProviderConfig struct {
	PoolName                string                      `json:"pool_name,omitempty"`
	GuestOS                 string                      `json:"guest_os"`
	AllowedGuestOS          []string                    `json:"allowed_guest_os,omitempty"`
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
	Instances               map[string]InstanceOverride `json:"instances,omitempty"` // Name, RunnerName, UserName, Cores, MemoryMB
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

Supporting executor data types:

| Type | Fields |
|---|---|
| `HostStatus` | Matches the Drain-Check JSON contract in Section 5 (`host`, `role`, `draining`, `reasons`, `apollo_streaming`, `active_games`, `free_memory_mb`, `free_disk_gb`, `running_vm_count`, `checked_at`). |
| `TemplateInfo` | `path`, `exists`, `read_only`, `size_bytes`, `sha256` |
| `HostVM` | `name`, `id`, `state`, `processor_count`, `memory_mb`, `notes`, `vhd_paths`, `dvd_paths`, `ipv4_addresses` |
| `CreateVMRequest` | `Name`, `Generation`, `Cores`, `MemoryMB`, `VSwitch`, `ParentVHDPath`, `DiffVHDPath`, `VMDir`, `SeedISOPath`, `GuestOS`, `UserName`, `SSHPublicKey`, `SecureBootTemplate`, `NotesJSON` |
| `VMArtifacts` | `DiffVHDPath`, `SeedISOPath`, `VMDir` |
| `OrphanFile` | `path`, `modified_at`, `size_bytes` |

### PowerShell Command Safety Contract

All `SSHPowerShellExecutor` commands MUST satisfy:

1. **Zero-stdin framing:** `ssh -T -n -o BatchMode=yes -o ConnectTimeout=10 ...`
   with `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand <UTF16LE-Base64>`
   (auto-gzipped via `IO.Compression.GZipStream` + `[ScriptBlock]::Create(...)`
   when over threshold to stay below `cmd.exe`'s 8,191-char cap).
2. **Strict validation & path confinement:** Reject invalid VM names
   (`scaleset.ValidVMName`), Windows paths containing traversal/shell metachars
   (`..`, `;`, `|`, `&`, `` ` ``, `$`, quotes, control chars), invalid SSH keys
   (`validSSHPublicKey`), or invalid switch/user/SHA-256 values. `DestroyVM` and
   `RemoveFile` enforce strict child confinement under `VHDDir\`, `SeedDir\`,
   `VMDir\` and refuse to touch `TemplatePath`.
3. **Single-quoted literals:** Embed all validated strings and payloads
   (`NotesJSON`, `meta-data`, `user-data`) strictly inside single-quoted
   PowerShell literals (`'` doubled to `''`).
4. **Deterministic JSON stdout:** End every script with
   `ConvertTo-Json -Compress -Depth 6` under `$ErrorActionPreference = 'Stop'`
   and `$ProgressPreference = 'SilentlyContinue'`.

### Example `provider_config` Blocks

**Canonical Single Consumer Windows 11 Pro Host (`desktop_pro`):**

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

**Mixed Fleet delta (2 `windows_server` + 1 `desktop_pro`):** Set
`"template_source_url": "https://artifacts.example.invalid/hyperv/ra8-debian12-base.vhdx"`,
raise pool caps (`"max_concurrent_vms": 10`, `"max_total_vcpus": 40`), and add
server entries at `"priority": 10` ahead of `"win"` (`"priority": 50`):

```json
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
}
```

**Zero-Trust Peer Contributor delta (untrusted PR scale set only):** Set
`"trusted_only": false`, `"slot_prefix": "peer-"`, and use `pull_agent` host
entries:

```json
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
```

---

## 9. Multi-Tier Priority Overflow & Default Switch Sandboxing

Controller JSON configs declare ascending-priority `overflow_tiers` (or
`fallback_config_files`, backward compatible with `fallback_config_file`) across
the hierarchy in [`CI_FLEET.md`](CI_FLEET.md#1-multi-tier-compute-hierarchy):

```json
"overflow_tiers": [
  { "config_file": "/etc/ra8-ci/controller-ra8-firmware-proxmox.json", "priority": 10, "max_concurrent_vms": 4 },
  { "config_file": "/etc/ra8-ci/controller-ra8-firmware-hyperv.json",  "priority": 20, "max_concurrent_vms": 2 }
]
```

Dispatch honors live `AvailableSlots` (skipping draining/unreachable hosts),
cascades on capacity races, isolates HIL refs, and fans out reconcile/reap
passes across tiers. For guests on `Default Switch`:

- **Two-layer sandbox & Ansible provisioning:** see
  [`infra/hyperv/README.md`](../infra/hyperv/README.md) (`configure-default-switch-sandbox.ps1`,
  `apply-guest-sandbox.ps1`, `infra/ansible/playbooks/hyperv-host.yml`).
- **Bootstrap SSH tunneling:** set `"ssh_tunnel": true` and pin
  `"ssh_known_hosts_file"` on `HostConfig` to tunnel through the Hyper-V host.
- **Plane firewall allowlist:** set `PLANE_HYPERV_SSH_ENDPOINTS` in root-only
  `0600` `/etc/ra8-ci/plane-network.env` (`infra/proxmox/plane/ra8ci_plane_firewall.py`)
  for narrow plane-to-Hyper-V TCP/22 egress.

---

## 10. Future Extensions

1. **Hyper-V GPU-P (GPU Partitioning):** Optional `gpu_partition` host setting
   (`Add-VMGpuPartitionAdapter` + `Set-VMGpuPartitionAdapter`) on consumer GPUs on
   `desktop_pro` hosts while preserving Apollo/gaming drain preemption.
2. **Windows Ephemeral Runner Templates:** Sysprep'd Windows Server 2025 /
   Windows 11 golden `.vhdx` + unattended OpenSSH seed ISO in `infra/hyperv/`.
3. **`ra8-hyperv-agent` Broker Implementation:** Outbound pull broker on
   `ra8ci-plane` + `PeerAgentExecutor` HTTP client without changing scheduler,
   capacity, or lifecycle code.

---

## See Also

- [`docs/INFRASTRUCTURE.md`](INFRASTRUCTURE.md) -- overall lab estate and private inventory boundary
- [`infra/hyperv/README.md`](../infra/hyperv/README.md) -- host scripts (`prepare-template.ps1`, `new-nocloud-iso.ps1`, `check-desktop-drain.ps1`, `smoke-test-e2e.ps1`, sandbox scripts) and Ansible role
- `engine/labsupply/labsupply.go`, `engine/scaleset/{controller,provider}.go`, `tools/ra8-ci-adapter/hyperv/` -- Go driver & controller interfaces
