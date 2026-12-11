// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hyperv

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/bsikar/ra8-ci/engine/scaleset"
)

const (
	notFoundSentinel         = "RA8HV_NOT_FOUND"
	maxDirectEncodedCmdChars = 5500
	maxTotalEncodedCmdChars  = 7800
)

// CommandRunner abstracts subprocess execution so SSHPowerShellExecutor can be
// unit-tested deterministically without spawning a live ssh client.
type CommandRunner interface {
	Run(ctx context.Context, name string, args ...string) (stdout, stderr []byte, err error)
}

type execCommandRunner struct{}

func (execCommandRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

// SSHPowerShellExecutor executes Hyper-V PowerShell cmdlets over OpenSSH on
// trusted Windows hosts using UTF-16LE Base64 -EncodedCommand framing.
type SSHPowerShellExecutor struct {
	Runner CommandRunner
}

func defaultExecutorFactory(host HostConfig) (HostExecutor, error) {
	switch TransportKind(host.Transport) {
	case TransportSSH:
		return &SSHPowerShellExecutor{}, nil
	case TransportPullAgent:
		return &PeerAgentExecutor{}, nil
	default:
		return nil, fmt.Errorf("%w: unsupported transport %q for host %q", ErrInvalid, host.Transport, host.Name)
	}
}

// encodePowerShellCommand encodes a PowerShell script as UTF-16LE Base64 for
// powershell.exe -EncodedCommand, eliminating cmd.exe and POSIX shell quoting.
func encodePowerShellCommand(script string) string {
	units := utf16.Encode([]rune(script))
	raw := make([]byte, len(units)*2)
	for i, u := range units {
		binary.LittleEndian.PutUint16(raw[i*2:], u)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// encodePowerShellTransport encodes script for powershell.exe -EncodedCommand
// without relying on stdin (which Windows OpenSSH cmd.exe intermittently drops).
// Large scripts are gzip-compressed so the final command stays safely beneath
// Windows cmd.exe's 8,191-character command-line limit.
func encodePowerShellTransport(script string) (string, error) {
	direct := encodePowerShellCommand(script)
	if len(direct) <= maxDirectEncodedCmdChars {
		return direct, nil
	}
	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return "", fmt.Errorf("%w: init gzip writer: %v", ErrInvalid, err)
	}
	if _, err := gz.Write([]byte(script)); err != nil {
		_ = gz.Close()
		return "", fmt.Errorf("%w: compress PowerShell script: %v", ErrInvalid, err)
	}
	if err := gz.Close(); err != nil {
		return "", fmt.Errorf("%w: close gzip writer: %v", ErrInvalid, err)
	}
	gzB64 := base64.StdEncoding.EncodeToString(buf.Bytes())
	wrapper := fmt.Sprintf("$m=New-Object IO.MemoryStream(,[Convert]::FromBase64String('%s'));$g=New-Object IO.Compression.GZipStream($m,[IO.Compression.CompressionMode]::Decompress);$r=New-Object IO.StreamReader($g,[Text.Encoding]::UTF8);&([ScriptBlock]::Create($r.ReadToEnd()))", gzB64)
	encoded := encodePowerShellCommand(wrapper)
	if len(encoded) > maxTotalEncodedCmdChars {
		return "", fmt.Errorf("%w: encoded PowerShell command length %d exceeds Windows cmd.exe safety cap %d",
			ErrInvalid, len(encoded), maxTotalEncodedCmdChars)
	}
	return encoded, nil
}

// psSingleQuote wraps s in a PowerShell single-quoted literal.
func psSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func buildCommonSSHOptions(host HostConfig) []string {
	args := []string{
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=10",
		"-o", "ServerAliveInterval=15",
		"-o", "ServerAliveCountMax=3",
	}
	if host.SSHPort > 0 && host.SSHPort != defaultHostSSHPort {
		args = append(args, "-p", strconv.Itoa(host.SSHPort))
	}
	if host.SSHIdentityFile != "" {
		args = append(args, "-i", host.SSHIdentityFile, "-o", "IdentitiesOnly=yes")
	}
	if host.SSHKnownHostsFile != "" {
		args = append(args, "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+host.SSHKnownHostsFile)
	}
	return args
}

func sshTargetAddress(host HostConfig) string {
	if host.SSHUser != "" {
		return host.SSHUser + "@" + host.SSHHost
	}
	return host.SSHHost
}

func buildSSHArgs(host HostConfig, encodedCmd string) []string {
	args := []string{"-T", "-n"}
	args = append(args, buildCommonSSHOptions(host)...)
	args = append(args, sshTargetAddress(host),
		"powershell.exe",
		"-NoProfile",
		"-NonInteractive",
		"-ExecutionPolicy", "Bypass",
		"-EncodedCommand", encodedCmd,
	)
	return args
}

func buildSSHTunnelArgs(host HostConfig, localPort int, guestIP string, guestPort int) []string {
	args := []string{
		"-N",
		"-T",
		"-o", "ExitOnForwardFailure=yes",
		"-L", fmt.Sprintf("127.0.0.1:%d:%s:%d", localPort, guestIP, guestPort),
	}
	args = append(args, buildCommonSSHOptions(host)...)
	args = append(args, sshTargetAddress(host))
	return args
}

func reserveLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || addr.Port <= 0 {
		return 0, errors.New("allocate local TCP tunnel port")
	}
	return addr.Port, nil
}

func openGuestSSHTunnel(ctx context.Context, host HostConfig, guestIP string, guestPort int) (int, func(), error) {
	localPort, err := reserveLoopbackPort()
	if err != nil {
		return 0, nil, fmt.Errorf("reserve local SSH tunnel port: %w", err)
	}
	args := buildSSHTunnelArgs(host, localPort, guestIP, guestPort)
	cmd := exec.Command("ssh", args...)
	var stderr bytes.Buffer
	cmd.Stdout = io.Discard
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return 0, nil, fmt.Errorf("start SSH tunnel to %s via %s: %w", guestIP, host.Name, err)
	}
	exitCh := make(chan error, 1)
	go func() { exitCh <- cmd.Wait() }()

	closeFn := func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-exitCh
	}

	readyDeadline := time.NewTimer(15 * time.Second)
	defer readyDeadline.Stop()
	poll := time.NewTicker(100 * time.Millisecond)
	defer poll.Stop()
	tunnelAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(localPort))
	for {
		select {
		case <-ctx.Done():
			closeFn()
			return 0, nil, ctx.Err()
		case waitErr := <-exitCh:
			return 0, nil, fmt.Errorf("SSH tunnel to %s via %s exited early: %v (%s)",
				guestIP, host.Name, waitErr, strings.TrimSpace(stderr.String()))
		case <-readyDeadline.C:
			closeFn()
			return 0, nil, fmt.Errorf("SSH tunnel to %s via %s did not bind %s in time",
				guestIP, host.Name, tunnelAddr)
		case <-poll.C:
			conn, dialErr := net.DialTimeout("tcp", tunnelAddr, 200*time.Millisecond)
			if dialErr == nil {
				_ = conn.Close()
				return localPort, closeFn, nil
			}
		}
	}
}

func (e *SSHPowerShellExecutor) runner() CommandRunner {
	if e != nil && e.Runner != nil {
		return e.Runner
	}
	return execCommandRunner{}
}

func (e *SSHPowerShellExecutor) runPS(ctx context.Context, host HostConfig, script string) ([]byte, error) {
	if TransportKind(host.Transport) != TransportSSH {
		return nil, fmt.Errorf("%w: SSHPowerShellExecutor refused non-ssh host %q (transport=%q)", ErrDenied, host.Name, host.Transport)
	}
	if HostRole(host.Role) == RolePeer {
		return nil, fmt.Errorf("%w: SSHPowerShellExecutor refused peer host %q", ErrDenied, host.Name)
	}
	wrapped := "$ErrorActionPreference = 'Stop'\n$ProgressPreference = 'SilentlyContinue'\n" + script
	encoded, err := encodePowerShellTransport(wrapped)
	if err != nil {
		return nil, err
	}
	args := buildSSHArgs(host, encoded)
	stdout, stderr, err := e.runner().Run(ctx, "ssh", args...)
	outTrimmed := bytes.TrimSpace(stdout)
	errStr := strings.TrimSpace(string(stderr))
	if bytes.Contains(outTrimmed, []byte(notFoundSentinel)) || strings.Contains(errStr, notFoundSentinel) {
		return nil, fmt.Errorf("%w: resource not found on host %s", ErrNotFound, host.Name)
	}
	if err != nil {
		lower := strings.ToLower(errStr + " " + string(outTrimmed))
		if strings.Contains(lower, "permission denied") || strings.Contains(lower, "access is denied") || strings.Contains(lower, "unauthorized") {
			return nil, fmt.Errorf("%w: ssh/hyperv host %s: %v (%s)", ErrDenied, host.Name, err, errStr)
		}
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%w: host %s cancelled: %v", ErrUnavailable, host.Name, ctx.Err())
		}
		return nil, fmt.Errorf("%w: ssh/hyperv host %s failed: %v (stderr=%s)", ErrUnavailable, host.Name, err, errStr)
	}
	return extractJSONPayload(outTrimmed), nil
}

// extractJSONPayload trims any UTF-8 BOM or non-JSON leading banner lines from
// PowerShell stdout and returns the final JSON value line/payload.
func extractJSONPayload(raw []byte) []byte {
	trimmed := bytes.TrimPrefix(bytes.TrimSpace(raw), []byte{0xEF, 0xBB, 0xBF})
	if len(trimmed) == 0 {
		return trimmed
	}
	if trimmed[0] == '{' || trimmed[0] == '[' {
		return trimmed
	}
	lines := bytes.Split(trimmed, []byte("\n"))
	for i := len(lines) - 1; i >= 0; i-- {
		line := bytes.TrimSpace(lines[i])
		if len(line) > 0 && (line[0] == '{' || line[0] == '[') {
			return line
		}
	}
	return trimmed
}

// unmarshalArrayOrSingle handles Windows PowerShell 5.1 ConvertTo-Json, which
// emits a single JSON object instead of a 1-element array when a pipeline has 1 item.
func unmarshalArrayOrSingle[T any](raw []byte) ([]T, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	if trimmed[0] == '[' {
		var list []T
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, fmt.Errorf("%w: decode JSON array: %v", ErrProtocol, err)
		}
		return list, nil
	}
	var single T
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return nil, fmt.Errorf("%w: decode JSON object: %v", ErrProtocol, err)
	}
	return []T{single}, nil
}

// ProbeHost queries host health, free RAM/disk, running VMs, and desktop drain state.
func (e *SSHPowerShellExecutor) ProbeHost(ctx context.Context, host HostConfig) (HostStatus, error) {
	var script string
	if host.DrainCheckScript != "" {
		if !validateWindowsPath(host.DrainCheckScript) {
			return HostStatus{}, fmt.Errorf("%w: invalid drain_check_script %q", ErrInvalid, host.DrainCheckScript)
		}
		driveLetter := strings.ToUpper(host.VHDDir[:1])
		sentinelPath := windowsParentDir(host.VHDDir) + `\.drain`
		extraArgs := ""
		if len(host.DrainProcesses) > 0 {
			quoted := make([]string, 0, len(host.DrainProcesses))
			for _, p := range host.DrainProcesses {
				quoted = append(quoted, psSingleQuote(p))
			}
			extraArgs = " -ExtraProcessNames @(" + strings.Join(quoted, ",") + ")"
		}
		script = fmt.Sprintf(`
if (-not (Test-Path -LiteralPath %s)) { throw "drain script missing" }
& %s -HostName %s -Role %s -SentinelPath %s -DiskDrive %s -MinFreeDiskGB %d%s
`, psSingleQuote(host.DrainCheckScript), psSingleQuote(host.DrainCheckScript),
			psSingleQuote(host.Name), psSingleQuote(host.Role), psSingleQuote(sentinelPath),
			psSingleQuote(driveLetter), host.MaxDiskGB, extraArgs)
	} else {
		script = buildInlineProbeScript(host)
	}
	raw, err := e.runPS(ctx, host, script)
	if err != nil {
		return HostStatus{}, err
	}
	var status HostStatus
	if err := json.Unmarshal(raw, &status); err != nil {
		return HostStatus{}, fmt.Errorf("%w: parse HostStatus from %s: %v", ErrProtocol, host.Name, err)
	}
	if status.Host == "" {
		status.Host = host.Name
	}
	if status.Role == "" {
		status.Role = host.Role
	}
	return status, nil
}

func buildInlineProbeScript(host HostConfig) string {
	drainProcs := make([]string, 0, len(host.DrainProcesses))
	for _, p := range host.DrainProcesses {
		drainProcs = append(drainProcs, psSingleQuote(strings.ToLower(p)))
	}
	drainProcArray := "@(" + strings.Join(drainProcs, ",") + ")"
	sentinelPath := windowsParentDir(host.VHDDir) + `\.drain`
	driveLetter := strings.ToUpper(host.VHDDir[:1])
	checkInteractive := "false"
	if HostRole(host.Role) == RoleDesktopPro {
		checkInteractive = "true"
	}
	return fmt.Sprintf(`
$reasons = [System.Collections.Generic.List[string]]::new()
$activeGames = [System.Collections.Generic.List[string]]::new()
$apolloStreaming = $false
$sentinel = %s
if (Test-Path -LiteralPath $sentinel) {
  $reasons.Add('drain_sentinel')
}
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$freeMemMB = [int]([math]::Floor($os.FreePhysicalMemory / 1024))
$vol = Get-PSDrive -Name %s -PSProvider FileSystem -ErrorAction SilentlyContinue
$freeDiskGB = if ($vol) { [int]([math]::Floor($vol.Free / 1GB)) } else { 0 }
$runningVMs = @(Get-VM -ErrorAction SilentlyContinue | Where-Object { $_.State -eq 'Running' }).Count
if ($freeDiskGB -lt %d) {
  $reasons.Add('low_free_disk')
}
$checkInteractive = $%s
$extraProcs = %s
if ($checkInteractive) {
  try {
    $resp = Invoke-RestMethod -Uri 'http://127.0.0.1:47989/serverinfo' -TimeoutSec 2 -ErrorAction Stop
    if ($resp -and $resp.root) {
      $st = [string]$resp.root.state
      $cg = [string]$resp.root.currentgame
      $cu = [string]$resp.root.currentgameuuid
      if ($st -eq 'SUNSHINE_SERVER_BUSY' -or ($cg -and $cg -ne '0') -or $cu) {
        $apolloStreaming = $true
      }
    }
  } catch {}
  if (-not $apolloStreaming) {
    $apolloPids = @(Get-Process -Name 'sunshine','apollo' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id)
    if ($apolloPids.Count -gt 0) {
      $udp = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object { $apolloPids -contains $_.OwningProcess -and $_.LocalPort -ge 47998 -and $_.LocalPort -le 48000 })
      if ($udp.Count -gt 0) { $apolloStreaming = $true }
    }
  }
  if ($apolloStreaming) { $reasons.Add('apollo_streaming') }
  try {
    $sk = Get-ItemProperty -Path 'HKCU:\Software\Valve\Steam' -ErrorAction SilentlyContinue
    if ($sk -and $null -ne $sk.PSObject.Properties['RunningAppID'] -and [int]$sk.RunningAppID -gt 0) {
      $activeGames.Add(('steam_appid:' + [int]$sk.RunningAppID))
    }
  } catch {}
}
if ($checkInteractive -or $extraProcs.Count -gt 0) {
  $ignored = @('steam.exe','steamwebhelper.exe','gameoverlayui.exe','steamerrorreporter.exe','crashhandler.exe','crashhandler64.exe')
  $procs = Get-CimInstance -ClassName Win32_Process -Property Name, ExecutablePath -ErrorAction SilentlyContinue
  foreach ($p in $procs) {
    $exe = if ($p.ExecutablePath) { $p.ExecutablePath.ToLowerInvariant() } else { '' }
    $pname = if ($p.Name) { $p.Name.ToLowerInvariant() } else { '' }
    $stem = [System.IO.Path]::GetFileNameWithoutExtension($pname)
    if ($checkInteractive -and ($ignored -notcontains $pname) -and ($exe -like '*\steamapps\common\*' -or $exe -like '*\epic games\*' -or $exe -like '*\gog galaxy\games\*')) {
      if (-not $activeGames.Contains($p.Name)) { $activeGames.Add($p.Name) }
    }
    if ($extraProcs -contains $pname -or $extraProcs -contains $stem) {
      if (-not $activeGames.Contains($p.Name)) { $activeGames.Add($p.Name) }
    }
  }
  if ($activeGames.Count -gt 0) {
    $reasons.Add('active_game')
  }
}
[pscustomobject]@{
  host = %s
  role = %s
  draining = ($reasons.Count -gt 0)
  reasons = @($reasons)
  apollo_streaming = $apolloStreaming
  active_games = @($activeGames)
  free_memory_mb = $freeMemMB
  free_disk_gb = $freeDiskGB
  running_vm_count = $runningVMs
  checked_at = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
} | ConvertTo-Json -Compress -Depth 4
`, psSingleQuote(sentinelPath), psSingleQuote(driveLetter), host.MaxDiskGB, checkInteractive, drainProcArray, psSingleQuote(host.Name), psSingleQuote(host.Role))
}

// VerifyTemplate verifies golden VHDX presence, ReadOnly protection, and SHA-256.
func (e *SSHPowerShellExecutor) VerifyTemplate(ctx context.Context, host HostConfig, expectedSHA256 string) (TemplateInfo, error) {
	if !validateWindowsPath(host.TemplatePath) || !sha256HexRegexp.MatchString(strings.ToLower(expectedSHA256)) {
		return TemplateInfo{}, fmt.Errorf("%w: invalid template path or expected SHA-256", ErrInvalid)
	}
	script := fmt.Sprintf(`
$p = %s
if (-not (Test-Path -LiteralPath $p)) {
  [pscustomobject]@{ path = $p; exists = $false; read_only = $false; size_bytes = 0; sha256 = '' } | ConvertTo-Json -Compress
  exit 0
}
$fi = Get-Item -LiteralPath $p
$sidecar = $p + '.sha256'
$hash = ''
if (Test-Path -LiteralPath $sidecar) {
  $raw = (Get-Content -LiteralPath $sidecar -Raw).Trim()
  if ($raw -match '^([0-9a-fA-F]{64})\s+(\d+)\s+(\d+)\s*$') {
    $cand = $Matches[1].ToLowerInvariant()
    if (([int64]$Matches[2] -eq $fi.Length) -and ([int64]$Matches[3] -eq $fi.LastWriteTimeUtc.Ticks)) {
      $hash = $cand
    }
  }
}
if (-not $hash) {
  $hash = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()
}
[pscustomobject]@{
  path = $p
  exists = $true
  read_only = [bool]$fi.IsReadOnly
  size_bytes = [int64]$fi.Length
  sha256 = $hash
} | ConvertTo-Json -Compress
`, psSingleQuote(host.TemplatePath))
	raw, err := e.runPS(ctx, host, script)
	if err != nil {
		return TemplateInfo{}, err
	}
	var info TemplateInfo
	if err := json.Unmarshal(raw, &info); err != nil {
		return TemplateInfo{}, fmt.Errorf("%w: parse TemplateInfo from %s: %v", ErrProtocol, host.Name, err)
	}
	return info, nil
}

// SwitchPresent reports whether switchName exists in Hyper-V on host.
func (e *SSHPowerShellExecutor) SwitchPresent(ctx context.Context, host HostConfig, switchName string) (bool, error) {
	if !vswitchRegexp.MatchString(switchName) {
		return false, fmt.Errorf("%w: invalid vswitch name %q", ErrInvalid, switchName)
	}
	script := fmt.Sprintf(`
$sw = Get-VMSwitch -Name %s -ErrorAction SilentlyContinue
[pscustomobject]@{ present = ($null -ne $sw) } | ConvertTo-Json -Compress
`, psSingleQuote(switchName))
	raw, err := e.runPS(ctx, host, script)
	if err != nil {
		return false, err
	}
	var resp struct {
		Present bool `json:"present"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return false, fmt.Errorf("%w: parse SwitchPresent from %s: %v", ErrProtocol, host.Name, err)
	}
	return resp.Present, nil
}

const psVMProjection = `
function Convert-Ra8VM($vm) {
  $vhds = @(Get-VMHardDiskDrive -VMName $vm.Name -ErrorAction SilentlyContinue | Where-Object { $_.Path } | ForEach-Object { [string]$_.Path })
  $dvds = @(Get-VMDvdDrive -VMName $vm.Name -ErrorAction SilentlyContinue | Where-Object { $_.Path } | ForEach-Object { [string]$_.Path })
  $ips = @(Get-VMNetworkAdapter -VMName $vm.Name -ErrorAction SilentlyContinue | ForEach-Object { $_.IPAddresses } | Where-Object { $_ -and $_ -match '^\d+\.\d+\.\d+\.\d+$' })
  [pscustomobject]@{
    name = [string]$vm.Name
    id = [string]$vm.Id
    state = [string]$vm.State
    processor_count = [int]$vm.ProcessorCount
    memory_mb = [int]([math]::Round($vm.MemoryStartup / 1MB))
    notes = [string]$vm.Notes
    vhd_paths = $vhds
    dvd_paths = $dvds
    ipv4_addresses = $ips
  }
}
`

// ListManagedVMs returns all Hyper-V VMs on host carrying JSON Notes metadata.
func (e *SSHPowerShellExecutor) ListManagedVMs(ctx context.Context, host HostConfig) ([]HostVM, error) {
	script := psVMProjection + `
$vms = @(Get-VM -ErrorAction SilentlyContinue | Where-Object { $_.Notes -and $_.Notes.TrimStart().StartsWith('{') } | ForEach-Object { Convert-Ra8VM $_ })
if ($vms.Count -eq 0) { '[]'; exit 0 }
$vms | ConvertTo-Json -Compress -Depth 5
`
	raw, err := e.runPS(ctx, host, script)
	if err != nil {
		return nil, err
	}
	return unmarshalArrayOrSingle[HostVM](raw)
}

// GetVM returns one observed Hyper-V VM by exact name or ErrNotFound.
func (e *SSHPowerShellExecutor) GetVM(ctx context.Context, host HostConfig, vmName string) (HostVM, error) {
	if !scaleset.ValidVMName(vmName) {
		return HostVM{}, fmt.Errorf("%w: invalid VM name %q", ErrInvalid, vmName)
	}
	script := psVMProjection + fmt.Sprintf(`
$vm = Get-VM -Name %s -ErrorAction SilentlyContinue
if ($null -eq $vm) { Write-Output %s; exit 3 }
Convert-Ra8VM $vm | ConvertTo-Json -Compress -Depth 5
`, psSingleQuote(vmName), psSingleQuote(notFoundSentinel))
	raw, err := e.runPS(ctx, host, script)
	if err != nil {
		return HostVM{}, err
	}
	var vm HostVM
	if err := json.Unmarshal(raw, &vm); err != nil {
		return HostVM{}, fmt.Errorf("%w: parse HostVM from %s: %v", ErrProtocol, host.Name, err)
	}
	return vm, nil
}

func buildGuestSandboxBlock(host HostConfig, req CreateVMRequest) string {
	if host.SandboxScript != "" {
		q := psSingleQuote(host.SandboxScript)
		return fmt.Sprintf("if(-not(Test-Path -LiteralPath %s)){throw 'sandbox script missing'};& %s -VMName $vmName -SwitchName $vswitch|Out-Null", q, q)
	}
	if !strings.EqualFold(req.VSwitch, "Default Switch") {
		return ""
	}
	return strings.Join([]string{
		`$gw=(Get-NetIPAddress -InterfaceAlias ("vEthernet ("+$vswitch+")") -AddressFamily IPv4 -ErrorAction Stop|Select-Object -First 1).IPAddress`,
		`if(-not $gw){throw 'Default Switch gateway IPv4 not found'}`,
		`Add-VMNetworkAdapterExtendedAcl -VMName $vmName -Action Allow -Direction Inbound -Protocol UDP -RemoteIPAddress "$gw/32" -RemotePort 67 -LocalPort 68 -Stateful $false -Weight 510|Out-Null`,
		`Add-VMNetworkAdapterExtendedAcl -VMName $vmName -Action Allow -Direction Inbound -Protocol TCP -RemoteIPAddress "$gw/32" -LocalPort 22 -Stateful $true -Weight 500|Out-Null`,
		`Add-VMNetworkAdapterExtendedAcl -VMName $vmName -Action Deny -Direction Inbound -RemoteIPAddress 'ANY' -Weight 1|Out-Null`,
		`Add-VMNetworkAdapterExtendedAcl -VMName $vmName -Action Allow -Direction Outbound -Protocol UDP -RemoteIPAddress '255.255.255.255/32' -RemotePort 67 -Stateful $false -Weight 510|Out-Null`,
		`Add-VMNetworkAdapterExtendedAcl -VMName $vmName -Action Allow -Direction Outbound -Protocol UDP -RemoteIPAddress "$gw/32" -RemotePort 67 -Stateful $false -Weight 509|Out-Null`,
		`Add-VMNetworkAdapterExtendedAcl -VMName $vmName -Action Allow -Direction Outbound -Protocol UDP -RemoteIPAddress "$gw/32" -RemotePort 53 -Stateful $true -Weight 505|Out-Null`,
		`Add-VMNetworkAdapterExtendedAcl -VMName $vmName -Action Allow -Direction Outbound -Protocol TCP -RemoteIPAddress "$gw/32" -RemotePort 53 -Stateful $true -Weight 504|Out-Null`,
		`foreach($r in @(@('10.0.0.0/8',305),@('192.168.0.0/16',304),@('172.16.0.0/12',303),@('100.64.0.0/10',302),@('169.254.0.0/16',301))){Add-VMNetworkAdapterExtendedAcl -VMName $vmName -Action Deny -Direction Outbound -RemoteIPAddress $r[0] -Weight $r[1]|Out-Null}`,
		`Add-VMNetworkAdapterExtendedAcl -VMName $vmName -Action Allow -Direction Outbound -Protocol TCP -RemoteIPAddress 'ANY' -Stateful $true -Weight 100|Out-Null`,
		`Add-VMNetworkAdapterExtendedAcl -VMName $vmName -Action Allow -Direction Outbound -Protocol UDP -RemoteIPAddress 'ANY' -Stateful $true -Weight 99|Out-Null`,
		`Add-VMNetworkAdapterExtendedAcl -VMName $vmName -Action Deny -Direction Outbound -RemoteIPAddress 'ANY' -Weight 1|Out-Null`,
	}, "\n")
}

// CreateDiffVM creates a differencing VHDX, generates a NoCloud seed ISO using
// Windows built-in IMAPI2FS COM, and defines a stopped Gen-2 Hyper-V VM.
func (e *SSHPowerShellExecutor) CreateDiffVM(ctx context.Context, host HostConfig, req CreateVMRequest) (HostVM, error) {
	if err := validateCreateVMRequest(req); err != nil {
		return HostVM{}, err
	}
	metaData := fmt.Sprintf("instance-id: %s\nlocal-hostname: %s\n", req.Name, req.Name)
	userData := buildCloudInitUserData(req.GuestOS, req.Name, req.UserName, req.SSHPublicKey)

	secureBootBlock := ""
	if req.Generation == 2 {
		if req.SecureBootTemplate == "" || req.SecureBootTemplate == "Off" {
			secureBootBlock = fmt.Sprintf("Set-VMFirmware -VMName %s -EnableSecureBoot Off", psSingleQuote(req.Name))
		} else {
			secureBootBlock = fmt.Sprintf("Set-VMFirmware -VMName %s -EnableSecureBoot On -SecureBootTemplate %s",
				psSingleQuote(req.Name), psSingleQuote(req.SecureBootTemplate))
		}
	}

	script := `
if (-not ('Ra8CiIsoWriter' -as [type])) {
Add-Type @'
using System;using System.IO;using System.Runtime.InteropServices;using System.Runtime.InteropServices.ComTypes;
public static class Ra8CiIsoWriter{
public static void WriteToFile(object s,string p){
IStream st=(IStream)s;byte[] b=new byte[65536];IntPtr r=Marshal.AllocCoTaskMem(4);
try{using(FileStream f=new FileStream(p,FileMode.Create,FileAccess.Write,FileShare.None)){
for(;;){st.Read(b,b.Length,r);int n=Marshal.ReadInt32(r);if(n<=0)break;f.Write(b,0,n);}}}
finally{Marshal.FreeCoTaskMem(r);Marshal.ReleaseComObject(st);}}}
'@
}
` + fmt.Sprintf(`
$vmName=%s;$parentVhd=%s;$diffVhd=%s;$vmDir=%s;$seedIso=%s;$vswitch=%s
$notesJson=%s;$meta=%s;$user=%s
$enc=New-Object Text.UTF8Encoding($false)
foreach($d in @((Split-Path -Parent $diffVhd),$vmDir,(Split-Path -Parent $seedIso))){if(-not(Test-Path -LiteralPath $d)){New-Item -ItemType Directory -Force -Path $d|Out-Null}}
$st=Join-Path ([IO.Path]::GetTempPath()) ('ra8-seed-'+[Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $st|Out-Null
$fsi=$null;$res=$null
try{
[IO.File]::WriteAllText((Join-Path $st 'meta-data'),$meta,$enc)
[IO.File]::WriteAllText((Join-Path $st 'user-data'),$user,$enc)
$fsi=New-Object -ComObject IMAPI2FS.MsftFileSystemImage
$fsi.FileSystemsToCreate=3;$fsi.VolumeName='cidata';$fsi.Root.AddTree($st,$false)
$res=$fsi.CreateResultImage()
[Ra8CiIsoWriter]::WriteToFile($res.ImageStream,$seedIso)
}finally{
if($null -ne $res){[void][Runtime.InteropServices.Marshal]::ReleaseComObject($res)}
if($null -ne $fsi){[void][Runtime.InteropServices.Marshal]::ReleaseComObject($fsi)}
Remove-Item -LiteralPath $st -Recurse -Force -ErrorAction SilentlyContinue
}
New-VHD -Path $diffVhd -ParentPath $parentVhd -Differencing|Out-Null
New-VM -Name $vmName -Generation %d -MemoryStartupBytes (%d*1MB) -VHDPath $diffVhd -Path $vmDir -SwitchName $vswitch|Out-Null
Set-VMProcessor -VMName $vmName -Count %d
Set-VMMemory -VMName $vmName -DynamicMemoryEnabled $false -StartupBytes (%d*1MB)
%s
Set-VM -VMName $vmName -AutomaticStartAction Nothing -AutomaticStopAction TurnOff -CheckpointType Disabled -Notes $notesJson
Add-VMDvdDrive -VMName $vmName -Path $seedIso|Out-Null
%s
$vm=Get-VM -Name $vmName
[pscustomobject]@{name=[string]$vm.Name;id=[string]$vm.Id;state=[string]$vm.State;processor_count=[int]$vm.ProcessorCount;memory_mb=[int]([math]::Round($vm.MemoryStartup/1MB));notes=[string]$vm.Notes;vhd_paths=@($diffVhd);dvd_paths=@($seedIso);ipv4_addresses=@()}|ConvertTo-Json -Compress -Depth 4
`,
		psSingleQuote(req.Name),
		psSingleQuote(req.ParentVHDPath),
		psSingleQuote(req.DiffVHDPath),
		psSingleQuote(req.VMDir),
		psSingleQuote(req.SeedISOPath),
		psSingleQuote(req.VSwitch),
		psSingleQuote(req.NotesJSON),
		psSingleQuote(metaData),
		psSingleQuote(userData),
		req.Generation,
		req.MemoryMB,
		req.Cores,
		req.MemoryMB,
		secureBootBlock,
		buildGuestSandboxBlock(host, req),
	)

	raw, err := e.runPS(ctx, host, script)
	if err != nil {
		return HostVM{}, err
	}
	var vm HostVM
	if err := json.Unmarshal(raw, &vm); err != nil {
		return HostVM{}, fmt.Errorf("%w: parse created HostVM from %s: %v", ErrProtocol, host.Name, err)
	}
	return vm, nil
}

func validateCreateVMRequest(req CreateVMRequest) error {
	if !scaleset.ValidVMName(req.Name) {
		return fmt.Errorf("%w: invalid VM name %q", ErrInvalid, req.Name)
	}
	if req.Generation != 1 && req.Generation != 2 {
		return fmt.Errorf("%w: invalid VM generation %d", ErrInvalid, req.Generation)
	}
	if req.Cores < 1 || req.Cores > 128 || req.MemoryMB < 512 {
		return fmt.Errorf("%w: invalid VM sizing cores=%d memory_mb=%d", ErrInvalid, req.Cores, req.MemoryMB)
	}
	if !vswitchRegexp.MatchString(req.VSwitch) {
		return fmt.Errorf("%w: invalid vswitch %q", ErrInvalid, req.VSwitch)
	}
	if !validateWindowsPath(req.ParentVHDPath) || !validateWindowsPath(req.DiffVHDPath) ||
		!validateWindowsPath(req.VMDir) || !validateWindowsPath(req.SeedISOPath) {
		return fmt.Errorf("%w: invalid Windows VM artifact path", ErrInvalid)
	}
	if !scaleset.ValidUserName(req.UserName) || !validSSHPublicKey(req.SSHPublicKey) {
		return fmt.Errorf("%w: invalid guest user or SSH public key", ErrInvalid)
	}
	if req.SecureBootTemplate != "" && !validSecureBootTpl[req.SecureBootTemplate] {
		return fmt.Errorf("%w: unsupported secure_boot_template %q", ErrInvalid, req.SecureBootTemplate)
	}
	if _, err := ParseVMNotes(req.NotesJSON); err != nil {
		return fmt.Errorf("%w: invalid VM notes JSON: %v", ErrInvalid, err)
	}
	return nil
}

func buildCloudInitUserData(guestOS, hostname, userName, sshPubKey string) string {
	if guestOS == "windows" {
		return fmt.Sprintf("#ps1_sysnative\n$ErrorActionPreference = 'Stop'\n$sshDir = 'C:\\ProgramData\\ssh'\nNew-Item -ItemType Directory -Force -Path $sshDir | Out-Null\nSet-Content -Path (Join-Path $sshDir 'administrators_authorized_keys') -Value %s -Encoding Ascii -Force\nRestart-Service sshd -ErrorAction SilentlyContinue\n",
			psSingleQuote(sshPubKey))
	}
	return fmt.Sprintf(`#cloud-config
hostname: %s
manage_etc_hosts: true
ssh_pwauth: false
package_update: false
package_upgrade: false
users:
  - name: %s
    groups: [sudo]
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
    lock_passwd: true
    ssh_authorized_keys:
      - %s
`, hostname, userName, sshPubKey)
}

// StartVM boots a stopped Hyper-V VM and returns its updated HostVM record.
func (e *SSHPowerShellExecutor) StartVM(ctx context.Context, host HostConfig, vmName string) (HostVM, error) {
	if !scaleset.ValidVMName(vmName) {
		return HostVM{}, fmt.Errorf("%w: invalid VM name %q", ErrInvalid, vmName)
	}
	script := psVMProjection + fmt.Sprintf(`
$vm = Get-VM -Name %s -ErrorAction SilentlyContinue
if ($null -eq $vm) { Write-Output %s; exit 3 }
Start-VM -Name %s
$vm = Get-VM -Name %s
Convert-Ra8VM $vm | ConvertTo-Json -Compress -Depth 5
`, psSingleQuote(vmName), psSingleQuote(notFoundSentinel), psSingleQuote(vmName), psSingleQuote(vmName))
	raw, err := e.runPS(ctx, host, script)
	if err != nil {
		return HostVM{}, err
	}
	var vm HostVM
	if err := json.Unmarshal(raw, &vm); err != nil {
		return HostVM{}, fmt.Errorf("%w: parse StartVM response from %s: %v", ErrProtocol, host.Name, err)
	}
	return vm, nil
}

// StopVM stops a Hyper-V VM (using -TurnOff -Force when turnOff is true).
func (e *SSHPowerShellExecutor) StopVM(ctx context.Context, host HostConfig, vmName string, turnOff bool) (HostVM, error) {
	if !scaleset.ValidVMName(vmName) {
		return HostVM{}, fmt.Errorf("%w: invalid VM name %q", ErrInvalid, vmName)
	}
	stopCmd := fmt.Sprintf("Stop-VM -Name %s -Force", psSingleQuote(vmName))
	if turnOff {
		stopCmd = fmt.Sprintf("Stop-VM -Name %s -TurnOff -Force", psSingleQuote(vmName))
	}
	script := psVMProjection + fmt.Sprintf(`
$vm = Get-VM -Name %s -ErrorAction SilentlyContinue
if ($null -eq $vm) { Write-Output %s; exit 3 }
if ($vm.State -ne 'Off') {
  %s
}
$vm = Get-VM -Name %s
Convert-Ra8VM $vm | ConvertTo-Json -Compress -Depth 5
`, psSingleQuote(vmName), psSingleQuote(notFoundSentinel), stopCmd, psSingleQuote(vmName))
	raw, err := e.runPS(ctx, host, script)
	if err != nil {
		return HostVM{}, err
	}
	var vm HostVM
	if err := json.Unmarshal(raw, &vm); err != nil {
		return HostVM{}, fmt.Errorf("%w: parse StopVM response from %s: %v", ErrProtocol, host.Name, err)
	}
	return vm, nil
}

func isStrictChildWindowsPath(path, parentDir string) bool {
	trimmedPath := strings.TrimSpace(path)
	trimmedParent := strings.TrimRight(strings.TrimSpace(parentDir), `\`)
	if !validateWindowsPath(trimmedPath) || !validateWindowsPath(trimmedParent) {
		return false
	}
	lowerPath := strings.ToLower(trimmedPath)
	prefix := strings.ToLower(trimmedParent) + `\`
	return strings.HasPrefix(lowerPath, prefix) && len(lowerPath) > len(prefix)
}

// DestroyVM removes a Hyper-V VM and its ephemeral differencing VHDX and seed ISO.
func (e *SSHPowerShellExecutor) DestroyVM(ctx context.Context, host HostConfig, vmName string, artifacts VMArtifacts) error {
	if !scaleset.ValidVMName(vmName) {
		return fmt.Errorf("%w: invalid VM name %q", ErrInvalid, vmName)
	}
	if artifacts.DiffVHDPath != "" {
		if strings.EqualFold(strings.TrimSpace(artifacts.DiffVHDPath), strings.TrimSpace(host.TemplatePath)) ||
			!isStrictChildWindowsPath(artifacts.DiffVHDPath, host.VHDDir) {
			return fmt.Errorf("%w: refused unsafe diff VHDX path %q", ErrInvalid, artifacts.DiffVHDPath)
		}
	}
	if artifacts.SeedISOPath != "" && !isStrictChildWindowsPath(artifacts.SeedISOPath, host.SeedDir) {
		return fmt.Errorf("%w: refused unsafe seed ISO path %q", ErrInvalid, artifacts.SeedISOPath)
	}
	if artifacts.VMDir != "" && !isStrictChildWindowsPath(artifacts.VMDir, host.VMDir) {
		return fmt.Errorf("%w: refused unsafe VM directory path %q", ErrInvalid, artifacts.VMDir)
	}
	script := fmt.Sprintf(`
$vm = Get-VM -Name %s -ErrorAction SilentlyContinue
if ($null -ne $vm) {
  if ($vm.State -ne 'Off') {
    Stop-VM -Name %s -TurnOff -Force
  }
  Remove-VM -Name %s -Force
}
foreach ($f in @(%s, %s)) {
  if ($f -and (Test-Path -LiteralPath $f)) {
    Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
  }
}
$vmSub = %s
if ($vmSub -and (Test-Path -LiteralPath $vmSub)) {
  Remove-Item -LiteralPath $vmSub -Recurse -Force -ErrorAction SilentlyContinue
}
'{"destroyed":true}'
`, psSingleQuote(vmName), psSingleQuote(vmName), psSingleQuote(vmName),
		psSingleQuote(artifacts.DiffVHDPath), psSingleQuote(artifacts.SeedISOPath), psSingleQuote(artifacts.VMDir))
	_, err := e.runPS(ctx, host, script)
	return err
}

// GetVMIPv4 queries Hyper-V for the guest's first usable IPv4 address.
func (e *SSHPowerShellExecutor) GetVMIPv4(ctx context.Context, host HostConfig, vmName string) (string, error) {
	if !scaleset.ValidVMName(vmName) {
		return "", fmt.Errorf("%w: invalid VM name %q", ErrInvalid, vmName)
	}
	script := fmt.Sprintf(`
$vm = Get-VM -Name %s -ErrorAction SilentlyContinue
if ($null -eq $vm) { Write-Output %s; exit 3 }
$ips = @(Get-VMNetworkAdapter -VMName %s | ForEach-Object { $_.IPAddresses } | Where-Object { $_ -and $_ -match '^\d+\.\d+\.\d+\.\d+$' -and $_ -notlike '169.254.*' -and $_ -notlike '127.*' })
$first = if ($ips.Count -gt 0) { [string]$ips[0] } else { '' }
[pscustomobject]@{ ipv4 = $first } | ConvertTo-Json -Compress
`, psSingleQuote(vmName), psSingleQuote(notFoundSentinel), psSingleQuote(vmName))
	raw, err := e.runPS(ctx, host, script)
	if err != nil {
		return "", err
	}
	var resp struct {
		IPv4 string `json:"ipv4"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return "", fmt.Errorf("%w: parse GetVMIPv4 response from %s: %v", ErrProtocol, host.Name, err)
	}
	return strings.TrimSpace(resp.IPv4), nil
}

// ListOrphanVHDs returns unattached candidate differencing .vhdx and seed .iso
// files under the host's configured VHDDir and SeedDir, excluding every disk or
// ISO currently attached to any Hyper-V VM on the host.
func (e *SSHPowerShellExecutor) ListOrphanVHDs(ctx context.Context, host HostConfig) ([]OrphanFile, error) {
	if !validateWindowsPath(host.VHDDir) || !validateWindowsPath(host.SeedDir) {
		return nil, fmt.Errorf("%w: invalid VHD/seed directories on host %s", ErrInvalid, host.Name)
	}
	script := fmt.Sprintf(`
$attached = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($vm in @(Get-VM -ErrorAction Stop)) {
  foreach ($d in @(Get-VMHardDiskDrive -VMName $vm.Name -ErrorAction SilentlyContinue)) {
    if ($d.Path) { [void]$attached.Add([string]$d.Path) }
  }
  foreach ($d in @(Get-VMDvdDrive -VMName $vm.Name -ErrorAction SilentlyContinue)) {
    if ($d.Path) { [void]$attached.Add([string]$d.Path) }
  }
}
$items = [System.Collections.Generic.List[object]]::new()
foreach ($spec in @(
  @{ dir = %s; filter = '*.vhdx' },
  @{ dir = %s; filter = '*-seed.iso' }
)) {
  if (Test-Path -LiteralPath $spec.dir) {
    foreach ($f in @(Get-ChildItem -LiteralPath $spec.dir -Filter $spec.filter -File -ErrorAction SilentlyContinue)) {
      if ($attached.Contains($f.FullName)) { continue }
      $items.Add([pscustomobject]@{
        path = [string]$f.FullName
        modified_at = $f.LastWriteTimeUtc.ToString('o')
        size_bytes = [int64]$f.Length
      })
    }
  }
}
if ($items.Count -eq 0) { '[]'; exit 0 }
$items | ConvertTo-Json -Compress -Depth 4
`, psSingleQuote(host.VHDDir), psSingleQuote(host.SeedDir))
	raw, err := e.runPS(ctx, host, script)
	if err != nil {
		return nil, err
	}
	return unmarshalArrayOrSingle[OrphanFile](raw)
}

// RemoveFile deletes one host file strictly inside VHDDir or SeedDir, never
// touching the golden parent TemplatePath.
func (e *SSHPowerShellExecutor) RemoveFile(ctx context.Context, host HostConfig, path string) error {
	trimmed := strings.TrimSpace(path)
	if !validateWindowsPath(trimmed) {
		return fmt.Errorf("%w: invalid Windows file path %q", ErrInvalid, path)
	}
	if strings.EqualFold(trimmed, strings.TrimSpace(host.TemplatePath)) {
		return fmt.Errorf("%w: refusing to delete golden parent template %q", ErrDenied, path)
	}
	if !isStrictChildWindowsPath(trimmed, host.VHDDir) && !isStrictChildWindowsPath(trimmed, host.SeedDir) {
		return fmt.Errorf("%w: refusing to delete file %q outside vhd_dir/seed_dir", ErrDenied, path)
	}
	script := fmt.Sprintf(`
$p = %s
if (-not (Test-Path -LiteralPath $p)) { Write-Output %s; exit 3 }
Remove-Item -LiteralPath $p -Force
'{"removed":true}'
`, psSingleQuote(trimmed), psSingleQuote(notFoundSentinel))
	_, err := e.runPS(ctx, host, script)
	return err
}

var (
	_ HostExecutor = (*SSHPowerShellExecutor)(nil)
	_              = errors.Is
)
