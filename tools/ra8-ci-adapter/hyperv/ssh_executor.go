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
	"sync"
	"time"
	"unicode/utf16"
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

func makeIdempotentProcessCloser(kill func() error, exitCh <-chan error) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			if kill != nil {
				_ = kill()
			}
			<-exitCh
		})
	}
}

func openGuestSSHTunnel(ctx context.Context, host HostConfig, guestIP string, guestPort int) (int, func(), error) {
	if ctx == nil {
		return 0, nil, fmt.Errorf("%w: nil context", ErrInvalid)
	}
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

	closeFn := makeIdempotentProcessCloser(func() error {
		if cmd.Process != nil {
			return cmd.Process.Kill()
		}
		return nil
	}, exitCh)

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
			conn, dialErr := (&net.Dialer{Timeout: 200 * time.Millisecond}).DialContext(ctx, "tcp", tunnelAddr)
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
	if ctx == nil {
		return nil, fmt.Errorf("%w: nil context", ErrInvalid)
	}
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
