// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/scaler"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

func (b *sshGuestBootstrapper) prepareWindowsGuest(ctx context.Context, vm store.RunnerVM,
	serviceUser, userHost string, port int, identityFile, knownHosts, runnerName, agentSHA string) (scaler.BootstrapReceipt, error) {
	if err := waitWindowsSSHReady(ctx, userHost, port, identityFile, knownHosts); err != nil {
		return scaler.BootstrapReceipt{}, err
	}
	if err := syncWindowsGuestClock(ctx, userHost, port, identityFile, knownHosts, time.Now().UTC()); err != nil {
		return scaler.BootstrapReceipt{}, fmt.Errorf("sync Windows guest UTC clock on instance %s: %w", vm.InstanceID, err)
	}
	jitSHA, err := readWindowsJITSHA(ctx, userHost, port, identityFile, knownHosts)
	if err != nil {
		return scaler.BootstrapReceipt{}, fmt.Errorf("check Windows runner state on instance %s: %w", vm.InstanceID, err)
	}
	if jitSHA == "" {
		if err := b.provisionWindowsGuest(ctx, vm.InstanceID, serviceUser, userHost, port, identityFile, knownHosts); err != nil {
			return scaler.BootstrapReceipt{}, err
		}
	}
	if err := verifyWindowsCatalog(ctx, userHost, port, identityFile, knownHosts, b.catalogDigest, b.catalogManifest); err != nil {
		return scaler.BootstrapReceipt{}, err
	}
	var runner github.RunnerIdentity
	if jitSHA == "" {
		runner, jitSHA, err = b.startWindowsJITRunner(ctx, vm, serviceUser, userHost, port, identityFile, knownHosts, runnerName)
		if err != nil {
			return scaler.BootstrapReceipt{}, err
		}
	}
	runnerDigest, guestAgentDigest, readinessDigest, err := readWindowsBootstrapDigests(ctx, userHost, port, identityFile, knownHosts)
	if err != nil {
		return scaler.BootstrapReceipt{}, err
	}
	if guestAgentDigest != agentSHA {
		return scaler.BootstrapReceipt{}, errors.New("on-guest Windows ra8-ci.exe digest does not match controller binary")
	}
	return b.buildBootstrapReceipt(ctx, vm, runner, "windows", "amd64", serviceUser, runnerName,
		runnerDigest, guestAgentDigest, readinessDigest, jitSHA)
}

func readWindowsJITSHA(ctx context.Context, userHost string, port int, identityFile, knownHosts string) (string, error) {
	out, err := guestPowerShellRun(ctx, userHost, port, identityFile, knownHosts, nil,
		`$t = Get-ScheduledTask -TaskName 'RA8CIJITRunner' -ErrorAction SilentlyContinue
if ($null -ne $t -and $t.State -eq 'Running' -and (Test-Path 'C:\ProgramData\ra8-ci-jit\jit.sha256')) {
  (Get-Content -Raw 'C:\ProgramData\ra8-ci-jit\jit.sha256').Trim()
}`)
	if err != nil {
		return "", err
	}
	candidate := strings.TrimSpace(out)
	if sha256HexPattern.MatchString(candidate) {
		return candidate, nil
	}
	return "", nil
}

func (b *sshGuestBootstrapper) provisionWindowsGuest(ctx context.Context, instanceID, serviceUser, userHost string,
	port int, identityFile, knownHosts string) error {
	if _, err := guestPowerShellRun(ctx, userHost, port, identityFile, knownHosts, nil,
		`New-Item -ItemType Directory -Force -Path 'C:\Windows\Temp', 'C:\ProgramData\ra8-ci' | Out-Null`); err != nil {
		return fmt.Errorf("prepare Windows staging directories on %s: %w", instanceID, err)
	}
	if err := guestSCPFile(ctx, userHost, port, identityFile, knownHosts,
		b.cfg.RunnerPackage.AgentBinaryPath, "C:/Windows/Temp/ra8-ci.exe"); err != nil {
		return fmt.Errorf("upload ra8-ci.exe to instance %s: %w", instanceID, err)
	}
	if err := guestSCPFile(ctx, userHost, port, identityFile, knownHosts,
		b.cfg.RunnerPackage.ArchivePath, "C:/Windows/Temp/actions-runner.zip"); err != nil {
		return fmt.Errorf("upload actions-runner archive to instance %s: %w", instanceID, err)
	}
	if b.catalogManifest != nil {
		tmpPath, err := writeTempCatalogFile(b.catalogManifest)
		if err != nil {
			return fmt.Errorf("stage Windows guest task catalog: %w", err)
		}
		defer func() { _ = os.Remove(tmpPath) }()
		if err := guestSCPFile(ctx, userHost, port, identityFile, knownHosts, tmpPath, "C:/ProgramData/ra8-ci/tasks.json"); err != nil {
			return fmt.Errorf("install Windows guest task catalog: %w", err)
		}
	}
	setupPS := windowsSetupScript(b.cfg.RunnerPackage.ListenerVersion, serviceUser, b.catalogDigest)
	if out, err := guestPowerShellRun(ctx, userHost, port, identityFile, knownHosts, nil, setupPS); err != nil {
		return fmt.Errorf("provision Windows instance %s guest runner: %w: %s", instanceID, err, out)
	}
	return nil
}

func writeTempCatalogFile(manifest []byte) (string, error) {
	f, err := os.CreateTemp("", "ra8-ci-tasks-*.json")
	if err != nil {
		return "", err
	}
	path := f.Name()
	if _, err := f.Write(manifest); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

func (b *sshGuestBootstrapper) startWindowsJITRunner(ctx context.Context, vm store.RunnerVM,
	serviceUser, userHost string, port int, identityFile, knownHosts, runnerName string) (github.RunnerIdentity, string, error) {
	b.configureWindowsCacheHook(ctx, vm, serviceUser, userHost, port, identityFile, knownHosts)
	runner, jitCfg, jitSHA, err := b.mintAndRecordJIT(ctx, vm, runnerName)
	if err != nil {
		return github.RunnerIdentity{}, "", err
	}
	defer clear(jitCfg)
	b64JIT := base64.StdEncoding.EncodeToString(jitCfg)
	ps := fmt.Sprintf(`$ErrorActionPreference = 'Stop'
$jitDir = 'C:\ProgramData\ra8-ci-jit'
New-Item -ItemType Directory -Force -Path $jitDir | Out-Null
icacls $jitDir /inheritance:r /grant:r '%s:(OI)(CI)(F)' 'SYSTEM:(OI)(CI)(F)' | Out-Null
$jit = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%s'))
[IO.File]::WriteAllText((Join-Path $jitDir 'jit.config'), $jit, [Text.UTF8Encoding]::new($false))
[IO.File]::WriteAllText((Join-Path $jitDir 'jit.sha256'), "%s`+"`n"+`", [Text.UTF8Encoding]::new($false))
icacls (Join-Path $jitDir 'jit.config') /inheritance:r /grant:r '%s:(R)' 'SYSTEM:(F)' | Out-Null
Start-ScheduledTask -TaskName 'RA8CIJITRunner'
`, serviceUser, b64JIT, jitSHA, serviceUser)
	if out, err := guestPowerShellRun(ctx, userHost, port, identityFile, knownHosts, nil, ps); err != nil {
		return github.RunnerIdentity{}, "", fmt.Errorf("start Windows JIT runner on instance %s: %w: %s", vm.InstanceID, err, out)
	}
	return runner, jitSHA, nil
}

func syncWindowsGuestClock(ctx context.Context, userHost string, port int, identityFile, knownHosts string, now time.Time) error {
	_, err := guestPowerShellRun(ctx, userHost, port, identityFile, knownHosts, nil, windowsClockSyncScript(now))
	return err
}

func windowsClockSyncScript(now time.Time) string {
	utc := now.UTC().Format("2006-01-02T15:04:05Z")
	return fmt.Sprintf(`$ErrorActionPreference = 'Stop'
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\TimeZoneInformation' -Name 'RealTimeIsUniversal' -Type DWord -Value 1
& tzutil.exe /s 'UTC'
if ($LASTEXITCODE -ne 0) { throw "tzutil failed with exit code $LASTEXITCODE" }
$targetUtc = [DateTime]::SpecifyKind([DateTime]::ParseExact('%s', 'yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture), [DateTimeKind]::Utc)
Set-Date -Date $targetUtc.ToLocalTime() | Out-Null
`, utc)
}

func waitWindowsSSHReady(ctx context.Context, userHost string, port int, keyFile, knownHosts string) error {
	readyCtx, cancelReady := context.WithTimeout(ctx, 15*time.Minute)
	defer cancelReady()
	for readyCtx.Err() == nil {
		probeCtx, cancelProbe := context.WithTimeout(readyCtx, 10*time.Second)
		_, err := guestPowerShellRun(probeCtx, userHost, port, keyFile, knownHosts, nil, "Write-Output 'ok'")
		cancelProbe()
		if err == nil {
			return nil
		}
		timer := time.NewTimer(1 * time.Second)
		select {
		case <-readyCtx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return errors.New("timed out waiting for Windows disposable guest SSH readiness")
}

func encodePowerShellCommand(script string) string {
	runes := []rune(script)
	units := utf16.Encode(runes)
	buf := make([]byte, len(units)*2)
	for i, u := range units {
		buf[2*i] = byte(u)
		buf[2*i+1] = byte(u >> 8)
	}
	return base64.StdEncoding.EncodeToString(buf)
}

func buildPowerShellRemoteCommand(script string) string {
	// Silence PowerShell module-preload CLIXML progress records on stderr.
	return "powershell -NoProfile -NonInteractive -EncodedCommand " + encodePowerShellCommand("$ProgressPreference = 'SilentlyContinue'\n"+script)
}

func guestPowerShellRun(ctx context.Context, userHost string, port int, keyFile, knownHosts string, stdin io.Reader, script string) (string, error) {
	return guestSSHStdout(ctx, userHost, port, keyFile, knownHosts, stdin, buildPowerShellRemoteCommand(script))
}

var windowsUploadRetryDelay = time.Second

func runSCPTransfer(ctx context.Context, legacySCP bool, userHost string, port int, keyFile, knownHosts, localPath, remotePath string) error {
	args := sshBaseArgs("-P", keyFile, port, 15, knownHosts)
	if legacySCP {
		args = append(args, "-O")
	}
	args = append(args, localPath, userHost+":"+remotePath)
	out, err := exec.CommandContext(ctx, "scp", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func guestStreamWindowsFile(ctx context.Context, userHost string, port int, keyFile, knownHosts, localPath, remotePath string) error {
	if strings.ContainsAny(remotePath, "'\r\n\x00") {
		return errors.New("invalid Windows remote upload path")
	}
	info, err := os.Stat(localPath)
	if err != nil {
		return err
	}
	handle, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer handle.Close()
	winPath := strings.ReplaceAll(remotePath, "/", "\\")
	tmpPath := winPath + ".part"
	script := fmt.Sprintf(`$ErrorActionPreference = 'Stop'
$tmp = '%s'
$dst = '%s'
$dir = Split-Path -Parent $dst
if (-not [string]::IsNullOrWhiteSpace($dir)) {
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
}
$in = [Console]::OpenStandardInput()
$out = [IO.File]::Create($tmp)
try {
  $in.CopyTo($out)
} finally {
  $out.Dispose()
}
$actual = (Get-Item -LiteralPath $tmp).Length
if ($actual -ne %d) {
  Remove-Item -Force -LiteralPath $tmp -ErrorAction SilentlyContinue
  throw "uploaded byte count mismatch: got $actual, expected %d"
}
Move-Item -Force -LiteralPath $tmp -Destination $dst`, tmpPath, winPath, info.Size(), info.Size())
	out, err := guestPowerShellRun(ctx, userHost, port, keyFile, knownHosts, handle, script)
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(out))
	}
	return nil
}

func guestSCPFile(ctx context.Context, userHost string, port int, keyFile, knownHosts, localPath, remotePath string) error {
	legacyErr := runSCPTransfer(ctx, true, userHost, port, keyFile, knownHosts, localPath, remotePath)
	if legacyErr == nil {
		return nil
	}
	sftpErr := runSCPTransfer(ctx, false, userHost, port, keyFile, knownHosts, localPath, remotePath)
	if sftpErr == nil {
		return nil
	}
	if windowsUploadRetryDelay > 0 {
		timer := time.NewTimer(windowsUploadRetryDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	streamErr := guestStreamWindowsFile(ctx, userHost, port, keyFile, knownHosts, localPath, remotePath)
	if streamErr == nil {
		return nil
	}
	return fmt.Errorf("scp -O (%v); scp (%v); ssh stream (%w)", legacyErr, sftpErr, streamErr)
}

func readWindowsBootstrapDigests(ctx context.Context, userHost string, port int, keyFile, knownHosts string) (string, string, string, error) {
	out, err := guestPowerShellRun(ctx, userHost, port, keyFile, knownHosts, nil,
		`$ErrorActionPreference = 'Stop'
foreach ($p in @('C:\ra8-ci-runner\bin\Runner.Listener.exe', 'C:\Program Files\ra8-ci\ra8-ci.exe', 'C:\ProgramData\ra8-ci-jit\run-jit.ps1')) {
  (Get-FileHash -Path $p -Algorithm SHA256).Hash.ToLowerInvariant()
}`)
	if err != nil {
		return "", "", "", fmt.Errorf("read on-guest Windows readiness digests: %w: %s", err, strings.TrimSpace(out))
	}
	return parseSHA256Lines(out)
}

func parseSHA256Lines(out string) (string, string, string, error) {
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(out, "\r\n", "\n")), "\n")
	if len(lines) != 3 {
		return "", "", "", errors.New("unexpected sha256 line count from guest")
	}
	digests := make([]string, 3)
	for i, line := range lines {
		val := strings.TrimSpace(line)
		if !sha256HexPattern.MatchString(val) {
			return "", "", "", errors.New("malformed sha256 output from guest")
		}
		digests[i] = val
	}
	return digests[0], digests[1], digests[2], nil
}

func verifyWindowsCatalog(ctx context.Context, userHost string, port int, identityFile, knownHosts, digest string, manifest []byte) error {
	out, err := guestPowerShellRun(ctx, userHost, port, identityFile, knownHosts, nil,
		`$ErrorActionPreference = 'Stop'
$launcher = Get-Content -Raw 'C:\ProgramData\ra8-ci-jit\run-jit.ps1'
$hasPath = $launcher.Contains('C:\ProgramData\ra8-ci\tasks.json')
$sha = ''
if (Test-Path 'C:\ProgramData\ra8-ci\tasks.json') {
  $sha = (Get-FileHash -Path 'C:\ProgramData\ra8-ci\tasks.json' -Algorithm SHA256).Hash.ToLowerInvariant()
}
Write-Output ("has_path=" + $hasPath + ";sha=" + $sha + ";has_digest=" + $launcher.Contains('`+digest+`'))`)
	if err != nil {
		return fmt.Errorf("verify persisted Windows guest task catalog: %w", err)
	}
	return checkWindowsCatalog(out, digest, manifest)
}

func checkWindowsCatalog(out, digest string, manifest []byte) error {
	trimmed := strings.TrimSpace(strings.ReplaceAll(out, "\r\n", "\n"))
	if manifest == nil {
		if trimmed != "has_path=False;sha=;has_digest=True" && trimmed != "has_path=False;sha=;has_digest=False" {
			return errors.New("unexpected Windows guest task catalog when none was configured")
		}
		return nil
	}
	wantSum := fmt.Sprintf("%x", sha256.Sum256(manifest))
	want := fmt.Sprintf("has_path=True;sha=%s;has_digest=True", wantSum)
	if digest == "" || trimmed != want {
		return fmt.Errorf("on-guest Windows task catalog does not match controller configuration (got=%q want=%q)", trimmed, want)
	}
	return nil
}

func windowsSetupScript(expectedVersion, serviceUser, catalogDigest string) string {
	catalogEnv := ""
	if catalogDigest != "" {
		catalogEnv = "$env:RA8_CI_CATALOG_FILE = 'C:\\ProgramData\\ra8-ci\\tasks.json'\n" +
			"$env:RA8_CI_CATALOG_SHA256 = '" + catalogDigest + "'\n"
	}
	return `$ErrorActionPreference = 'Stop'
New-Item -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' -Force | Out-Null
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' -Name 'AllowDevelopmentWithoutDevLicense' -Type DWord -Value 1
Remove-Item -Recurse -Force 'C:\ra8-ci-runner' -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path 'C:\Program Files\ra8-ci', 'C:\ProgramData\ra8-ci-jit', 'C:\ra8-ci-runner' | Out-Null
Move-Item -Force 'C:\Windows\Temp\ra8-ci.exe' 'C:\Program Files\ra8-ci\ra8-ci.exe'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::ExtractToDirectory('C:\Windows\Temp\actions-runner.zip', 'C:\ra8-ci-runner')
Remove-Item -Force 'C:\Windows\Temp\actions-runner.zip'
$ver = (& 'C:\ra8-ci-runner\bin\Runner.Listener.exe' --version | Select-Object -First 1).Trim()
if ($ver -ne '` + expectedVersion + `') {
  throw "Unexpected Windows Runner.Listener version: $ver"
}
$mingitRoot = Join-Path $env:ProgramData 'ra8\mingit'
if (-not ((Test-Path (Join-Path $mingitRoot 'cmd\git.exe')) -and (Test-Path (Join-Path $mingitRoot 'bin\bash.exe')))) {
  Remove-Item -Recurse -Force $mingitRoot -ErrorAction SilentlyContinue
  New-Item -ItemType Directory -Force -Path $mingitRoot | Out-Null
  $gitExe = 'C:\Windows\Temp\portablegit-2.55.0.3.7z.exe'
  Invoke-WebRequest -UseBasicParsing -Uri 'https://github.com/git-for-windows/git/releases/download/v2.55.0.windows.3/PortableGit-2.55.0.3-64-bit.7z.exe' -OutFile $gitExe
  $gitHash = (Get-FileHash -Algorithm SHA256 -Path $gitExe).Hash.ToLowerInvariant()
  if ($gitHash -ne 'ab00566336b5472120f9a52d34f2e79c5406535792acb0548001ffd0bd090e5d') {
    Remove-Item -Force $gitExe -ErrorAction SilentlyContinue
    throw "Unexpected PortableGit SHA256: $gitHash"
  }
  $proc = Start-Process -FilePath $gitExe -ArgumentList '-y', "-o$mingitRoot" -Wait -PassThru
  Remove-Item -Force $gitExe -ErrorAction SilentlyContinue
  if ($proc.ExitCode -ne 0) {
    throw "PortableGit extraction failed with exit code $($proc.ExitCode)"
  }
}
if (-not ((Test-Path (Join-Path $mingitRoot 'cmd\git.exe')) -and (Test-Path (Join-Path $mingitRoot 'bin\bash.exe')))) {
  throw 'PortableGit missing git.exe or bash.exe after install'
}
$zigRoot = Join-Path $env:ProgramData 'ra8\zig'
$zigExe = Join-Path $zigRoot 'zig.exe'
$zigOk = $false
if (Test-Path $zigExe) {
  $zigVer = (& $zigExe version 2>$null | Select-Object -First 1)
  if ($zigVer -and $zigVer.Trim() -eq '0.17.0') {
    $zigOk = $true
  }
}
if (-not $zigOk) {
  $zigZip = 'C:\Windows\Temp\zig-0.17.0.zip'
  $zigStage = 'C:\Windows\Temp\zig-0.17.0-stage'
  Remove-Item -Recurse -Force $zigRoot, $zigStage -ErrorAction SilentlyContinue
  Remove-Item -Force $zigZip -ErrorAction SilentlyContinue
  Invoke-WebRequest -UseBasicParsing -Uri 'https://ziglang.org/download/0.17.0/zig-x86_64-windows-0.17.0.zip' -OutFile $zigZip
  $zigHash = (Get-FileHash -Algorithm SHA256 -Path $zigZip).Hash.ToLowerInvariant()
  if ($zigHash -ne 'b5663f69581dcf391293fbf16c06cb80d81d806545ce618b4d0bab7f0eb8c428') {
    Remove-Item -Force $zigZip -ErrorAction SilentlyContinue
    throw "Unexpected Zig SHA256: $zigHash"
  }
  [IO.Compression.ZipFile]::ExtractToDirectory($zigZip, $zigStage)
  $zigDir = Get-ChildItem -Directory $zigStage | Select-Object -First 1
  if (-not $zigDir) {
    throw 'Extracted Zig archive had no top-level directory'
  }
  New-Item -ItemType Directory -Force -Path (Split-Path -Parent $zigRoot) | Out-Null
  Move-Item -Force $zigDir.FullName $zigRoot
  Remove-Item -Recurse -Force $zigStage -ErrorAction SilentlyContinue
  Remove-Item -Force $zigZip -ErrorAction SilentlyContinue
}
if (((& $zigExe version | Select-Object -First 1).Trim()) -ne '0.17.0') {
  throw 'Pinned Zig 0.17.0 verification failed'
}
$launcher = @'
$ErrorActionPreference = 'Stop'
$env:RUNNER_MANUALLY_TRAP_SIG = '1'
# git/bash/zig may not be on the runner service's PATH on fresh templates.
$toolDirs = @(
  (Join-Path $env:ProgramData 'ra8\mingit\cmd'),
  (Join-Path $env:ProgramData 'ra8\mingit\bin'),
  (Join-Path $env:ProgramData 'ra8\mingit\usr\bin'),
  (Join-Path $env:ProgramData 'ra8\zig')
)
foreach ($d in $toolDirs) {
  if (Test-Path $d) {
    $env:PATH = "$d;$env:PATH"
  }
}
try {
  Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public static class SymlinkPriv { [StructLayout(LayoutKind.Sequential)] public struct LUID { public uint LowPart; public int HighPart; } [StructLayout(LayoutKind.Sequential)] public struct LUID_AND_ATTRIBUTES { public LUID Luid; public uint Attributes; } [StructLayout(LayoutKind.Sequential)] public struct TOKEN_PRIVILEGES { public uint PrivilegeCount; public LUID_AND_ATTRIBUTES Privileges; } [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess(); [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h); [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(IntPtr p, uint a, out IntPtr t); [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool LookupPrivilegeValue(string s, string n, out LUID l); [DllImport("advapi32.dll", SetLastError=true)] static extern bool AdjustTokenPrivileges(IntPtr t, bool d, ref TOKEN_PRIVILEGES tp, uint bl, IntPtr ps, IntPtr rl); public static void Enable() { IntPtr tok; if (!OpenProcessToken(GetCurrentProcess(), 0x28, out tok)) return; try { LUID luid; if (!LookupPrivilegeValue(null, "SeCreateSymbolicLinkPrivilege", out luid)) return; TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES { PrivilegeCount = 1, Privileges = new LUID_AND_ATTRIBUTES { Luid = luid, Attributes = 2 } }; AdjustTokenPrivileges(tok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero); } finally { CloseHandle(tok); } } }'
  [SymlinkPriv]::Enable()
} catch {}
` + catalogEnv + `if (Test-Path 'C:\ProgramData\ra8-ci-cache\cache-env.ps1') {
  try {
    . 'C:\ProgramData\ra8-ci-cache\cache-env.ps1'
    $pt = if ($env:RA8_CI_CACHE_PREFETCH_TIMEOUT) { $env:RA8_CI_CACHE_PREFETCH_TIMEOUT } else { '45s' }
    & 'C:\Program Files\ra8-ci\ra8-ci.exe' cache prefetch --cache-dir $env:ZIG_GLOBAL_CACHE_DIR --timeout $pt
  } catch {
    Write-Warning "Zig cache prefetch fail-open: $_"
  }
}
$jit = (Get-Content -Raw 'C:\ProgramData\ra8-ci-jit\jit.config').Trim()
$env:ACTIONS_RUNNER_INPUT_JITCONFIG = $jit
try {
  & 'C:\ra8-ci-runner\run.cmd'
} finally {
  if ($env:RA8_CI_CACHE_SYNC_ON_EXIT -eq '1') {
    try {
      $st = if ($env:RA8_CI_CACHE_SYNC_TIMEOUT) { $env:RA8_CI_CACHE_SYNC_TIMEOUT } else { '60s' }
      & 'C:\Program Files\ra8-ci\ra8-ci.exe' cache sync --cache-dir $env:ZIG_GLOBAL_CACHE_DIR --timeout $st
    } catch {
      Write-Warning "Zig cache sync fail-open: $_"
    }
  }
  Remove-Item -Force 'C:\ProgramData\ra8-ci-jit\jit.config' -ErrorAction SilentlyContinue
  Remove-Item -Recurse -Force 'C:\ProgramData\ra8-ci-cache' -ErrorAction SilentlyContinue
}
'@
[IO.File]::WriteAllText('C:\ProgramData\ra8-ci-jit\run-jit.ps1', $launcher, [Text.UTF8Encoding]::new($false))
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\ProgramData\ra8-ci-jit\run-jit.ps1'
$principal = New-ScheduledTaskPrincipal -UserId '` + serviceUser + `' -RunLevel Highest -LogonType S4U
Register-ScheduledTask -TaskName 'RA8CIJITRunner' -Action $action -Principal $principal -Force | Out-Null
`
}
