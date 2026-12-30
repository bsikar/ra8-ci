#!/bin/bash -p
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
# SHEBANG-SECURITY: -p blocks BASH_ENV and exported-function startup injection.
#
# Build the reviewed Windows Server 2025 template (VM 9012) used by the
# disposable Proxmox Windows CI driver. The script talks to Proxmox only
# through the `pve` SSH host and writes only VM 9012 and the dedicated
# ra8-tf-lab datastore and pool, leaving VM 9011 untouched.

# The real body is reachable only after the protected shebang has taken
# effect. An explicit ordinary-Bash caller may already have run arbitrary
# BASH_ENV code, so it fails through shell grammar instead of attempting an
# in-process repair. Raw exported-function rows are removed before any later
# ordinary Bash descendant can import them.
if [[ "$-" == *p* ]]; then
  unset -v BASH_ENV ENV
  declare -a ra8_startup_env_unset=()
  _ra8_startup_refuse() {
    printf 'error: privileged startup %s\n' "$1" >&2
    exit 1
  }
  ra8_startup_env_done_count=0
  while IFS= read -r -d '' ra8_startup_env_row; do
    ra8_startup_env_name="${ra8_startup_env_row%%=*}"
    case "$ra8_startup_env_name" in
      RA8_STARTUP_ENV_DONE)
        ra8_startup_env_done_count=$((ra8_startup_env_done_count + 1))
        ;;
      BASH_FUNC_*%% | BASH_FUNC_*'()') ra8_startup_env_unset+=(-u "$ra8_startup_env_name") ;;
    esac
  done < <(
    /usr/bin/env -u RA8_STARTUP_ENV_DONE -0 &&
      /usr/bin/printf 'RA8_STARTUP_ENV_DONE=1\0'
  )
  ((ra8_startup_env_done_count == 1)) && [[ "$ra8_startup_env_name" == RA8_STARTUP_ENV_DONE ]] || _ra8_startup_refuse 'environment enumeration was incomplete'
  if ((${#ra8_startup_env_unset[@]})); then
    [[ -z "${RA8_STARTUP_ENV_SCRUBBED-}" ]] || _ra8_startup_refuse 'scrub did not converge'
    ra8_startup_reentry="$0"
    [[ "$ra8_startup_reentry" == */* ]] || _ra8_startup_refuse 'requires a script path'
    if [[ "$ra8_startup_reentry" != /* ]]; then
      ra8_startup_reentry="$PWD/$ra8_startup_reentry"
    fi
    ra8_startup_check="$ra8_startup_reentry"
    while [[ "$ra8_startup_check" != "/" ]]; do
      [[ ! -L "$ra8_startup_check" ]] || _ra8_startup_refuse 'refuses a symlinked path'
      ra8_startup_parent="${ra8_startup_check%/*}"
      [[ -n "$ra8_startup_parent" ]] || ra8_startup_parent="/"
      [[ "$ra8_startup_parent" != "$ra8_startup_check" ]] ||
        _ra8_startup_refuse 'cannot validate its script path'
      ra8_startup_check="$ra8_startup_parent"
    done
    [[ -f "$ra8_startup_reentry" ]] || _ra8_startup_refuse 'refuses a non-regular path'
    if ! exec /usr/bin/env "${ra8_startup_env_unset[@]}" -u BASH_ENV -u ENV \
      -u RA8_STARTUP_ENV_DONE RA8_STARTUP_ENV_SCRUBBED=1 \
      /bin/bash -p -- "$ra8_startup_reentry" "$@"; then
      _ra8_startup_refuse 'could not enter sanitized process'
    fi
  fi
  unset -v ra8_startup_check ra8_startup_env_done_count
  unset -v ra8_startup_env_name ra8_startup_env_row
  unset -v ra8_startup_env_unset ra8_startup_parent ra8_startup_reentry
  unset -v RA8_STARTUP_ENV_DONE
  unset -v RA8_STARTUP_ENV_SCRUBBED
  unset -f _ra8_startup_refuse

set -euo pipefail
umask 077

SSH_ALIAS="pve"
TEMPLATE_ID="9012"
TEMPLATE_NAME="ra8-lab-windows-template"
POOL_ID="ra8-tf-lab"
STORAGE_ID="ra8-tf-lab"
ISO_STORAGE="local"
WIN_ISO="WindowsServer2025_26100.1742.240906-0331.ge_release_svc_refresh_SERVER_EVAL_x64FRE_en-us.iso"
VIRTIO_ISO="virtio-win-0.1.271.iso"
UNATTEND_ISO_NAME="unattend-9012.iso"
MINGIT_ARCHIVE="PortableGit-2.55.0.3-64-bit.7z.exe"
MINGIT_URL="https://github.com/git-for-windows/git/releases/download/v2.55.0.windows.3/PortableGit-2.55.0.3-64-bit.7z.exe"
MINGIT_SHA256="ab00566336b5472120f9a52d34f2e79c5406535792acb0548001ffd0bd090e5d"
ZIG_ARCHIVE="zig-x86_64-windows-0.17.0.zip"
ZIG_URL="https://ziglang.org/download/0.17.0/zig-x86_64-windows-0.17.0.zip"
ZIG_SHA256="b5663f69581dcf391293fbf16c06cb80d81d806545ce618b4d0bab7f0eb8c428"
RA8_FW_ARCHIVE="zig-p/ra8-firmware-4e97e4f1fdf7ebc9cac1c6f3397e9d31739d0363.tar.gz"
RA8_FW_URL="https://github.com/bsikar/ra8-firmware/archive/4e97e4f1fdf7ebc9cac1c6f3397e9d31739d0363.tar.gz"
RA8_FW_SHA256="a1e9e9dfe4a74e135c3df3885af8b8818f5e8c27597d852763e9be33c72d6abd"
ZLINTER_ARCHIVE="zig-p/zlinter-625c00333d1c28fb102bd7f83e38bc40ba0be137.tar.gz"
ZLINTER_URL="https://github.com/KurtWagner/zlinter/archive/625c00333d1c28fb102bd7f83e38bc40ba0be137.tar.gz"
ZLINTER_SHA256="86c931340ee53705fd2ab3a0341d79748337b21630f735507781b1cc375f276c"

run_dir=""
created=0

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "required command is unavailable: $1"
}

validate_template_id() {
  [[ "$1" == "9012" || "$1" == "9092" ]] || die "only Windows template VMID 9012 (live) or 9092 (staging candidate) is supported (9011 is preserved)"
}

validate_manifest_digest() {
  [[ "$1" =~ ^[0-9a-f]{12}$ ]] || die "manifest digest must be 12 lowercase hex chars: $1"
}

remote_root() {
  ssh -o BatchMode=yes -o RequestTTY=no "$SSH_ALIAS" sudo -n /bin/bash -s -- "$@"
}

cleanup_remote_on_error() {
  local rc=$?
  trap - EXIT
  if ((created)); then
    remote_root "$TEMPLATE_ID" "$TEMPLATE_NAME" <<'REMOTE' || true
set +e
template_id="$1"
expected_name="$2"
config="$(qm config "$template_id" 2>/dev/null)"
name="$(awk -F': ' '$1 == "name" {print substr($0, index($0, ": ") + 2); exit}' <<<"$config")"
description="$(awk -F': ' '$1 == "description" {print substr($0, index($0, ": ") + 2); exit}' <<<"$config")"
if [[ "$name" == "$expected_name" && "$description" == *"RA8_LAB_TEMPLATE=windows-ci-v1"* ]]; then
  qm set "$template_id" --protection 0 >/dev/null 2>&1
  qm stop "$template_id" --skiplock 1 --timeout 15 >/dev/null 2>&1 || true
  qm destroy "$template_id" --purge 1 >/dev/null 2>&1
fi
REMOTE
  fi
  ssh -n -o BatchMode=yes -o RequestTTY=no "$SSH_ALIAS" sudo -n rm -f -- \
    "/var/lib/vz/template/iso/$UNATTEND_ISO_NAME" \
    "/tmp/ra8-bake-${TEMPLATE_ID}-serial.log" >/dev/null 2>&1 || true
  [[ -z "$run_dir" ]] || rm -rf -- "$run_dir"
  exit "$rc"
}

generate_autounattend_pe() {
  cat <<'EOF'
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="windowsPE">
    <component name="Microsoft-Windows-International-Core-WinPE" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
      <SetupUILanguage><UILanguage>en-US</UILanguage></SetupUILanguage>
      <InputLocale>en-US</InputLocale>
      <SystemLocale>en-US</SystemLocale>
      <UILanguage>en-US</UILanguage>
      <UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
      <RunSynchronous>
        <RunSynchronousCommand wcm:action="add">
          <Order>1</Order>
          <Path>cmd.exe /c for %d in (C D E F G H) do if exist %d:\drivers\vioscsi\vioscsi.inf drvload %d:\drivers\vioscsi\vioscsi.inf</Path>
          <Description>Load VirtIO SCSI Driver</Description>
        </RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add">
          <Order>2</Order>
          <Path>cmd.exe /c for %d in (C D E F G H) do if exist %d:\diskpart.txt diskpart /s %d:\diskpart.txt</Path>
          <Description>Online Disk 0</Description>
        </RunSynchronousCommand>
      </RunSynchronous>
      <DiskConfiguration>
        <Disk wcm:action="add">
          <DiskID>0</DiskID>
          <WillWipeDisk>true</WillWipeDisk>
          <CreatePartitions>
            <CreatePartition wcm:action="add"><Order>1</Order><Type>Primary</Type><Size>500</Size></CreatePartition>
            <CreatePartition wcm:action="add"><Order>2</Order><Type>Primary</Type><Extend>true</Extend></CreatePartition>
          </CreatePartitions>
          <ModifyPartitions>
            <ModifyPartition wcm:action="add"><Order>1</Order><PartitionID>1</PartitionID><Format>NTFS</Format><Label>System</Label><Active>true</Active></ModifyPartition>
            <ModifyPartition wcm:action="add"><Order>2</Order><PartitionID>2</PartitionID><Format>NTFS</Format><Label>Windows</Label><Letter>C</Letter></ModifyPartition>
          </ModifyPartitions>
        </Disk>
      </DiskConfiguration>
      <ImageInstall>
        <OSImage>
          <InstallFrom><MetaData wcm:action="add"><Key>/IMAGE/INDEX</Key><Value>1</Value></MetaData></InstallFrom>
          <InstallTo><DiskID>0</DiskID><PartitionID>2</PartitionID></InstallTo>
          <WillShowUI>OnError</WillShowUI>
        </OSImage>
      </ImageInstall>
      <UserData><AcceptEula>true</AcceptEula><FullName>RA8 Lab CI</FullName><Organization>RA8 CI</Organization></UserData>
    </component>
  </settings>
EOF
}

generate_autounattend_oobe() {
  local bake_pw="$1"
  cat <<EOF
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
      <ComputerName>ra8-lab-win</ComputerName>
      <TimeZone>UTC</TimeZone>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
      <AutoLogon>
        <Password><Value>${bake_pw}</Value><PlainText>true</PlainText></Password>
        <Enabled>true</Enabled>
        <LogonCount>1</LogonCount>
        <Username>Administrator</Username>
      </AutoLogon>
      <UserAccounts>
        <AdministratorPassword><Value>${bake_pw}</Value><PlainText>true</PlainText></AdministratorPassword>
      </UserAccounts>
      <FirstLogonCommands>
        <SynchronousCommand wcm:action="add">
          <Order>1</Order>
          <Description>Execute template bake script</Description>
          <CommandLine>cmd.exe /c for %d in (C D E F G H) do if exist %d:\bake.ps1 powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File %d:\bake.ps1</CommandLine>
        </SynchronousCommand>
      </FirstLogonCommands>
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideLocalAccountScreen>true</HideLocalAccountScreen>
        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <NetworkLocation>Work</NetworkLocation>
        <ProtectYourPC>3</ProtectYourPC>
      </OOBE>
    </component>
  </settings>
</unattend>
EOF
}

generate_autounattend() {
  generate_autounattend_pe
  generate_autounattend_oobe "$1"
}

generate_bake_helpers() {
  cat <<'PSEOF'
$ErrorActionPreference = 'Stop'; $ConfirmPreference = 'None'
$setupDir = 'C:\setup'
New-Item -ItemType Directory -Force -Path $setupDir | Out-Null

function Write-BakeLog([string]$Message) {
  $line = "[RA8CI-47] $((Get-Date).ToUniversalTime().ToString('HH:mm:ss')) $Message"
  Add-Content -Path (Join-Path $setupDir 'bake.log') -Value $line -Encoding ascii
  Write-Host $line
  try {
    $port = New-Object System.IO.Ports.SerialPort 'COM1', 115200, 'None', 8, 'One'
    $port.WriteTimeout = 1500
    $port.Open()
    try { $port.WriteLine($line) } finally { $port.Close() }
  } catch {}
}

function Invoke-PnpDriver([string]$InfPath) {
  if (-not (Test-Path $InfPath)) { throw "missing driver INF: $InfPath" }
  $proc = Start-Process -FilePath 'pnputil.exe' -ArgumentList @('/add-driver', $InfPath, '/install') -Wait -PassThru -NoNewWindow
  if ($proc.ExitCode -notin 0, 259, 3010) {
    throw "pnputil failed for $InfPath with exit $($proc.ExitCode)"
  }
  Write-BakeLog "Installed driver $InfPath (exit $($proc.ExitCode))"
}

function Install-QemuGa([string]$SourceMsi) {
  if (-not (Test-Path $SourceMsi)) { throw "missing qemu-ga MSI: $SourceMsi" }
  $localMsi = Join-Path $setupDir 'qemu-ga-x86_64.msi'
  $msiLog = Join-Path $setupDir 'qemu-ga-msi.log'
  Copy-Item -Path $SourceMsi -Destination $localMsi -Force
  for ($try = 1; $try -le 5; $try++) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo('msiexec.exe', "/i `"$localMsi`" /qn /norestart /l*v `"$msiLog`"")
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $proc = [System.Diagnostics.Process]::Start($psi)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while (-not $proc.HasExited) {
      if ($sw.Elapsed.TotalSeconds -gt 180) { try { $proc.Kill() } catch {}; throw 'qemu-ga MSI timed out after 180s' }
      Start-Sleep -Seconds 3
    }
    $code = $proc.ExitCode; $proc.Dispose()
    if ($code -in 0, 3010) {
      Remove-Item -Path $localMsi -Force -ErrorAction SilentlyContinue
      Write-BakeLog "Installed qemu-ga MSI (exit $code)"; return
    }
    if ($code -eq 1618 -and $try -lt 5) { Write-BakeLog 'qemu-ga MSI hit 1618; retrying'; Start-Sleep -Seconds 10; continue }
    throw "qemu-ga MSI failed with exit $code"
  }
}

function Add-MachinePathEntries([string[]]$Entries) {
  $current = [Environment]::GetEnvironmentVariable('Path', 'Machine')
  $parts = @()
  if ($current) {
    $parts = @($current -split ';' | Where-Object { $_ -and $_.Trim() -ne '' })
  }
  foreach ($entry in $Entries) {
    if ($parts -notcontains $entry) { $parts += $entry }
  }
  $updated = $parts -join ';'
  [Environment]::SetEnvironmentVariable('Path', $updated, 'Machine')
  $env:Path = "$updated;$env:Path"
}

function Enable-SymbolicLinkPolicy {
  New-Item -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' -Force | Out-Null
  New-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' -Name 'AllowDevelopmentWithoutDevLicense' -Value 1 -PropertyType DWord -Force | Out-Null
  $cfgPath = Join-Path $setupDir 'secpol-symlink.cfg'
  $dbPath = Join-Path $setupDir 'secpol-symlink.sdb'
  & secedit.exe /export /cfg $cfgPath /areas USER_RIGHTS | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "secedit export failed with exit $LASTEXITCODE" }
  $lines = Get-Content -Path $cfgPath
  $found = $false
  $outLines = foreach ($line in $lines) {
    if ($line -match '^SeCreateSymbolicLinkPrivilege\s*=\s*(.*)$') {
      $found = $true
      $holders = @($matches[1].Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
      foreach ($sid in @('*S-1-5-32-544', 'Administrator')) {
        if ($holders -notcontains $sid) { $holders += $sid }
      }
      'SeCreateSymbolicLinkPrivilege = ' + ($holders -join ',')
    } else {
      $line
    }
  }
  if (-not $found) {
    $outLines = @($outLines) + @('[Privilege Rights]', 'SeCreateSymbolicLinkPrivilege = *S-1-5-32-544,Administrator')
  }
  Set-Content -Path $cfgPath -Value $outLines -Encoding Unicode
  & secedit.exe /configure /db $dbPath /cfg $cfgPath /areas USER_RIGHTS | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "secedit configure failed with exit $LASTEXITCODE" }
  Remove-Item -Path $cfgPath, $dbPath -Force -ErrorAction SilentlyContinue
  Write-BakeLog 'Enabled Windows Developer Mode and SeCreateSymbolicLinkPrivilege'
}

function Install-PinnedTools([string]$ToolsRoot) {
  $gitPkg = Join-Path $ToolsRoot 'PortableGit-2.55.0.3-64-bit.7z.exe'
  if (-not (Test-Path $gitPkg)) { throw "missing staged PortableGit package: $gitPkg" }
  $gitHash = (Get-FileHash -Algorithm SHA256 -Path $gitPkg).Hash.ToLowerInvariant()
  if ($gitHash -ne 'ab00566336b5472120f9a52d34f2e79c5406535792acb0548001ffd0bd090e5d') {
    throw "Unexpected PortableGit SHA256: $gitHash"
  }
  $mingitDir = 'C:\ProgramData\ra8\mingit'
  Remove-Item -Recurse -Force $mingitDir -ErrorAction SilentlyContinue
  New-Item -ItemType Directory -Force -Path (Split-Path -Parent $mingitDir) | Out-Null
  $gitProc = Start-Process -FilePath $gitPkg -ArgumentList @('-y', "-o$mingitDir") -Wait -PassThru
  if ($gitProc.ExitCode -ne 0) { throw "PortableGit extraction failed with exit $($gitProc.ExitCode)" }
  $gitExe = Join-Path $mingitDir 'cmd\git.exe'
  if (-not (Test-Path $gitExe)) { throw "git.exe missing after PortableGit extraction at $gitExe" }
  Add-MachinePathEntries @("$mingitDir\cmd", "$mingitDir\bin", "$mingitDir\usr\bin")
  & $gitExe config --system core.symlinks true
  if ($LASTEXITCODE -ne 0) { throw "git config --system core.symlinks failed with exit $LASTEXITCODE" }
  if (((& $gitExe config --system --get core.symlinks | Select-Object -First 1).Trim()) -ne 'true') {
    throw 'core.symlinks verification failed'
  }
  $gitVer = (& $gitExe --version | Select-Object -First 1).Trim()
  Write-BakeLog "Installed $gitVer at $mingitDir (core.symlinks=true)"

  $zigPkg = Join-Path $ToolsRoot 'zig-x86_64-windows-0.17.0.zip'
  if (-not (Test-Path $zigPkg)) { throw "missing staged Zig package: $zigPkg" }
  $zigHash = (Get-FileHash -Algorithm SHA256 -Path $zigPkg).Hash.ToLowerInvariant()
  if ($zigHash -ne 'b5663f69581dcf391293fbf16c06cb80d81d806545ce618b4d0bab7f0eb8c428') {
    throw "Unexpected Zig SHA256: $zigHash"
  }
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $zigDir = 'C:\ProgramData\ra8\zig'
  $zigStage = Join-Path $setupDir 'zig-stage'
  Remove-Item -Recurse -Force $zigDir, $zigStage -ErrorAction SilentlyContinue
  [IO.Compression.ZipFile]::ExtractToDirectory($zigPkg, $zigStage)
  $extracted = Get-ChildItem -Directory $zigStage | Select-Object -First 1
  if (-not $extracted) { throw 'Extracted Zig archive had no top-level directory' }
  Move-Item -Force $extracted.FullName $zigDir
  Remove-Item -Recurse -Force $zigStage -ErrorAction SilentlyContinue
  $zigExe = Join-Path $zigDir 'zig.exe'
  $zigVer = (& $zigExe version | Select-Object -First 1).Trim()
  if ($zigVer -ne '0.17.0') { throw "Unexpected Zig version: $zigVer" }
  Add-MachinePathEntries @($zigDir)
  Write-BakeLog "Installed Zig $zigVer at $zigDir"
  Initialize-ZigGlobalCache $ToolsRoot $zigExe
}
PSEOF
}

generate_bake_zig_warmup() {
  cat <<'PSEOF'
function Invoke-ZigStdWarmup([string]$ZigExe, [string]$WarmupDir) {
  Remove-Item -Recurse -Force $WarmupDir -ErrorAction SilentlyContinue
  New-Item -ItemType Directory -Force -Path $WarmupDir | Out-Null
  @'
const std = @import("std");
pub export fn ra8_warmup(x: u32) u32 { return x +% 1; }
test "warmup" { try std.testing.expectEqual(@as(u32, 2), ra8_warmup(1)); }
'@ | Set-Content -Path (Join-Path $warmupDir 'lib.zig') -Encoding ascii
  Push-Location $warmupDir
  try {
    & $ZigExe build-lib -OReleaseSafe lib.zig
    if ($LASTEXITCODE -ne 0) { throw 'zig warmup ReleaseSafe failed' }
    & $ZigExe build-lib -ODebug lib.zig
    if ($LASTEXITCODE -ne 0) { throw 'zig warmup Debug failed' }
    & $ZigExe test lib.zig
    if ($LASTEXITCODE -ne 0) { throw 'zig warmup test failed' }
  } finally {
    Pop-Location
  }
}
PSEOF
}

generate_bake_zig_cache() {
  cat <<'PSEOF'
function Initialize-ZigGlobalCache([string]$ToolsRoot, [string]$ZigExe) {
  $zigCache = 'C:\ProgramData\ra8\zig-global-cache'
  Remove-Item -Recurse -Force $zigCache -ErrorAction SilentlyContinue
  New-Item -ItemType Directory -Force -Path $zigCache | Out-Null
  [Environment]::SetEnvironmentVariable('ZIG_GLOBAL_CACHE_DIR', $zigCache, 'Machine')
  $env:ZIG_GLOBAL_CACHE_DIR = $zigCache

  $warmupDir = Join-Path $setupDir 'zig-warmup'
  Invoke-ZigStdWarmup $ZigExe $warmupDir

  $deps = @(
    @{
      Archive = 'zig-p\ra8-firmware-4e97e4f1fdf7ebc9cac1c6f3397e9d31739d0363.tar.gz'
      Sha256  = 'a1e9e9dfe4a74e135c3df3885af8b8818f5e8c27597d852763e9be33c72d6abd'
      PkgHash = 'ra8_firmware-0.1.0-HagwjcH1QQpZgdU_hm60Ab2TqAPOde9mjwTWzF0GQAIl'
    },
    @{
      Archive = 'zig-p\zlinter-625c00333d1c28fb102bd7f83e38bc40ba0be137.tar.gz'
      Sha256  = '86c931340ee53705fd2ab3a0341d79748337b21630f735507781b1cc375f276c'
      PkgHash = 'zlinter-0.0.1-OjQ08ftpFgDQ3g8eA9mvbFIp_JMCkR91eyYGKXEGCiJc'
    }
  )
  foreach ($dep in $deps) {
    $pkgPath = Join-Path $ToolsRoot $dep.Archive
    if (-not (Test-Path $pkgPath)) { throw "missing staged Zig dependency: $pkgPath" }
    $actualSha = (Get-FileHash -Algorithm SHA256 -Path $pkgPath).Hash.ToLowerInvariant()
    if ($actualSha -ne $dep.Sha256) { throw "Unexpected SHA256 for $($dep.Archive): $actualSha" }
    $pkgStage = Join-Path $setupDir 'zig-pkg-stage'
    Remove-Item -Recurse -Force $pkgStage -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $pkgStage | Out-Null
    & tar.exe -xzf $pkgPath -C $pkgStage
    if ($LASTEXITCODE -ne 0) { throw "tar.exe failed extracting $($dep.Archive)" }
    $pkgRoot = Get-ChildItem -Directory $pkgStage | Select-Object -First 1
    if (-not $pkgRoot) { throw "No directory extracted from $($dep.Archive)" }
    $fetchLines = @(& $ZigExe fetch $pkgRoot.FullName)
    $fetchExit = $LASTEXITCODE
    $gotHash = (($fetchLines | Where-Object { $_ -and $_.Trim() -ne '' } | Select-Object -Last 1) + '').Trim()
    if ($fetchExit -ne 0 -or $gotHash -ne $dep.PkgHash) {
      throw "zig fetch exited $fetchExit and returned '$gotHash' (expected '$($dep.PkgHash)')"
    }
    Remove-Item -Recurse -Force $pkgStage -ErrorAction SilentlyContinue
  }
  Remove-Item -Recurse -Force $warmupDir, (Join-Path $zigCache 'tmp') -ErrorAction SilentlyContinue
  & icacls.exe $zigCache /grant '*S-1-5-32-545:(OI)(CI)M' /grant '*S-1-5-32-544:(OI)(CI)F' | Out-Null
  Write-BakeLog "Pre-seeded Zig global cache at $zigCache"
}
PSEOF
}

generate_bake_main() {
  cat <<'PSEOF'
try {
  Write-BakeLog 'Bake started'
  foreach ($rel in @('drivers\vioscsi\vioscsi.inf', 'drivers\NetKVM\netkvm.inf', 'drivers\vioserial\vioser.inf')) {
    Invoke-PnpDriver (Join-Path $PSScriptRoot $rel)
  }
  & pnputil.exe /scan-devices | Out-Null
  $serialReady = $false
  for ($i = 0; $i -lt 15; $i++) {
    $dev = Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object { $_.FriendlyName -like '*VirtIO*Serial*' -and $_.Status -eq 'OK' } | Select-Object -First 1
    if ($dev) { $serialReady = $true; Write-BakeLog "VirtIO serial ready: $($dev.FriendlyName)"; break }
    Start-Sleep -Seconds 2
  }
  if (-not $serialReady) { throw 'VirtIO serial device did not report Status OK' }
  Install-QemuGa (Join-Path $PSScriptRoot 'qemu-ga-x86_64.msi')
  Set-Service -Name 'QEMU-GA' -StartupType Automatic -ErrorAction Stop
  if (-not (Get-Service -Name 'sshd' -ErrorAction SilentlyContinue)) {
    $cap = Get-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0'
    if ($cap.State -ne 'Installed') { Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' -ErrorAction Stop | Out-Null }
  }
  Start-Service -Name 'sshd'
  for ($i = 0; $i -lt 15; $i++) { if (Test-Path 'C:\ProgramData\ssh\sshd_config') { break }; Start-Sleep -Seconds 1 }
  if (-not (Test-Path 'C:\ProgramData\ssh\sshd_config')) { throw 'sshd_config missing' }
  Stop-Service -Name 'sshd' -Force
  Remove-Item -Path 'C:\ProgramData\ssh\ssh_host_*' -Force -ErrorAction SilentlyContinue
  Start-Service -Name 'sshd'; Write-BakeLog 'OpenSSH auto-rekey verified'; Stop-Service -Name 'sshd' -Force
  Set-Service -Name 'sshd' -StartupType Manual -ErrorAction Stop
  Remove-Item -Path 'C:\ProgramData\ssh\ssh_host_*' -Force -ErrorAction SilentlyContinue
  New-Item -Path 'HKLM:\SOFTWARE\OpenSSH' -Force | Out-Null
  New-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH' -Name 'DefaultShell' -Value 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -PropertyType String -Force | Out-Null
  if (-not (Get-NetFirewallRule -Name 'RA8-OpenSSH-In-TCP' -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -Name 'RA8-OpenSSH-In-TCP' -DisplayName 'OpenSSH Server (sshd)' -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 -Profile Any | Out-Null
  }
  Enable-SymbolicLinkPolicy
  Install-PinnedTools (Join-Path $PSScriptRoot 'tools')
  & icacls.exe $setupDir /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' /grant '*S-1-5-32-544:(OI)(CI)F' | Out-Null
  Copy-Item -Path (Join-Path $PSScriptRoot 'bootstrap.ps1') -Destination (Join-Path $setupDir 'bootstrap.ps1') -Force
  & icacls.exe (Join-Path $setupDir 'bootstrap.ps1') /inheritance:r /grant '*S-1-5-18:F' /grant '*S-1-5-32-544:F' | Out-Null
  $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\setup\bootstrap.ps1'
  $trg = New-ScheduledTaskTrigger -AtStartup
  Register-ScheduledTask -TaskName 'RA8LabBootstrap' -Action $act -Trigger $trg -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
  Write-BakeLog 'Bootstrap task registered'
  $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
  Set-ItemProperty -Path $wl -Name 'AutoAdminLogon' -Value '0' -Type String
  Remove-ItemProperty -Path $wl -Name 'DefaultPassword', 'DefaultUsername', 'AutoLogonCount' -ErrorAction SilentlyContinue
  Get-ChildItem -Path 'C:\Windows\Panther' -Filter '*unattend*.xml' -File -Force -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  $bytes = New-Object byte[] 24; $rng.GetBytes($bytes); $rng.Dispose()
  $newPw = [Convert]::ToBase64String($bytes) + '!aA1'
  Set-LocalUser -Name 'Administrator' -Password (ConvertTo-SecureString -String $newPw -AsPlainText -Force)
  Write-BakeLog 'BAKE_COMPLETE'
  & shutdown.exe /s /t 2 /f /d p:4:1 /c 'RA8CI-47 template preparation complete'; Start-Sleep -Seconds 30
} catch {
  Write-BakeLog ("BAKE_ERROR(L$($_.InvocationInfo.ScriptLineNumber)): " + $_.Exception.Message)
  exit 1
}
PSEOF
}

generate_bake_script() {
  generate_bake_helpers
  generate_bake_zig_warmup
  generate_bake_zig_cache
  generate_bake_main
}

generate_bootstrap_net() {
  cat <<'PSEOF'
$ErrorActionPreference = 'Stop'; $ConfirmPreference = 'None'
$logPath = 'C:\setup\bootstrap.log'

function Write-BootLog([string]$Message) {
  Add-Content -Path $logPath -Value "[bootstrap] $((Get-Date).ToUniversalTime().ToString('o')) $Message" -Encoding ascii -ErrorAction SilentlyContinue
}

function Find-ConfigDrive {
  for ($i = 0; $i -lt 30; $i++) {
    foreach ($d in [System.IO.DriveInfo]::GetDrives()) {
      if (-not $d.IsReady) { continue }
      $r = $d.RootDirectory.FullName
      if ((Test-Path (Join-Path $r 'openstack\content\0000')) -and (Test-Path (Join-Path $r 'openstack\latest\meta_data.json'))) {
        return $r
      }
    }
    Start-Sleep -Seconds 2
  }
  return $null
}

function ConvertTo-PrefixLength([string]$Mask) {
  $prefix = 0
  foreach ($octet in $Mask.Split('.')) {
    $bits = [Convert]::ToString([int]$octet, 2)
    $prefix += ($bits.ToCharArray() | Where-Object { $_ -eq '1' }).Count
  }
  return $prefix
}

function Set-LabNetwork([string]$TargetIp, [int]$PrefixLen, [string]$TargetGw, [string[]]$DnsServers) {
  $adapter = $null
  for ($i = 0; $i -lt 30; $i++) {
    $adapter = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
      $_.InterfaceDescription -like '*VirtIO*' -or $_.InterfaceDescription -like '*Red Hat*'
    } | Select-Object -First 1
    if ($adapter) { break }
    Start-Sleep -Seconds 2
  }
  if (-not $adapter) { throw 'VirtIO NetKVM adapter not found' }
  if ($adapter.AdminStatus -ne 'Up') { Enable-NetAdapter -Name $adapter.Name -Confirm:$false }
  Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
  Get-NetRoute -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.DestinationPrefix -eq '0.0.0.0/0' } |
    Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
  Set-NetIPInterface -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -Dhcp Disabled -ErrorAction SilentlyContinue
  $ipArgs = @{ InterfaceIndex = $adapter.ifIndex; IPAddress = $TargetIp; PrefixLength = $PrefixLen }
  if ($TargetGw) { $ipArgs['DefaultGateway'] = $TargetGw }
  New-NetIPAddress @ipArgs | Out-Null
  Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ServerAddresses $DnsServers -ErrorAction SilentlyContinue
}
PSEOF
}

generate_bootstrap_keys() {
  cat <<'PSEOF'
function Install-LabSshKeys([string[]]$Keys) {
  $adminDir = 'C:\Users\Administrator\.ssh'
  $progDataSsh = 'C:\ProgramData\ssh'
  New-Item -ItemType Directory -Force -Path $adminDir, $progDataSsh | Out-Null
  $userAuth = Join-Path $adminDir 'authorized_keys'
  $adminAuth = Join-Path $progDataSsh 'administrators_authorized_keys'
  $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
  $body = ($Keys -join "`n") + "`n"
  [System.IO.File]::WriteAllText($userAuth, $body, $utf8NoBom)
  [System.IO.File]::WriteAllText($adminAuth, $body, $utf8NoBom)
  & icacls.exe $userAuth /inheritance:r /grant '*S-1-5-18:F' /grant '*S-1-5-32-544:F' | Out-Null
  & icacls.exe $adminAuth /inheritance:r /grant '*S-1-5-18:F' /grant '*S-1-5-32-544:F' | Out-Null
}

try {
  $root = Find-ConfigDrive
  if (-not $root) { throw 'Proxmox config-2 metadata drive absent' }
  $netRaw = (Get-Content (Join-Path $root 'openstack\content\0000') -Raw) -replace "`r", ''
  $targetIp = if ($netRaw -match '(?m)^\s*address\s+([0-9.]+)\s*$') { $matches[1] } else { '' }
  $netmask = if ($netRaw -match '(?m)^\s*netmask\s+([0-9.]+)\s*$') { $matches[1] } else { '255.255.255.0' }
  $targetGw = if ($netRaw -match '(?m)^\s*gateway\s+([0-9.]+)\s*$') { $matches[1] } else { '' }
  $dnsRaw = if ($netRaw -match '(?m)^\s*dns-nameservers\s+([^\r\n]+)') { $matches[1].Trim() } else { '1.1.1.1' }
  if (-not $targetIp) { throw 'config-2 network content lacks static IPv4 address' }
  $dns = @($dnsRaw -split '\s+' | Where-Object { $_ -match '^[0-9.]+$' })
  if ($dns.Count -eq 0) { $dns = @('1.1.1.1') }

  $keys = @()
  $meta = Get-Content (Join-Path $root 'openstack\latest\meta_data.json') -Raw | ConvertFrom-Json
  if ($meta.public_keys) {
    foreach ($p in $meta.public_keys.PSObject.Properties) {
      $v = ([string]$p.Value).Trim()
      if ($v -match '^ssh-(?:ed25519|rsa|ecdsa)\s+') { $keys += $v }
    }
  }
  $udPath = Join-Path $root 'openstack\latest\user_data'
  if (Test-Path $udPath) {
    $ud = Get-Content $udPath -Raw
    foreach ($m in [regex]::Matches($ud, '(?m)^\s*(?:-\s*)?(ssh-(?:ed25519|rsa|ecdsa)\s+\S+(?:\s+[^\r\n]+)?)\s*$')) {
      $keys += $m.Groups[1].Value.Trim()
    }
  }
  $keys = @($keys | Select-Object -Unique)
  if ($keys.Count -eq 0) { throw 'config-2 metadata contains no SSH public keys' }

  Install-LabSshKeys $keys
  Set-LabNetwork $targetIp (ConvertTo-PrefixLength $netmask) $targetGw $dns
  Start-Service -Name 'sshd'
  Start-Service -Name 'QEMU-GA' -ErrorAction SilentlyContinue
  Write-BootLog "Configured $targetIp and started sshd"
} catch {
  Stop-Service -Name 'sshd' -Force -ErrorAction SilentlyContinue
  Write-BootLog ("ERROR: " + $_.Exception.Message)
  exit 1
}
PSEOF
}

generate_bootstrap_script() {
  generate_bootstrap_net
  generate_bootstrap_keys
}

download_pinned_tool() {
  local filename="$1" url="$2" sha="$3" cache_dir="$4" dest_dir="$5"
  local cached="$cache_dir/$filename" tmp_file="$cache_dir/${filename}.tmp.$$"
  mkdir -p "$(dirname "$cached")" "$(dirname "$dest_dir/$filename")"
  if [[ -f "$cached" ]] && printf '%s  %s\n' "$sha" "$cached" | sha256sum -c --status 2>/dev/null; then
    cp -f "$cached" "$dest_dir/$filename"
    return 0
  fi
  rm -f "$tmp_file"
  if [[ -n "${RA8_LAB_CACHE_URL:-}" ]]; then
    if curl -fsSL --connect-timeout 3 --max-time 300 --retry 2 "${RA8_LAB_CACHE_URL%/}/${filename}" -o "$tmp_file" &&
      printf '%s  %s\n' "$sha" "$tmp_file" | sha256sum -c --status 2>/dev/null; then
      mv -f "$tmp_file" "$cached"
      cp -f "$cached" "$dest_dir/$filename"
      return 0
    fi
    rm -f "$tmp_file"
  fi
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 600 -fsSL --retry 5 --retry-delay 2 "$url" -o "$tmp_file"
  printf '%s  %s\n' "$sha" "$tmp_file" | sha256sum -c -
  mv -f "$tmp_file" "$cached"
  cp -f "$cached" "$dest_dir/$filename"
}

stage_pinned_windows_tools() {
  local cache_dir="${XDG_CACHE_HOME:-$HOME/.cache}/ra8-win-template-tools"
  local tools_dir="$run_dir/tools"
  download_pinned_tool "$MINGIT_ARCHIVE" "$MINGIT_URL" "$MINGIT_SHA256" "$cache_dir" "$tools_dir"
  download_pinned_tool "$ZIG_ARCHIVE" "$ZIG_URL" "$ZIG_SHA256" "$cache_dir" "$tools_dir"
  download_pinned_tool "$RA8_FW_ARCHIVE" "$RA8_FW_URL" "$RA8_FW_SHA256" "$cache_dir" "$tools_dir"
  download_pinned_tool "$ZLINTER_ARCHIVE" "$ZLINTER_URL" "$ZLINTER_SHA256" "$cache_dir" "$tools_dir"
}

stage_iso_remote() {
  local stage
  stage="$(ssh -n -o BatchMode=yes -o RequestTTY=no "$SSH_ALIAS" sudo -n mktemp -d /tmp/ra8-win-stage.XXXXXXXX)"
  [[ "$stage" =~ ^/tmp/ra8-win-stage\.[A-Za-z0-9]+$ ]] || die "unexpected remote staging path: $stage"
  if ! tar -C "$run_dir" -cf - . | ssh -o BatchMode=yes -o RequestTTY=no "$SSH_ALIAS" sudo -n tar -C "$stage" -xf -; then
    ssh -n -o BatchMode=yes -o RequestTTY=no "$SSH_ALIAS" sudo -n rm -rf -- "$stage" >/dev/null 2>&1 || true
    die "failed to upload unattend payload to staging directory"
  fi
  remote_root "$stage" "$TEMPLATE_ID" "$VIRTIO_ISO" "$WIN_ISO" "$UNATTEND_ISO_NAME" <<'REMOTE'
set -euo pipefail
stage="$1"
template_id="$2"
virtio_iso="$3"
win_iso="$4"
unattend_iso_name="$5"
mnt="$(mktemp -d /tmp/ra8-virtio-mnt.XXXXXXXX)"
cleanup_stage() { umount "$mnt" 2>/dev/null || true; rm -rf -- "$stage" "$mnt"; }
trap cleanup_stage EXIT
[[ ! -e "/etc/pve/qemu-server/${template_id}.conf" ]] || {
  printf 'refusing to replace existing VM/template %s\n' "$template_id" >&2
  exit 1
}
[[ -s "/var/lib/vz/template/iso/${win_iso}" && -s "/var/lib/vz/template/iso/${virtio_iso}" ]] || {
  printf 'required installer ISO missing on pve\n' >&2
  exit 1
}
mkdir -p "$stage/drivers/vioscsi" "$stage/drivers/NetKVM" "$stage/drivers/vioserial"
mount -o loop,ro "/var/lib/vz/template/iso/${virtio_iso}" "$mnt"
cp -r "$mnt/vioscsi/2k25/amd64/"* "$stage/drivers/vioscsi/"
cp -r "$mnt/NetKVM/2k25/amd64/"* "$stage/drivers/NetKVM/"
cp -r "$mnt/vioserial/2k25/amd64/"* "$stage/drivers/vioserial/"
cp "$mnt/guest-agent/qemu-ga-x86_64.msi" "$stage/qemu-ga-x86_64.msi"
umount "$mnt"
printf 'select disk 0\nonline disk\nattributes disk clear readonly\n' > "$stage/diskpart.txt"
genisoimage -quiet -o "/var/lib/vz/template/iso/${unattend_iso_name}" -J -r "$stage"
[[ -s "/var/lib/vz/template/iso/${unattend_iso_name}" ]] || exit 1
REMOTE
}

create_remote_vm() {
  remote_root "$TEMPLATE_ID" "$TEMPLATE_NAME" "$POOL_ID" "$STORAGE_ID" "$ISO_STORAGE" "$WIN_ISO" "$VIRTIO_ISO" "$UNATTEND_ISO_NAME" <<'REMOTE'
set -euo pipefail
template_id="$1"
template_name="$2"
pool_id="$3"
storage_id="$4"
iso_storage="$5"
win_iso="$6"
virtio_iso="$7"
unattend_iso_name="$8"

qm create "$template_id" \
  --name "$template_name" \
  --memory 8192 \
  --cores 4 \
  --cpu 'Skylake-Client-v4,flags=+nested-virt' \
  --ostype win11 \
  --scsihw virtio-scsi-single \
  --pool "$pool_id" \
  --description "Disposable Windows Server 2025 template; RA8_LAB_TEMPLATE=windows-ci-v1" \
  --agent enabled=1 \
  --serial0 socket \
  --onboot 0 \
  --bios seabios
qm set "$template_id" --sata0 "${storage_id}:64,discard=on,ssd=1" >/dev/null
qm set "$template_id" \
  --ide0 "${iso_storage}:iso/${win_iso},media=cdrom" \
  --ide1 "${iso_storage}:iso/${virtio_iso},media=cdrom" \
  --ide3 "${iso_storage}:iso/${unattend_iso_name},media=cdrom" >/dev/null
qm set "$template_id" --boot "order=ide0;sata0" >/dev/null
printf 'Created VM %s for unattended Windows Server 2025 installation.\n' "$template_id"
REMOTE
}

start_bake_vm() {
  remote_root "$TEMPLATE_ID" <<'REMOTE'
set -euo pipefail
template_id="$1"
sock="/var/run/qemu-server/${template_id}.serial0"
log="/tmp/ra8-bake-${template_id}-serial.log"
rm -f -- "$log"
( umask 077; : > "$log" )
qm start "$template_id"
for _ in {1..10}; do
  [[ -S "$sock" ]] && break
  sleep 1
done
[[ -S "$sock" ]] || { printf 'serial socket missing for VM %s\n' "$template_id" >&2; exit 1; }
nohup socat -u "UNIX-CONNECT:${sock}" "OPEN:${log},append" </dev/null >/dev/null 2>&1 &
disown
for _ in {1..8}; do
  sleep 1
  printf '%s\n%s\n' '{"execute":"qmp_capabilities"}' \
    '{"execute":"send-key","arguments":{"keys":[{"type":"qcode","data":"spc"}]}}' |
    socat - "/var/run/qemu-server/${template_id}.qmp" >/dev/null 2>&1 || true
done
REMOTE
}

wait_for_bake_shutdown() {
  local seen=0 total=0 status log_file="/tmp/ra8-bake-${TEMPLATE_ID}-serial.log"
  for _ in {1..120}; do
    local chunk
    chunk="$(ssh -n -o BatchMode=yes -o RequestTTY=no "$SSH_ALIAS" sudo -n \
      wc -l "$log_file" 2>/dev/null | awk '{print $1}' || true)"
    total="${chunk//[!0-9]/}"
    total="${total:-$seen}"
    if ((total > seen)); then
      local out
      out="$(ssh -n -o BatchMode=yes -o RequestTTY=no "$SSH_ALIAS" sudo -n \
        tail -n "+$((seen + 1))" "$log_file" 2>/dev/null || true)"
      if [[ -n "$out" ]]; then
        printf '%s\n' "$out"
        if [[ "$out" == *"BAKE_ERROR"* ]]; then
          die "Windows bake script reported an error in serial log"
        fi
      fi
      seen="$total"
    fi
    status="$(ssh -n -o BatchMode=yes -o RequestTTY=no "$SSH_ALIAS" sudo -n qm status "$TEMPLATE_ID" 2>/dev/null | awk '{print $2}')"
    [[ "$status" != "stopped" ]] || return 0
    sleep 15
  done
  die "Windows setup did not complete within the 30m timeout period"
}

seal_template_remote() {
  remote_root "$TEMPLATE_ID" "$UNATTEND_ISO_NAME" <<'REMOTE'
set -euo pipefail
template_id="$1"
unattend_iso_name="$2"
qm set "$template_id" --delete ide0,ide1,ide3,serial0 >/dev/null
qm set "$template_id" --boot order=sata0 >/dev/null
rm -f -- "/var/lib/vz/template/iso/${unattend_iso_name}" "/tmp/ra8-bake-${template_id}-serial.log"
qm template "$template_id"
qm set "$template_id" --protection 1 >/dev/null
REMOTE
}

selftest() {
  validate_template_id 9012
  validate_template_id 9092
  for bad in 9000 9001 9011 9021 bad ""; do
    if (validate_template_id "$bad") >/dev/null 2>&1; then
      die "selftest accepted invalid template ID: $bad"
    fi
  done
  validate_manifest_digest "0123456789ab"
  for bad_d in "short" "ZZZZZZZZZZZZ"; do
    if (validate_manifest_digest "$bad_d") >/dev/null 2>&1; then
      die "selftest accepted invalid manifest digest: $bad_d"
    fi
  done
  generate_autounattend 'Test!Pass123' | python3 -c 'import sys, xml.etree.ElementTree as ET; ET.fromstring(sys.stdin.read())'
  local bake_txt boot_txt
  bake_txt="$(generate_bake_script)"
  boot_txt="$(generate_bootstrap_script)"
  for req in 'vioser.inf' 'netkvm.inf' 'qemu-ga-x86_64.msi' 'AutoAdminLogon' 'RA8LabBootstrap' \
    'PortableGit-2.55.0.3-64-bit.7z.exe' 'C:\ProgramData\ra8\mingit' 'C:\ProgramData\ra8\zig' \
    'b5663f69581dcf391293fbf16c06cb80d81d806545ce618b4d0bab7f0eb8c428' \
    'AllowDevelopmentWithoutDevLicense' 'SeCreateSymbolicLinkPrivilege' 'core.symlinks' \
    'ZIG_GLOBAL_CACHE_DIR' 'C:\ProgramData\ra8\zig-global-cache' \
    'ra8_firmware-0.1.0-HagwjcH1QQpZgdU_hm60Ab2TqAPOde9mjwTWzF0GQAIl' \
    'zlinter-0.0.1-OjQ08ftpFgDQ3g8eA9mvbFIp_JMCkR91eyYGKXEGCiJc'; do
    [[ "$bake_txt" == *"$req"* ]] || die "bake script missing expected token: $req"
  done
  [[ "$boot_txt" == *'administrators_authorized_keys'* ]] || die "bootstrap script missing authorized_keys target"
  for forbidden in '198.51.100.' 'Ra8LabPasswd' 'Cloudbase' 'WinRM'; do
    [[ "$bake_txt$boot_txt" != *"$forbidden"* ]] || die "selftest found forbidden token: $forbidden"
  done
  [[ ! "$bake_txt$boot_txt" =~ (^|[^0-9])10\.[0-9]+\.[0-9]+\. ]] || die "selftest found forbidden RFC1918 IPv4 token"
  printf '%s\n' 'prepare_proxmox_lab_windows_template.sh --selftest: PASS'
}

main() {
  local manifest_digest=""
  local positional_seen=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --selftest)
        selftest
        return 0
        ;;
      --candidate-vmid)
        [[ $# -ge 2 ]] || die "--candidate-vmid requires a value"
        TEMPLATE_ID="$2"
        shift 2
        ;;
      --manifest-digest)
        [[ $# -ge 2 ]] || die "--manifest-digest requires a value"
        validate_manifest_digest "$2"
        manifest_digest="$2"
        shift 2
        ;;
      -*)
        die "unknown argument: $1"
        ;;
      *)
        if ((positional_seen)); then
          die "usage: $0 [9012|9092|--candidate-vmid <9092> --manifest-digest <12-hex>|--selftest]"
        fi
        TEMPLATE_ID="$1"
        positional_seen=1
        shift
        ;;
    esac
  done
  validate_template_id "$TEMPLATE_ID"
  if [[ "$TEMPLATE_ID" == "9092" ]]; then
    TEMPLATE_NAME="ra8-lab-windows-template-cand"
  fi
  : "$manifest_digest"
  UNATTEND_ISO_NAME="unattend-${TEMPLATE_ID}.iso"
  for tool in ssh tar od awk curl sha256sum; do require_cmd "$tool"; done
  ssh -n -o BatchMode=yes -o RequestTTY=no "$SSH_ALIAS" /bin/true >/dev/null
  run_dir="$(mktemp -d "${TMPDIR:-/tmp}/ra8-lab-win-template.XXXXXXXX")"
  chmod 0700 -- "$run_dir"
  trap cleanup_remote_on_error EXIT
  local bake_pw
  bake_pw="Ra8!$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')zA9"
  generate_autounattend "$bake_pw" > "$run_dir/Autounattend.xml"
  generate_bake_script > "$run_dir/bake.ps1"
  generate_bootstrap_script > "$run_dir/bootstrap.ps1"
  stage_pinned_windows_tools
  stage_iso_remote
  created=1
  create_remote_vm
  printf 'Starting VM %s to run automated Windows setup...\n' "$TEMPLATE_ID"
  start_bake_vm
  printf 'Waiting for Windows setup and automated shutdown of VM %s (typically 10-15 minutes)...\n' "$TEMPLATE_ID"
  wait_for_bake_shutdown
  printf 'Windows setup finished. Sealing VM %s as template...\n' "$TEMPLATE_ID"
  seal_template_remote
  trap - EXIT
  rm -rf -- "$run_dir"
  printf 'Successfully created protected Windows Server 2025 template %s (%s) on %s.\n' "$TEMPLATE_ID" "$TEMPLATE_NAME" "$STORAGE_ID"
}

main "$@"
else
  [[ "$-" == *p* ]]
fi
