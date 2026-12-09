# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
#
# Provision a Windows Server 2022 Datacenter Gen2 Azure builder VM with
# OpenSSH Server and RA8 CI toolchain dependencies, then Sysprep for capture.

[CmdletBinding()]
param(
  [switch]$SkipSysprep
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Add-Type -AssemblyName System.IO.Compression.FileSystem

function Write-Step {
  param([string]$Message)
  Write-Output ("[setup_windows_image] " + $Message)
}

function Invoke-VerifiedDownload {
  param(
    [string]$Uri,
    [string]$OutFile,
    [string]$ExpectedSha256 = ''
  )
  Invoke-WebRequest -UseBasicParsing -Uri $Uri -OutFile $OutFile
  if ($ExpectedSha256 -ne '') {
    $actual = (Get-FileHash -Algorithm SHA256 -Path $OutFile).Hash.ToLowerInvariant()
    if ($actual -ne $ExpectedSha256.ToLowerInvariant()) {
      Remove-Item -Force $OutFile -ErrorAction SilentlyContinue
      throw "SHA256 mismatch for ${Uri}: got ${actual}, expected ${ExpectedSha256}"
    }
  }
}

Write-Step "Configuring UTC clock and long paths"
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\TimeZoneInformation' -Name 'RealTimeIsUniversal' -Type DWord -Value 1
& tzutil.exe /s 'UTC'
if ($LASTEXITCODE -ne 0) {
  throw "tzutil failed with exit code $LASTEXITCODE"
}
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name 'LongPathsEnabled' -Type DWord -Value 1

Write-Step "Installing and configuring OpenSSH Server"
$sshCapability = Get-WindowsCapability -Online | Where-Object { $_.Name -like 'OpenSSH.Server*' } | Select-Object -First 1
if ($null -eq $sshCapability) {
  throw "OpenSSH.Server capability not found"
}
if ($sshCapability.State -ne 'Installed') {
  Add-WindowsCapability -Online -Name $sshCapability.Name | Out-Null
}
Set-Service -Name sshd -StartupType Automatic
Start-Service sshd

$sshdConfig = 'C:\ProgramData\ssh\sshd_config'
if (Test-Path $sshdConfig) {
  $rawCfg = Get-Content -Raw $sshdConfig
  $rawCfg = $rawCfg -replace '(?m)^#?PubkeyAuthentication\s+.*$', 'PubkeyAuthentication yes'
  $rawCfg = $rawCfg -replace '(?m)^Match Group administrators\r?$', '# Match Group administrators'
  $rawCfg = $rawCfg -replace '(?m)^\s+AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys\r?$', '#       AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys'
  Set-Content -Path $sshdConfig -Value $rawCfg -Encoding ascii
}

New-Item -ItemType Directory -Force -Path 'HKLM:\SOFTWARE\OpenSSH' | Out-Null
New-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH' -Name 'DefaultShell' -Value 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -PropertyType String -Force | Out-Null

if (-not (Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue)) {
  New-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -DisplayName 'OpenSSH Server (sshd)' -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 | Out-Null
}
Restart-Service sshd

Write-Step "Registering startup task to apply Azure CustomData (SSH key injection)"
$customDataRunner = 'C:\ProgramData\ra8-ci\apply-customdata.ps1'
New-Item -ItemType Directory -Force -Path 'C:\ProgramData\ra8-ci' | Out-Null
$runnerBody = @(
  '$ErrorActionPreference = ''Stop'''
  '$bin = ''C:\AzureData\CustomData.bin'''
  'for ($i = 0; $i -lt 30; $i++) {'
  '  if (Test-Path $bin) { break }'
  '  Start-Sleep -Seconds 2'
  '}'
  'if (Test-Path $bin) {'
  '  $scriptText = [System.Text.Encoding]::UTF8.GetString([System.IO.File]::ReadAllBytes($bin))'
  '  if (-not [string]::IsNullOrWhiteSpace($scriptText)) {'
  '    $tmpPs1 = ''C:\Windows\Temp\ra8-customdata.ps1'''
  '    Set-Content -Path $tmpPs1 -Value $scriptText -Encoding UTF8 -Force'
  '    & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $tmpPs1'
  '    Remove-Item -Force $tmpPs1 -ErrorAction SilentlyContinue'
  '  }'
  '}'
) -join "`r`n"
Set-Content -Path $customDataRunner -Value $runnerBody -Encoding UTF8 -Force
$cdAction = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File ' + $customDataRunner)
$cdTrigger = New-ScheduledTaskTrigger -AtStartup
$cdPrincipal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$cdSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName 'RA8CIAzureCustomData' -Action $cdAction -Trigger $cdTrigger -Principal $cdPrincipal -Settings $cdSettings -Force | Out-Null

Write-Step "Creating RA8 CI staging directories"
New-Item -ItemType Directory -Force -Path 'C:\Windows\Temp', 'C:\ProgramData\ra8-ci', 'C:\ProgramData\ra8\tools' | Out-Null

Write-Step "Installing PortableGit 2.55.0.3"
$mingitRoot = 'C:\ProgramData\ra8\mingit'
if (-not (Test-Path (Join-Path $mingitRoot 'cmd\git.exe'))) {
  $gitExe = 'C:\Windows\Temp\portablegit-2.55.0.3.7z.exe'
  Invoke-VerifiedDownload `
    -Uri 'https://github.com/git-for-windows/git/releases/download/v2.55.0.windows.3/PortableGit-2.55.0.3-64-bit.7z.exe' `
    -OutFile $gitExe `
    -ExpectedSha256 'ab00566336b5472120f9a52d34f2e79c5406535792acb0548001ffd0bd090e5d'
  New-Item -ItemType Directory -Force -Path $mingitRoot | Out-Null
  $proc = Start-Process -FilePath $gitExe -ArgumentList '-y', "-o$mingitRoot" -Wait -PassThru
  Remove-Item -Force $gitExe -ErrorAction SilentlyContinue
  if ($proc.ExitCode -ne 0) {
    throw "PortableGit extraction failed with exit code $($proc.ExitCode)"
  }
}

Write-Step "Installing Zig 0.17.0"
$zigRoot = 'C:\ProgramData\ra8\zig'
if (-not (Test-Path (Join-Path $zigRoot 'zig.exe'))) {
  $zigZip = 'C:\Windows\Temp\zig-0.17.0.zip'
  $zigStage = 'C:\Windows\Temp\zig-0.17.0-stage'
  Remove-Item -Recurse -Force $zigStage -ErrorAction SilentlyContinue
  Invoke-VerifiedDownload `
    -Uri 'https://ziglang.org/download/0.17.0/zig-x86_64-windows-0.17.0.zip' `
    -OutFile $zigZip `
    -ExpectedSha256 'b5663f69581dcf391293fbf16c06cb80d81d806545ce618b4d0bab7f0eb8c428'
  [IO.Compression.ZipFile]::ExtractToDirectory($zigZip, $zigStage)
  $zigDir = Get-ChildItem -Directory $zigStage | Select-Object -First 1
  if ($null -eq $zigDir) {
    throw 'Extracted Zig archive had no top-level directory'
  }
  Move-Item -Force $zigDir.FullName $zigRoot
  Remove-Item -Recurse -Force $zigStage -ErrorAction SilentlyContinue
  Remove-Item -Force $zigZip -ErrorAction SilentlyContinue
}

Write-Step "Installing Git LFS 3.6.1, just 1.40.0, CMake 3.31.6, Ninja 1.12.1, Go 1.27.1, jq, shellcheck, shfmt"
$lfsZip = 'C:\Windows\Temp\git-lfs-3.6.1.zip'
$lfsDir = 'C:\ProgramData\ra8\git-lfs'
if (-not (Test-Path (Join-Path $lfsDir 'git-lfs.exe'))) {
  Invoke-VerifiedDownload -Uri 'https://github.com/git-lfs/git-lfs/releases/download/v3.6.1/git-lfs-windows-amd64-v3.6.1.zip' -OutFile $lfsZip
  New-Item -ItemType Directory -Force -Path $lfsDir | Out-Null
  [IO.Compression.ZipFile]::ExtractToDirectory($lfsZip, $lfsDir)
  Remove-Item -Force $lfsZip -ErrorAction SilentlyContinue
}

$justZip = 'C:\Windows\Temp\just-1.40.0.zip'
$justDir = 'C:\ProgramData\ra8\just'
if (-not (Test-Path (Join-Path $justDir 'just.exe'))) {
  Invoke-VerifiedDownload -Uri 'https://github.com/casey/just/releases/download/1.40.0/just-1.40.0-x86_64-pc-windows-msvc.zip' -OutFile $justZip
  New-Item -ItemType Directory -Force -Path $justDir | Out-Null
  [IO.Compression.ZipFile]::ExtractToDirectory($justZip, $justDir)
  Remove-Item -Force $justZip -ErrorAction SilentlyContinue
}

$cmakeZip = 'C:\Windows\Temp\cmake-3.31.6.zip'
$cmakeDir = 'C:\ProgramData\ra8\cmake'
if (-not (Test-Path (Join-Path $cmakeDir 'cmake-3.31.6-windows-x86_64\bin\cmake.exe'))) {
  Invoke-VerifiedDownload -Uri 'https://github.com/Kitware/CMake/releases/download/v3.31.6/cmake-3.31.6-windows-x86_64.zip' -OutFile $cmakeZip
  New-Item -ItemType Directory -Force -Path $cmakeDir | Out-Null
  [IO.Compression.ZipFile]::ExtractToDirectory($cmakeZip, $cmakeDir)
  Remove-Item -Force $cmakeZip -ErrorAction SilentlyContinue
}

$ninjaZip = 'C:\Windows\Temp\ninja-1.12.1.zip'
$ninjaDir = 'C:\ProgramData\ra8\ninja'
if (-not (Test-Path (Join-Path $ninjaDir 'ninja.exe'))) {
  Invoke-VerifiedDownload -Uri 'https://github.com/ninja-build/ninja/releases/download/v1.12.1/ninja-win.zip' -OutFile $ninjaZip
  New-Item -ItemType Directory -Force -Path $ninjaDir | Out-Null
  [IO.Compression.ZipFile]::ExtractToDirectory($ninjaZip, $ninjaDir)
  Remove-Item -Force $ninjaZip -ErrorAction SilentlyContinue
}

$goZip = 'C:\Windows\Temp\go1.27.1.windows-amd64.zip'
$goDir = 'C:\ProgramData\ra8\go'
if (-not (Test-Path (Join-Path $goDir 'go\bin\go.exe'))) {
  Invoke-VerifiedDownload -Uri 'https://go.dev/dl/go1.27.1.windows-amd64.zip' -OutFile $goZip
  New-Item -ItemType Directory -Force -Path $goDir | Out-Null
  [IO.Compression.ZipFile]::ExtractToDirectory($goZip, $goDir)
  Remove-Item -Force $goZip -ErrorAction SilentlyContinue
}

$toolsDir = 'C:\ProgramData\ra8\tools'
if (-not (Test-Path (Join-Path $toolsDir 'jq.exe'))) {
  Invoke-VerifiedDownload -Uri 'https://github.com/jqlang/jq/releases/download/jq-1.7.1/jq-windows-amd64.exe' -OutFile (Join-Path $toolsDir 'jq.exe')
}
if (-not (Test-Path (Join-Path $toolsDir 'shfmt.exe'))) {
  Invoke-VerifiedDownload -Uri 'https://github.com/mvdan/sh/releases/download/v3.13.1/shfmt_v3.13.1_windows_amd64.exe' -OutFile (Join-Path $toolsDir 'shfmt.exe')
}
if (-not (Test-Path (Join-Path $toolsDir 'shellcheck.exe'))) {
  $scZip = 'C:\Windows\Temp\shellcheck-0.11.0.zip'
  Invoke-VerifiedDownload -Uri 'https://github.com/koalaman/shellcheck/releases/download/v0.11.0/shellcheck-v0.11.0.zip' -OutFile $scZip
  [IO.Compression.ZipFile]::ExtractToDirectory($scZip, $toolsDir)
  Remove-Item -Force $scZip -ErrorAction SilentlyContinue
}

Write-Step "Installing Python 3.12.10 and pinned CI Python packages"
$pyDir = 'C:\Python312'
if (-not (Test-Path (Join-Path $pyDir 'python.exe'))) {
  $pyZip = 'C:\Windows\Temp\python-3.12.10-amd64.zip'
  Invoke-VerifiedDownload -Uri 'https://www.python.org/ftp/python/3.12.10/python-3.12.10-amd64.zip' -OutFile $pyZip
  New-Item -ItemType Directory -Force -Path $pyDir | Out-Null
  [IO.Compression.ZipFile]::ExtractToDirectory($pyZip, $pyDir)
  Remove-Item -Force $pyZip -ErrorAction SilentlyContinue
  $pthFile = Join-Path $pyDir 'python312._pth'
  if (Test-Path $pthFile) {
    (Get-Content $pthFile) -replace '^#import site', 'import site' | Set-Content $pthFile -Encoding ascii
  }
  $getPip = 'C:\Windows\Temp\get-pip.py'
  Invoke-VerifiedDownload -Uri 'https://bootstrap.pypa.io/get-pip.py' -OutFile $getPip
  & (Join-Path $pyDir 'python.exe') $getPip --no-warn-script-location
  Remove-Item -Force $getPip -ErrorAction SilentlyContinue
  & (Join-Path $pyDir 'python.exe') -m pip install --no-cache-dir `
    'PyYAML==6.0.3' `
    'cmakelang==0.6.13' `
    'libclang==18.1.1' `
    'ruff==0.15.19' `
    'yamllint==1.37.1' `
    'Pillow==12.2.0' `
    'pyserial==3.5' `
    'pyusb==1.3.1' `
    'python-dotenv==1.2.2' `
    'python-kasa==0.10.2'
}

Write-Step "Configuring machine PATH"
$pathEntries = @(
  'C:\ProgramData\ra8\mingit\cmd',
  'C:\ProgramData\ra8\mingit\bin',
  'C:\ProgramData\ra8\mingit\usr\bin',
  'C:\ProgramData\ra8\zig',
  'C:\ProgramData\ra8\git-lfs',
  'C:\ProgramData\ra8\just',
  'C:\ProgramData\ra8\cmake\cmake-3.31.6-windows-x86_64\bin',
  'C:\ProgramData\ra8\ninja',
  'C:\ProgramData\ra8\go\go\bin',
  'C:\ProgramData\ra8\tools',
  'C:\Python312',
  'C:\Python312\Scripts'
)
$machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
$parts = @($machinePath -split ';' | Where-Object { $_ -ne '' })
foreach ($entry in $pathEntries) {
  if ($parts -notcontains $entry) {
    $parts += $entry
  }
}
[Environment]::SetEnvironmentVariable('Path', ($parts -join ';'), 'Machine')

Write-Step "Cleaning temporary staging files"
Remove-Item -Path 'C:\Windows\Temp\*' -Recurse -Force -ErrorAction SilentlyContinue

if (-not $SkipSysprep) {
  Write-Step "Running Sysprep generalization and shutdown"
  & 'C:\Windows\System32\Sysprep\Sysprep.exe' /generalize /oobe /shutdown /quiet /mode:vm
}
