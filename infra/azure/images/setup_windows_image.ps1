# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
#
# Provision a Windows Server 2025 Datacenter Gen2 Azure builder VM with
# OpenSSH Server and the minimal RA8 CI Windows toolchain dependencies
# required by ra8-emulator (PortableGit + bash/coreutils and Zig 0.17.0).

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

try {
  Write-Step "Configuring UTC clock, long paths, and symlink developer unlock"
  Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\TimeZoneInformation' -Name 'RealTimeIsUniversal' -Type DWord -Value 1
  & tzutil.exe /s 'UTC'
  if ($LASTEXITCODE -ne 0) {
    throw "tzutil failed with exit code $LASTEXITCODE"
  }
  Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name 'LongPathsEnabled' -Type DWord -Value 1
  New-Item -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' -Force | Out-Null
  Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' -Name 'AllowDevelopmentWithoutDevLicense' -Type DWord -Value 1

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
    $nl = [Environment]::NewLine
    $newCfg = $rawCfg -replace '(?m)^#?PubkeyAuthentication\s+.*$', 'PubkeyAuthentication yes'
    $newCfg = $newCfg -replace '(?m)^#\s*Subsystem\s+sftp\s+.*$', 'Subsystem sftp C:/Windows/System32/OpenSSH/sftp-server.exe'
    $newCfg = $newCfg -replace '(?m)^#\s*Match Group administrators(\r?)$', 'Match Group administrators$1'
    $newCfg = $newCfg -replace '(?m)^#\s*AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys(\r?)$', '       AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys$1'
    if ($newCfg -notmatch '(?m)^Subsystem\s+sftp\b') {
      if ($newCfg -match '(?m)^Match\s+') {
        $newCfg = [regex]::Replace($newCfg, '(?m)^Match\s+', ('Subsystem sftp C:/Windows/System32/OpenSSH/sftp-server.exe' + $nl + 'Match '), 1)
      } else {
        $newCfg = $newCfg.TrimEnd() + $nl + 'Subsystem sftp C:/Windows/System32/OpenSSH/sftp-server.exe' + $nl
      }
    }
    if ($newCfg -notmatch '(?m)^Match Group administrators\b') {
      $newCfg = $newCfg.TrimEnd() + $nl + 'Match Group administrators' + $nl + '       AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys' + $nl
    }
    $sshdConfigTmp = $sshdConfig + '.tmp'
    [IO.File]::WriteAllText($sshdConfigTmp, $newCfg, [Text.Encoding]::ASCII)
    Move-Item -Path $sshdConfigTmp -Destination $sshdConfig -Force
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
    'for ($i = 0; $i -lt 90; $i++) {'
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
  New-Item -ItemType Directory -Force -Path 'C:\Windows\Temp', 'C:\ProgramData\ra8-ci', 'C:\ProgramData\ra8-ci-cache', 'C:\ProgramData\ra8', 'C:\ProgramData\ra8\zig-cache' | Out-Null
  [Environment]::SetEnvironmentVariable('ZIG_GLOBAL_CACHE_DIR', 'C:\ProgramData\ra8\zig-cache', 'Machine')

  Write-Step "Installing PortableGit 2.55.0.3"
  $mingitRoot = 'C:\ProgramData\ra8\mingit'
  if (-not ((Test-Path (Join-Path $mingitRoot 'cmd\git.exe')) -and (Test-Path (Join-Path $mingitRoot 'bin\bash.exe')))) {
    Remove-Item -Recurse -Force $mingitRoot -ErrorAction SilentlyContinue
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
  $gitBin = Join-Path $mingitRoot 'cmd\git.exe'
  & $gitBin config --system core.symlinks true
  if ($LASTEXITCODE -ne 0) {
    throw "git config core.symlinks failed with exit code $LASTEXITCODE"
  }
  & $gitBin config --system core.longpaths true
  if ($LASTEXITCODE -ne 0) {
    throw "git config core.longpaths failed with exit code $LASTEXITCODE"
  }

  Write-Step "Installing Zig 0.17.0"
  $zigRoot = 'C:\ProgramData\ra8\zig'
  $zigExe = Join-Path $zigRoot 'zig.exe'
  if (-not (Test-Path $zigExe)) {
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
  $zigVer = (& $zigExe version | Select-Object -First 1).Trim()
  if ($zigVer -ne '0.17.0') {
    throw "Unexpected Zig version: $zigVer"
  }

  Write-Step "Configuring machine PATH"
  $pathEntries = @(
    'C:\ProgramData\ra8\mingit\cmd',
    'C:\ProgramData\ra8\mingit\bin',
    'C:\ProgramData\ra8\mingit\mingw64\bin',
    'C:\ProgramData\ra8\mingit\usr\bin',
    'C:\ProgramData\ra8\zig'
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

  Write-Step "COMPLETED"
} catch {
  Write-Output ("[setup_windows_image] ERROR: " + ($_ | Out-String))
  throw
}
