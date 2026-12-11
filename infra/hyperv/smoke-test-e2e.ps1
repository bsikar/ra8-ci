# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
<#
.SYNOPSIS
    Runs a live ephemeral Hyper-V differencing-disk VM E2E smoke test.
.DESCRIPTION
    Exercises the full ra8-ci hyperv lifecycle on the local Windows Hyper-V host:
      1. Verify ReadOnly golden .vhdx parent template
      2. Create differencing .vhdx + NoCloud cidata seed ISO + Gen-2 VM + VM.Notes JSON
      3. Start VM -> discover guest IPv4 via Hyper-V KVP (Get-VMNetworkAdapter)
      4. SSH into guest and execute a verification command
      5. Stop-VM -TurnOff -> Remove-VM -> delete differencing .vhdx, seed ISO, and VM dir
      6. Assert zero leftover VM/VHD/ISO artifacts and emit structured JSON timings.
#>
[CmdletBinding()]
param(
    [string]$TemplatePath = 'D:\Hyper-V\Templates\ra8-debian12-base.vhdx',
    [string]$VhdDir = 'D:\Hyper-V\VHDs',
    [string]$SeedDir = 'D:\Hyper-V\VHDs\seeds',
    [string]$VmDir = 'D:\Hyper-V\VMs',
    [string]$SwitchName = 'Default Switch',
    [string]$UserName = 'runner',
    [int]$Cores = 2,
    [int]$MemoryMB = 2048,
    [string]$SecureBootTemplate = 'MicrosoftUEFICertificateAuthority',
    [string]$SshPrivateKeyPath = '',
    [string]$SshPublicKeyPath = '',
    [int]$IpTimeoutSeconds = 90,
    [int]$SshTimeoutSeconds = 90
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$isoScript = Join-Path $scriptDir 'new-nocloud-iso.ps1'
if (-not (Test-Path -LiteralPath $isoScript)) {
    throw "Missing helper script: $isoScript"
}

# Validate template parent protection.
if (-not (Test-Path -LiteralPath $TemplatePath)) {
    throw "Template not found: $TemplatePath"
}
$tplItem = Get-Item -LiteralPath $TemplatePath
if (-not $tplItem.IsReadOnly) {
    throw "Template $TemplatePath is not ReadOnly; refusing to attach differencing disk."
}

# Validate switch exists.
$swObj = Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue
if (-not $swObj) {
    throw "Virtual switch not found: $SwitchName"
}

New-Item -ItemType Directory -Force -Path $VhdDir, $SeedDir, $VmDir | Out-Null

# Resolve or generate ephemeral SSH keypair for the smoke test.
$generatedKeyDir = ''
if (-not $SshPrivateKeyPath) {
    $defaultPriv = Join-Path $env:USERPROFILE '.ssh\id_ed25519'
    $defaultPub = "$defaultPriv.pub"
    if ((Test-Path -LiteralPath $defaultPriv) -and (Test-Path -LiteralPath $defaultPub)) {
        $SshPrivateKeyPath = $defaultPriv
        $SshPublicKeyPath = $defaultPub
    } else {
        $generatedKeyDir = Join-Path ([System.IO.Path]::GetTempPath()) ('ra8-hv-key-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Force -Path $generatedKeyDir | Out-Null
        $SshPrivateKeyPath = Join-Path $generatedKeyDir 'id_ed25519'
        $SshPublicKeyPath = "$SshPrivateKeyPath.pub"
        & ssh-keygen.exe -t ed25519 -N '' -f $SshPrivateKeyPath -q
        if ($LASTEXITCODE -ne 0) { throw "ssh-keygen failed ($LASTEXITCODE)" }
    }
}
if (-not $SshPublicKeyPath) { $SshPublicKeyPath = "$SshPrivateKeyPath.pub" }
$sshPubKey = (Get-Content -LiteralPath $SshPublicKeyPath -Raw).Trim()

$suffix = [guid]::NewGuid().ToString('N').Substring(0, 8)
$vmName = "ra8-hv-smoke-$suffix"
$diffVhdx = Join-Path $VhdDir "$vmName.vhdx"
$seedIso = Join-Path $SeedDir "$vmName-seed.iso"
$vmSubDir = Join-Path $VmDir $vmName

$notesObj = [ordered]@{
    managed_by            = 'ra8-ci'
    scale_set             = 'ra8ci-smoke'
    reservation_id        = "smoke-$suffix"
    creation_operation_id = "op-$suffix"
    run_id                = '0'
    job_id                = "smoke-$suffix"
    instance_id           = $vmName
    config_digest         = '0000000000000000000000000000000000000000'
    created_at            = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    template_sha256       = ''
    host                  = $env:COMPUTERNAME.ToLowerInvariant()
}
$notesJson = $notesObj | ConvertTo-Json -Compress

$cloneSec = 0.0
$startToIpSec = 0.0
$startToSshSec = 0.0
$teardownSec = 0.0
$guestIp = ''
$ipSource = ''
$sshStdout = ''
$diffBytes = 0
$notesVerified = $false

try {
    # 1. Clone (differencing VHDX + seed ISO + Gen-2 VM, left in Off state).
    $swClone = [System.Diagnostics.Stopwatch]::StartNew()
    New-VHD -Path $diffVhdx -ParentPath $TemplatePath -Differencing | Out-Null
    & $isoScript -OutputPath $seedIso -InstanceId $vmName -LocalHostname $vmName -UserName $UserName -SshPublicKey $sshPubKey | Out-Null

    New-VM -Name $vmName -Generation 2 -MemoryStartupBytes ([int64]$MemoryMB * 1MB) -VHDPath $diffVhdx -Path $VmDir -SwitchName $SwitchName | Out-Null
    Set-VMProcessor -VMName $vmName -Count $Cores
    Set-VMMemory -VMName $vmName -DynamicMemoryEnabled $false -StartupBytes ([int64]$MemoryMB * 1MB)
    if ($SecureBootTemplate -eq 'Off') {
        Set-VMFirmware -VMName $vmName -EnableSecureBoot Off
    } else {
        Set-VMFirmware -VMName $vmName -EnableSecureBoot On -SecureBootTemplate $SecureBootTemplate
    }
    Set-VM -VMName $vmName -AutomaticStartAction Nothing -AutomaticStopAction TurnOff -CheckpointType Disabled -Notes $notesJson
    Add-VMDvdDrive -VMName $vmName -Path $seedIso | Out-Null

    $vmObj = Get-VM -Name $vmName
    if ($vmObj.State -ne 'Off') {
        throw "Expected Off state after Clone, got $($vmObj.State)"
    }
    $parsedNotes = $vmObj.Notes | ConvertFrom-Json
    $notesVerified = ($parsedNotes.managed_by -eq 'ra8-ci' -and $parsedNotes.job_id -eq "smoke-$suffix")
    $swClone.Stop()
    $cloneSec = [Math]::Round($swClone.Elapsed.TotalSeconds, 2)

    # 2. Start VM and discover guest IPv4 via Hyper-V KVP (Get-VMNetworkAdapter).
    $swBoot = [System.Diagnostics.Stopwatch]::StartNew()
    Start-VM -Name $vmName

    $ipDeadline = (Get-Date).AddSeconds($IpTimeoutSeconds)
    while ((Get-Date) -lt $ipDeadline) {
        $nic = Get-VMNetworkAdapter -VMName $vmName
        $v4 = @($nic.IPAddresses | Where-Object {
            $_ -and ($_ -match '^\d{1,3}(\.\d{1,3}){3}$') -and (-not $_.StartsWith('169.254.')) -and (-not $_.StartsWith('127.'))
        })
        if ($v4.Count -gt 0) {
            $guestIp = $v4[0]
            $ipSource = 'kvp'
            break
        }
        Start-Sleep -Seconds 1
    }
    if (-not $guestIp) {
        throw "Timed out waiting ${IpTimeoutSeconds}s for guest IPv4 on switch '$SwitchName'."
    }
    $startToIpSec = [Math]::Round($swBoot.Elapsed.TotalSeconds, 2)

    # 3. Wait for SSH and run remote command inside ephemeral guest.
    #    Use Start-Process with file redirection (avoids Windows OpenSSH pipe deadlock under PowerShell 5.1).
    $sshDeadline = (Get-Date).AddSeconds($SshTimeoutSeconds)
    $remoteCmd = 'echo host=$(hostname) kernel=$(uname -r) kvp=$(systemctl is-active hv-kvp-daemon || true)'
    $sshExe = (Get-Command ssh.exe -ErrorAction Stop).Source
    $tmpOut = Join-Path ([System.IO.Path]::GetTempPath()) "ra8-ssh-out-$suffix.txt"
    $tmpErr = Join-Path ([System.IO.Path]::GetTempPath()) "ra8-ssh-err-$suffix.txt"
    $lastSshErr = ''
    try {
        while ((Get-Date) -lt $sshDeadline) {
            Remove-Item -LiteralPath $tmpOut, $tmpErr -Force -ErrorAction SilentlyContinue
            $argList = "-T -n -F NUL -i `"$SshPrivateKeyPath`" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL -o ConnectTimeout=5 -o ServerAliveInterval=3 -o ServerAliveCountMax=2 -o LogLevel=ERROR $UserName@$guestIp `"$remoteCmd`""
            $proc = Start-Process -FilePath $sshExe -ArgumentList $argList -NoNewWindow -PassThru -RedirectStandardOutput $tmpOut -RedirectStandardError $tmpErr
            # Force .NET Process to cache the Win32 handle so $proc.ExitCode is populated after WaitForExit (PS 5.1 quirk).
            $null = $proc.Handle
            $exited = $proc.WaitForExit(10000)
            if (-not $exited) {
                try { $proc.Kill() } catch {}
                $lastSshErr = 'ssh attempt timed out after 10s'
            } elseif ($proc.ExitCode -eq 0 -and (Test-Path -LiteralPath $tmpOut)) {
                $outText = (Get-Content -LiteralPath $tmpOut -Raw -ErrorAction SilentlyContinue)
                if ($outText -and $outText.Trim()) {
                    $sshStdout = $outText.Trim()
                    break
                }
            } else {
                $errText = (Get-Content -LiteralPath $tmpErr -Raw -ErrorAction SilentlyContinue)
                $lastSshErr = "exit=$($proc.ExitCode) stderr=$($errText)"
            }
            Start-Sleep -Seconds 1
        }
    } finally {
        Remove-Item -LiteralPath $tmpOut, $tmpErr -Force -ErrorAction SilentlyContinue
    }
    if (-not $sshStdout) {
        throw "Timed out waiting ${SshTimeoutSeconds}s for SSH to $UserName@$guestIp (last: $lastSshErr)."
    }
    $swBoot.Stop()
    $startToSshSec = [Math]::Round($swBoot.Elapsed.TotalSeconds, 2)
    $diffBytes = (Get-Item -LiteralPath $diffVhdx).Length
} finally {
    # 4. Deterministic teardown (always runs even on failure).
    $swTear = [System.Diagnostics.Stopwatch]::StartNew()
    $existing = Get-VM -Name $vmName -ErrorAction SilentlyContinue
    if ($existing) {
        if ($existing.State -ne 'Off') {
            Stop-VM -Name $vmName -TurnOff -Force
        }
        Remove-VM -Name $vmName -Force
    }
    if (Test-Path -LiteralPath $diffVhdx) { Remove-Item -LiteralPath $diffVhdx -Force }
    if (Test-Path -LiteralPath $seedIso) { Remove-Item -LiteralPath $seedIso -Force }
    if (Test-Path -LiteralPath $vmSubDir) { Remove-Item -LiteralPath $vmSubDir -Recurse -Force -ErrorAction SilentlyContinue }
    if ($generatedKeyDir -and (Test-Path -LiteralPath $generatedKeyDir)) {
        Remove-Item -LiteralPath $generatedKeyDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    $swTear.Stop()
    $teardownSec = [Math]::Round($swTear.Elapsed.TotalSeconds, 2)
}

# 5. Assert zero leftover artifacts.
$vmGone = ($null -eq (Get-VM -Name $vmName -ErrorAction SilentlyContinue))
$vhdGone = (-not (Test-Path -LiteralPath $diffVhdx))
$isoGone = (-not (Test-Path -LiteralPath $seedIso))
$cleanupOk = ($vmGone -and $vhdGone -and $isoGone)
if (-not $cleanupOk) {
    throw "Cleanup verification failed: vmGone=$vmGone vhdGone=$vhdGone isoGone=$isoGone"
}

[ordered]@{
    ok                   = $true
    vm_name              = $vmName
    switch_name          = $SwitchName
    secure_boot_template = $SecureBootTemplate
    notes_verified       = $notesVerified
    guest_ip             = $guestIp
    ip_source            = $ipSource
    ssh_output           = $sshStdout
    diff_vhdx_mb         = [Math]::Round($diffBytes / 1MB, 1)
    clone_seconds        = $cloneSec
    start_to_ip_seconds  = $startToIpSec
    start_to_ssh_seconds = $startToSshSec
    teardown_seconds     = $teardownSec
    cleanup_verified     = $cleanupOk
} | ConvertTo-Json -Compress
