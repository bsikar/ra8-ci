# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
<#
.SYNOPSIS
    Checks whether a Windows Hyper-V host (especially desktop_pro) is draining
    or busy with interactive gaming / Apollo-Moonlight streaming.
.DESCRIPTION
    Emits a single compact JSON object matching the ra8-ci hyperv driver
    drain-check contract. Safe to run on both desktop_pro and windows_server
    hosts (missing Apollo or Steam installations are treated as idle).
#>
[CmdletBinding()]
param(
    [string]$HostName = $env:COMPUTERNAME.ToLowerInvariant(),
    [string]$Role = 'desktop_pro',
    [string]$SentinelPath = 'D:\Hyper-V\.drain',
    [string]$DiskDrive = 'D',
    [int]$MinFreeMemoryMB = 4096,
    [int]$MinFreeDiskGB = 20,
    [string]$ApolloUrl = 'http://127.0.0.1:47989/serverinfo',
    [string[]]$ExtraProcessNames = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$reasons = New-Object System.Collections.Generic.List[string]
$activeGames = New-Object System.Collections.Generic.List[string]
$apolloStreaming = $false

# 1. Explicit operator drain sentinel file.
if ($SentinelPath -and (Test-Path -LiteralPath $SentinelPath)) {
    $reasons.Add('drain_sentinel')
}

# 2. Apollo / Sunshine active streaming session check.
if ($ApolloUrl) {
    try {
        $resp = Invoke-RestMethod -Uri $ApolloUrl -TimeoutSec 2 -ErrorAction Stop
        if ($resp -and $resp.root) {
            $state = [string]$resp.root.state
            $curGame = [string]$resp.root.currentgame
            $curUuid = [string]$resp.root.currentgameuuid
            if ($state -eq 'SUNSHINE_SERVER_BUSY' -or ($curGame -and $curGame -ne '0') -or $curUuid) {
                $apolloStreaming = $true
            }
        }
    } catch {
        # Apollo not installed or not listening on localhost:47989; ignore.
    }
}

# Defense-in-depth: Sunshine/Apollo binds UDP 47998-48000 while actively streaming.
if (-not $apolloStreaming) {
    try {
        $sunshinePids = @(Get-Process -Name 'sunshine' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id)
        if ($sunshinePids.Count -gt 0) {
            $streamUdp = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object {
                $_.LocalPort -ge 47998 -and $_.LocalPort -le 48000 -and ($sunshinePids -contains $_.OwningProcess)
            })
            if ($streamUdp.Count -gt 0) {
                $apolloStreaming = $true
            }
        }
    } catch {
        # Ignore query errors on restricted sessions.
    }
}

if ($apolloStreaming) {
    $reasons.Add('apollo_streaming')
}

# 3. Active Steam game check via registry (HKCU and loaded HKU hives).
try {
    $steamKey = Get-ItemProperty -Path 'HKCU:\Software\Valve\Steam' -ErrorAction SilentlyContinue
    if ($steamKey -and $null -ne $steamKey.PSObject.Properties['RunningAppID']) {
        $appId = [int]$steamKey.RunningAppID
        if ($appId -gt 0) {
            $activeGames.Add("steam_appid:$appId")
        }
    }
} catch {
    # Ignore if Steam registry key is absent.
}

# 4. Active game processes running out of steamapps\common or explicit drain process list.
$ignoredHelpers = @('steam.exe', 'steamwebhelper.exe', 'gameoverlayui.exe', 'steamerrorreporter.exe', 'crashhandler.exe', 'crashhandler64.exe')
$extraSet = @{}
foreach ($p in $ExtraProcessNames) {
    if ($p) {
        $norm = $p.Trim().ToLowerInvariant()
        if (-not $norm.EndsWith('.exe')) { $norm = "$norm.exe" }
        $extraSet[$norm] = $true
    }
}

try {
    $procs = Get-CimInstance -ClassName Win32_Process -Property Name, ExecutablePath -ErrorAction SilentlyContinue
    foreach ($proc in $procs) {
        $pname = [string]$proc.Name
        $plower = $pname.ToLowerInvariant()
        $epath = [string]$proc.ExecutablePath
        $isSteamGame = ($epath -and ($epath -match '(?i)\\steamapps\\common\\') -and ($ignoredHelpers -notcontains $plower))
        $isExtraMatch = ($plower -and $extraSet.ContainsKey($plower))
        if ($isSteamGame -or $isExtraMatch) {
            if (-not $activeGames.Contains($pname)) {
                $activeGames.Add($pname)
            }
        }
    }
} catch {
    # Non-fatal if Win32_Process query fails.
}

if ($activeGames.Count -gt 0) {
    $reasons.Add('active_game')
}

# 5. Free physical memory (MB).
$freeMemMB = 0
try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -Property FreePhysicalMemory -ErrorAction Stop
    $freeMemMB = [int][Math]::Floor([double]$os.FreePhysicalMemory / 1024.0)
    if ($freeMemMB -lt $MinFreeMemoryMB) {
        $reasons.Add('low_free_memory')
    }
} catch {
    $reasons.Add('memory_probe_failed')
}

# 6. Free disk space on Hyper-V volume (GB).
$freeDiskGB = 0
try {
    $drive = Get-PSDrive -Name $DiskDrive -PSProvider FileSystem -ErrorAction Stop
    $freeDiskGB = [int][Math]::Floor([double]$drive.Free / 1GB)
    if ($freeDiskGB -lt $MinFreeDiskGB) {
        $reasons.Add('low_free_disk')
    }
} catch {
    $reasons.Add('disk_probe_failed')
}

# 7. Running Hyper-V VM count.
$runningVMs = 0
try {
    $runningVMs = @(Get-VM -ErrorAction SilentlyContinue | Where-Object { $_.State -eq 'Running' }).Count
} catch {
    $runningVMs = 0
}

$result = [ordered]@{
    host             = $HostName
    role             = $Role
    draining         = ($reasons.Count -gt 0)
    reasons          = @($reasons.ToArray())
    apollo_streaming = $apolloStreaming
    active_games     = @($activeGames.ToArray())
    free_memory_mb   = $freeMemMB
    free_disk_gb     = $freeDiskGB
    running_vm_count = $runningVMs
    checked_at       = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
}

$result | ConvertTo-Json -Compress -Depth 4
