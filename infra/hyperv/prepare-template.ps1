# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
<#
.SYNOPSIS
    Builds, fetches, or verifies a golden Hyper-V Gen-2 dynamic .vhdx template.
.DESCRIPTION
    Supports three modes:
      1. Build from official Debian 12 genericcloud .tar.xz (default): downloads
         and verifies upstream SHA-512, converts raw -> fixed VHD -> dynamic VHDX
         in pure PowerShell + Hyper-V Convert-VHD, resizes to 50 GiB virtual size,
         bakes the full RA8 CI toolchain (via bake-ci-toolchain.sh) and
         hyperv-daemons inside a sandboxed one-time NoCloud boot, optimizes, marks
         ReadOnly, and writes a .sha256 sidecar.
      2. Fetch prebuilt .vhdx (-PrebuiltVhdxUrl + -ExpectedSha256): downloads a
         prebuilt golden .vhdx, verifies SHA-256, marks ReadOnly, writes sidecar.
      3. Verify only (-VerifyOnly): confirms existing .vhdx is ReadOnly and
         matches -ExpectedSha256 (or sidecar).
#>
[CmdletBinding()]
param(
    [string]$OutputPath = 'D:\Hyper-V\Templates\ra8-debian12-base.vhdx',
    [string]$UpstreamBaseUrl = 'https://cloud.debian.org/images/cloud/bookworm/latest',
    [string]$ArchiveName = 'debian-12-genericcloud-amd64.tar.xz',
    [string]$PrebuiltVhdxUrl = '',
    [string]$ExpectedSha256 = '',
    [int]$VirtualSizeGB = 50,
    [string]$BuildSwitchName = 'Default Switch',
    [string]$SecureBootTemplate = 'MicrosoftUEFICertificateAuthority',
    [string]$GuestUser = 'ra8ci',
    [int]$BakeCores = 4,
    [int]$BakeMemoryMB = 4096,
    [int]$BakeTimeoutSeconds = 1800,
    [string]$ToolchainScriptPath = '',
    [switch]$SkipToolchain,
    [switch]$SkipSandbox,
    [switch]$SkipBake,
    [switch]$VerifyOnly,
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

if ($VirtualSizeGB -lt 20) {
    throw "VirtualSizeGB ($VirtualSizeGB) must be at least 20."
}
if ($GuestUser -notmatch '^[a-z_][a-z0-9_-]{0,31}$') {
    throw "Invalid GuestUser '$GuestUser'."
}
if ($BakeCores -lt 1 -or $BakeMemoryMB -lt 1024 -or $BakeTimeoutSeconds -lt 60) {
    throw "Invalid bake sizing: BakeCores=$BakeCores BakeMemoryMB=$BakeMemoryMB BakeTimeoutSeconds=$BakeTimeoutSeconds."
}
if ($PrebuiltVhdxUrl -and ($ExpectedSha256 -notmatch '^[0-9a-fA-F]{64}$')) {
    throw "PrebuiltVhdxUrl requires -ExpectedSha256 (64 hex characters) for fail-closed integrity verification."
}

function Write-BEUInt16([byte[]]$buf, [int]$off, [uint16]$val) {
    $buf[$off] = [byte](($val -shr 8) -band 0xFF)
    $buf[$off + 1] = [byte]($val -band 0xFF)
}

function Write-BEUInt32([byte[]]$buf, [int]$off, [uint32]$val) {
    $buf[$off] = [byte](($val -shr 24) -band 0xFF)
    $buf[$off + 1] = [byte](($val -shr 16) -band 0xFF)
    $buf[$off + 2] = [byte](($val -shr 8) -band 0xFF)
    $buf[$off + 3] = [byte]($val -band 0xFF)
}

function Write-BEUInt64([byte[]]$buf, [int]$off, [uint64]$val) {
    for ($i = 0; $i -lt 8; $i++) {
        $shift = (7 - $i) * 8
        $buf[$off + $i] = [byte](($val -shr $shift) -band 0xFF)
    }
}

function Add-FixedVhdFooter([string]$FilePath) {
    $rawSize = (Get-Item -LiteralPath $FilePath).Length
    if (($rawSize % 512) -ne 0) {
        throw "Raw disk size ($rawSize) is not a multiple of 512 bytes."
    }

    $footer = New-Object byte[] 512
    [System.Text.Encoding]::ASCII.GetBytes('conectix').CopyTo($footer, 0)
    Write-BEUInt32 $footer 8 2
    Write-BEUInt32 $footer 12 0x00010000
    Write-BEUInt64 $footer 16 ([uint64]::MaxValue)
    $epoch2000 = [datetime]::new(2000, 1, 1, 0, 0, 0, [System.DateTimeKind]::Utc)
    $ts = [uint32]([Math]::Floor(([datetime]::UtcNow - $epoch2000).TotalSeconds))
    Write-BEUInt32 $footer 24 $ts
    [System.Text.Encoding]::ASCII.GetBytes('ra8c').CopyTo($footer, 28)
    Write-BEUInt32 $footer 32 0x00010000
    [System.Text.Encoding]::ASCII.GetBytes('Wi2k').CopyTo($footer, 36)
    Write-BEUInt64 $footer 40 ([uint64]$rawSize)
    Write-BEUInt64 $footer 48 ([uint64]$rawSize)

    [uint64]$totalSectors = [uint64]($rawSize / 512)
    [uint64]$maxSectors = [uint64]65535 * 16 * 255
    if ($totalSectors -gt $maxSectors) { $totalSectors = $maxSectors }
    if ($totalSectors -ge ([uint64]65535 * 16 * 63)) {
        $spt = 255; $heads = 16; $cth = [uint64][Math]::Floor($totalSectors / $spt)
    } else {
        $spt = 17; $cth = [uint64][Math]::Floor($totalSectors / $spt)
        $heads = [int][Math]::Floor(($cth + 1023) / 1024)
        if ($heads -lt 4) { $heads = 4 }
        if ($cth -ge ([uint64]$heads * 1024) -or $heads -gt 16) {
            $spt = 31; $heads = 16; $cth = [uint64][Math]::Floor($totalSectors / $spt)
        }
        if ($cth -ge ([uint64]$heads * 1024)) {
            $spt = 63; $heads = 16; $cth = [uint64][Math]::Floor($totalSectors / $spt)
        }
    }
    $cylinders = [uint16][Math]::Floor($cth / $heads)
    Write-BEUInt16 $footer 56 $cylinders
    $footer[58] = [byte]$heads
    $footer[59] = [byte]$spt
    Write-BEUInt32 $footer 60 2
    ([guid]::NewGuid().ToByteArray()).CopyTo($footer, 68)

    [int64]$sum = 0
    for ($i = 0; $i -lt 512; $i++) { $sum += [int64]$footer[$i] }
    [uint32]$checksum = [uint32](4294967295L - ($sum -band 4294967295L))
    Write-BEUInt32 $footer 64 $checksum

    $fs = [System.IO.File]::Open($FilePath, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write)
    try {
        $fs.Write($footer, 0, 512)
    } finally {
        $fs.Dispose()
    }
}

function Write-TemplateResult([string]$Path, [string]$Sha256) {
    $item = Get-Item -LiteralPath $Path
    $vhd = Get-VHD -Path $Path
    [ordered]@{
        path        = $item.FullName
        exists      = $true
        read_only   = $item.IsReadOnly
        file_bytes  = $vhd.FileSize
        virtual_gb  = [Math]::Round($vhd.Size / 1GB, 1)
        vhd_type    = [string]$vhd.VhdType
        sha256      = $Sha256
        modified_at = $item.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
    } | ConvertTo-Json -Compress
}

function Write-Sha256Sidecar([string]$Path, [string]$Sha256) {
    $item = Get-Item -LiteralPath $Path
    # Format: "<64-hex-sha256> <size_bytes> <last_write_utc_ticks>" for O(1) VerifyTemplate cache.
    $line = "$Sha256 $($item.Length) $($item.LastWriteTimeUtc.Ticks)"
    [System.IO.File]::WriteAllText("$Path.sha256", "$line`n", $utf8NoBom)
}

function Build-BakeUserData([string]$TargetGuestUser, [string]$ToolchainFile, [bool]$IncludeToolchain) {
    if (-not $IncludeToolchain) {
        return @"
#cloud-config
hostname: ra8-template-builder
growpart:
  mode: auto
  devices: ['/']
  ignore_growroot_disabled: false
resize_rootfs: true
package_update: true
package_upgrade: false
packages:
  - hyperv-daemons
  - ca-certificates
  - curl
  - jq
runcmd:
  - systemctl enable hv-kvp-daemon.service || true
  - apt-get clean
  - rm -rf /var/lib/apt/lists/*
  - rm -f /etc/ssh/ssh_host_*
  - cloud-init clean --logs --seed
  - truncate -s 0 /etc/machine-id
  - fstrim -av || true
  - sync
  - touch /run/ra8-bake-ok
power_state:
  delay: now
  mode: poweroff
  timeout: 120
  condition: [test, -f, /run/ra8-bake-ok]
"@
    }

    if (-not (Test-Path -LiteralPath $ToolchainFile)) {
        throw "Missing toolchain bake script: $ToolchainFile"
    }
    $scriptText = (Get-Content -LiteralPath $ToolchainFile -Raw) -replace "`r`n", "`n"
    $scriptB64 = [Convert]::ToBase64String($utf8NoBom.GetBytes($scriptText))

    return @"
#cloud-config
hostname: ra8-template-builder
growpart:
  mode: auto
  devices: ['/']
  ignore_growroot_disabled: false
resize_rootfs: true
package_update: false
package_upgrade: false
write_files:
  - path: /usr/local/sbin/ra8-bake-ci-toolchain.sh
    owner: root:root
    permissions: '0755'
    encoding: b64
    content: $scriptB64
runcmd:
  - ['/bin/bash', '-c', "/usr/local/sbin/ra8-bake-ci-toolchain.sh --guest-user '$TargetGuestUser' && rm -f /usr/local/sbin/ra8-bake-ci-toolchain.sh && touch /run/ra8-bake-ok"]
power_state:
  delay: now
  mode: poweroff
  timeout: 120
  condition: [test, -f, /run/ra8-bake-ok]
"@
}

$outFull = [System.IO.Path]::GetFullPath($OutputPath)
$outDir = [System.IO.Path]::GetDirectoryName($outFull)
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

if ($VerifyOnly) {
    if (-not (Test-Path -LiteralPath $outFull)) {
        throw "Template not found: $outFull"
    }
    $actual = (Get-FileHash -LiteralPath $outFull -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ExpectedSha256 -and ($actual -ne $ExpectedSha256.ToLowerInvariant())) {
        throw "SHA-256 mismatch for ${outFull}: expected $($ExpectedSha256.ToLowerInvariant()), got $actual"
    }
    $item = Get-Item -LiteralPath $outFull
    if (-not $item.IsReadOnly) {
        throw "Template $outFull is not marked ReadOnly (required for safe differencing disks)."
    }
    Write-TemplateResult -Path $outFull -Sha256 $actual
    exit 0
}

if ((Test-Path -LiteralPath $outFull) -and -not $Force) {
    $existingSha = (Get-FileHash -LiteralPath $outFull -Algorithm SHA256).Hash.ToLowerInvariant()
    if (-not $ExpectedSha256 -or $existingSha -eq $ExpectedSha256.ToLowerInvariant()) {
        Set-ItemProperty -LiteralPath $outFull -Name IsReadOnly -Value $true
        Write-TemplateResult -Path $outFull -Sha256 $existingSha
        exit 0
    }
}

$stageDir = Join-Path $outDir ('_stage-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force -Path $stageDir | Out-Null

try {
    $workVhdx = Join-Path $stageDir 'template-work.vhdx'

    if ($PrebuiltVhdxUrl) {
        if ($ExpectedSha256 -notmatch '^[0-9a-fA-F]{64}$') {
            throw "PrebuiltVhdxUrl requires -ExpectedSha256 (64 hex characters) for fail-closed integrity verification."
        }
        & curl.exe -fsSL $PrebuiltVhdxUrl -o $workVhdx
        if ($LASTEXITCODE -ne 0) { throw "Failed to download prebuilt VHDX ($LASTEXITCODE)" }
        $got = (Get-FileHash -LiteralPath $workVhdx -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($got -ne $ExpectedSha256.ToLowerInvariant()) {
            throw "Prebuilt VHDX SHA-256 mismatch: expected $($ExpectedSha256.ToLowerInvariant()), got $got"
        }
    } else {
        $sumsPath = Join-Path $stageDir 'SHA512SUMS'
        $archivePath = Join-Path $stageDir $ArchiveName
        & curl.exe -fsSL "$UpstreamBaseUrl/SHA512SUMS" -o $sumsPath
        if ($LASTEXITCODE -ne 0) { throw "Failed to download SHA512SUMS ($LASTEXITCODE)" }

        $expectedLine = Get-Content -LiteralPath $sumsPath | Where-Object { $_ -match "\s+$([regex]::Escape($ArchiveName))$" } | Select-Object -First 1
        if (-not $expectedLine) { throw "No SHA512SUMS entry for $ArchiveName" }
        $expectedSha512 = ($expectedLine -split '\s+')[0].ToLowerInvariant()

        & curl.exe -fsSL "$UpstreamBaseUrl/$ArchiveName" -o $archivePath
        if ($LASTEXITCODE -ne 0) { throw "Failed to download $ArchiveName ($LASTEXITCODE)" }

        $actualSha512 = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA512).Hash.ToLowerInvariant()
        if ($actualSha512 -ne $expectedSha512) {
            throw "Upstream SHA-512 mismatch: expected $expectedSha512, got $actualSha512"
        }

        & tar.exe -xf $archivePath -C $stageDir
        $rawPath = Join-Path $stageDir 'disk.raw'
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $rawPath)) {
            throw "Failed to extract disk.raw from $ArchiveName"
        }

        $vhdPath = Join-Path $stageDir 'disk.vhd'
        Move-Item -LiteralPath $rawPath -Destination $vhdPath
        Add-FixedVhdFooter -FilePath $vhdPath
        # tar.exe extracts sparse raw images with the NTFS sparse flag, which Convert-VHD rejects (0xC03A001A).
        & fsutil.exe sparse setflag $vhdPath 0 | Out-Null

        Convert-VHD -Path $vhdPath -DestinationPath $workVhdx -VHDType Dynamic
        Resize-VHD -Path $workVhdx -SizeBytes ([uint64]$VirtualSizeGB * 1GB)
        Remove-Item -LiteralPath $vhdPath -Force

        if (-not $SkipBake) {
            $isoScript = Join-Path $scriptDir 'new-nocloud-iso.ps1'
            if (-not (Test-Path -LiteralPath $isoScript)) {
                throw "Missing helper script: $isoScript"
            }
            $resolvedToolchainScript = if ($ToolchainScriptPath) {
                $ToolchainScriptPath
            } else {
                Join-Path $scriptDir 'bake-ci-toolchain.sh'
            }

            $seedIso = Join-Path $stageDir 'bake-seed.iso'
            $vmDir = Join-Path $stageDir 'vm'
            New-Item -ItemType Directory -Force -Path $vmDir | Out-Null
            $vmName = 'ra8-hv-bake-' + [guid]::NewGuid().ToString('N').Substring(0, 6)

            $bakeUserData = Build-BakeUserData `
                -TargetGuestUser $GuestUser `
                -ToolchainFile $resolvedToolchainScript `
                -IncludeToolchain (-not $SkipToolchain)

            & $isoScript -OutputPath $seedIso -InstanceId $vmName -LocalHostname 'ra8-template-builder' -UserDataContent $bakeUserData | Out-Null

            try {
                New-VM -Name $vmName -Generation 2 -MemoryStartupBytes ([int64]$BakeMemoryMB * 1MB) -VHDPath $workVhdx -Path $vmDir -SwitchName $BuildSwitchName | Out-Null
                Set-VMProcessor -VMName $vmName -Count $BakeCores
                Set-VMMemory -VMName $vmName -DynamicMemoryEnabled $false -StartupBytes ([int64]$BakeMemoryMB * 1MB)
                if ($SecureBootTemplate -eq 'Off') {
                    Set-VMFirmware -VMName $vmName -EnableSecureBoot Off
                } else {
                    Set-VMFirmware -VMName $vmName -EnableSecureBoot On -SecureBootTemplate $SecureBootTemplate
                }
                Set-VM -VMName $vmName -AutomaticCheckpointsEnabled $false
                Add-VMDvdDrive -VMName $vmName -Path $seedIso | Out-Null

                if (-not $SkipSandbox -and ($BuildSwitchName -eq 'Default Switch')) {
                    $sandboxScript = Join-Path $scriptDir 'apply-guest-sandbox.ps1'
                    if (-not (Test-Path -LiteralPath $sandboxScript)) {
                        throw "Missing sandbox helper script: $sandboxScript"
                    }
                    & $sandboxScript -VMName $vmName -SwitchName $BuildSwitchName | Out-Null
                }

                Start-VM -Name $vmName

                $deadline = (Get-Date).AddSeconds($BakeTimeoutSeconds)
                while ((Get-Date) -lt $deadline) {
                    if ((Get-VM -Name $vmName).State -eq 'Off') { break }
                    Start-Sleep -Seconds 3
                }
                if ((Get-VM -Name $vmName).State -ne 'Off') {
                    throw "Template bake VM $vmName did not power off cleanly within ${BakeTimeoutSeconds}s (bake script failed or timed out)."
                }
            } finally {
                $v = Get-VM -Name $vmName -ErrorAction SilentlyContinue
                if ($v) {
                    if ($v.State -ne 'Off') { Stop-VM -Name $vmName -TurnOff -Force }
                    Remove-VM -Name $vmName -Force
                }
            }

            Optimize-VHD -Path $workVhdx -Mode Full
        }
    }

    if (Test-Path -LiteralPath $outFull) {
        Set-ItemProperty -LiteralPath $outFull -Name IsReadOnly -Value $false
        Remove-Item -LiteralPath $outFull -Force
    }
    Move-Item -LiteralPath $workVhdx -Destination $outFull
    Set-ItemProperty -LiteralPath $outFull -Name IsReadOnly -Value $true

    $finalSha = (Get-FileHash -LiteralPath $outFull -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Sha256Sidecar -Path $outFull -Sha256 $finalSha
    Write-TemplateResult -Path $outFull -Sha256 $finalSha
} finally {
    Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
}
