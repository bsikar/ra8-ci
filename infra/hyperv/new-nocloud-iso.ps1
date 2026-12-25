# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
<#
.SYNOPSIS
    Creates a cloud-init NoCloud seed ISO (volume label 'cidata') using native
    Windows IMAPI2FS COM APIs -- no mkisofs/oscdimg/WSL required.
.DESCRIPTION
    Writes meta-data and user-data (UTF-8 without BOM, LF line endings) into a
    temporary directory and renders an ISO9660+Joliet image at -OutputPath.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$OutputPath,

    [string]$InstanceId = ('ra8-hv-' + [guid]::NewGuid().ToString('N').Substring(0, 12)),
    [string]$LocalHostname = 'ra8-hv-runner',
    [string]$UserName = 'runner',
    [string]$SshPublicKey = '',
    [string]$SshPublicKeyFile = '',
    [string]$UserDataPath = '',
    [string]$UserDataContent = '',
    [string]$MetaDataPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

if (-not ('Ra8CiIsoWriter' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;

public static class Ra8CiIsoWriter {
    public static void WriteToFile(object comStream, string outputPath) {
        IStream stream = (IStream)comStream;
        byte[] buffer = new byte[65536];
        IntPtr bytesReadPtr = Marshal.AllocCoTaskMem(sizeof(int));
        try {
            using (FileStream fs = new FileStream(outputPath, FileMode.Create, FileAccess.Write, FileShare.None)) {
                while (true) {
                    stream.Read(buffer, buffer.Length, bytesReadPtr);
                    int bytesRead = Marshal.ReadInt32(bytesReadPtr);
                    if (bytesRead <= 0) {
                        break;
                    }
                    fs.Write(buffer, 0, bytesRead);
                }
            }
        } finally {
            Marshal.FreeCoTaskMem(bytesReadPtr);
            Marshal.ReleaseComObject(stream);
        }
    }
}
'@
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

if (-not $SshPublicKey -and $SshPublicKeyFile) {
    $SshPublicKey = (Get-Content -LiteralPath $SshPublicKeyFile -Raw).Trim()
}

if ($UserDataPath) {
    $userData = (Get-Content -LiteralPath $UserDataPath -Raw) -replace "`r`n", "`n"
} elseif ($UserDataContent) {
    $userData = $UserDataContent -replace "`r`n", "`n"
} else {
    if (-not $SshPublicKey) {
        throw 'Provide -SshPublicKey, -SshPublicKeyFile, -UserDataPath, or -UserDataContent.'
    }
    $escapedKey = $SshPublicKey.Replace("'", "''")
    $userData = @"
#cloud-config
hostname: $LocalHostname
manage_etc_hosts: true
users:
  - name: $UserName
    sudo: ALL=(ALL) NOPASSWD:ALL
    groups: sudo
    shell: /bin/bash
    lock_passwd: true
    ssh_authorized_keys:
      - '$escapedKey'
ssh_pwauth: false
package_update: false
package_upgrade: false
"@
    $userData = ($userData -replace "`r`n", "`n") + "`n"
}

if ($MetaDataPath) {
    $metaData = (Get-Content -LiteralPath $MetaDataPath -Raw) -replace "`r`n", "`n"
} else {
    $metaData = "instance-id: $InstanceId`nlocal-hostname: $LocalHostname`n"
}

$outFull = [System.IO.Path]::GetFullPath($OutputPath)
$outParent = [System.IO.Path]::GetDirectoryName($outFull)
if ($outParent -and -not (Test-Path -LiteralPath $outParent)) {
    New-Item -ItemType Directory -Force -Path $outParent | Out-Null
}

$tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ('ra8-cidata-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $tempDir | Out-Null

$fsi = $null
$result = $null
try {
    [System.IO.File]::WriteAllText((Join-Path $tempDir 'user-data'), $userData, $utf8NoBom)
    [System.IO.File]::WriteAllText((Join-Path $tempDir 'meta-data'), $metaData, $utf8NoBom)

    $fsi = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
    # 1 = ISO9660, 2 = Joliet -> 3 = ISO9660 + Joliet (preserves lowercase 'user-data'/'meta-data').
    $fsi.FileSystemsToCreate = 3
    $fsi.VolumeName = 'cidata'
    $fsi.Root.AddTree($tempDir, $false)

    $result = $fsi.CreateResultImage()
    [Ra8CiIsoWriter]::WriteToFile($result.ImageStream, $outFull)
} finally {
    if ($null -ne $result) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($result) }
    if ($null -ne $fsi) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($fsi) }
    Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
}

$isoItem = Get-Item -LiteralPath $outFull
[ordered]@{
    iso_path    = $isoItem.FullName
    size_bytes  = $isoItem.Length
    instance_id = $InstanceId
} | ConvertTo-Json -Compress
