// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hyperv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/bsikar/ra8-ci/engine/scaleset"
)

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
	guestSSHPort := req.GuestSSHPort
	if guestSSHPort == 0 {
		guestSSHPort = defaultGuestSSHPort
	}
	return strings.Join([]string{
		`$gw=(Get-NetIPAddress -InterfaceAlias ("vEthernet ("+$vswitch+")") -AddressFamily IPv4 -ErrorAction Stop|Select-Object -First 1).IPAddress`,
		`if(-not $gw){throw 'Default Switch gateway IPv4 not found'}`,
		`Add-VMNetworkAdapterExtendedAcl -VMName $vmName -Action Allow -Direction Inbound -Protocol UDP -RemoteIPAddress "$gw/32" -RemotePort 67 -LocalPort 68 -Stateful $false -Weight 510|Out-Null`,
		fmt.Sprintf(`Add-VMNetworkAdapterExtendedAcl -VMName $vmName -Action Allow -Direction Inbound -Protocol TCP -RemoteIPAddress "$gw/32" -LocalPort %d -Stateful $true -Weight 500|Out-Null`, guestSSHPort),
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
	if req.GuestSSHPort < 0 || req.GuestSSHPort > 65535 {
		return fmt.Errorf("%w: invalid guest_ssh_port %d", ErrInvalid, req.GuestSSHPort)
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
$errs = [System.Collections.Generic.List[string]]::new()
$vm = Get-VM -Name %s -ErrorAction SilentlyContinue
if ($null -ne $vm) {
  if ($vm.State -ne 'Off') {
    Stop-VM -Name %s -TurnOff -Force
  }
  Remove-VM -Name %s -Force
}
foreach ($f in @(%s, %s)) {
  if ($f -and (Test-Path -LiteralPath $f)) {
    try {
      Remove-Item -LiteralPath $f -Force -ErrorAction Stop
    } catch {
      if (Test-Path -LiteralPath $f) {
        $errs.Add("remove file $f : $($_.Exception.Message)")
      }
    }
  }
}
$vmSub = %s
if ($vmSub -and (Test-Path -LiteralPath $vmSub)) {
  try {
    Remove-Item -LiteralPath $vmSub -Recurse -Force -ErrorAction Stop
  } catch {
    if (Test-Path -LiteralPath $vmSub) {
      $errs.Add("remove dir $vmSub : $($_.Exception.Message)")
    }
  }
}
if ($errs.Count -gt 0) {
  throw ($errs -join '; ')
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

// ListOrphanVHDs returns unattached candidate differencing .vhdx, seed .iso,
// and leftover per-VM directory entries under the host's configured VHDDir,
// SeedDir, and VMDir, excluding everything attached to or owned by any live VM.
func (e *SSHPowerShellExecutor) ListOrphanVHDs(ctx context.Context, host HostConfig) ([]OrphanFile, error) {
	if !validateWindowsPath(host.VHDDir) || !validateWindowsPath(host.SeedDir) {
		return nil, fmt.Errorf("%w: invalid VHD/seed directories on host %s", ErrInvalid, host.Name)
	}
	if host.VMDir != "" && !validateWindowsPath(host.VMDir) {
		return nil, fmt.Errorf("%w: invalid VM directory on host %s", ErrInvalid, host.Name)
	}
	script := fmt.Sprintf(`
$attached = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$activeVMNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$activeVMPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($vm in @(Get-VM -ErrorAction Stop)) {
  if ($vm.Name) { [void]$activeVMNames.Add([string]$vm.Name) }
  if ($vm.Path) { [void]$activeVMPaths.Add(([string]$vm.Path).TrimEnd('\')) }
  if ($vm.ConfigurationLocation) { [void]$activeVMPaths.Add(([string]$vm.ConfigurationLocation).TrimEnd('\')) }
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
$vmRoot = %s
if ($vmRoot -and (Test-Path -LiteralPath $vmRoot)) {
  foreach ($d in @(Get-ChildItem -LiteralPath $vmRoot -Directory -ErrorAction SilentlyContinue)) {
    $norm = ([string]$d.FullName).TrimEnd('\')
    if ($activeVMNames.Contains($d.Name) -or $activeVMPaths.Contains($norm)) { continue }
    $items.Add([pscustomobject]@{
      path = [string]$d.FullName
      modified_at = $d.LastWriteTimeUtc.ToString('o')
      size_bytes = [int64]0
      is_dir = $true
    })
  }
}
if ($items.Count -eq 0) { '[]'; exit 0 }
$items | ConvertTo-Json -Compress -Depth 4
`, psSingleQuote(host.VHDDir), psSingleQuote(host.SeedDir), psSingleQuote(host.VMDir))
	raw, err := e.runPS(ctx, host, script)
	if err != nil {
		return nil, err
	}
	return unmarshalArrayOrSingle[OrphanFile](raw)
}

// RemoveFile deletes one host file strictly inside VHDDir or SeedDir, or one
// per-VM subdirectory strictly inside VMDir, never touching TemplatePath.
func (e *SSHPowerShellExecutor) RemoveFile(ctx context.Context, host HostConfig, path string) error {
	trimmed := strings.TrimSpace(path)
	if !validateWindowsPath(trimmed) {
		return fmt.Errorf("%w: invalid Windows file path %q", ErrInvalid, path)
	}
	if strings.EqualFold(trimmed, strings.TrimSpace(host.TemplatePath)) {
		return fmt.Errorf("%w: refusing to delete golden parent template %q", ErrDenied, path)
	}
	inVMDir := host.VMDir != "" && isStrictChildWindowsPath(trimmed, host.VMDir)
	if !isStrictChildWindowsPath(trimmed, host.VHDDir) && !isStrictChildWindowsPath(trimmed, host.SeedDir) && !inVMDir {
		return fmt.Errorf("%w: refusing to delete file %q outside vhd_dir/seed_dir/vm_dir", ErrDenied, path)
	}
	removeStmt := "Remove-Item -LiteralPath $p -Force -ErrorAction Stop"
	if inVMDir {
		removeStmt = "Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction Stop"
	}
	script := fmt.Sprintf(`
$p = %s
if (-not (Test-Path -LiteralPath $p)) { Write-Output %s; exit 3 }
%s
'{"removed":true}'
`, psSingleQuote(trimmed), psSingleQuote(notFoundSentinel), removeStmt)
	_, err := e.runPS(ctx, host, script)
	return err
}

var (
	_ HostExecutor = (*SSHPowerShellExecutor)(nil)
	_              = errors.Is
)
