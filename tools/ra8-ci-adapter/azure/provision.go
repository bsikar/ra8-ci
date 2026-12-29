// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package azure

import (
	"context"
	"encoding/base64"
	"fmt"
	"maps"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v6"
	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

// measureClusterUsage returns per-region cluster-wide ra8-ci vCPU usage (for
// regional Azure quota enforcement) alongside VM and vCPU counts scoped to this
// controller's scale set (for MaxConcurrentVMs and MaxTotalVCPUs).
const maxRegionQueryConcurrency = 8

func (c *Client) listRegionVMsParallel(ctx context.Context) (map[string][]armcompute.VirtualMachine, error) {
	byRegion := make(map[string][]armcompute.VirtualMachine, len(c.cfg.Regions))
	if len(c.cfg.Regions) <= 1 {
		for _, r := range c.cfg.Regions {
			vms, err := c.compute.ListVMs(ctx, r.ResourceGroup)
			if err != nil {
				return nil, classifyAzureError(err)
			}
			byRegion[r.Location] = vms
		}
		return byRegion, nil
	}
	type listResult struct {
		loc string
		vms []armcompute.VirtualMachine
	}
	results := make([]listResult, len(c.cfg.Regions))
	listCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	sem := make(chan struct{}, maxRegionQueryConcurrency)
	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)
	for i, r := range c.cfg.Regions {
		wg.Add(1)
		go func(idx int, reg RegionConfig) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-listCtx.Done():
				return
			}
			vms, err := c.compute.ListVMs(listCtx, reg.ResourceGroup)
			if err != nil {
				errOnce.Do(func() {
					firstErr = classifyAzureError(err)
					cancel()
				})
				return
			}
			results[idx] = listResult{loc: reg.Location, vms: vms}
		}(i, r)
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	if ctx.Err() != nil {
		return nil, classifyAzureError(ctx.Err())
	}
	for _, res := range results {
		byRegion[res.loc] = res.vms
	}
	return byRegion, nil
}

func (c *Client) measureClusterUsage(ctx context.Context) (map[string]int, map[string]bool, uint64, int, int, error) {
	snapGen := c.currentCommitGen()
	byRegion, err := c.listRegionVMsParallel(ctx)
	if err != nil {
		return nil, nil, 0, 0, 0, err
	}
	regionVCPUs := make(map[string]int, len(c.cfg.Regions))
	measuredNames := make(map[string]bool)
	scaleSetVMs := 0
	scaleSetVCPUs := 0
	targetSS := c.targetScaleSet()
	for _, r := range c.cfg.Regions {
		for _, vm := range byRegion[r.Location] {
			if !isManagedTag(vm.Tags) {
				continue
			}
			if name := ptrStr(vm.Name); name != "" {
				measuredNames[name] = true
			}
			vcpus := r.VCPUsPerVM
			if vm.Properties != nil && vm.Properties.HardwareProfile != nil && vm.Properties.HardwareProfile.VMSize != nil {
				vcpus = inferVCPUs(string(*vm.Properties.HardwareProfile.VMSize), r.VCPUsPerVM)
			}
			regionVCPUs[r.Location] += vcpus
			if targetSS == "" || tagValue(vm.Tags, tagScaleSet) == targetSS {
				scaleSetVMs++
				scaleSetVCPUs += vcpus
			}
		}
	}
	return regionVCPUs, measuredNames, snapGen, scaleSetVMs, scaleSetVCPUs, nil
}

func (c *Client) buildResourceTags(id scaleset.Identity, profile labsupply.RunnerProfile, region RegionConfig, now time.Time) map[string]*string {
	scaleSet := c.targetScaleSet()
	if scaleSet == "" {
		scaleSet = profile.RunnerName
	}
	digest := shortHexDigest(
		id.Name,
		region.Location,
		region.VMSize,
		c.cfg.GalleryImageID,
		id.ReservationID,
		id.CreationOperationID,
	)
	tags := map[string]*string{
		tagManagedBy:     ptr(tagManagedByVal),
		tagScaleSet:      ptr(scaleSet),
		tagReservationID: ptr(id.ReservationID),
		tagRunID:         ptr(id.RunID),
		tagInstanceID:    ptr(id.InstanceID),
		tagOperationID:   ptr(id.CreationOperationID),
		tagConfigDigest:  ptr(digest),
		tagCreatedAt:     ptr(now.UTC().Format(time.RFC3339)),
		tagRegion:        ptr(region.Location),
	}
	for k, v := range c.cfg.Labels {
		if _, reserved := tags[k]; !reserved && k != "" {
			tags[k] = ptr(v)
		}
	}
	return tags
}

func (c *Client) provisionInRegion(ctx context.Context, region RegionConfig, id scaleset.Identity, profile labsupply.RunnerProfile, sshPubKey string, tags map[string]*string) (armcompute.VirtualMachine, error) {
	nicName := id.Name + "-nic"
	pipName := id.Name + "-pip"
	osDiskName := id.Name + "-osdisk"

	var pipRef *armnetwork.PublicIPAddress
	if region.PublicIP {
		sku := armnetwork.PublicIPAddressSKUName(region.PublicIPSKU)
		pipParams := armnetwork.PublicIPAddress{
			Location: ptr(region.Location),
			Tags:     maps.Clone(tags),
			SKU:      &armnetwork.PublicIPAddressSKU{Name: &sku},
			Properties: &armnetwork.PublicIPAddressPropertiesFormat{
				PublicIPAllocationMethod: ptr(armnetwork.IPAllocationMethodStatic),
				DeleteOption:             ptr(armnetwork.DeleteOptionsDelete),
			},
		}
		pip, err := c.network.CreateOrUpdatePublicIP(ctx, region.ResourceGroup, pipName, pipParams)
		if err != nil {
			return armcompute.VirtualMachine{}, err
		}
		pipRef = &armnetwork.PublicIPAddress{ID: pip.ID}
	}

	ipCfgProps := &armnetwork.InterfaceIPConfigurationPropertiesFormat{
		Primary:                   ptr(true),
		PrivateIPAllocationMethod: ptr(armnetwork.IPAllocationMethodDynamic),
		Subnet:                    &armnetwork.Subnet{ID: ptr(region.SubnetID)},
	}
	if pipRef != nil {
		ipCfgProps.PublicIPAddress = pipRef
	}
	nicProps := &armnetwork.InterfacePropertiesFormat{
		IPConfigurations: []*armnetwork.InterfaceIPConfiguration{
			{
				Name:       ptr("ipconfig1"),
				Properties: ipCfgProps,
			},
		},
	}
	if region.NSGID != "" {
		nicProps.NetworkSecurityGroup = &armnetwork.SecurityGroup{ID: ptr(region.NSGID)}
	}
	nic, err := c.network.CreateOrUpdateNIC(ctx, region.ResourceGroup, nicName, armnetwork.Interface{
		Location:   ptr(region.Location),
		Tags:       maps.Clone(tags),
		Properties: nicProps,
	})
	if err != nil {
		return armcompute.VirtualMachine{}, err
	}

	osDisk := &armcompute.OSDisk{
		Name:         ptr(osDiskName),
		CreateOption: ptr(armcompute.DiskCreateOptionTypesFromImage),
		DeleteOption: ptr(armcompute.DiskDeleteOptionTypesDelete),
	}
	if region.OSDiskSizeGB > 0 {
		osDisk.DiskSizeGB = ptr(region.OSDiskSizeGB)
	}
	if region.EphemeralOSPlacement != "" {
		osDisk.Caching = ptr(armcompute.CachingTypesReadOnly)
		osDisk.DiffDiskSettings = &armcompute.DiffDiskSettings{
			Option:    ptr(armcompute.DiffDiskOptionsLocal),
			Placement: ptr(armcompute.DiffDiskPlacement(region.EphemeralOSPlacement)),
		}
	}

	osProfile, err := c.buildOSProfile(id.Name, profile.UserName, sshPubKey)
	if err != nil {
		return armcompute.VirtualMachine{}, err
	}

	vmSize := armcompute.VirtualMachineSizeTypes(region.VMSize)
	vmParams := armcompute.VirtualMachine{
		Location: ptr(region.Location),
		Tags:     maps.Clone(tags),
		Properties: &armcompute.VirtualMachineProperties{
			HardwareProfile: &armcompute.HardwareProfile{VMSize: &vmSize},
			StorageProfile: &armcompute.StorageProfile{
				ImageReference:     &armcompute.ImageReference{ID: ptr(c.cfg.GalleryImageID)},
				OSDisk:             osDisk,
				DiskControllerType: diskControllerTypeForRegion(region),
			},
			OSProfile: osProfile,
			NetworkProfile: &armcompute.NetworkProfile{
				NetworkInterfaces: []*armcompute.NetworkInterfaceReference{
					{
						ID: nic.ID,
						Properties: &armcompute.NetworkInterfaceReferenceProperties{
							Primary:      ptr(true),
							DeleteOption: ptr(armcompute.DeleteOptionsDelete),
						},
					},
				},
			},
		},
	}

	created, _, err := c.compute.CreateOrUpdateVM(ctx, region.ResourceGroup, id.Name, vmParams)
	if err != nil {
		return armcompute.VirtualMachine{}, err
	}
	return created, nil
}

func (c *Client) buildOSProfile(vmName, userName, sshPubKey string) (*armcompute.OSProfile, error) {
	computerName := vmName
	if c.cfg.GuestOS == "windows" && len(computerName) > 15 {
		computerName = strings.TrimRight(computerName[:15], "-")
	}
	profile := &armcompute.OSProfile{
		ComputerName:  ptr(computerName),
		AdminUsername: ptr(userName),
	}
	if c.cfg.GuestOS == "windows" {
		pw, err := c.passwordGen()
		if err != nil {
			return nil, err
		}
		customScript := buildWindowsSSHCustomData(userName, sshPubKey)
		encoded := base64.StdEncoding.EncodeToString([]byte(customScript))
		profile.AdminPassword = ptr(pw)
		profile.CustomData = ptr(encoded)
		profile.WindowsConfiguration = &armcompute.WindowsConfiguration{
			ProvisionVMAgent:       ptr(true),
			EnableAutomaticUpdates: ptr(false),
		}
		return profile, nil
	}

	profile.LinuxConfiguration = &armcompute.LinuxConfiguration{
		DisablePasswordAuthentication: ptr(true),
		SSH: &armcompute.SSHConfiguration{
			PublicKeys: []*armcompute.SSHPublicKey{
				{
					Path:    ptr(fmt.Sprintf("/home/%s/.ssh/authorized_keys", userName)),
					KeyData: ptr(sshPubKey),
				},
			},
		},
	}
	return profile, nil
}

func validSSHPublicKey(key string) bool {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n'\"`$\\") {
		return false
	}
	return strings.HasPrefix(trimmed, "ssh-ed25519 ") ||
		strings.HasPrefix(trimmed, "ssh-rsa ") ||
		strings.HasPrefix(trimmed, "ecdsa-sha2-")
}

func buildWindowsSSHCustomData(userName, sshPubKey string) string {
	return fmt.Sprintf(`$ErrorActionPreference = 'Stop'
$key = '%s'
$sshDir = 'C:\ProgramData\ssh'
New-Item -ItemType Directory -Force -Path $sshDir | Out-Null
$sshdCfgPath = Join-Path $sshDir 'sshd_config'
$cfgChanged = $false
if (Test-Path $sshdCfgPath) {
  $rawCfg = Get-Content -Raw $sshdCfgPath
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
  if ($newCfg -ne $rawCfg) {
    $sshdCfgTmp = Join-Path $sshDir 'sshd_config.tmp'
    [IO.File]::WriteAllText($sshdCfgTmp, $newCfg, [Text.Encoding]::ASCII)
    Move-Item -Path $sshdCfgTmp -Destination $sshdCfgPath -Force
    $cfgChanged = $true
  }
}
if ($cfgChanged) {
  Restart-Service sshd -ErrorAction SilentlyContinue
} else {
  $sshdSvc = Get-Service sshd -ErrorAction SilentlyContinue
  if ($null -ne $sshdSvc -and $sshdSvc.Status -ne 'Running') {
    Start-Service sshd -ErrorAction SilentlyContinue
  }
}
$adminAuth = Join-Path $sshDir 'administrators_authorized_keys'
$adminAuthTmp = Join-Path $sshDir 'administrators_authorized_keys.tmp'
[IO.File]::WriteAllText($adminAuthTmp, $key + [Environment]::NewLine, [Text.Encoding]::ASCII)
icacls $adminAuthTmp /inheritance:r /grant 'Administrators:F' /grant 'SYSTEM:F' | Out-Null
Move-Item -Path $adminAuthTmp -Destination $adminAuth -Force
icacls $adminAuth /inheritance:r /grant 'Administrators:F' /grant 'SYSTEM:F' | Out-Null
$userProfileDir = 'C:\Users\%s'
if (Test-Path $userProfileDir) {
  $userSshDir = Join-Path $userProfileDir '.ssh'
  New-Item -ItemType Directory -Force -Path $userSshDir | Out-Null
  icacls $userSshDir /inheritance:r /grant '%s:F' /grant 'Administrators:F' /grant 'SYSTEM:F' | Out-Null
  $userAuth = Join-Path $userSshDir 'authorized_keys'
  Set-Content -Path $userAuth -Value $key -Encoding Ascii -Force
  icacls $userAuth /inheritance:r /grant '%s:F' /grant 'SYSTEM:F' | Out-Null
}
try {
  New-Item -ItemType Directory -Force -Path 'C:\ProgramData\ra8\zig-cache', 'C:\ProgramData\ra8-ci-cache' | Out-Null
  if ([string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable('ZIG_GLOBAL_CACHE_DIR', 'Machine'))) {
    [Environment]::SetEnvironmentVariable('ZIG_GLOBAL_CACHE_DIR', 'C:\ProgramData\ra8\zig-cache', 'Machine')
  }
} catch {}
`, sshPubKey, userName, userName, userName)
}

func (c *Client) cleanupPartialRegionResources(ctx context.Context, region RegionConfig, vmName string) {
	rg := region.ResourceGroup
	seenNIC := map[string]bool{vmName + "-nic": true}
	nicNames := []string{vmName + "-nic"}
	seenPIP := make(map[string]bool)
	var pipNames []string
	if region.PublicIP {
		seenPIP[vmName+"-pip"] = true
		pipNames = append(pipNames, vmName+"-pip")
	}
	seenDisk := map[string]bool{vmName + "-osdisk": true}
	diskNames := []string{vmName + "-osdisk"}

	if vm, err := c.compute.GetVM(ctx, rg, vmName, false); err == nil {
		vmNICs, vmDisks := vmAttachmentNames(vm)
		for _, n := range vmNICs {
			if n != "" && !seenNIC[n] {
				seenNIC[n] = true
				nicNames = append(nicNames, n)
			}
		}
		for _, d := range vmDisks {
			if d != "" && !seenDisk[d] {
				seenDisk[d] = true
				diskNames = append(diskNames, d)
			}
		}
		_, _ = c.compute.DeleteVM(ctx, rg, vmName)
	}

	// Inspect NICs before deleting them so any attached Public IP is still
	// discovered and deleted after the NIC is gone (including when DeleteOption:
	// Delete already removed the NIC on VM allocation failure).
	for _, nicName := range nicNames {
		if nic, err := c.network.GetNIC(ctx, rg, nicName); err == nil && nic.Properties != nil {
			for _, ipCfg := range nic.Properties.IPConfigurations {
				if ipCfg != nil && ipCfg.Properties != nil && ipCfg.Properties.PublicIPAddress != nil {
					if pipName := resourceNameFromID(ptrStr(ipCfg.Properties.PublicIPAddress.ID)); pipName != "" && !seenPIP[pipName] {
						seenPIP[pipName] = true
						pipNames = append(pipNames, pipName)
					}
				}
			}
		}
		_ = ignoreNotFound(c.network.DeleteNIC(ctx, rg, nicName))
	}
	for _, pipName := range pipNames {
		_ = ignoreNotFound(c.network.DeletePublicIP(ctx, rg, pipName))
	}
	for _, diskName := range diskNames {
		_ = ignoreNotFound(c.compute.DeleteDisk(ctx, rg, diskName))
	}
}

func (c *Client) deleteVMIfPresent(ctx context.Context, rg, vmName string) error {
	_, err := c.compute.GetVM(ctx, rg, vmName, false)
	if err != nil {
		return err
	}
	_, err = c.compute.DeleteVM(ctx, rg, vmName)
	return err
}

func ignoreNotFound(err error) error {
	if err == nil || isNotFoundError(err) {
		return nil
	}
	return err
}

func diskControllerTypeForRegion(region RegionConfig) *armcompute.DiskControllerTypes {
	if strings.EqualFold(region.EphemeralOSPlacement, string(armcompute.DiffDiskPlacementNvmeDisk)) {
		return ptr(armcompute.DiskControllerTypesNVMe)
	}
	return nil
}
