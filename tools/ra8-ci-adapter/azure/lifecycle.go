// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package azure

import (
	"context"
	"encoding/base64"
	"fmt"
	"maps"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v6"
	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

// GetTemplate reads the reviewed Azure Compute Gallery image version without
// admitting any runner VM.
func (c *Client) GetTemplate(ctx context.Context, templateID string) (scaleset.Template, error) {
	if c == nil || ctx == nil {
		return scaleset.Template{}, fmt.Errorf("%w: invalid client or context", ErrInvalid)
	}
	if templateID != "" && templateID != c.topology.TemplateID {
		return scaleset.Template{}, fmt.Errorf("%w: template %q does not match configured template %q",
			ErrInvalid, templateID, c.topology.TemplateID)
	}
	ref := c.cfg.parsedImage
	var ver armcompute.GalleryImageVersion
	if ref.Version != "" && !strings.EqualFold(ref.Version, "latest") {
		got, err := c.compute.GetGalleryImageVersion(ctx, ref.ResourceGroup, ref.GalleryName, ref.ImageName, ref.Version)
		if err != nil {
			return scaleset.Template{}, classifyAzureError(err)
		}
		ver = got
	} else {
		versions, err := c.compute.ListGalleryImageVersions(ctx, ref.ResourceGroup, ref.GalleryName, ref.ImageName)
		if err != nil {
			return scaleset.Template{}, classifyAzureError(err)
		}
		if len(versions) == 0 {
			return scaleset.Template{}, fmt.Errorf("%w: no gallery image versions found for %s/%s",
				ErrNotFound, ref.GalleryName, ref.ImageName)
		}
		sort.Slice(versions, func(i, j int) bool {
			return galleryVersionPublishedAt(versions[i]).After(galleryVersionPublishedAt(versions[j]))
		})
		ver = versions[0]
	}
	if ver.Properties != nil && ver.Properties.ProvisioningState != nil &&
		*ver.Properties.ProvisioningState != armcompute.GalleryProvisioningStateSucceeded {
		return scaleset.Template{}, fmt.Errorf("%w: gallery image version %q provisioning state is %s",
			ErrUnavailable, ptrStr(ver.Name), *ver.Properties.ProvisioningState)
	}
	digest := shortHexDigest(
		c.cfg.GalleryImageID,
		ptrStr(ver.ID),
		ptrStr(ver.Name),
		galleryVersionPublishedAt(ver).UTC().Format(time.RFC3339),
	)
	return scaleset.Template{
		ID:           c.topology.TemplateID,
		Location:     c.topology.Location,
		Scope:        c.topology.Scope,
		Name:         c.topology.TemplateName,
		Status:       "stopped",
		Template:     true,
		ConfigDigest: digest,
	}, nil
}

func galleryVersionPublishedAt(v armcompute.GalleryImageVersion) time.Time {
	if v.Properties != nil && v.Properties.PublishingProfile != nil && v.Properties.PublishingProfile.PublishedDate != nil {
		return *v.Properties.PublishingProfile.PublishedDate
	}
	return time.Time{}
}

// OccupiedInstances returns sorted slot instance IDs currently backed by active
// ra8-ci VMs across all configured Azure regions.
func (c *Client) OccupiedInstances(ctx context.Context) ([]string, error) {
	if c == nil || ctx == nil {
		return nil, fmt.Errorf("%w: invalid client or context", ErrInvalid)
	}
	nameToSlot := make(map[string]string, len(c.topology.Profiles))
	for slot, prof := range c.topology.Profiles {
		nameToSlot[prof.Name] = slot
	}
	byRegion, err := c.listRegionVMsParallel(ctx)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	for _, r := range c.cfg.Regions {
		for _, vm := range byRegion[r.Location] {
			if !isManagedTag(vm.Tags) {
				continue
			}
			slot := tagValue(vm.Tags, tagInstanceID)
			if slot == "" {
				slot = nameToSlot[ptrStr(vm.Name)]
			}
			if slot != "" {
				seen[slot] = true
			}
		}
	}
	occupied := make([]string, 0, len(seen))
	for slot := range seen {
		occupied = append(occupied, slot)
	}
	sort.Strings(occupied)
	return occupied, nil
}

// NetworkPresent reports whether all configured Azure regional subnets exist.
func (c *Client) NetworkPresent(ctx context.Context, _ string) (bool, error) {
	if c == nil || ctx == nil {
		return false, fmt.Errorf("%w: invalid client or context", ErrInvalid)
	}
	for _, r := range c.cfg.Regions {
		_, err := c.network.GetSubnet(ctx, r.parsedSubnet.ResourceGroup, r.parsedSubnet.VNetName, r.parsedSubnet.SubnetName)
		if err != nil {
			if isNotFoundError(err) {
				return false, nil
			}
			return false, classifyAzureError(err)
		}
	}
	return true, nil
}

// ClearInheritedProtection is a no-op on Azure (no Proxmox-style protection bit).
func (c *Client) ClearInheritedProtection(_ context.Context, identity scaleset.Identity) error {
	if !c.validIdentity(identity) {
		return fmt.Errorf("%w: invalid runner identity", ErrInvalid)
	}
	return nil
}

// Get observes the Azure VM for identity across configured regions and checks
// reservation and creation-operation markers.
func (c *Client) Get(ctx context.Context, identity scaleset.Identity) (scaleset.VM, error) {
	if c == nil || ctx == nil || !c.validIdentity(identity) {
		return scaleset.VM{}, fmt.Errorf("%w: invalid runner identity", ErrInvalid)
	}
	region, vm, err := c.findVM(ctx, identity.Name)
	if err != nil {
		if isNotFoundError(err) && identity.ReservationID != "" {
			_ = c.budget.FinalizeIfTrackedForReservation(identity.Name, identity.ReservationID, c.now())
			c.clearVMRegion(identity.Name)
		}
		return scaleset.VM{}, err
	}
	if err := checkReservationTags(vm.Tags, identity); err != nil {
		return scaleset.VM{}, err
	}
	return c.toScalesetVM(identity, region, vm), nil
}

func checkReservationTags(tags map[string]*string, identity scaleset.Identity) error {
	resTag := tagValue(tags, tagReservationID)
	opTag := tagValue(tags, tagOperationID)
	if identity.ReservationID != "" && resTag != "" && resTag != identity.ReservationID {
		return fmt.Errorf("%w: VM reservation tag %q differs from %q", ErrConflict, resTag, identity.ReservationID)
	}
	if identity.CreationOperationID != "" && opTag != "" && opTag != identity.CreationOperationID {
		return fmt.Errorf("%w: VM creation operation tag %q differs from %q", ErrConflict, opTag, identity.CreationOperationID)
	}
	if !isManagedTag(tags) {
		return fmt.Errorf("%w: VM lacks %s=%s tag", ErrConflict, tagManagedBy, tagManagedByVal)
	}
	return nil
}

func (c *Client) toScalesetVM(identity scaleset.Identity, region RegionConfig, vm armcompute.VirtualMachine) scaleset.VM {
	outID := identity
	if outID.Location == "" {
		outID.Location = c.topology.Location
	}
	if outID.Scope == "" {
		outID.Scope = c.topology.Scope
	}
	if outID.Storage == "" {
		outID.Storage = c.topology.Storage
	}
	if outID.ReservationID == "" {
		outID.ReservationID = tagValue(vm.Tags, tagReservationID)
	}
	if outID.CreationOperationID == "" {
		outID.CreationOperationID = tagValue(vm.Tags, tagOperationID)
	}
	if outID.RunID == "" {
		outID.RunID = tagValue(vm.Tags, tagRunID)
	}
	return scaleset.VM{
		Identity:     outID,
		Status:       resolveVMStatus(vm),
		ConfigDigest: vmConfigDigest(vm, region.Location),
		Protected:    false,
		Locked:       false,
	}
}

// Clone provisions an ephemeral Azure VM in an eligible region with vCPU quota,
// failing over automatically across regions on QuotaExceeded / AllocationFailed.
func (c *Client) Clone(ctx context.Context, action scaleset.Action, spec scaleset.CloneSpec) (scaleset.Result, error) {
	if c == nil || ctx == nil || !idPattern.MatchString(action.ID) || !c.validIdentity(spec.Target) {
		return scaleset.Result{}, fmt.Errorf("%w: invalid clone specification", ErrInvalid)
	}
	if spec.Target.CreationOperationID != action.ID {
		return scaleset.Result{}, fmt.Errorf("%w: clone action ID does not match creation operation ID", ErrInvalid)
	}
	if spec.Target.InstanceID == spec.TemplateID || spec.TemplateID != c.topology.TemplateID ||
		spec.TemplateName != c.topology.TemplateName || !digestPattern.MatchString(spec.TemplateDigest) {
		return scaleset.Result{}, fmt.Errorf("%w: clone template does not match configured topology", ErrInvalid)
	}
	profile, ok := c.topology.Profiles[spec.Target.InstanceID]
	if !ok {
		return scaleset.Result{}, fmt.Errorf("%w: unknown slot %q", ErrInvalid, spec.Target.InstanceID)
	}

	tpl, err := c.GetTemplate(ctx, spec.TemplateID)
	if err != nil {
		return scaleset.Result{}, err
	}
	if tpl.ConfigDigest != spec.TemplateDigest {
		return scaleset.Result{}, fmt.Errorf("%w: reviewed template digest changed (%s != %s)",
			ErrConflict, tpl.ConfigDigest, spec.TemplateDigest)
	}

	taskID := "az-clone-" + action.ID
	if existingRegion, existingVM, findErr := c.findVM(ctx, spec.Target.Name); findErr == nil {
		if err := checkReservationTags(existingVM.Tags, spec.Target); err != nil {
			return scaleset.Result{}, err
		}
		if st := resolveVMStatus(existingVM); st == "running" || st == "stopping" || st == "starting" {
			// Skip graceful ACPI shutdown on both Linux and Windows: Linux CustomData bootcmd
			// ensures SSH host keys and authorized_keys on every boot, avoiding 10m+ ACPI hangs.
			if _, stopErr := c.compute.PowerOffVM(ctx, existingRegion.ResourceGroup, spec.Target.Name, true); stopErr != nil {
				return scaleset.Result{}, &scaleset.UnknownOutcomeError{OperationID: action.ID, ProviderTaskID: taskID, Cause: classifyAzureError(stopErr)}
			}
		}
		obs, getErr := c.Get(ctx, spec.Target)
		if getErr != nil {
			return scaleset.Result{}, getErr
		}
		return scaleset.Result{VM: &obs, ProviderTaskID: taskID, AlreadySatisfied: true}, nil
	} else if !isNotFoundError(findErr) {
		return scaleset.Result{}, findErr
	}

	sshPubKey, ok := c.sshKeys.Get(spec.Target.ReservationID)
	if !ok || !validSSHPublicKey(sshPubKey) {
		return scaleset.Result{}, fmt.Errorf("%w: reservation %s missing valid SSH public key", ErrInvalid, spec.Target.ReservationID)
	}

	if c.budget != nil {
		snap, budgetErr := c.CheckBudget(ctx)
		if budgetErr != nil {
			return scaleset.Result{}, classifyAzureError(budgetErr)
		}
		if snap.LimitReached {
			return scaleset.Result{}, fmt.Errorf("%w (%w): %s", ErrBudgetExhausted, ErrUnavailable, snap.LimitReason)
		}
	}

	regionUsage, measuredNames, snapGen, totalVMs, totalVCPUs, err := c.measureClusterUsage(ctx)
	if err != nil {
		return scaleset.Result{}, err
	}

	tried := make(map[string]bool, len(c.cfg.Regions))
	var lastQuotaErr error
	attempts := 0
	for {
		now := c.now()
		region, capErr := c.reserveNextCandidateRegion(regionUsage, measuredNames, snapGen, totalVMs, totalVCPUs, tried, now, attempts > 0)
		if capErr != nil {
			if lastQuotaErr != nil {
				return scaleset.Result{}, fmt.Errorf("%w (%w): all eligible Azure regions failed quota/allocation: %v",
					ErrUnavailable, ErrQuotaExhausted, lastQuotaErr)
			}
			return scaleset.Result{}, capErr
		}
		attempts++
		tried[region.Location] = true

		syncErr := c.ensureLabSSHAccess(ctx, region)
		if syncErr != nil {
			c.releasePendingRegion(region)
			return scaleset.Result{}, syncErr
		}
		tags := c.buildResourceTags(spec.Target, profile, region, now)
		created, createErr := c.provisionInRegion(ctx, region, spec.Target, profile, sshPubKey, tags)
		if createErr == nil {
			c.commitPendingRegion(spec.Target.Name, region)
			_ = c.budget.RecordVMStart(spec.Target.Name, spec.Target.ReservationID, region.Location, region.VMSize, now)
			// Skip graceful ACPI shutdown on both Linux and Windows: Linux CustomData bootcmd
			// ensures SSH host keys and authorized_keys on every boot, avoiding 10m+ ACPI hangs.
			if _, stopErr := c.compute.PowerOffVM(ctx, region.ResourceGroup, spec.Target.Name, true); stopErr != nil {
				return scaleset.Result{}, &scaleset.UnknownOutcomeError{
					OperationID:    action.ID,
					ProviderTaskID: taskID,
					Cause:          classifyAzureError(stopErr),
				}
			}
			obs, getErr := c.Get(ctx, spec.Target)
			if getErr != nil {
				obs = c.toScalesetVM(spec.Target, region, created)
				obs.Status = "stopped"
			}
			return scaleset.Result{VM: &obs, ProviderTaskID: taskID}, nil
		}
		c.releasePendingRegion(region)
		c.cleanupPartialRegionResources(context.WithoutCancel(ctx), region, spec.Target.Name)
		if isQuotaOrAllocationError(createErr) {
			c.setCooldownForError(region.Location, createErr)
			lastQuotaErr = createErr
			continue
		}
		return scaleset.Result{}, &scaleset.UnknownOutcomeError{
			OperationID:    action.ID,
			ProviderTaskID: taskID,
			Cause:          classifyAzureError(createErr),
		}
	}

}

func (c *Client) effectiveUsageLocked(
	regionUsage map[string]int,
	measuredNames map[string]bool,
	snapGen uint64,
	totalVMs int,
	totalVCPUs int,
) (map[string]int, int, int) {
	effRegion := make(map[string]int, len(c.cfg.Regions))
	for loc, used := range regionUsage {
		effRegion[loc] = used
	}
	effVMs := totalVMs + c.pendingVMs
	effVCPUs := totalVCPUs + c.pendingVCPUs
	for name, rec := range c.activeLocalVMs {
		if measuredNames[name] {
			continue
		}
		if rec.gen <= snapGen {
			delete(c.activeLocalVMs, name)
			continue
		}
		effRegion[rec.location] += rec.vcpus
		effVMs++
		effVCPUs += rec.vcpus
	}
	return effRegion, effVMs, effVCPUs
}

func (c *Client) reserveNextCandidateRegion(
	regionUsage map[string]int,
	measuredNames map[string]bool,
	snapGen uint64,
	totalVMs int,
	totalVCPUs int,
	tried map[string]bool,
	now time.Time,
	alreadyAttempted bool,
) (RegionConfig, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	effRegionUsage, effectiveVMs, effectiveTotalVCPUs := c.effectiveUsageLocked(regionUsage, measuredNames, snapGen, totalVMs, totalVCPUs)
	if !alreadyAttempted && c.cfg.MaxConcurrentVMs > 0 && effectiveVMs >= c.cfg.MaxConcurrentVMs {
		return RegionConfig{}, fmt.Errorf("%w: max_concurrent_vms (%d) reached (%d active)",
			ErrUnavailable, c.cfg.MaxConcurrentVMs, effectiveVMs)
	}
	for _, r := range c.cfg.Regions {
		if tried[r.Location] || c.inCooldownLocked(r.Location, now) {
			continue
		}
		if effRegionUsage[r.Location]+c.pendingRegionVCPUs[r.Location]+r.VCPUsPerVM > r.MaxVCPUs {
			continue
		}
		if c.cfg.MaxTotalVCPUs > 0 && effectiveTotalVCPUs+r.VCPUsPerVM > c.cfg.MaxTotalVCPUs {
			continue
		}
		c.pendingRegionVCPUs[r.Location] += r.VCPUsPerVM
		c.pendingVMs++
		c.pendingVCPUs += r.VCPUsPerVM
		return r, nil
	}
	if alreadyAttempted {
		return RegionConfig{}, ErrQuotaExhausted
	}
	allCooldown := len(c.cfg.Regions) > 0
	for _, r := range c.cfg.Regions {
		if !c.inCooldownLocked(r.Location, now) {
			allCooldown = false
			break
		}
	}
	if allCooldown {
		return RegionConfig{}, fmt.Errorf("%w (%w): all Azure regions are in quota/allocation cooldown",
			ErrUnavailable, ErrQuotaExhausted)
	}
	return RegionConfig{}, fmt.Errorf("%w: no Azure region has available vCPU quota (active=%d, max_total=%d)",
		ErrUnavailable, effectiveTotalVCPUs, c.cfg.MaxTotalVCPUs)
}

func (c *Client) releasePendingRegion(r RegionConfig) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.releasePendingRegionLocked(r)
}

func (c *Client) releasePendingRegionLocked(r RegionConfig) {
	if cur := c.pendingRegionVCPUs[r.Location]; cur <= r.VCPUsPerVM {
		delete(c.pendingRegionVCPUs, r.Location)
	} else {
		c.pendingRegionVCPUs[r.Location] = cur - r.VCPUsPerVM
	}
	if c.pendingVMs > 0 {
		c.pendingVMs--
	}
	if c.pendingVCPUs <= r.VCPUsPerVM {
		c.pendingVCPUs = 0
	} else {
		c.pendingVCPUs -= r.VCPUsPerVM
	}
}

// AvailableSlots returns how many additional runner VMs can currently be
// provisioned across non-cooled-down Azure regions within configured VM and
// vCPU caps.
func (c *Client) AvailableSlots(ctx context.Context) (int, error) {
	if c == nil || ctx == nil {
		return 0, fmt.Errorf("%w: invalid client or context", ErrInvalid)
	}
	regionUsage, measuredNames, snapGen, totalVMs, totalVCPUs, err := c.measureClusterUsage(ctx)
	if err != nil {
		return 0, err
	}
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	effRegionUsage, effectiveTotalVMs, effectiveTotalVCPUs := c.effectiveUsageLocked(regionUsage, measuredNames, snapGen, totalVMs, totalVCPUs)
	avail := 0
	for _, r := range c.cfg.Regions {
		if c.inCooldownLocked(r.Location, now) {
			continue
		}
		used := effRegionUsage[r.Location] + c.pendingRegionVCPUs[r.Location]
		for used+r.VCPUsPerVM <= r.MaxVCPUs {
			if c.cfg.MaxConcurrentVMs > 0 && effectiveTotalVMs+avail+1 > c.cfg.MaxConcurrentVMs {
				break
			}
			if c.cfg.MaxTotalVCPUs > 0 && effectiveTotalVCPUs+r.VCPUsPerVM > c.cfg.MaxTotalVCPUs {
				break
			}
			used += r.VCPUsPerVM
			effectiveTotalVCPUs += r.VCPUsPerVM
			avail++
		}
	}
	return avail, nil
}

func (c *Client) targetScaleSet() string {
	if c.cfg.ScaleSet != "" {
		return c.cfg.ScaleSet
	}
	return c.cfg.Labels["scale-set"]
}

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

	customScript := buildLinuxSSHCustomData(userName, sshPubKey)
	profile.CustomData = ptr(base64.StdEncoding.EncodeToString([]byte(customScript)))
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

func validSSHUserName(userName string) bool {
	trimmed := strings.TrimSpace(userName)
	return trimmed != "" && !strings.ContainsAny(trimmed, " \t\r\n'\"`$\\/:")
}

func buildLinuxSSHCustomData(userName, sshPubKey string) string {
	trimmedKey := strings.TrimSpace(sshPubKey)
	userBlock := ""
	if validSSHUserName(userName) && validSSHPublicKey(trimmedKey) {
		userBlock = fmt.Sprintf(`      if id -u '%[1]s' >/dev/null 2>&1; then
        mkdir -p '/home/%[1]s/.ssh'
        chmod 700 '/home/%[1]s/.ssh'
        grep -qxF '%[2]s' '/home/%[1]s/.ssh/authorized_keys' 2>/dev/null || printf '%%s\n' '%[2]s' >> '/home/%[1]s/.ssh/authorized_keys'
        chmod 600 '/home/%[1]s/.ssh/authorized_keys'
        chown -R '%[1]s:%[1]s' '/home/%[1]s/.ssh'
      fi`, userName, trimmedKey)
	}
	return fmt.Sprintf(`#cloud-config
bootcmd:
  - - /bin/sh
    - -c
    - |
      mkdir -p /run/sshd
      chmod 0755 /run/sshd
      if ! test -s /etc/ssh/ssh_host_ed25519_key || ! /usr/sbin/sshd -t >/dev/null 2>&1; then
        rm -f /etc/ssh/ssh_host_*
        /usr/bin/ssh-keygen -A
      fi
%s
      sync
      systemctl reset-failed ssh.service ssh.socket >/dev/null 2>&1 || true
      systemctl start --no-block ssh.socket >/dev/null 2>&1 || true
      systemctl restart --no-block ssh.service >/dev/null 2>&1 || true
runcmd:
  - [sync]
`, userBlock)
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
`, sshPubKey, userName, userName, userName)
}

func (c *Client) cleanupPartialRegionResources(ctx context.Context, region RegionConfig, vmName string) {
	_ = ignoreNotFound(c.deleteVMIfPresent(ctx, region.ResourceGroup, vmName))
	_ = ignoreNotFound(c.network.DeleteNIC(ctx, region.ResourceGroup, vmName+"-nic"))
	if region.PublicIP {
		_ = ignoreNotFound(c.network.DeletePublicIP(ctx, region.ResourceGroup, vmName+"-pip"))
	}
	_ = ignoreNotFound(c.compute.DeleteDisk(ctx, region.ResourceGroup, vmName+"-osdisk"))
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
