// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package azure

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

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
			// Skip graceful ACPI shutdown only on Windows: current Linux gallery images need
			// ACPI sync to flush SSH host keys on ephemeral NVMe until re-baked with 10-ensure-hostkeys.conf.
			if _, stopErr := c.compute.PowerOffVM(ctx, existingRegion.ResourceGroup, spec.Target.Name, c.cfg.GuestOS == "windows"); stopErr != nil {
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
			// Skip graceful ACPI shutdown only on Windows: current Linux gallery images need
			// ACPI sync to flush SSH host keys on ephemeral NVMe until re-baked with 10-ensure-hostkeys.conf.
			if _, stopErr := c.compute.PowerOffVM(ctx, region.ResourceGroup, spec.Target.Name, c.cfg.GuestOS == "windows"); stopErr != nil {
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
		cleanTimeout := min(2*time.Minute, c.cfg.operationTimeout())
		cleanCtx, cleanCancel := context.WithTimeout(context.WithoutCancel(ctx), cleanTimeout)
		c.cleanupPartialRegionResources(cleanCtx, region, spec.Target.Name)
		cleanCancel()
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
