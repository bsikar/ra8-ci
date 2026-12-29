// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package gcp

import (
	"context"
	"fmt"
	"maps"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
	"google.golang.org/api/compute/v1"
)

func (c *Client) resolveImage(ctx context.Context) (*compute.Image, error) {
	ref := c.cfg.parsedImage
	var (
		img *compute.Image
		err error
	)
	if ref.IsFamily {
		img, err = c.compute.GetImageFromFamily(ctx, ref.Project, ref.Name)
	} else {
		img, err = c.compute.GetImage(ctx, ref.Project, ref.Name)
	}
	if err != nil {
		return nil, classifyGCPError(err)
	}
	if img == nil {
		return nil, fmt.Errorf("%w: GCE image %s/%s returned empty response", ErrProtocol, ref.Project, ref.Name)
	}
	if img.Status != "" && !strings.EqualFold(img.Status, "READY") {
		return nil, fmt.Errorf("%w: GCE image %q status is %s", ErrUnavailable, img.Name, img.Status)
	}
	if img.Deprecated != nil && strings.EqualFold(img.Deprecated.State, "DELETED") {
		return nil, fmt.Errorf("%w: GCE image %q is deprecated/deleted", ErrUnavailable, img.Name)
	}
	return img, nil
}

// GetTemplate reads the configured GCE image or image family without admitting any VM.
func (c *Client) GetTemplate(ctx context.Context, templateID string) (scaleset.Template, error) {
	if c == nil || ctx == nil {
		return scaleset.Template{}, fmt.Errorf("%w: invalid client or context", ErrInvalid)
	}
	if templateID != "" && templateID != c.topology.TemplateID {
		return scaleset.Template{}, fmt.Errorf("%w: template %q does not match configured template %q",
			ErrInvalid, templateID, c.topology.TemplateID)
	}
	img, err := c.resolveImage(ctx)
	if err != nil {
		return scaleset.Template{}, err
	}
	digest := shortHexDigest(
		img.SelfLink,
		strconv.FormatUint(img.Id, 10),
		img.Name,
		img.CreationTimestamp,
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

// OccupiedInstances returns sorted slot IDs backed by active ra8-ci VMs across configured zones.
func (c *Client) OccupiedInstances(ctx context.Context) ([]string, error) {
	if c == nil || ctx == nil {
		return nil, fmt.Errorf("%w: invalid client or context", ErrInvalid)
	}
	nameToSlot := make(map[string]string, len(c.topology.Profiles))
	for slot, prof := range c.topology.Profiles {
		nameToSlot[prof.Name] = slot
	}
	byZone, err := c.listZoneInstancesParallel(ctx)
	if err != nil {
		if isBillingDisabledError(err) {
			c.markBillingDisabled()
			return nil, nil
		}
		return nil, err
	}
	seen := make(map[string]bool)
	for _, z := range c.cfg.Zones {
		for _, inst := range byZone[z] {
			if !isManagedInstance(inst) {
				continue
			}
			slot := metadataValue(inst.Metadata, metaInstanceID)
			if slot == "" {
				slot = nameToSlot[inst.Name]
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

// NetworkPresent reports whether the configured VPC network and optional subnetwork exist.
func (c *Client) NetworkPresent(ctx context.Context, _ string) (bool, error) {
	if c == nil || ctx == nil {
		return false, fmt.Errorf("%w: invalid client or context", ErrInvalid)
	}
	if _, err := c.compute.GetNetwork(ctx, c.cfg.parsedNetwork.Project, c.cfg.parsedNetwork.Name); err != nil {
		if isNotFoundError(err) {
			return false, nil
		}
		return false, classifyGCPError(err)
	}
	if c.cfg.parsedSubnet.Name != "" {
		if _, err := c.compute.GetSubnetwork(ctx, c.cfg.parsedSubnet.Project, c.cfg.parsedSubnet.Region, c.cfg.parsedSubnet.Name); err != nil {
			if isNotFoundError(err) {
				return false, nil
			}
			return false, classifyGCPError(err)
		}
	}
	return true, nil
}

// ClearInheritedProtection is a no-op on GCP.
func (c *Client) ClearInheritedProtection(_ context.Context, identity scaleset.Identity) error {
	if !c.validIdentity(identity) {
		return fmt.Errorf("%w: invalid runner identity", ErrInvalid)
	}
	return nil
}

// Get observes the GCE VM for identity across configured zones and verifies reservation markers.
func (c *Client) Get(ctx context.Context, identity scaleset.Identity) (scaleset.VM, error) {
	if c == nil || ctx == nil || !c.validIdentity(identity) {
		return scaleset.VM{}, fmt.Errorf("%w: invalid runner identity", ErrInvalid)
	}
	zone, inst, err := c.findVM(ctx, identity.Name)
	if err != nil {
		if isNotFoundError(err) && identity.ReservationID != "" {
			_ = c.budget.FinalizeIfTrackedForReservation(identity.Name, identity.ReservationID, c.now())
			c.clearVMZone(identity.Name)
		}
		return scaleset.VM{}, err
	}
	if err := checkReservationMarkers(inst, identity); err != nil {
		return scaleset.VM{}, err
	}
	return c.toScalesetVM(identity, zone, inst), nil
}

func checkReservationMarkers(inst *compute.Instance, identity scaleset.Identity) error {
	if !isManagedInstance(inst) {
		return fmt.Errorf("%w: instance lacks %s=%s label", ErrConflict, labelManagedBy, labelManagedByVal)
	}
	resVal := metadataValue(inst.Metadata, metaReservationID)
	opVal := metadataValue(inst.Metadata, metaOperationID)
	if identity.ReservationID != "" && resVal != "" && resVal != identity.ReservationID {
		return fmt.Errorf("%w: VM reservation marker %q differs from %q", ErrConflict, resVal, identity.ReservationID)
	}
	if identity.CreationOperationID != "" && opVal != "" && opVal != identity.CreationOperationID {
		return fmt.Errorf("%w: VM creation operation marker %q differs from %q", ErrConflict, opVal, identity.CreationOperationID)
	}
	return nil
}

func (c *Client) toScalesetVM(identity scaleset.Identity, zone string, inst *compute.Instance) scaleset.VM {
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
		outID.ReservationID = metadataValue(inst.Metadata, metaReservationID)
	}
	if outID.CreationOperationID == "" {
		outID.CreationOperationID = metadataValue(inst.Metadata, metaOperationID)
	}
	if outID.RunID == "" {
		outID.RunID = metadataValue(inst.Metadata, metaRunID)
	}
	return scaleset.VM{
		Identity:     outID,
		Status:       resolveVMStatus(inst),
		ConfigDigest: vmConfigDigest(inst, zone),
		Protected:    false,
		Locked:       false,
	}
}

// Clone provisions an ephemeral Spot VM in an eligible zone after verifying
// billingEnabled == true and local spend caps, failing over across zones on stockout.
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

	taskID := "gcp-clone-" + action.ID
	if existingZone, existingInst, findErr := c.findVM(ctx, spec.Target.Name); findErr == nil {
		if err := checkReservationMarkers(existingInst, spec.Target); err != nil {
			return scaleset.Result{}, err
		}
		if resolveVMStatus(existingInst) == "running" {
			if err := c.stopAndWait(ctx, existingZone, spec.Target.Name); err != nil {
				return scaleset.Result{}, &scaleset.UnknownOutcomeError{OperationID: action.ID, ProviderTaskID: taskID, Cause: classifyGCPError(err)}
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
		snap, budgetErr := c.budget.CheckBillingAndBudget(ctx, true)
		if budgetErr != nil {
			return scaleset.Result{}, classifyGCPError(budgetErr)
		}
		if snap.LimitReached {
			return scaleset.Result{}, fmt.Errorf("%w (%w): %s", ErrBudgetExhausted, ErrUnavailable, snap.LimitReason)
		}
	}

	img, err := c.resolveImage(ctx)
	if err != nil {
		return scaleset.Result{}, err
	}
	sourceImage := img.SelfLink
	if sourceImage == "" {
		sourceImage = fmt.Sprintf("projects/%s/global/images/%s", c.cfg.parsedImage.Project, img.Name)
	}

	zoneUsage, measuredNames, snapGen, totalVMs, totalVCPUs, err := c.measureClusterUsage(ctx)
	if err != nil {
		return scaleset.Result{}, err
	}

	tried := make(map[string]bool, len(c.cfg.Zones))
	var lastQuotaErr error
	attempts := 0
	for {
		now := c.now()
		zone, token, capErr := c.reserveNextCandidateZone(spec.Target.Name, zoneUsage, measuredNames, snapGen, totalVMs, totalVCPUs, tried, now, attempts > 0)
		if capErr != nil {
			if lastQuotaErr != nil {
				return scaleset.Result{}, fmt.Errorf("%w (%w): all eligible GCP zones failed quota/stockout: %v",
					ErrUnavailable, ErrQuotaExhausted, lastQuotaErr)
			}
			return scaleset.Result{}, capErr
		}
		attempts++
		tried[zone] = true

		created, createErr := c.provisionInZone(ctx, zone, spec.Target, profile, sourceImage, sshPubKey, now)
		if createErr == nil {
			c.commitPendingZone(token, spec.Target.Name, zone)
			_ = c.budget.RecordVMStart(spec.Target.Name, spec.Target.ReservationID, zone, c.cfg.MachineType, now)
			if stopErr := c.stopAndWait(ctx, zone, spec.Target.Name); stopErr != nil {
				if isBillingDisabledError(stopErr) {
					c.markBillingDisabled()
					_ = c.budget.FinalizeIfTrackedForReservation(spec.Target.Name, spec.Target.ReservationID, c.now())
					c.clearVMZone(spec.Target.Name)
					return scaleset.Result{}, classifyGCPError(stopErr)
				}
				return scaleset.Result{}, &scaleset.UnknownOutcomeError{
					OperationID:    action.ID,
					ProviderTaskID: taskID,
					Cause:          classifyGCPError(stopErr),
				}
			}
			obs, getErr := c.Get(ctx, spec.Target)
			if getErr != nil {
				obs = c.toScalesetVM(spec.Target, zone, created)
				obs.Status = "stopped"
			}
			return scaleset.Result{VM: &obs, ProviderTaskID: taskID}, nil
		}
		c.releasePendingZone(token)
		if isBillingDisabledError(createErr) {
			c.markBillingDisabled()
			return scaleset.Result{}, classifyGCPError(createErr)
		}
		cleanTimeout := min(2*time.Minute, c.cfg.operationTimeout())
		cleanCtx, cleanCancel := context.WithTimeout(context.WithoutCancel(ctx), cleanTimeout)
		c.cleanupPartialZoneResources(cleanCtx, zone, spec.Target.Name)
		cleanCancel()
		if isQuotaOrStockoutError(createErr) {
			c.setCooldownForError(zone, createErr)
			lastQuotaErr = createErr
			continue
		}
		return scaleset.Result{}, &scaleset.UnknownOutcomeError{
			OperationID:    action.ID,
			ProviderTaskID: taskID,
			Cause:          classifyGCPError(createErr),
		}
	}
}

func (c *Client) effectiveUsageLocked(
	zoneUsage map[string]int,
	measuredNames map[string]bool,
	snapGen uint64,
	totalVMs int,
	totalVCPUs int,
) (map[string]int, int, int) {
	effZone := make(map[string]int, len(c.cfg.Zones))
	for z, used := range zoneUsage {
		effZone[z] = used
	}
	effVMs := totalVMs
	effVCPUs := totalVCPUs
	counted := make(map[string]bool, len(c.pendingTokens)+len(c.activeLocalVMs))
	for _, p := range c.pendingTokens {
		if p.vmName != "" && (measuredNames[p.vmName] || counted[p.vmName]) {
			continue
		}
		if p.vmName != "" {
			counted[p.vmName] = true
		}
		effZone[p.zone] += p.vcpus
		effVMs++
		effVCPUs += p.vcpus
	}
	for name, rec := range c.activeLocalVMs {
		if measuredNames[name] {
			continue
		}
		if rec.gen <= snapGen {
			delete(c.activeLocalVMs, name)
			continue
		}
		if counted[name] {
			continue
		}
		counted[name] = true
		effZone[rec.zone] += rec.vcpus
		effVMs++
		effVCPUs += rec.vcpus
	}
	return effZone, effVMs, effVCPUs
}

func (c *Client) reserveNextCandidateZone(
	vmName string,
	zoneUsage map[string]int,
	measuredNames map[string]bool,
	snapGen uint64,
	totalVMs int,
	totalVCPUs int,
	tried map[string]bool,
	now time.Time,
	alreadyAttempted bool,
) (string, uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if vmName != "" {
		for _, p := range c.pendingTokens {
			if p.vmName == vmName {
				return "", 0, fmt.Errorf("%w: VM %q already has a clone in progress", ErrConflict, vmName)
			}
		}
	}

	effZoneUsage, effectiveVMs, effectiveTotalVCPUs := c.effectiveUsageLocked(zoneUsage, measuredNames, snapGen, totalVMs, totalVCPUs)
	if !alreadyAttempted && c.cfg.MaxConcurrentVMs > 0 && effectiveVMs >= c.cfg.MaxConcurrentVMs {
		return "", 0, fmt.Errorf("%w: max_concurrent_vms (%d) reached (%d active)",
			ErrUnavailable, c.cfg.MaxConcurrentVMs, effectiveVMs)
	}
	if c.cfg.MaxTotalVCPUs > 0 && effectiveTotalVCPUs+c.cfg.Cores > c.cfg.MaxTotalVCPUs {
		return "", 0, fmt.Errorf("%w: max_total_vcpus (%d) reached (active=%d)",
			ErrUnavailable, c.cfg.MaxTotalVCPUs, effectiveTotalVCPUs)
	}
	// Pick the eligible zone with fewest active vCPUs to spread Spot load across zones.
	bestZone := ""
	bestUsed := 0
	for _, z := range c.cfg.Zones {
		if tried[z] || c.inCooldownLocked(z, now) {
			continue
		}
		used := effZoneUsage[z]
		if bestZone == "" || used < bestUsed {
			bestZone = z
			bestUsed = used
		}
	}
	if bestZone == "" {
		if alreadyAttempted {
			return "", 0, ErrQuotaExhausted
		}
		return "", 0, fmt.Errorf("%w (%w): all GCP zones are in quota/stockout cooldown",
			ErrUnavailable, ErrQuotaExhausted)
	}
	c.nextPendingToken++
	token := c.nextPendingToken
	c.pendingTokens[token] = pendingVMUsage{
		vmName: vmName,
		zone:   bestZone,
		vcpus:  c.cfg.Cores,
	}
	return bestZone, token, nil
}

func (c *Client) releasePendingZone(token uint64) {
	c.mu.Lock()
	delete(c.pendingTokens, token)
	c.mu.Unlock()
}

// AvailableSlots returns how many additional runner VMs can currently be
// provisioned across non-cooled-down GCP zones within configured VM and vCPU caps.
func (c *Client) AvailableSlots(ctx context.Context) (int, error) {
	if c == nil || ctx == nil {
		return 0, fmt.Errorf("%w: invalid client or context", ErrInvalid)
	}
	zoneUsage, measuredNames, snapGen, totalVMs, totalVCPUs, err := c.measureClusterUsage(ctx)
	if err != nil {
		if isBillingDisabledError(err) {
			c.markBillingDisabled()
			return 0, nil
		}
		return 0, err
	}
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	_, effectiveVMs, effectiveVCPUs := c.effectiveUsageLocked(zoneUsage, measuredNames, snapGen, totalVMs, totalVCPUs)
	hasEligibleZone := false
	for _, z := range c.cfg.Zones {
		if !c.inCooldownLocked(z, now) {
			hasEligibleZone = true
			break
		}
	}
	if !hasEligibleZone {
		return 0, nil
	}
	avail := 0
	for {
		if c.cfg.MaxConcurrentVMs > 0 && effectiveVMs+avail+1 > c.cfg.MaxConcurrentVMs {
			break
		}
		if c.cfg.MaxTotalVCPUs > 0 && effectiveVCPUs+c.cfg.Cores > c.cfg.MaxTotalVCPUs {
			break
		}
		effectiveVCPUs += c.cfg.Cores
		avail++
		if c.cfg.MaxConcurrentVMs <= 0 && c.cfg.MaxTotalVCPUs <= 0 && avail >= len(c.topology.InstanceIDs) {
			break
		}
	}
	return avail, nil
}

func (c *Client) targetScaleSet() string {
	if c.cfg.ScaleSet != "" {
		return c.cfg.ScaleSet
	}
	return c.cfg.Labels[labelScaleSet]
}

func (c *Client) listZoneInstancesParallel(ctx context.Context) (map[string][]*compute.Instance, error) {
	byZone := make(map[string][]*compute.Instance, len(c.cfg.Zones))
	if len(c.cfg.Zones) == 0 {
		return byZone, nil
	}
	type listResult struct {
		zone  string
		insts []*compute.Instance
	}
	results := make([]listResult, len(c.cfg.Zones))
	listCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	sem := make(chan struct{}, maxZoneQueryWorkers)
	var wg sync.WaitGroup
	var errOnce sync.Once
	var firstErr error
	filter := fmt.Sprintf("labels.%s = %s", labelManagedBy, labelManagedByVal)
	for i, z := range c.cfg.Zones {
		wg.Add(1)
		go func(idx int, zone string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-listCtx.Done():
				return
			}
			insts, err := c.compute.ListInstances(listCtx, c.cfg.ProjectID, zone, filter)
			if err != nil {
				errOnce.Do(func() {
					firstErr = classifyGCPError(err)
					cancel()
				})
				return
			}
			results[idx] = listResult{zone: zone, insts: insts}
		}(i, z)
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	if ctx.Err() != nil {
		return nil, classifyGCPError(ctx.Err())
	}
	for _, res := range results {
		byZone[res.zone] = res.insts
	}
	return byZone, nil
}

func (c *Client) measureClusterUsage(ctx context.Context) (map[string]int, map[string]bool, uint64, int, int, error) {
	snapGen := c.currentCommitGen()
	byZone, err := c.listZoneInstancesParallel(ctx)
	if err != nil {
		return nil, nil, 0, 0, 0, err
	}
	zoneVCPUs := make(map[string]int, len(c.cfg.Zones))
	measuredNames := make(map[string]bool)
	scaleSetVMs := 0
	scaleSetVCPUs := 0
	targetSS := c.targetScaleSet()
	for _, z := range c.cfg.Zones {
		for _, inst := range byZone[z] {
			if !isManagedInstance(inst) {
				continue
			}
			if inst.Name != "" {
				measuredNames[inst.Name] = true
			}
			vcpus := c.cfg.Cores
			if inst.MachineType != "" {
				parts := strings.Split(inst.MachineType, "/")
				mt := parts[len(parts)-1]
				vcpus, _ = inferMachineResources(mt)
			}
			zoneVCPUs[z] += vcpus
			instSS := metadataValue(inst.Metadata, metaScaleSet)
			if instSS == "" {
				instSS = labelValue(inst.Labels, labelScaleSet)
			}
			if targetSS == "" || instSS == targetSS {
				scaleSetVMs++
				scaleSetVCPUs += vcpus
			}
		}
	}
	return zoneVCPUs, measuredNames, snapGen, scaleSetVMs, scaleSetVCPUs, nil
}

func (c *Client) buildResourceLabelsAndMetadata(id scaleset.Identity, profile labsupply.RunnerProfile, zone string, sshPubKey string, now time.Time) (map[string]string, *compute.Metadata) {
	scaleSet := c.targetScaleSet()
	if scaleSet == "" {
		scaleSet = profile.RunnerName
	}
	digest := shortHexDigest(
		id.Name,
		zone,
		c.cfg.MachineType,
		c.cfg.SourceImage+c.cfg.SourceImageFamily,
		id.ReservationID,
		id.CreationOperationID,
	)
	labels := map[string]string{
		labelManagedBy:     labelManagedByVal,
		labelScaleSet:      sanitizeLabelValue(scaleSet),
		labelReservationID: sanitizeLabelValue(id.ReservationID),
		labelRunID:         sanitizeLabelValue(id.RunID),
		labelInstanceID:    sanitizeLabelValue(id.InstanceID),
		labelZone:          sanitizeLabelValue(zone),
	}
	for k, v := range c.cfg.Labels {
		if _, reserved := labels[k]; !reserved && k != "" {
			labels[k] = v
		}
	}

	items := []*compute.MetadataItems{
		{Key: metaManagedBy, Value: ptr(labelManagedByVal)},
		{Key: metaScaleSet, Value: ptr(scaleSet)},
		{Key: metaReservationID, Value: ptr(id.ReservationID)},
		{Key: metaOperationID, Value: ptr(id.CreationOperationID)},
		{Key: metaRunID, Value: ptr(id.RunID)},
		{Key: metaInstanceID, Value: ptr(id.InstanceID)},
		{Key: metaConfigDigest, Value: ptr(digest)},
		{Key: metaCreatedAt, Value: ptr(now.UTC().Format(time.RFC3339))},
		{Key: metaZone, Value: ptr(zone)},
		{Key: "block-project-ssh-keys", Value: ptr("true")},
	}
	if c.cfg.GuestOS == "windows" {
		items = append(items, &compute.MetadataItems{
			Key:   "windows-startup-script-ps1",
			Value: ptr(buildWindowsSSHStartupScript(profile.UserName, sshPubKey)),
		})
		if strings.TrimSpace(c.cfg.StartupScript) != "" {
			items = append(items, &compute.MetadataItems{
				Key:   "startup-script",
				Value: ptr(c.cfg.StartupScript),
			})
		}
	} else {
		items = append(items,
			&compute.MetadataItems{
				Key:   "ssh-keys",
				Value: ptr(fmt.Sprintf("%s:%s", profile.UserName, sshPubKey)),
			},
			&compute.MetadataItems{
				Key:   "startup-script",
				Value: ptr(buildLinuxStartupScript(c.cfg.StartupScript)),
			},
		)
	}
	return labels, &compute.Metadata{Items: items}
}

func (c *Client) provisionInZone(ctx context.Context, zone string, id scaleset.Identity, profile labsupply.RunnerProfile, sourceImage, sshPubKey string, now time.Time) (*compute.Instance, error) {
	labels, metadata := c.buildResourceLabelsAndMetadata(id, profile, zone, sshPubKey, now)
	nic := &compute.NetworkInterface{
		Network:    c.cfg.Network,
		Subnetwork: c.cfg.Subnetwork,
	}
	if c.cfg.assignExternalIPBool() {
		nic.AccessConfigs = []*compute.AccessConfig{
			{
				Type: "ONE_TO_ONE_NAT",
				Name: "External NAT",
			},
		}
	}
	inst := &compute.Instance{
		Name:        id.Name,
		MachineType: c.cfg.machineTypeResource(zone),
		Labels:      maps.Clone(labels),
		Metadata:    metadata,
		Scheduling: &compute.Scheduling{
			ProvisioningModel:         c.cfg.ProvisioningModel,
			InstanceTerminationAction: c.cfg.InstanceTerminationAction,
			MaxRunDuration:            &compute.Duration{Seconds: c.cfg.MaxRunDurationSeconds},
			AutomaticRestart:          ptr(false),
			OnHostMaintenance:         "TERMINATE",
		},
		Disks: []*compute.AttachedDisk{
			{
				Boot:       true,
				AutoDelete: true,
				Type:       "PERSISTENT",
				DeviceName: id.Name + "-boot",
				InitializeParams: &compute.AttachedDiskInitializeParams{
					DiskName:    id.Name + "-osdisk",
					DiskSizeGb:  c.cfg.BootDiskSizeGB,
					DiskType:    c.cfg.bootDiskTypeResource(zone),
					SourceImage: sourceImage,
					Labels:      maps.Clone(labels),
				},
			},
		},
		NetworkInterfaces: []*compute.NetworkInterface{nic},
	}
	if len(c.cfg.NetworkTags) > 0 {
		inst.Tags = &compute.Tags{Items: append([]string(nil), c.cfg.NetworkTags...)}
	}
	if c.cfg.ServiceAccountEmail != "" {
		inst.ServiceAccounts = []*compute.ServiceAccount{
			{
				Email:  c.cfg.ServiceAccountEmail,
				Scopes: append([]string(nil), c.cfg.ServiceAccountScopes...),
			},
		}
	}

	op, err := c.compute.InsertInstance(ctx, c.cfg.ProjectID, zone, inst)
	if err != nil {
		return nil, err
	}
	if op != nil && op.Name != "" {
		if waitErr := c.compute.WaitZoneOperation(ctx, c.cfg.ProjectID, zone, op.Name); waitErr != nil {
			return nil, waitErr
		}
	}
	created, err := c.compute.GetInstance(ctx, c.cfg.ProjectID, zone, id.Name)
	if err != nil {
		return inst, nil
	}
	return created, nil
}

func (c *Client) stopAndWait(ctx context.Context, zone, name string) error {
	op, err := c.compute.StopInstance(ctx, c.cfg.ProjectID, zone, name)
	if err != nil {
		return err
	}
	if op != nil && op.Name != "" {
		return c.compute.WaitZoneOperation(ctx, c.cfg.ProjectID, zone, op.Name)
	}
	return nil
}

func (c *Client) startAndWait(ctx context.Context, zone, name string) error {
	op, err := c.compute.StartInstance(ctx, c.cfg.ProjectID, zone, name)
	if err != nil {
		return err
	}
	if op != nil && op.Name != "" {
		return c.compute.WaitZoneOperation(ctx, c.cfg.ProjectID, zone, op.Name)
	}
	return nil
}

func (c *Client) cleanupPartialZoneResources(ctx context.Context, zone, vmName string) {
	if op, err := c.compute.DeleteInstance(ctx, c.cfg.ProjectID, zone, vmName); err == nil && op != nil && op.Name != "" {
		_ = c.compute.WaitZoneOperation(ctx, c.cfg.ProjectID, zone, op.Name)
	}
	if op, err := c.compute.DeleteDisk(ctx, c.cfg.ProjectID, zone, vmName+"-osdisk"); err == nil && op != nil && op.Name != "" {
		_ = c.compute.WaitZoneOperation(ctx, c.cfg.ProjectID, zone, op.Name)
	}
}

// Start powers on a stopped GCP runner VM and verifies running status.
func (c *Client) Start(ctx context.Context, action scaleset.Action, identity scaleset.Identity) (scaleset.Result, error) {
	if c == nil || ctx == nil || !idPattern.MatchString(action.ID) || !c.validIdentity(identity) {
		return scaleset.Result{}, fmt.Errorf("%w: invalid start identity", ErrInvalid)
	}
	zone, inst, err := c.findVM(ctx, identity.Name)
	if err != nil {
		if isNotFoundError(err) || isBillingDisabledError(err) {
			if isBillingDisabledError(err) {
				c.markBillingDisabled()
			}
			_ = c.budget.FinalizeIfTrackedForReservation(identity.Name, identity.ReservationID, c.now())
			c.clearVMZone(identity.Name)
		}
		return scaleset.Result{}, err
	}
	if err := checkReservationMarkers(inst, identity); err != nil {
		return scaleset.Result{}, err
	}
	taskID := "gcp-start-" + action.ID
	if resolveVMStatus(inst) == "running" {
		obs := c.toScalesetVM(identity, zone, inst)
		return scaleset.Result{VM: &obs, ProviderTaskID: taskID, AlreadySatisfied: true}, nil
	}
	if err := c.startAndWait(ctx, zone, identity.Name); err != nil {
		if isBillingDisabledError(err) {
			c.markBillingDisabled()
			_ = c.budget.FinalizeIfTrackedForReservation(identity.Name, identity.ReservationID, c.now())
			c.clearVMZone(identity.Name)
			return scaleset.Result{}, classifyGCPError(err)
		}
		if isNotFoundError(err) {
			_ = c.budget.FinalizeIfTrackedForReservation(identity.Name, identity.ReservationID, c.now())
			c.clearVMZone(identity.Name)
		}
		return scaleset.Result{}, &scaleset.UnknownOutcomeError{
			OperationID:    action.ID,
			ProviderTaskID: taskID,
			Cause:          classifyGCPError(err),
		}
	}
	obs, err := c.Get(ctx, identity)
	if err != nil {
		obs = c.toScalesetVM(identity, zone, inst)
		obs.Status = "running"
	}
	return scaleset.Result{VM: &obs, ProviderTaskID: taskID}, nil
}
