// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hyperv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

// GetTemplate verifies that the golden parent VHDX exists, is ReadOnly, and
// matches the configured SHA-256 on at least one enabled Hyper-V host.
func (c *Client) GetTemplate(ctx context.Context, templateID string) (scaleset.Template, error) {
	if c == nil || ctx == nil {
		return scaleset.Template{}, fmt.Errorf("%w: invalid client or context", ErrInvalid)
	}
	if templateID != "" && templateID != c.topology.TemplateID {
		return scaleset.Template{}, fmt.Errorf("%w: template %q does not match configured template %q",
			ErrInvalid, templateID, c.topology.TemplateID)
	}

	verified := 0
	var mismatchErr error
	var notFoundErr error
	var lastErr error
	for _, h := range c.enabledHosts() {
		exec, err := c.executorFor(h)
		if err != nil {
			lastErr = err
			continue
		}
		expected := c.cfg.expectedTemplateSHA256(h)
		info, err := exec.VerifyTemplate(ctx, h, expected)
		if err != nil {
			if errors.Is(err, ErrConflict) {
				mismatchErr = err
			} else if isNotFoundError(err) {
				notFoundErr = err
			} else {
				lastErr = err
			}
			continue
		}
		if !info.Exists {
			notFoundErr = fmt.Errorf("%w: template %s missing on host %s", ErrNotFound, h.TemplatePath, h.Name)
			continue
		}
		if !info.ReadOnly {
			mismatchErr = fmt.Errorf("%w: template %s on host %s must be ReadOnly for safe differencing disks",
				ErrConflict, h.TemplatePath, h.Name)
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(info.SHA256), expected) {
			mismatchErr = fmt.Errorf("%w: template %s SHA-256 on host %s (%s) differs from expected %s",
				ErrConflict, h.TemplatePath, h.Name, info.SHA256, expected)
			continue
		}
		verified++
	}
	if verified == 0 {
		if mismatchErr != nil {
			return scaleset.Template{}, mismatchErr
		}
		if notFoundErr != nil {
			return scaleset.Template{}, notFoundErr
		}
		if lastErr != nil {
			return scaleset.Template{}, lastErr
		}
		return scaleset.Template{}, fmt.Errorf("%w: no enabled host verified template %q", ErrUnavailable, c.cfg.TemplateName)
	}

	return scaleset.Template{
		ID:           c.topology.TemplateID,
		Location:     c.topology.Location,
		Scope:        c.topology.Scope,
		Name:         c.topology.TemplateName,
		Status:       "stopped",
		Template:     true,
		ConfigDigest: c.cfg.templateConfigDigest(),
	}, nil
}

// OccupiedInstances returns sorted slot instance IDs currently backed by
// ra8-ci-managed Hyper-V VMs across reachable enabled hosts.
func (c *Client) OccupiedInstances(ctx context.Context) ([]string, error) {
	if c == nil || ctx == nil {
		return nil, fmt.Errorf("%w: invalid client or context", ErrInvalid)
	}
	nameToSlot := make(map[string]string, len(c.topology.Profiles))
	for slot, prof := range c.topology.Profiles {
		nameToSlot[prof.Name] = slot
	}
	seen := make(map[string]bool)
	reachable := 0
	var lastErr error
	for _, h := range c.enabledHosts() {
		exec, err := c.executorFor(h)
		if err != nil {
			lastErr = err
			continue
		}
		vms, err := exec.ListManagedVMs(ctx, h)
		if err != nil {
			lastErr = err
			continue
		}
		reachable++
		for i := range vms {
			vm := &vms[i]
			notes := vm.ParsedNotes()
			if !notes.IsManaged() {
				continue
			}
			slot := notes.InstanceID
			if slot == "" {
				slot = nameToSlot[vm.Name]
			}
			if slot != "" {
				seen[slot] = true
			}
		}
	}
	if reachable == 0 {
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, fmt.Errorf("%w: no enabled Hyper-V host reachable", ErrUnavailable)
	}
	occupied := make([]string, 0, len(seen))
	for slot := range seen {
		occupied = append(occupied, slot)
	}
	sort.Strings(occupied)
	return occupied, nil
}

// NetworkPresent reports whether the configured vSwitch exists on all reachable
// enabled Hyper-V hosts.
func (c *Client) NetworkPresent(ctx context.Context, _ string) (bool, error) {
	if c == nil || ctx == nil {
		return false, fmt.Errorf("%w: invalid client or context", ErrInvalid)
	}
	reachable := 0
	var lastErr error
	for _, h := range c.enabledHosts() {
		exec, err := c.executorFor(h)
		if err != nil {
			lastErr = err
			continue
		}
		ok, err := exec.SwitchPresent(ctx, h, h.VSwitch)
		if err != nil {
			lastErr = err
			continue
		}
		reachable++
		if !ok {
			return false, nil
		}
	}
	if reachable == 0 {
		if lastErr != nil {
			return false, lastErr
		}
		return false, fmt.Errorf("%w: no enabled Hyper-V host reachable", ErrUnavailable)
	}
	return true, nil
}

// ClearInheritedProtection is a no-op on Hyper-V (no Proxmox-style protection bit).
func (c *Client) ClearInheritedProtection(_ context.Context, identity scaleset.Identity) error {
	if !c.validIdentity(identity) {
		return fmt.Errorf("%w: invalid runner identity", ErrInvalid)
	}
	return nil
}

// Get observes the Hyper-V VM for identity across configured hosts and checks
// ownership, reservation, and creation-operation markers in VM.Notes.
func (c *Client) Get(ctx context.Context, identity scaleset.Identity) (scaleset.VM, error) {
	if c == nil || ctx == nil || !c.validIdentity(identity) {
		return scaleset.VM{}, fmt.Errorf("%w: invalid runner identity", ErrInvalid)
	}
	host, vm, err := c.findVM(ctx, identity.Name)
	if err != nil {
		if isNotFoundError(err) {
			c.clearVMHost(identity.Name)
		}
		return scaleset.VM{}, err
	}
	if _, err := checkManagedNotes(&vm, identity); err != nil {
		return scaleset.VM{}, err
	}
	return c.toScalesetVM(identity, host, vm), nil
}

// Clone provisions an ephemeral differencing-disk Hyper-V VM in the Off
// ("stopped") state on the highest-priority eligible non-draining host,
// failing over across hosts with full rollback on transient errors.
func (c *Client) Clone(ctx context.Context, action scaleset.Action, spec scaleset.CloneSpec) (scaleset.Result, error) {
	if c == nil || ctx == nil || !idPattern.MatchString(action.ID) || !c.validIdentity(spec.Target) {
		return scaleset.Result{}, fmt.Errorf("%w: invalid clone specification", ErrInvalid)
	}
	if action.PriorRequestIssued {
		return scaleset.Result{}, &scaleset.UnknownOutcomeError{
			OperationID: action.ID,
			Cause:       errors.New("prior clone request requires reconciliation"),
		}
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

	if expectedDigest := c.cfg.templateConfigDigest(); spec.TemplateDigest != expectedDigest {
		return scaleset.Result{}, fmt.Errorf("%w: reviewed template digest changed (%s != %s)",
			ErrConflict, expectedDigest, spec.TemplateDigest)
	}

	taskID := "hv-clone-" + action.ID
	if existingHost, existingVM, findErr := c.findVM(ctx, spec.Target.Name); findErr == nil {
		if _, err := checkManagedNotes(&existingVM, spec.Target); err != nil {
			return scaleset.Result{}, err
		}
		if existingVM.NormalizedState() == "running" {
			exec, execErr := c.executorFor(existingHost)
			if execErr != nil {
				return scaleset.Result{}, execErr
			}
			if _, stopErr := exec.StopVM(ctx, existingHost, spec.Target.Name, true); stopErr != nil {
				return scaleset.Result{}, &scaleset.UnknownOutcomeError{
					OperationID:    action.ID,
					ProviderTaskID: taskID,
					Cause:          stopErr,
				}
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

	usage, err := c.measurePoolUsage(ctx)
	if err != nil {
		return scaleset.Result{}, err
	}

	tried := make(map[string]bool, len(c.cfg.Hosts))
	var lastHostErr error
	attempts := 0
	for {
		now := c.now()
		host, token, capErr := c.reserveNextCandidateHost(spec.Target.Name, usage, profile.Cores, profile.MemoryMB, tried, now, attempts > 0)
		if capErr != nil {
			if lastHostErr != nil {
				return scaleset.Result{}, fmt.Errorf("%w (%w): all eligible Hyper-V hosts failed provisioning: %v",
					ErrUnavailable, ErrQuotaExhausted, lastHostErr)
			}
			return scaleset.Result{}, capErr
		}
		attempts++
		tried[host.Name] = true

		exec, execErr := c.executorFor(host)
		if execErr != nil {
			c.releasePendingHost(token)
			c.setCooldown(host.Name)
			lastHostErr = execErr
			continue
		}

		expectedSHA := c.cfg.expectedTemplateSHA256(host)
		tplInfo, tplErr := exec.VerifyTemplate(ctx, host, expectedSHA)
		if tplErr != nil || !tplInfo.Exists || !tplInfo.ReadOnly || !strings.EqualFold(strings.TrimSpace(tplInfo.SHA256), expectedSHA) {
			c.releasePendingHost(token)
			c.setCooldown(host.Name)
			if tplErr != nil {
				lastHostErr = tplErr
			} else {
				lastHostErr = fmt.Errorf("%w: host %s template %s failed integrity/ReadOnly check", ErrConflict, host.Name, host.TemplatePath)
			}
			continue
		}

		notesJSON, notesErr := c.buildNotesJSON(spec.Target, profile, host, expectedSHA, now)
		if notesErr != nil {
			c.releasePendingHost(token)
			return scaleset.Result{}, notesErr
		}
		artifacts := artifactsForVM(host, spec.Target.Name)
		req := CreateVMRequest{
			Name:               spec.Target.Name,
			Generation:         c.cfg.VMGeneration,
			Cores:              profile.Cores,
			MemoryMB:           profile.MemoryMB,
			VSwitch:            host.VSwitch,
			ParentVHDPath:      host.TemplatePath,
			DiffVHDPath:        artifacts.DiffVHDPath,
			VMDir:              host.VMDir,
			SeedISOPath:        artifacts.SeedISOPath,
			GuestOS:            c.cfg.GuestOS,
			UserName:           profile.UserName,
			SSHPublicKey:       sshPubKey,
			GuestSSHPort:       c.cfg.GuestSSHPort,
			SecureBootTemplate: c.cfg.SecureBootTemplate,
			NotesJSON:          notesJSON,
		}
		created, createErr := exec.CreateDiffVM(ctx, host, req)
		if createErr == nil {
			c.commitPendingHost(token, spec.Target.Name, host.Name, profile.Cores, profile.MemoryMB)
			if created.NormalizedState() == "running" {
				if _, stopErr := exec.StopVM(ctx, host, spec.Target.Name, true); stopErr != nil {
					return scaleset.Result{}, &scaleset.UnknownOutcomeError{
						OperationID:    action.ID,
						ProviderTaskID: taskID,
						Cause:          stopErr,
					}
				}
				created.State = "Off"
			}
			obs := c.toScalesetVM(spec.Target, host, created)
			return scaleset.Result{VM: &obs, ProviderTaskID: taskID}, nil
		}
		c.releasePendingHost(token)

		// Roll back any partial VM, differencing VHDX, or seed ISO on failure/cancellation.
		rollbackCtx, rollbackCancel := context.WithTimeout(context.WithoutCancel(ctx), c.rollbackTimeoutDuration())
		_ = exec.DestroyVM(rollbackCtx, host, spec.Target.Name, artifacts)
		rollbackCancel()
		if ctx.Err() != nil {
			return scaleset.Result{}, &scaleset.UnknownOutcomeError{
				OperationID:    action.ID,
				ProviderTaskID: taskID,
				Cause:          fmt.Errorf("clone cancelled and rolled back on host %s: %w", host.Name, ctx.Err()),
			}
		}
		c.setCooldown(host.Name)
		lastHostErr = createErr
	}
}

func (c *Client) buildNotesJSON(id scaleset.Identity, profile labsupply.RunnerProfile, host HostConfig, templateSHA string, now time.Time) (string, error) {
	scaleSet := c.targetScaleSet()
	if scaleSet == "" {
		scaleSet = profile.RunnerName
	}
	digest := shortHexDigest(
		id.Name,
		host.Name,
		templateSHA,
		id.ReservationID,
		id.CreationOperationID,
	)
	jobID := ""
	if id.Labels != nil {
		jobID = strings.TrimSpace(id.Labels["job_id"])
	}
	notes := VMNotes{
		ManagedBy:           managedByValue,
		ScaleSet:            scaleSet,
		ReservationID:       id.ReservationID,
		CreationOperationID: id.CreationOperationID,
		RunID:               id.RunID,
		JobID:               jobID,
		InstanceID:          id.InstanceID,
		ConfigDigest:        digest,
		CreatedAt:           now.UTC().Format(time.RFC3339),
		TemplateSHA256:      templateSHA,
		Host:                host.Name,
	}
	raw, err := json.Marshal(notes)
	if err != nil {
		return "", fmt.Errorf("%w: marshal VM notes: %v", ErrInvalid, err)
	}
	return string(raw), nil
}
