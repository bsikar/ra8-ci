// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package gcp

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
	"google.golang.org/api/compute/v1"
)

func validIdleProof(identity scaleset.Identity, proof scaleset.IdleProof, now time.Time) bool {
	return proof.InstanceID == identity.InstanceID &&
		proof.ReservationID == identity.ReservationID &&
		idPattern.MatchString(proof.EvidenceID) &&
		proof.Drained && proof.NoActiveJob &&
		!proof.ObservedAt.IsZero() &&
		!proof.ObservedAt.After(now.Add(5*time.Second)) &&
		now.Sub(proof.ObservedAt) <= 30*time.Second
}

// Stop gracefully stops a running GCP runner VM after verifying idle proof.
func (c *Client) Stop(ctx context.Context, action scaleset.Action, identity scaleset.Identity, proof scaleset.IdleProof) (scaleset.Result, error) {
	if c == nil || ctx == nil || !idPattern.MatchString(action.ID) || !c.validIdentity(identity) {
		return scaleset.Result{}, fmt.Errorf("%w: invalid stop identity", ErrInvalid)
	}
	if !validIdleProof(identity, proof, c.now()) {
		return scaleset.Result{}, fmt.Errorf("%w: stop requires fresh idle proof", ErrDenied)
	}
	taskID := "gcp-stop-" + action.ID
	zone, inst, err := c.findVM(ctx, identity.Name)
	if err != nil {
		if isNotFoundError(err) || isBillingDisabledError(err) {
			if isBillingDisabledError(err) {
				c.markBillingDisabled()
			}
			_ = c.budget.FinalizeIfTrackedForReservation(identity.Name, identity.ReservationID, c.now())
			c.clearVMZone(identity.Name)
			return scaleset.Result{ProviderTaskID: taskID, AlreadySatisfied: true}, nil
		}
		return scaleset.Result{}, err
	}
	if err := checkReservationMarkers(inst, identity); err != nil {
		return scaleset.Result{}, err
	}
	if resolveVMStatus(inst) == "stopped" {
		obs := c.toScalesetVM(identity, zone, inst)
		return scaleset.Result{VM: &obs, ProviderTaskID: taskID, AlreadySatisfied: true}, nil
	}
	if err := c.stopAndWait(ctx, zone, identity.Name); err != nil {
		if isNotFoundError(err) || isBillingDisabledError(err) {
			if isBillingDisabledError(err) {
				c.markBillingDisabled()
			}
			_ = c.budget.FinalizeIfTrackedForReservation(identity.Name, identity.ReservationID, c.now())
			c.clearVMZone(identity.Name)
			return scaleset.Result{ProviderTaskID: taskID, AlreadySatisfied: true}, nil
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
		obs.Status = "stopped"
	}
	return scaleset.Result{VM: &obs, ProviderTaskID: taskID}, nil
}

// Destroy deletes the GCE Spot VM and any leftover boot disk after verifying cleanup proof.
func (c *Client) Destroy(ctx context.Context, action scaleset.Action, identity scaleset.Identity, proof scaleset.DestroyProof) (scaleset.Result, error) {
	if c == nil || ctx == nil || !idPattern.MatchString(action.ID) || !c.validIdentity(identity) {
		return scaleset.Result{}, fmt.Errorf("%w: invalid destroy identity", ErrInvalid)
	}
	if !validIdleProof(identity, proof.IdleProof, c.now()) ||
		!idPattern.MatchString(proof.ApprovalID) ||
		!proof.RunnerDeregistered || !proof.StateReconciled ||
		!digestPattern.MatchString(proof.ExpectedConfigDigest) {
		return scaleset.Result{}, fmt.Errorf("%w: destroy requires reviewed cleanup evidence", ErrDenied)
	}
	taskID := "gcp-destroy-" + action.ID
	zone, inst, err := c.findVM(ctx, identity.Name)
	if err != nil {
		if isBillingDisabledError(err) {
			c.markBillingDisabled()
			_ = c.budget.FinalizeIfTrackedForReservation(identity.Name, identity.ReservationID, c.now())
			c.clearVMZone(identity.Name)
			c.sshKeys.Delete(identity.ReservationID)
			return scaleset.Result{ProviderTaskID: taskID, AlreadySatisfied: true}, nil
		}
		if isNotFoundError(err) {
			if cleanErr := c.cleanupLeftoversAcrossZones(ctx, identity.Name); cleanErr != nil {
				if !isBillingDisabledError(cleanErr) {
					return scaleset.Result{}, cleanErr
				}
				c.markBillingDisabled()
			}
			_ = c.budget.FinalizeIfTrackedForReservation(identity.Name, identity.ReservationID, c.now())
			c.clearVMZone(identity.Name)
			c.sshKeys.Delete(identity.ReservationID)
			return scaleset.Result{ProviderTaskID: taskID, AlreadySatisfied: true}, nil
		}
		return scaleset.Result{}, err
	}
	if err := checkReservationMarkers(inst, identity); err != nil {
		return scaleset.Result{}, err
	}
	obs := c.toScalesetVM(identity, zone, inst)
	if obs.Status != "stopped" {
		return scaleset.Result{}, fmt.Errorf("%w: VM %q must be stopped before destroy (status=%s)", ErrConflict, identity.Name, obs.Status)
	}
	if obs.ConfigDigest != proof.ExpectedConfigDigest {
		return scaleset.Result{}, fmt.Errorf("%w: VM %q config digest changed (%s != %s)",
			ErrConflict, identity.Name, obs.ConfigDigest, proof.ExpectedConfigDigest)
	}

	if err := c.destroyInstanceAndDisks(ctx, zone, inst); err != nil {
		if isBillingDisabledError(err) {
			c.markBillingDisabled()
			_ = c.budget.RecordVMEnd(identity.Name, c.cfg.MachineType, metadataCreatedAtTime(inst.Metadata), c.now())
			c.clearVMZone(identity.Name)
			c.sshKeys.Delete(identity.ReservationID)
			return scaleset.Result{ProviderTaskID: taskID, AlreadySatisfied: true}, nil
		}
		return scaleset.Result{}, &scaleset.UnknownOutcomeError{
			OperationID:    action.ID,
			ProviderTaskID: taskID,
			Cause:          classifyGCPError(err),
		}
	}
	_ = c.budget.RecordVMEnd(identity.Name, c.cfg.MachineType, metadataCreatedAtTime(inst.Metadata), c.now())
	c.clearVMZone(identity.Name)
	c.sshKeys.Delete(identity.ReservationID)
	return scaleset.Result{ProviderTaskID: taskID}, nil
}

func (c *Client) destroyInstanceAndDisks(ctx context.Context, zone string, inst *compute.Instance) error {
	if inst == nil {
		return nil
	}
	diskNames := attachedDiskNames(inst)
	op, err := c.compute.DeleteInstance(ctx, c.cfg.ProjectID, zone, inst.Name)
	if err != nil && !isNotFoundError(err) {
		return err
	}
	if err == nil && op != nil && op.Name != "" {
		if waitErr := c.compute.WaitZoneOperation(ctx, c.cfg.ProjectID, zone, op.Name); waitErr != nil && !isNotFoundError(waitErr) {
			return waitErr
		}
	}
	for _, diskName := range diskNames {
		delOp, diskErr := c.compute.DeleteDisk(ctx, c.cfg.ProjectID, zone, diskName)
		if diskErr != nil {
			if isNotFoundError(diskErr) {
				continue
			}
			return diskErr
		}
		if delOp != nil && delOp.Name != "" {
			if waitErr := c.compute.WaitZoneOperation(ctx, c.cfg.ProjectID, zone, delOp.Name); waitErr != nil && !isNotFoundError(waitErr) {
				return waitErr
			}
		}
	}
	return nil
}

func attachedDiskNames(inst *compute.Instance) []string {
	seen := make(map[string]bool)
	var names []string
	add := func(raw string) {
		name := resourceNameFromPath(raw)
		if name != "" && !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	for _, d := range inst.Disks {
		if d == nil {
			continue
		}
		if d.Source != "" {
			add(d.Source)
		}
		if d.InitializeParams != nil && d.InitializeParams.DiskName != "" {
			add(d.InitializeParams.DiskName)
		}
	}
	if inst.Name != "" {
		add(inst.Name + "-osdisk")
	}
	return names
}

func resourceNameFromPath(raw string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return ""
	}
	idx := strings.LastIndex(trimmed, "/")
	if idx < 0 || idx == len(trimmed)-1 {
		return trimmed
	}
	return trimmed[idx+1:]
}

func (c *Client) cleanupLeftoversAcrossZones(ctx context.Context, vmName string) error {
	diskName := vmName + "-osdisk"
	for _, zone := range c.cfg.Zones {
		op, err := c.compute.DeleteDisk(ctx, c.cfg.ProjectID, zone, diskName)
		if err != nil {
			if isNotFoundError(err) {
				continue
			}
			return classifyGCPError(err)
		}
		if op != nil && op.Name != "" {
			if waitErr := c.compute.WaitZoneOperation(ctx, c.cfg.ProjectID, zone, op.Name); waitErr != nil && !isNotFoundError(waitErr) {
				return classifyGCPError(waitErr)
			}
		}
	}
	return nil
}

// Reconcile resolves an uncertain clone, start, stop, or destroy operation idempotently.
func (c *Client) Reconcile(ctx context.Context, operationID string, identity scaleset.Identity, kind, providerTaskID string) (scaleset.Result, error) {
	if c == nil || ctx == nil || !idPattern.MatchString(operationID) || !c.validIdentity(identity) {
		return scaleset.Result{}, fmt.Errorf("%w: invalid reconcile arguments", ErrInvalid)
	}
	taskID := providerTaskID
	if taskID == "" {
		taskID = fmt.Sprintf("gcp-%s-%s", kind, operationID)
	}
	switch kind {
	case "clone":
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
		if resolveVMStatus(inst) == "running" {
			if stopErr := c.stopAndWait(ctx, zone, identity.Name); stopErr != nil {
				if isNotFoundError(stopErr) || isBillingDisabledError(stopErr) {
					if isBillingDisabledError(stopErr) {
						c.markBillingDisabled()
					}
					_ = c.budget.FinalizeIfTrackedForReservation(identity.Name, identity.ReservationID, c.now())
					c.clearVMZone(identity.Name)
				}
				return scaleset.Result{}, classifyGCPError(stopErr)
			}
			if obs, getErr := c.Get(ctx, identity); getErr == nil {
				return scaleset.Result{VM: &obs, ProviderTaskID: taskID, AlreadySatisfied: true}, nil
			}
		}
		obs := c.toScalesetVM(identity, zone, inst)
		return scaleset.Result{VM: &obs, ProviderTaskID: taskID, AlreadySatisfied: true}, nil
	case "start":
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
		obs := c.toScalesetVM(identity, zone, inst)
		if obs.Status == "stopped" {
			if startErr := c.startAndWait(ctx, zone, identity.Name); startErr != nil {
				if isNotFoundError(startErr) || isBillingDisabledError(startErr) {
					if isBillingDisabledError(startErr) {
						c.markBillingDisabled()
					}
					_ = c.budget.FinalizeIfTrackedForReservation(identity.Name, identity.ReservationID, c.now())
					c.clearVMZone(identity.Name)
				}
				return scaleset.Result{}, classifyGCPError(startErr)
			}
			if refreshed, getErr := c.Get(ctx, identity); getErr == nil {
				obs = refreshed
			} else {
				obs.Status = "running"
			}
		}
		if obs.Status != "running" {
			return scaleset.Result{}, fmt.Errorf("%w: VM %q status is %q during start reconciliation", ErrSettling, identity.Name, obs.Status)
		}
		return scaleset.Result{VM: &obs, ProviderTaskID: taskID, AlreadySatisfied: true}, nil
	case "stop":
		zone, inst, err := c.findVM(ctx, identity.Name)
		if err != nil {
			if isNotFoundError(err) || isBillingDisabledError(err) {
				if isBillingDisabledError(err) {
					c.markBillingDisabled()
				}
				_ = c.budget.FinalizeIfTrackedForReservation(identity.Name, identity.ReservationID, c.now())
				c.clearVMZone(identity.Name)
				return scaleset.Result{ProviderTaskID: taskID, AlreadySatisfied: true}, nil
			}
			return scaleset.Result{}, err
		}
		if err := checkReservationMarkers(inst, identity); err != nil {
			return scaleset.Result{}, err
		}
		obs := c.toScalesetVM(identity, zone, inst)
		if obs.Status != "stopped" {
			if providerTaskID != "" {
				return scaleset.Result{}, fmt.Errorf("%w: VM %q status is %q during stop reconciliation", ErrSettling, identity.Name, obs.Status)
			}
			if stopErr := c.stopAndWait(ctx, zone, identity.Name); stopErr != nil {
				if isNotFoundError(stopErr) || isBillingDisabledError(stopErr) {
					if isBillingDisabledError(stopErr) {
						c.markBillingDisabled()
					}
					_ = c.budget.FinalizeIfTrackedForReservation(identity.Name, identity.ReservationID, c.now())
					c.clearVMZone(identity.Name)
					return scaleset.Result{ProviderTaskID: taskID, AlreadySatisfied: true}, nil
				}
				return scaleset.Result{}, classifyGCPError(stopErr)
			}
			if refreshed, getErr := c.Get(ctx, identity); getErr == nil {
				obs = refreshed
			} else {
				obs.Status = "stopped"
			}
		}
		return scaleset.Result{VM: &obs, ProviderTaskID: taskID, AlreadySatisfied: true}, nil
	case "destroy":
		_, _, err := c.findVM(ctx, identity.Name)
		if err == nil {
			return scaleset.Result{}, fmt.Errorf("%w: VM %q still present during destroy reconciliation", ErrSettling, identity.Name)
		}
		if isBillingDisabledError(err) {
			c.markBillingDisabled()
			_ = c.budget.FinalizeIfTrackedForReservation(identity.Name, identity.ReservationID, c.now())
			c.clearVMZone(identity.Name)
			c.sshKeys.Delete(identity.ReservationID)
			return scaleset.Result{ProviderTaskID: taskID, AlreadySatisfied: true}, nil
		}
		if !isNotFoundError(err) {
			return scaleset.Result{}, err
		}
		if cleanErr := c.cleanupLeftoversAcrossZones(ctx, identity.Name); cleanErr != nil {
			if !isBillingDisabledError(cleanErr) {
				return scaleset.Result{}, cleanErr
			}
			c.markBillingDisabled()
		}
		_ = c.budget.FinalizeIfTrackedForReservation(identity.Name, identity.ReservationID, c.now())
		c.clearVMZone(identity.Name)
		c.sshKeys.Delete(identity.ReservationID)
		return scaleset.Result{ProviderTaskID: taskID, AlreadySatisfied: true}, nil
	default:
		return scaleset.Result{}, fmt.Errorf("%w: unsupported reconcile kind %q", ErrInvalid, kind)
	}
}

// ResolveGuestSSH discovers the reachable SSH host IP for a running GCP runner instance.
func (c *Client) ResolveGuestSSH(ctx context.Context, instanceID string, profile labsupply.RunnerProfile) (labsupply.GuestSSHTarget, error) {
	if c == nil || ctx == nil {
		return labsupply.GuestSSHTarget{}, fmt.Errorf("%w: invalid client or context", ErrInvalid)
	}
	_, inst, err := c.findVMByInstanceID(ctx, instanceID)
	if err != nil {
		return labsupply.GuestSSHTarget{}, err
	}
	var privateIP, externalIP string
	for _, nic := range inst.NetworkInterfaces {
		if nic == nil {
			continue
		}
		if privateIP == "" && strings.TrimSpace(nic.NetworkIP) != "" {
			privateIP = strings.TrimSpace(nic.NetworkIP)
		}
		for _, ac := range nic.AccessConfigs {
			if ac != nil && externalIP == "" && strings.TrimSpace(ac.NatIP) != "" {
				externalIP = strings.TrimSpace(ac.NatIP)
			}
		}
	}
	host := externalIP
	if c.cfg.PreferPrivateIP || host == "" {
		if privateIP != "" {
			host = privateIP
		}
	}
	if host == "" {
		return labsupply.GuestSSHTarget{}, fmt.Errorf("%w: VM %q has no assigned IP address", ErrUnavailable, inst.Name)
	}
	user := profile.UserName
	if user == "" {
		user = c.cfg.UserName
	}
	return labsupply.GuestSSHTarget{
		Host:  host,
		Port:  c.cfg.SSHPort,
		User:  user,
		Close: func() {},
	}, nil
}
