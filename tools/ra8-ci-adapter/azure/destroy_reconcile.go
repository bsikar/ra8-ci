// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package azure

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v6"
	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

// Start powers on a stopped runner VM.
func (c *Client) Start(ctx context.Context, action scaleset.Action, identity scaleset.Identity) (scaleset.Result, error) {
	if c == nil || ctx == nil || !idPattern.MatchString(action.ID) || !c.validIdentity(identity) {
		return scaleset.Result{}, fmt.Errorf("%w: invalid start identity", ErrInvalid)
	}
	region, vm, err := c.findVM(ctx, identity.Name)
	if err != nil {
		return scaleset.Result{}, err
	}
	if err := checkReservationTags(vm.Tags, identity); err != nil {
		return scaleset.Result{}, err
	}
	taskID := "az-start-" + action.ID
	if resolveVMStatus(vm) == "running" {
		obs := c.toScalesetVM(identity, region, vm)
		return scaleset.Result{VM: &obs, ProviderTaskID: taskID, AlreadySatisfied: true}, nil
	}
	if _, err := c.compute.StartVM(ctx, region.ResourceGroup, identity.Name); err != nil {
		return scaleset.Result{}, &scaleset.UnknownOutcomeError{
			OperationID:    action.ID,
			ProviderTaskID: taskID,
			Cause:          classifyAzureError(err),
		}
	}
	obs, err := c.Get(ctx, identity)
	if err != nil {
		obs = c.toScalesetVM(identity, region, vm)
		obs.Status = "running"
	}
	return scaleset.Result{VM: &obs, ProviderTaskID: taskID}, nil
}

// Stop powers off a running runner VM without deallocating (compatible with
// Ephemeral OS Disks) after validating fresh cooperative idle proof.
func (c *Client) Stop(ctx context.Context, action scaleset.Action, identity scaleset.Identity, proof scaleset.IdleProof) (scaleset.Result, error) {
	if c == nil || ctx == nil || !idPattern.MatchString(action.ID) || !c.validIdentity(identity) {
		return scaleset.Result{}, fmt.Errorf("%w: invalid stop identity", ErrInvalid)
	}
	if !validIdleProof(identity, proof, c.now()) {
		return scaleset.Result{}, fmt.Errorf("%w: stop requires fresh cooperative drain evidence", ErrDenied)
	}
	region, vm, err := c.findVM(ctx, identity.Name)
	taskID := "az-stop-" + action.ID
	if err != nil {
		if isNotFoundError(err) {
			_ = c.budget.FinalizeIfTrackedForReservation(identity.Name, identity.ReservationID, c.now())
			c.clearVMRegion(identity.Name)
			return scaleset.Result{ProviderTaskID: taskID, AlreadySatisfied: true}, nil
		}
		return scaleset.Result{}, err
	}
	if err := checkReservationTags(vm.Tags, identity); err != nil {
		return scaleset.Result{}, err
	}
	if resolveVMStatus(vm) == "stopped" {
		obs := c.toScalesetVM(identity, region, vm)
		return scaleset.Result{VM: &obs, ProviderTaskID: taskID, AlreadySatisfied: true}, nil
	}
	// Ephemeral runner disks are immediately destroyed; skip graceful ACPI shutdown wait.
	if _, err := c.compute.PowerOffVM(ctx, region.ResourceGroup, identity.Name, true); err != nil {
		return scaleset.Result{}, &scaleset.UnknownOutcomeError{
			OperationID:    action.ID,
			ProviderTaskID: taskID,
			Cause:          classifyAzureError(err),
		}
	}
	obs, err := c.Get(ctx, identity)
	if err != nil {
		obs = c.toScalesetVM(identity, region, vm)
		obs.Status = "stopped"
	}
	return scaleset.Result{VM: &obs, ProviderTaskID: taskID}, nil
}

func validIdleProof(identity scaleset.Identity, proof scaleset.IdleProof, now time.Time) bool {
	return proof.InstanceID == identity.InstanceID &&
		proof.ReservationID == identity.ReservationID &&
		idPattern.MatchString(proof.EvidenceID) &&
		proof.Drained && proof.NoActiveJob &&
		!proof.ObservedAt.IsZero() &&
		!proof.ObservedAt.After(now.Add(5*time.Second)) &&
		now.Sub(proof.ObservedAt) <= 30*time.Second
}

// Destroy atomically deletes the VM, its NIC(s), any Public IP(s), and any
// remaining OS disk after verifying deregistration and config digest proof.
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
	taskID := "az-destroy-" + action.ID
	region, vm, err := c.findVM(ctx, identity.Name)
	if err != nil {
		if isNotFoundError(err) {
			if cleanErr := c.cleanupLeftoversAcrossRegions(ctx, identity); cleanErr != nil {
				return scaleset.Result{}, cleanErr
			}
			_ = c.budget.FinalizeIfTracked(identity.Name, c.now())
			c.clearVMRegion(identity.Name)
			c.sshKeys.Delete(identity.ReservationID)
			return scaleset.Result{ProviderTaskID: taskID, AlreadySatisfied: true}, nil
		}
		return scaleset.Result{}, err
	}
	if err := checkReservationTags(vm.Tags, identity); err != nil {
		return scaleset.Result{}, err
	}
	obs := c.toScalesetVM(identity, region, vm)
	if obs.Status != "stopped" {
		return scaleset.Result{}, fmt.Errorf("%w: VM %q must be stopped before destroy (status=%s)", ErrConflict, identity.Name, obs.Status)
	}
	if obs.ConfigDigest != proof.ExpectedConfigDigest {
		return scaleset.Result{}, fmt.Errorf("%w: VM %q config digest changed (%s != %s)",
			ErrConflict, identity.Name, obs.ConfigDigest, proof.ExpectedConfigDigest)
	}

	if err := c.destroyVMAndAttachments(ctx, region.ResourceGroup, vm); err != nil {
		return scaleset.Result{}, &scaleset.UnknownOutcomeError{
			OperationID:    action.ID,
			ProviderTaskID: taskID,
			Cause:          classifyAzureError(err),
		}
	}
	vmSize := region.VMSize
	if vm.Properties != nil && vm.Properties.HardwareProfile != nil && vm.Properties.HardwareProfile.VMSize != nil {
		vmSize = string(*vm.Properties.HardwareProfile.VMSize)
	}
	_ = c.budget.RecordVMEnd(identity.Name, vmSize, tagCreatedAtTime(vm.Tags), c.now())
	c.clearVMRegion(identity.Name)
	c.sshKeys.Delete(identity.ReservationID)
	return scaleset.Result{ProviderTaskID: taskID}, nil
}

func (c *Client) destroyVMAndAttachments(ctx context.Context, rg string, vm armcompute.VirtualMachine) error {
	vmName := ptrStr(vm.Name)
	nicNames, diskNames := vmAttachmentNames(vm)
	pipNames := make([]string, 0, len(nicNames))
	for _, nicName := range nicNames {
		nic, err := c.network.GetNIC(ctx, rg, nicName)
		if err == nil && nic.Properties != nil {
			for _, ipCfg := range nic.Properties.IPConfigurations {
				if ipCfg != nil && ipCfg.Properties != nil && ipCfg.Properties.PublicIPAddress != nil {
					if pipName := resourceNameFromID(ptrStr(ipCfg.Properties.PublicIPAddress.ID)); pipName != "" {
						pipNames = append(pipNames, pipName)
					}
				}
			}
		} else if err != nil && !isNotFoundError(err) {
			return err
		}
	}
	if _, err := c.compute.DeleteVM(ctx, rg, vmName); err != nil && !isNotFoundError(err) {
		return err
	}
	for _, nicName := range nicNames {
		if err := ignoreNotFound(c.network.DeleteNIC(ctx, rg, nicName)); err != nil {
			return err
		}
	}
	for _, pipName := range pipNames {
		if err := ignoreNotFound(c.network.DeletePublicIP(ctx, rg, pipName)); err != nil {
			return err
		}
	}
	for _, diskName := range diskNames {
		if err := ignoreNotFound(c.compute.DeleteDisk(ctx, rg, diskName)); err != nil {
			return err
		}
	}
	return nil
}

func vmAttachmentNames(vm armcompute.VirtualMachine) ([]string, []string) {
	var nics, disks []string
	if vm.Properties != nil {
		if vm.Properties.NetworkProfile != nil {
			for _, ref := range vm.Properties.NetworkProfile.NetworkInterfaces {
				if ref != nil {
					if name := resourceNameFromID(ptrStr(ref.ID)); name != "" {
						nics = append(nics, name)
					}
				}
			}
		}
		if vm.Properties.StorageProfile != nil && vm.Properties.StorageProfile.OSDisk != nil {
			osDisk := vm.Properties.StorageProfile.OSDisk
			isEphemeral := osDisk.DiffDiskSettings != nil && osDisk.DiffDiskSettings.Option != nil &&
				*osDisk.DiffDiskSettings.Option == armcompute.DiffDiskOptionsLocal
			if !isEphemeral {
				if osDisk.ManagedDisk != nil && ptrStr(osDisk.ManagedDisk.ID) != "" {
					disks = append(disks, resourceNameFromID(ptrStr(osDisk.ManagedDisk.ID)))
				} else if ptrStr(osDisk.Name) != "" {
					disks = append(disks, ptrStr(osDisk.Name))
				}
			}
		}
	}
	return nics, disks
}

func (c *Client) cleanupLeftoversAcrossRegions(ctx context.Context, identity scaleset.Identity) error {
	var errs []error
	for _, r := range c.cfg.Regions {
		nics, err := c.network.ListNICs(ctx, r.ResourceGroup)
		if err != nil {
			errs = append(errs, classifyAzureError(err))
		} else {
			for _, nic := range nics {
				if !isManagedTag(nic.Tags) {
					continue
				}
				if ptrStr(nic.Name) == identity.Name+"-nic" || (identity.ReservationID != "" && tagValue(nic.Tags, tagReservationID) == identity.ReservationID) {
					var attachedPIPs []string
					if nic.Properties != nil {
						for _, ipCfg := range nic.Properties.IPConfigurations {
							if ipCfg != nil && ipCfg.Properties != nil && ipCfg.Properties.PublicIPAddress != nil {
								if pipName := resourceNameFromID(ptrStr(ipCfg.Properties.PublicIPAddress.ID)); pipName != "" {
									attachedPIPs = append(attachedPIPs, pipName)
								}
							}
						}
					}
					// Delete the NIC before any attached Public IP so Azure does not reject
					// PublicIPAddressCannotBeDeletedWhileAttached.
					if delErr := ignoreNotFound(c.network.DeleteNIC(ctx, r.ResourceGroup, ptrStr(nic.Name))); delErr != nil {
						errs = append(errs, classifyAzureError(delErr))
						continue
					}
					for _, pipName := range attachedPIPs {
						if delErr := ignoreNotFound(c.network.DeletePublicIP(ctx, r.ResourceGroup, pipName)); delErr != nil {
							errs = append(errs, classifyAzureError(delErr))
						}
					}
				}
			}
		}
		pips, err := c.network.ListPublicIPs(ctx, r.ResourceGroup)
		if err != nil {
			errs = append(errs, classifyAzureError(err))
		} else {
			for _, pip := range pips {
				if !isManagedTag(pip.Tags) {
					continue
				}
				if ptrStr(pip.Name) == identity.Name+"-pip" || (identity.ReservationID != "" && tagValue(pip.Tags, tagReservationID) == identity.ReservationID) {
					if delErr := ignoreNotFound(c.network.DeletePublicIP(ctx, r.ResourceGroup, ptrStr(pip.Name))); delErr != nil {
						errs = append(errs, classifyAzureError(delErr))
					}
				}
			}
		}
		disks, err := c.compute.ListDisks(ctx, r.ResourceGroup)
		if err != nil {
			errs = append(errs, classifyAzureError(err))
		} else {
			for _, d := range disks {
				if ptrStr(d.ManagedBy) != "" {
					continue
				}
				if ptrStr(d.Name) == identity.Name+"-osdisk" || (isManagedTag(d.Tags) && identity.ReservationID != "" && tagValue(d.Tags, tagReservationID) == identity.ReservationID) {
					if delErr := ignoreNotFound(c.compute.DeleteDisk(ctx, r.ResourceGroup, ptrStr(d.Name))); delErr != nil {
						errs = append(errs, classifyAzureError(delErr))
					}
				}
			}
		}
	}
	return errors.Join(errs...)
}

// Reconcile resolves an interrupted/unknown-outcome operation against Azure state.
func (c *Client) Reconcile(ctx context.Context, operationID string, identity scaleset.Identity, kind, providerTaskID string) (scaleset.Result, error) {
	if c == nil || ctx == nil || !idPattern.MatchString(operationID) || !c.validIdentity(identity) {
		return scaleset.Result{}, fmt.Errorf("%w: invalid reconcile request", ErrInvalid)
	}
	taskID := providerTaskID
	if taskID == "" {
		taskID = "az-" + kind + "-" + operationID
	}
	switch kind {
	case "clone":
		region, vm, err := c.findVM(ctx, identity.Name)
		if err != nil {
			return scaleset.Result{}, err
		}
		if err := checkReservationTags(vm.Tags, identity); err != nil {
			return scaleset.Result{}, err
		}
		if st := resolveVMStatus(vm); st == "running" || st == "stopping" || st == "starting" {
			// Ephemeral runner disks are immediately destroyed; skip graceful ACPI shutdown wait.
			if _, stopErr := c.compute.PowerOffVM(ctx, region.ResourceGroup, identity.Name, true); stopErr != nil {
				return scaleset.Result{}, classifyAzureError(stopErr)
			}
			obs, getErr := c.Get(ctx, identity)
			if getErr == nil {
				return scaleset.Result{VM: &obs, ProviderTaskID: taskID, AlreadySatisfied: true}, nil
			}
		}
		obs := c.toScalesetVM(identity, region, vm)
		return scaleset.Result{VM: &obs, ProviderTaskID: taskID, AlreadySatisfied: true}, nil
	case "start":
		region, vm, err := c.findVM(ctx, identity.Name)
		if err != nil {
			return scaleset.Result{}, err
		}
		if err := checkReservationTags(vm.Tags, identity); err != nil {
			return scaleset.Result{}, err
		}
		obs := c.toScalesetVM(identity, region, vm)
		if obs.Status == "stopped" {
			if _, startErr := c.compute.StartVM(ctx, region.ResourceGroup, identity.Name); startErr != nil {
				return scaleset.Result{}, classifyAzureError(startErr)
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
		region, vm, err := c.findVM(ctx, identity.Name)
		if err != nil {
			if isNotFoundError(err) {
				_ = c.budget.FinalizeIfTrackedForReservation(identity.Name, identity.ReservationID, c.now())
				c.clearVMRegion(identity.Name)
				return scaleset.Result{ProviderTaskID: taskID, AlreadySatisfied: true}, nil
			}
			return scaleset.Result{}, err
		}
		if err := checkReservationTags(vm.Tags, identity); err != nil {
			return scaleset.Result{}, err
		}
		obs := c.toScalesetVM(identity, region, vm)
		if obs.Status != "stopped" {
			if providerTaskID != "" {
				return scaleset.Result{}, fmt.Errorf("%w: VM %q status is %q during stop reconciliation", ErrSettling, identity.Name, obs.Status)
			}
			// Stop was interrupted before a provider task ID was recorded; complete power-off idempotently.
			if _, stopErr := c.compute.PowerOffVM(ctx, region.ResourceGroup, identity.Name, true); stopErr != nil {
				return scaleset.Result{}, classifyAzureError(stopErr)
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
		if !isNotFoundError(err) {
			return scaleset.Result{}, err
		}
		if cleanErr := c.cleanupLeftoversAcrossRegions(ctx, identity); cleanErr != nil {
			return scaleset.Result{}, cleanErr
		}
		_ = c.budget.FinalizeIfTrackedForReservation(identity.Name, identity.ReservationID, c.now())
		c.clearVMRegion(identity.Name)
		c.sshKeys.Delete(identity.ReservationID)
		return scaleset.Result{ProviderTaskID: taskID, AlreadySatisfied: true}, nil
	default:
		return scaleset.Result{}, fmt.Errorf("%w: unsupported reconcile kind %q", ErrInvalid, kind)
	}
}

// ResolveGuestSSH discovers the reachable SSH host IP for a running slot VM.
func (c *Client) ResolveGuestSSH(ctx context.Context, instanceID string, profile labsupply.RunnerProfile) (labsupply.GuestSSHTarget, error) {
	if c == nil || ctx == nil {
		return labsupply.GuestSSHTarget{}, fmt.Errorf("%w: invalid client or context", ErrInvalid)
	}
	region, vm, err := c.findVMByInstanceID(ctx, instanceID)
	if err != nil {
		return labsupply.GuestSSHTarget{}, err
	}
	nicNames, _ := vmAttachmentNames(vm)
	if len(nicNames) == 0 {
		return labsupply.GuestSSHTarget{}, fmt.Errorf("%w: VM %q has no attached NIC", ErrUnavailable, ptrStr(vm.Name))
	}
	nic, err := c.network.GetNIC(ctx, region.ResourceGroup, nicNames[0])
	if err != nil {
		return labsupply.GuestSSHTarget{}, classifyAzureError(err)
	}
	var privateIP, publicIP string
	if nic.Properties != nil {
		for _, ipCfg := range nic.Properties.IPConfigurations {
			if ipCfg == nil || ipCfg.Properties == nil {
				continue
			}
			if privateIP == "" && ptrStr(ipCfg.Properties.PrivateIPAddress) != "" {
				privateIP = ptrStr(ipCfg.Properties.PrivateIPAddress)
			}
			if publicIP == "" && ipCfg.Properties.PublicIPAddress != nil {
				pipName := resourceNameFromID(ptrStr(ipCfg.Properties.PublicIPAddress.ID))
				if pipName != "" {
					pip, pipErr := c.network.GetPublicIP(ctx, region.ResourceGroup, pipName)
					if pipErr == nil && pip.Properties != nil {
						publicIP = ptrStr(pip.Properties.IPAddress)
					}
				}
			}
		}
	}
	host := publicIP
	if c.cfg.PreferPrivateIP || host == "" {
		if privateIP != "" {
			host = privateIP
		}
	}
	if host == "" {
		return labsupply.GuestSSHTarget{}, fmt.Errorf("%w: VM %q NIC %q has no assigned IP address", ErrUnavailable, ptrStr(vm.Name), nicNames[0])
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
