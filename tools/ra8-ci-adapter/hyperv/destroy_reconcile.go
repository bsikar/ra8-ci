// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hyperv

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

// Start powers on a stopped ra8-ci-managed Hyper-V runner VM.
func (c *Client) Start(ctx context.Context, action scaleset.Action, identity scaleset.Identity) (scaleset.Result, error) {
	if c == nil || ctx == nil || !idPattern.MatchString(action.ID) || !c.validIdentity(identity) {
		return scaleset.Result{}, fmt.Errorf("%w: invalid start identity", ErrInvalid)
	}
	if action.PriorRequestIssued {
		return scaleset.Result{}, &scaleset.UnknownOutcomeError{
			OperationID: action.ID,
			Cause:       errors.New("prior start request requires reconciliation"),
		}
	}
	host, vm, err := c.findVM(ctx, identity.Name)
	if err != nil {
		return scaleset.Result{}, err
	}
	if _, err := checkManagedNotes(&vm, identity); err != nil {
		return scaleset.Result{}, err
	}
	taskID := "hv-start-" + action.ID
	if vm.NormalizedState() == "running" {
		obs := c.toScalesetVM(identity, host, vm)
		return scaleset.Result{VM: &obs, ProviderTaskID: taskID, AlreadySatisfied: true}, nil
	}
	exec, err := c.executorFor(host)
	if err != nil {
		return scaleset.Result{}, err
	}
	started, err := exec.StartVM(ctx, host, identity.Name)
	if err != nil {
		return scaleset.Result{}, &scaleset.UnknownOutcomeError{
			OperationID:    action.ID,
			ProviderTaskID: taskID,
			Cause:          err,
		}
	}
	obs := c.toScalesetVM(identity, host, started)
	if obs.Status != "running" {
		obs.Status = "running"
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

// Stop powers off a running ra8-ci-managed Hyper-V runner VM using TurnOff
// after verifying fresh cooperative idle proof and ownership metadata.
func (c *Client) Stop(ctx context.Context, action scaleset.Action, identity scaleset.Identity, proof scaleset.IdleProof) (scaleset.Result, error) {
	if c == nil || ctx == nil || !idPattern.MatchString(action.ID) || !c.validIdentity(identity) {
		return scaleset.Result{}, fmt.Errorf("%w: invalid stop identity", ErrInvalid)
	}
	if action.PriorRequestIssued {
		return scaleset.Result{}, &scaleset.UnknownOutcomeError{
			OperationID: action.ID,
			Cause:       errors.New("prior stop request requires reconciliation"),
		}
	}
	if !validIdleProof(identity, proof, c.now()) {
		return scaleset.Result{}, fmt.Errorf("%w: stop requires fresh cooperative drain evidence", ErrDenied)
	}
	taskID := "hv-stop-" + action.ID
	host, vm, err := c.findVM(ctx, identity.Name)
	if err != nil {
		if isNotFoundError(err) {
			return scaleset.Result{ProviderTaskID: taskID, AlreadySatisfied: true}, nil
		}
		return scaleset.Result{}, err
	}
	if _, err := checkManagedNotes(&vm, identity); err != nil {
		return scaleset.Result{}, err
	}
	if vm.NormalizedState() == "stopped" {
		obs := c.toScalesetVM(identity, host, vm)
		return scaleset.Result{VM: &obs, ProviderTaskID: taskID, AlreadySatisfied: true}, nil
	}
	if !validIdleProof(identity, proof, c.now()) {
		return scaleset.Result{}, fmt.Errorf("%w: idle proof expired before stop mutation", ErrDenied)
	}
	exec, err := c.executorFor(host)
	if err != nil {
		return scaleset.Result{}, err
	}
	stopped, err := exec.StopVM(ctx, host, identity.Name, true)
	if err != nil {
		return scaleset.Result{}, &scaleset.UnknownOutcomeError{
			OperationID:    action.ID,
			ProviderTaskID: taskID,
			Cause:          err,
		}
	}
	obs := c.toScalesetVM(identity, host, stopped)
	if obs.Status != "stopped" {
		obs.Status = "stopped"
	}
	return scaleset.Result{VM: &obs, ProviderTaskID: taskID}, nil
}

// Destroy removes a stopped ra8-ci-managed Hyper-V VM along with its ephemeral
// differencing VHDX and NoCloud seed ISO after verifying DestroyProof.
func (c *Client) Destroy(ctx context.Context, action scaleset.Action, identity scaleset.Identity, proof scaleset.DestroyProof) (scaleset.Result, error) {
	if c == nil || ctx == nil || !idPattern.MatchString(action.ID) || !c.validIdentity(identity) {
		return scaleset.Result{}, fmt.Errorf("%w: invalid destroy identity", ErrInvalid)
	}
	if action.PriorRequestIssued {
		return scaleset.Result{}, &scaleset.UnknownOutcomeError{
			OperationID: action.ID,
			Cause:       errors.New("prior destroy request requires reconciliation"),
		}
	}
	if !validIdleProof(identity, proof.IdleProof, c.now()) ||
		!idPattern.MatchString(proof.ApprovalID) ||
		!proof.RunnerDeregistered || !proof.StateReconciled ||
		!digestPattern.MatchString(proof.ExpectedConfigDigest) {
		return scaleset.Result{}, fmt.Errorf("%w: destroy requires reviewed cleanup evidence", ErrDenied)
	}
	taskID := "hv-destroy-" + action.ID
	host, vm, err := c.findVM(ctx, identity.Name)
	if err != nil {
		if isNotFoundError(err) {
			if cleanErr := c.cleanupVMArtifactsAcrossHosts(ctx, identity.Name); cleanErr != nil {
				return scaleset.Result{}, cleanErr
			}
			c.clearVMHost(identity.Name)
			c.sshKeys.Delete(identity.ReservationID)
			return scaleset.Result{ProviderTaskID: taskID, AlreadySatisfied: true}, nil
		}
		return scaleset.Result{}, err
	}
	if _, err := checkManagedNotes(&vm, identity); err != nil {
		return scaleset.Result{}, err
	}
	obs := c.toScalesetVM(identity, host, vm)
	if obs.Status != "stopped" {
		return scaleset.Result{}, fmt.Errorf("%w: VM %q must be stopped before destroy (status=%s)", ErrConflict, identity.Name, obs.Status)
	}
	if obs.ConfigDigest != proof.ExpectedConfigDigest {
		return scaleset.Result{}, fmt.Errorf("%w: VM %q config digest changed (%s != %s)",
			ErrConflict, identity.Name, obs.ConfigDigest, proof.ExpectedConfigDigest)
	}
	if !validIdleProof(identity, proof.IdleProof, c.now()) {
		return scaleset.Result{}, fmt.Errorf("%w: idle proof expired before destroy mutation", ErrDenied)
	}
	exec, err := c.executorFor(host)
	if err != nil {
		return scaleset.Result{}, err
	}
	artifacts := artifactsForVM(host, identity.Name)
	if err := exec.DestroyVM(ctx, host, identity.Name, artifacts); err != nil {
		return scaleset.Result{}, &scaleset.UnknownOutcomeError{
			OperationID:    action.ID,
			ProviderTaskID: taskID,
			Cause:          err,
		}
	}
	c.clearVMHost(identity.Name)
	c.sshKeys.Delete(identity.ReservationID)
	return scaleset.Result{ProviderTaskID: taskID}, nil
}

func (c *Client) cleanupVMArtifactsAcrossHosts(ctx context.Context, vmName string) error {
	reachable := 0
	var lastUnavailableErr error
	for _, h := range c.enabledHosts() {
		exec, err := c.executorFor(h)
		if err != nil {
			lastUnavailableErr = err
			continue
		}
		artifacts := artifactsForVM(h, vmName)
		if err := exec.RemoveFile(ctx, h, artifacts.DiffVHDPath); err != nil && !isNotFoundError(err) {
			if errors.Is(err, ErrUnavailable) {
				c.setCooldown(h.Name)
				lastUnavailableErr = err
				continue
			}
			return err
		}
		if err := exec.RemoveFile(ctx, h, artifacts.SeedISOPath); err != nil && !isNotFoundError(err) {
			if errors.Is(err, ErrUnavailable) {
				c.setCooldown(h.Name)
				lastUnavailableErr = err
				continue
			}
			return err
		}
		if artifacts.VMDir != "" {
			if err := exec.RemoveFile(ctx, h, artifacts.VMDir); err != nil && !isNotFoundError(err) {
				if errors.Is(err, ErrUnavailable) {
					c.setCooldown(h.Name)
					lastUnavailableErr = err
					continue
				}
				return err
			}
		}
		reachable++
	}
	if reachable == 0 && lastUnavailableErr != nil {
		return lastUnavailableErr
	}
	return nil
}

// Reconcile resolves an interrupted or unknown-outcome Hyper-V operation.
func (c *Client) Reconcile(ctx context.Context, operationID string, identity scaleset.Identity, kind, providerTaskID string) (scaleset.Result, error) {
	if c == nil || ctx == nil || !idPattern.MatchString(operationID) || !c.validIdentity(identity) {
		return scaleset.Result{}, fmt.Errorf("%w: invalid reconcile request", ErrInvalid)
	}
	taskID := providerTaskID
	if taskID == "" {
		taskID = "hv-" + kind + "-" + operationID
	}
	switch kind {
	case "clone":
		host, vm, err := c.findVM(ctx, identity.Name)
		if err != nil {
			return scaleset.Result{}, err
		}
		if _, err := checkManagedNotes(&vm, identity); err != nil {
			return scaleset.Result{}, err
		}
		if vm.NormalizedState() == "running" {
			exec, execErr := c.executorFor(host)
			if execErr != nil {
				return scaleset.Result{}, execErr
			}
			stopped, stopErr := exec.StopVM(ctx, host, identity.Name, true)
			if stopErr != nil {
				return scaleset.Result{}, stopErr
			}
			vm = stopped
		}
		obs := c.toScalesetVM(identity, host, vm)
		return scaleset.Result{VM: &obs, ProviderTaskID: taskID, AlreadySatisfied: true}, nil
	case "start":
		host, vm, err := c.findVM(ctx, identity.Name)
		if err != nil {
			return scaleset.Result{}, err
		}
		if _, err := checkManagedNotes(&vm, identity); err != nil {
			return scaleset.Result{}, err
		}
		obs := c.toScalesetVM(identity, host, vm)
		if obs.Status == "stopped" {
			exec, execErr := c.executorFor(host)
			if execErr != nil {
				return scaleset.Result{}, execErr
			}
			started, startErr := exec.StartVM(ctx, host, identity.Name)
			if startErr != nil {
				return scaleset.Result{}, startErr
			}
			obs = c.toScalesetVM(identity, host, started)
		}
		if obs.Status != "running" {
			return scaleset.Result{}, fmt.Errorf("%w: VM %q status is %q during start reconciliation", ErrSettling, identity.Name, obs.Status)
		}
		return scaleset.Result{VM: &obs, ProviderTaskID: taskID, AlreadySatisfied: true}, nil
	case "stop":
		host, vm, err := c.findVM(ctx, identity.Name)
		if err != nil {
			if isNotFoundError(err) {
				return scaleset.Result{ProviderTaskID: taskID, AlreadySatisfied: true}, nil
			}
			return scaleset.Result{}, err
		}
		if _, err := checkManagedNotes(&vm, identity); err != nil {
			return scaleset.Result{}, err
		}
		obs := c.toScalesetVM(identity, host, vm)
		if obs.Status != "stopped" {
			if providerTaskID != "" {
				return scaleset.Result{}, fmt.Errorf("%w: VM %q status is %q during stop reconciliation", ErrSettling, identity.Name, obs.Status)
			}
			exec, execErr := c.executorFor(host)
			if execErr != nil {
				return scaleset.Result{}, execErr
			}
			stopped, stopErr := exec.StopVM(ctx, host, identity.Name, true)
			if stopErr != nil {
				return scaleset.Result{}, stopErr
			}
			obs = c.toScalesetVM(identity, host, stopped)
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
		if cleanErr := c.cleanupVMArtifactsAcrossHosts(ctx, identity.Name); cleanErr != nil {
			return scaleset.Result{}, cleanErr
		}
		c.clearVMHost(identity.Name)
		c.sshKeys.Delete(identity.ReservationID)
		return scaleset.Result{ProviderTaskID: taskID, AlreadySatisfied: true}, nil
	default:
		return scaleset.Result{}, fmt.Errorf("%w: unsupported reconcile kind %q", ErrInvalid, kind)
	}
}

func isUsableGuestIPv4(raw string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || !addr.Is4() {
		return false
	}
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() || addr.IsMulticast() {
		return false
	}
	return true
}

// ResolveGuestSSH polls Hyper-V for a running slot VM's reachable IPv4 address
// and returns the GuestSSHTarget for the engine's SSH bootstrapper.
func (c *Client) ResolveGuestSSH(ctx context.Context, instanceID string, profile labsupply.RunnerProfile) (labsupply.GuestSSHTarget, error) {
	if c == nil || ctx == nil {
		return labsupply.GuestSSHTarget{}, fmt.Errorf("%w: invalid client or context", ErrInvalid)
	}
	host, vm, err := c.findVMByInstanceID(ctx, instanceID)
	if err != nil {
		return labsupply.GuestSSHTarget{}, err
	}
	exec, err := c.executorFor(host)
	if err != nil {
		return labsupply.GuestSSHTarget{}, err
	}

	user := profile.UserName
	if user == "" {
		user = c.cfg.UserName
	}
	pollCtx := ctx
	var cancel context.CancelFunc
	if c.ipPollTimeout > 0 {
		pollCtx, cancel = context.WithTimeout(ctx, c.ipPollTimeout)
		defer cancel()
	}

	var lastErr error
	for {
		ip, ipErr := exec.GetVMIPv4(pollCtx, host, vm.Name)
		if ipErr == nil && isUsableGuestIPv4(ip) {
			guestIP := strings.TrimSpace(ip)
			if host.SSHTunnel && TransportKind(host.Transport) == TransportSSH {
				opener := c.openTunnel
				if opener == nil {
					opener = openGuestSSHTunnel
				}
				localPort, closeFn, tunErr := opener(ctx, host, guestIP, c.cfg.GuestSSHPort)
				if tunErr != nil {
					return labsupply.GuestSSHTarget{}, fmt.Errorf("%w: open guest SSH tunnel for VM %q on host %s: %v",
						ErrUnavailable, vm.Name, host.Name, tunErr)
				}
				return labsupply.GuestSSHTarget{
					Host:  "127.0.0.1",
					Port:  localPort,
					User:  user,
					Close: closeFn,
				}, nil
			}
			return labsupply.GuestSSHTarget{
				Host:  guestIP,
				Port:  c.cfg.GuestSSHPort,
				User:  user,
				Close: func() {},
			}, nil
		}
		if ipErr != nil {
			if isNotFoundError(ipErr) || errors.Is(ipErr, ErrDenied) {
				return labsupply.GuestSSHTarget{}, ipErr
			}
			lastErr = ipErr
		}
		interval := c.ipPollInterval
		if interval <= 0 {
			break
		}
		timer := time.NewTimer(interval)
		select {
		case <-pollCtx.Done():
			timer.Stop()
			if lastErr != nil {
				return labsupply.GuestSSHTarget{}, fmt.Errorf("%w: guest IPv4 not ready for VM %q on host %s: %v",
					ErrUnavailable, vm.Name, host.Name, lastErr)
			}
			return labsupply.GuestSSHTarget{}, fmt.Errorf("%w: guest IPv4 not ready for VM %q on host %s",
				ErrUnavailable, vm.Name, host.Name)
		case <-timer.C:
		}
	}
	if lastErr != nil {
		return labsupply.GuestSSHTarget{}, fmt.Errorf("%w: guest IPv4 not ready for VM %q on host %s: %v",
			ErrUnavailable, vm.Name, host.Name, lastErr)
	}
	return labsupply.GuestSSHTarget{}, fmt.Errorf("%w: VM %q on host %s has no usable IPv4 address",
		ErrUnavailable, vm.Name, host.Name)
}
