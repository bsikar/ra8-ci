// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hyperv

import (
	"context"
	"fmt"
)

// PeerAgentExecutor implements HostExecutor for untrusted peer hosts that
// communicate exclusively via an outbound pull-agent broker (never inbound SSH).
type PeerAgentExecutor struct {
	Broker HostExecutor
}

func (p *PeerAgentExecutor) delegate(host HostConfig) (HostExecutor, error) {
	if p != nil && p.Broker != nil {
		return p.Broker, nil
	}
	return nil, fmt.Errorf("%w: outbound pull-agent broker not connected for host %q (transport=%s)",
		ErrUnavailable, host.Name, host.Transport)
}

// ProbeHost delegates to the connected pull-agent broker or returns ErrUnavailable.
func (p *PeerAgentExecutor) ProbeHost(ctx context.Context, host HostConfig) (HostStatus, error) {
	b, err := p.delegate(host)
	if err != nil {
		return HostStatus{}, err
	}
	return b.ProbeHost(ctx, host)
}

// VerifyTemplate delegates to the connected pull-agent broker or returns ErrUnavailable.
func (p *PeerAgentExecutor) VerifyTemplate(ctx context.Context, host HostConfig, expectedSHA256 string) (TemplateInfo, error) {
	b, err := p.delegate(host)
	if err != nil {
		return TemplateInfo{}, err
	}
	return b.VerifyTemplate(ctx, host, expectedSHA256)
}

// SwitchPresent delegates to the connected pull-agent broker or returns ErrUnavailable.
func (p *PeerAgentExecutor) SwitchPresent(ctx context.Context, host HostConfig, switchName string) (bool, error) {
	b, err := p.delegate(host)
	if err != nil {
		return false, err
	}
	return b.SwitchPresent(ctx, host, switchName)
}

// ListManagedVMs delegates to the connected pull-agent broker or returns ErrUnavailable.
func (p *PeerAgentExecutor) ListManagedVMs(ctx context.Context, host HostConfig) ([]HostVM, error) {
	b, err := p.delegate(host)
	if err != nil {
		return nil, err
	}
	return b.ListManagedVMs(ctx, host)
}

// GetVM delegates to the connected pull-agent broker or returns ErrUnavailable.
func (p *PeerAgentExecutor) GetVM(ctx context.Context, host HostConfig, vmName string) (HostVM, error) {
	b, err := p.delegate(host)
	if err != nil {
		return HostVM{}, err
	}
	return b.GetVM(ctx, host, vmName)
}

// CreateDiffVM delegates to the connected pull-agent broker or returns ErrUnavailable.
func (p *PeerAgentExecutor) CreateDiffVM(ctx context.Context, host HostConfig, req CreateVMRequest) (HostVM, error) {
	b, err := p.delegate(host)
	if err != nil {
		return HostVM{}, err
	}
	return b.CreateDiffVM(ctx, host, req)
}

// StartVM delegates to the connected pull-agent broker or returns ErrUnavailable.
func (p *PeerAgentExecutor) StartVM(ctx context.Context, host HostConfig, vmName string) (HostVM, error) {
	b, err := p.delegate(host)
	if err != nil {
		return HostVM{}, err
	}
	return b.StartVM(ctx, host, vmName)
}

// StopVM delegates to the connected pull-agent broker or returns ErrUnavailable.
func (p *PeerAgentExecutor) StopVM(ctx context.Context, host HostConfig, vmName string, turnOff bool) (HostVM, error) {
	b, err := p.delegate(host)
	if err != nil {
		return HostVM{}, err
	}
	return b.StopVM(ctx, host, vmName, turnOff)
}

// DestroyVM delegates to the connected pull-agent broker or returns ErrUnavailable.
func (p *PeerAgentExecutor) DestroyVM(ctx context.Context, host HostConfig, vmName string, artifacts VMArtifacts) error {
	b, err := p.delegate(host)
	if err != nil {
		return err
	}
	return b.DestroyVM(ctx, host, vmName, artifacts)
}

// GetVMIPv4 delegates to the connected pull-agent broker or returns ErrUnavailable.
func (p *PeerAgentExecutor) GetVMIPv4(ctx context.Context, host HostConfig, vmName string) (string, error) {
	b, err := p.delegate(host)
	if err != nil {
		return "", err
	}
	return b.GetVMIPv4(ctx, host, vmName)
}

// ListOrphanVHDs delegates to the connected pull-agent broker or returns ErrUnavailable.
func (p *PeerAgentExecutor) ListOrphanVHDs(ctx context.Context, host HostConfig) ([]OrphanFile, error) {
	b, err := p.delegate(host)
	if err != nil {
		return nil, err
	}
	return b.ListOrphanVHDs(ctx, host)
}

// RemoveFile delegates to the connected pull-agent broker or returns ErrUnavailable.
func (p *PeerAgentExecutor) RemoveFile(ctx context.Context, host HostConfig, path string) error {
	b, err := p.delegate(host)
	if err != nil {
		return err
	}
	return b.RemoveFile(ctx, host, path)
}

var _ HostExecutor = (*PeerAgentExecutor)(nil)
