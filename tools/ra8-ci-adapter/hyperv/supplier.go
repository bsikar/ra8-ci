// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package hyperv provides the Windows Hyper-V multi-host scaleset.Controller
// and labsupply.Driver implementation for ephemeral ra8-ci runner VMs.
package hyperv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

func init() {
	labsupply.Register(providerName, Driver{})
}

// Driver registers the "hyperv" provider behind labsupply.Driver.
type Driver struct {
	NewExecutor ExecutorFactory
}

type runtimeState struct {
	sshKeys *reservationSSHKeyStore

	mu     sync.RWMutex
	client *Client
}

func (s *runtimeState) setClient(c *Client) {
	s.mu.Lock()
	s.client = c
	s.mu.Unlock()
}

func (s *runtimeState) getClient() *Client {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.client
}

// ResolveConfig validates hyperv provider_config JSON and derives the topology.
func (Driver) ResolveConfig(raw json.RawMessage) (labsupply.ResolvedTopology, error) {
	return resolveProviderTopology(raw)
}

// Gather prepares Hyper-V runtime state and wires DirectProvision callbacks.
func (Driver) Gather(_ context.Context, _ labsupply.GatherInput, topology labsupply.ResolvedTopology) (labsupply.Runtime, func(), error) {
	cfg, ok := topology.ProviderParsed.(*ProviderConfig)
	if !ok || cfg == nil {
		return labsupply.Runtime{}, nil, fmt.Errorf("%w: hyperv driver requires parsed ProviderConfig", ErrInvalid)
	}
	state := &runtimeState{
		sshKeys: newReservationSSHKeyStore(),
	}
	allowed := make(map[string]bool, len(topology.InstanceIDs))
	for _, id := range topology.InstanceIDs {
		allowed[id] = true
	}

	return labsupply.Runtime{
		DirectProvision:            true,
		OperationTimeout:           cfg.operationTimeout(),
		ProviderRuntime:            state,
		SetReservationSSHPublicKey: state.sshKeys.Set,
		AvailableSlots: func(ctx context.Context) (int, error) {
			c := state.getClient()
			if c == nil {
				return 0, errors.New("hyperv controller client not initialized")
			}
			return c.AvailableSlots(ctx)
		},
		ReapOrphans: func(ctx context.Context, maxAge time.Duration) (any, error) {
			c := state.getClient()
			if c == nil {
				return nil, errors.New("hyperv controller client not initialized")
			}
			return c.ReapOrphans(ctx, maxAge)
		},
		InstanceAllowed: func(instanceID string) bool {
			return allowed[instanceID]
		},
		PrepareGuestSSH: func(ctx context.Context, instanceID string, profile labsupply.RunnerProfile) (labsupply.GuestSSHTarget, error) {
			c := state.getClient()
			if c == nil {
				return labsupply.GuestSSHTarget{}, errors.New("hyperv controller client not initialized")
			}
			return c.ResolveGuestSSH(ctx, instanceID, profile)
		},
		Network: labsupply.NetworkLifecycle{
			Present: func(ctx context.Context, _ string, _ string) (bool, error) {
				c := state.getClient()
				if c == nil {
					return false, errors.New("hyperv controller client not initialized")
				}
				return c.NetworkPresent(ctx, topology.Network)
			},
			Up:   func(context.Context, string, string) error { return nil },
			Down: func(context.Context, string, string) error { return nil },
		},
	}, func() {}, nil
}

// NewController constructs the Hyper-V scaleset.Controller for the gathered runtime.
func (d Driver) NewController(_ context.Context, rt labsupply.Runtime, topology labsupply.ResolvedTopology) (scaleset.Controller, error) {
	cfg, ok := topology.ProviderParsed.(*ProviderConfig)
	if !ok || cfg == nil {
		return nil, fmt.Errorf("%w: hyperv driver requires parsed ProviderConfig", ErrInvalid)
	}
	state, ok := rt.ProviderRuntime.(*runtimeState)
	if !ok || state == nil {
		state = &runtimeState{sshKeys: newReservationSSHKeyStore()}
	}
	client, err := New(*cfg, topology, d.NewExecutor, state.sshKeys)
	if err != nil {
		return nil, err
	}
	state.setClient(client)
	return client, nil
}
