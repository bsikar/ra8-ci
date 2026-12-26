// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package gcp provides the Google Compute Engine scaleset.Controller and
// labsupply.Driver implementation for ephemeral Spot ra8-ci runner VMs.
package gcp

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

// ServicesFactory optionally overrides GCE Compute & Cloud Billing construction in tests.
type ServicesFactory func(ctx context.Context, cfg ProviderConfig) (ComputeAPI, BillingAPI, error)

// Driver registers the "gcp" provider behind labsupply.Driver.
type Driver struct {
	NewServices ServicesFactory
}

type runtimeState struct {
	compute ComputeAPI
	billing BillingAPI
	sshKeys *reservationSSHKeyStore
	budget  *budgetTracker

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

// ResolveConfig validates gcp provider_config JSON and derives the engine topology.
func (Driver) ResolveConfig(raw json.RawMessage) (labsupply.ResolvedTopology, error) {
	return resolveProviderTopology(raw)
}

// Gather resolves GCP service clients, billing pre-flight tracker, and DirectProvision hooks.
func (d Driver) Gather(ctx context.Context, _ labsupply.GatherInput, topology labsupply.ResolvedTopology) (labsupply.Runtime, func(), error) {
	cfg, ok := topology.ProviderParsed.(*ProviderConfig)
	if !ok || cfg == nil {
		return labsupply.Runtime{}, nil, fmt.Errorf("%w: gcp driver requires parsed ProviderConfig", ErrInvalid)
	}
	var (
		computeAPI ComputeAPI
		billingAPI BillingAPI
		err        error
	)
	if d.NewServices != nil {
		computeAPI, billingAPI, err = d.NewServices(ctx, *cfg)
	} else {
		computeAPI, billingAPI, err = newGCPServices(ctx, *cfg)
	}
	if err != nil {
		return labsupply.Runtime{}, nil, err
	}
	state := &runtimeState{
		compute: computeAPI,
		billing: billingAPI,
		sshKeys: newReservationSSHKeyStore(),
		budget:  newBudgetTracker(*cfg, billingAPI, nil),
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
		CheckBudget: func(callCtx context.Context) (labsupply.BudgetSnapshot, error) {
			if state.budget == nil {
				return labsupply.BudgetSnapshot{Provider: providerName, CheckedAt: time.Now().UTC()}, nil
			}
			return state.budget.CheckBudget(callCtx)
		},
		AvailableSlots: func(callCtx context.Context) (int, error) {
			c := state.getClient()
			if c == nil {
				return 0, errors.New("gcp controller client not initialized")
			}
			return c.AvailableSlots(callCtx)
		},
		ReapOrphans: func(callCtx context.Context, maxAge time.Duration) (any, error) {
			c := state.getClient()
			if c == nil {
				return nil, errors.New("gcp controller client not initialized")
			}
			return c.ReapOrphans(callCtx, maxAge)
		},
		InstanceAllowed: func(instanceID string) bool {
			return allowed[instanceID]
		},
		PrepareGuestSSH: func(callCtx context.Context, instanceID string, profile labsupply.RunnerProfile) (labsupply.GuestSSHTarget, error) {
			c := state.getClient()
			if c == nil {
				return labsupply.GuestSSHTarget{}, errors.New("gcp controller client not initialized")
			}
			return c.ResolveGuestSSH(callCtx, instanceID, profile)
		},
		Network: labsupply.NetworkLifecycle{
			Present: func(callCtx context.Context, _ string, _ string) (bool, error) {
				c := state.getClient()
				if c == nil {
					return false, errors.New("gcp controller client not initialized")
				}
				return c.NetworkPresent(callCtx, topology.Network)
			},
			Up:   func(context.Context, string, string) error { return nil },
			Down: func(context.Context, string, string) error { return nil },
		},
	}, func() {}, nil
}

// NewController constructs the GCP scaleset.Controller for the gathered runtime.
func (d Driver) NewController(ctx context.Context, rt labsupply.Runtime, topology labsupply.ResolvedTopology) (scaleset.Controller, error) {
	cfg, ok := topology.ProviderParsed.(*ProviderConfig)
	if !ok || cfg == nil {
		return nil, fmt.Errorf("%w: gcp driver requires parsed ProviderConfig", ErrInvalid)
	}
	state, ok := rt.ProviderRuntime.(*runtimeState)
	if !ok || state == nil {
		state = &runtimeState{sshKeys: newReservationSSHKeyStore()}
	}
	computeAPI := state.compute
	billingAPI := state.billing
	if computeAPI == nil {
		var err error
		if d.NewServices != nil {
			computeAPI, billingAPI, err = d.NewServices(ctx, *cfg)
		} else {
			computeAPI, billingAPI, err = newGCPServices(ctx, *cfg)
		}
		if err != nil {
			return nil, err
		}
		state.compute = computeAPI
		state.billing = billingAPI
	}
	client, err := New(*cfg, topology, computeAPI, billingAPI, state.sshKeys)
	if err != nil {
		return nil, err
	}
	if state.budget != nil {
		client.setBudgetTracker(state.budget)
	}
	state.setClient(client)
	return client, nil
}
