// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package azure provides the Azure Resource Manager scaleset.Controller and
// labsupply.Driver implementation for ephemeral ra8-ci runner VMs.
package azure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

func init() {
	labsupply.Register(providerName, Driver{})
}

// ClientFactory optionally overrides Azure SDK client construction in tests.
type ClientFactory func(cfg ProviderConfig, cred azcore.TokenCredential) (ComputeAPI, NetworkAPI, error)

// Driver registers the "azure" provider behind labsupply.Driver.
// BudgetAPIFactory optionally overrides Azure Consumption Budget queries in tests.
type BudgetAPIFactory func(cfg ProviderConfig, cred azcore.TokenCredential) BudgetAPI

type Driver struct {
	NewClients   ClientFactory
	NewBudgetAPI BudgetAPIFactory
}

type runtimeState struct {
	credential azcore.TokenCredential
	sshKeys    *reservationSSHKeyStore
	budget     *budgetTracker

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

// ResolveConfig validates azure provider_config JSON and derives the engine topology.
func (Driver) ResolveConfig(raw json.RawMessage) (labsupply.ResolvedTopology, error) {
	return resolveProviderTopology(raw)
}

// Gather resolves Azure credentials and wires DirectProvision runtime hooks.
func (d Driver) Gather(_ context.Context, _ labsupply.GatherInput, topology labsupply.ResolvedTopology) (labsupply.Runtime, func(), error) {
	cfg, ok := topology.ProviderParsed.(*ProviderConfig)
	if !ok || cfg == nil {
		return labsupply.Runtime{}, nil, fmt.Errorf("%w: azure driver requires parsed ProviderConfig", ErrInvalid)
	}
	var cred azcore.TokenCredential
	if d.NewClients == nil {
		var err error
		cred, err = buildCredential(*cfg)
		if err != nil {
			return labsupply.Runtime{}, nil, err
		}
	}
	var budgetAPI BudgetAPI
	if d.NewBudgetAPI != nil {
		budgetAPI = d.NewBudgetAPI(*cfg, cred)
	} else if cred != nil {
		budgetAPI = newARMBudgetClient(cred)
	}
	state := &runtimeState{
		credential: cred,
		sshKeys:    newReservationSSHKeyStore(),
		budget:     newBudgetTracker(*cfg, budgetAPI, nil),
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
		CheckBudget: func(ctx context.Context) (labsupply.BudgetSnapshot, error) {
			if state.budget == nil {
				return labsupply.BudgetSnapshot{Provider: providerName, CheckedAt: time.Now().UTC()}, nil
			}
			return state.budget.CheckBudget(ctx)
		},
		AvailableSlots: func(ctx context.Context) (int, error) {
			c := state.getClient()
			if c == nil {
				return 0, errors.New("azure controller client not initialized")
			}
			return c.AvailableSlots(ctx)
		},
		ReapOrphans: func(ctx context.Context, maxAge time.Duration) (any, error) {
			c := state.getClient()
			if c == nil {
				return nil, errors.New("azure controller client not initialized")
			}
			return c.ReapOrphans(ctx, maxAge)
		},
		InstanceAllowed: func(instanceID string) bool {
			return allowed[instanceID]
		},
		PrepareGuestSSH: func(ctx context.Context, instanceID string, profile labsupply.RunnerProfile) (labsupply.GuestSSHTarget, error) {
			c := state.getClient()
			if c == nil {
				return labsupply.GuestSSHTarget{}, errors.New("azure controller client not initialized")
			}
			return c.ResolveGuestSSH(ctx, instanceID, profile)
		},
		Network: labsupply.NetworkLifecycle{
			Present: func(ctx context.Context, _ string, _ string) (bool, error) {
				c := state.getClient()
				if c == nil {
					return false, errors.New("azure controller client not initialized")
				}
				return c.NetworkPresent(ctx, topology.Network)
			},
			Up:   func(context.Context, string, string) error { return nil },
			Down: func(context.Context, string, string) error { return nil },
		},
	}, func() {}, nil
}

// NewController constructs the Azure scaleset.Controller for the gathered runtime.
func (d Driver) NewController(_ context.Context, rt labsupply.Runtime, topology labsupply.ResolvedTopology) (scaleset.Controller, error) {
	cfg, ok := topology.ProviderParsed.(*ProviderConfig)
	if !ok || cfg == nil {
		return nil, fmt.Errorf("%w: azure driver requires parsed ProviderConfig", ErrInvalid)
	}
	state, ok := rt.ProviderRuntime.(*runtimeState)
	if !ok || state == nil {
		state = &runtimeState{sshKeys: newReservationSSHKeyStore()}
	}
	var (
		compute ComputeAPI
		network NetworkAPI
		err     error
	)
	if d.NewClients != nil {
		compute, network, err = d.NewClients(*cfg, state.credential)
	} else {
		if state.credential == nil {
			state.credential, err = buildCredential(*cfg)
			if err != nil {
				return nil, err
			}
		}
		compute, network, err = newSDKClients(cfg.SubscriptionID, state.credential, nil)
	}
	if err != nil {
		return nil, err
	}
	client, err := New(*cfg, topology, compute, network, state.sshKeys)
	if err != nil {
		return nil, err
	}
	if state.budget != nil {
		client.setBudgetTracker(state.budget)
	}
	state.setClient(client)
	return client, nil
}

func buildCredential(cfg ProviderConfig) (azcore.TokenCredential, error) {
	if cfg.SPCredentialsFile != "" {
		sp, err := loadSPCredentials(cfg.SPCredentialsFile)
		if err != nil {
			return nil, err
		}
		tenant := sp.TenantID
		if cfg.TenantID != "" {
			tenant = cfg.TenantID
		}
		if sp.SubscriptionID != "" && sp.SubscriptionID != cfg.SubscriptionID {
			return nil, fmt.Errorf("%w: sp_credentials_file subscription %q differs from subscription_id %q",
				ErrConflict, sp.SubscriptionID, cfg.SubscriptionID)
		}
		cred, err := azidentity.NewClientSecretCredential(tenant, sp.ClientID, sp.ClientSecret, nil)
		if err != nil {
			return nil, fmt.Errorf("%w: create Azure client secret credential: %v", ErrDenied, err)
		}
		return cred, nil
	}
	var opts *azidentity.DefaultAzureCredentialOptions
	if cfg.TenantID != "" {
		opts = &azidentity.DefaultAzureCredentialOptions{TenantID: cfg.TenantID}
	}
	cred, err := azidentity.NewDefaultAzureCredential(opts)
	if err != nil {
		return nil, fmt.Errorf("%w: create Azure default credential: %v", ErrDenied, err)
	}
	return cred, nil
}
