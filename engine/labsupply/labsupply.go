// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package labsupply is the seam controller integrations fill: each provider
// driver registers itself by name so the engine selects and configures a driver
// from the controller config file without importing any provider code.
package labsupply

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/bsikar/ra8-ci/engine/scaleset"
)

// ErrBudgetExhausted indicates a provider reached a configured spend or budget cap.
var ErrBudgetExhausted = errors.New("provider budget exhausted")

// ErrQuotaExhausted indicates a provider exhausted capacity/quota across all configured regions.
var ErrQuotaExhausted = errors.New("provider quota exhausted")

// BudgetSnapshot captures real-time provider spend and limit evaluation.
type BudgetSnapshot struct {
	Provider          string    `json:"provider"`
	BudgetName        string    `json:"budget_name,omitempty"`
	BudgetLimitUSD    float64   `json:"budget_limit_usd"`
	AzureReportedUSD  float64   `json:"azure_reported_usd"`
	LocalTrackedUSD   float64   `json:"local_tracked_usd"`
	EffectiveSpendUSD float64   `json:"effective_spend_usd"`
	DailySpendUSD     float64   `json:"daily_spend_usd"`
	DailyLimitUSD     float64   `json:"daily_limit_usd,omitempty"`
	MaxSpendUSD       float64   `json:"max_spend_usd,omitempty"`
	MaxBudgetPercent  float64   `json:"max_budget_percent,omitempty"`
	DollarsRemaining  float64   `json:"dollars_remaining"`
	PercentUsed       float64   `json:"percent_used"`
	PercentRemaining  float64   `json:"percent_remaining"`
	LimitReached      bool      `json:"limit_reached"`
	LimitReason       string    `json:"limit_reason,omitempty"`
	CheckedAt         time.Time `json:"checked_at"`
}

// Driver implements one scale-set infrastructure provider behind the
// provider-agnostic supply seam.
type Driver interface {
	ResolveConfig(raw json.RawMessage) (ResolvedTopology, error)
	Gather(ctx context.Context, in GatherInput, topology ResolvedTopology) (Runtime, func(), error)
	NewController(ctx context.Context, rt Runtime, topology ResolvedTopology) (scaleset.Controller, error)
}

var (
	registryMu sync.RWMutex
	drivers    = make(map[string]Driver)
)

// Register registers a named scale-set driver. It panics if name is invalid,
// driver is nil, or name is already registered.
func Register(name string, driver Driver) {
	if !scaleset.ValidProviderName(name) {
		panic(fmt.Sprintf("labsupply: invalid provider name %q", name))
	}
	if driver == nil {
		panic(fmt.Sprintf("labsupply: nil driver for provider %q", name))
	}
	registryMu.Lock()
	defer registryMu.Unlock()
	if _, exists := drivers[name]; exists {
		panic(fmt.Sprintf("labsupply: duplicate provider registration %q", name))
	}
	drivers[name] = driver
}

// Lookup returns the registered driver for name, if present.
func Lookup(name string) (Driver, bool) {
	registryMu.RLock()
	defer registryMu.RUnlock()
	d, ok := drivers[name]
	return d, ok
}

// Providers returns the sorted names of all registered drivers.
func Providers() []string {
	registryMu.RLock()
	defer registryMu.RUnlock()
	names := make([]string, 0, len(drivers))
	for name := range drivers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// GatherInput names the engine-provided locations the driver's Gather step
// reads and writes.
type GatherInput struct {
	RepositoryRoot   string
	WrapperHome      string
	RuntimeDirectory string
}

// ResolvedTopology carries the provider-agnostic pool and template identity
// derived from a driver's validated provider_config block.
type ResolvedTopology struct {
	Provider       string
	GuestOS        string
	Location       string
	Scope          string
	Storage        string
	Network        string
	TemplateID     string
	TemplateName   string
	InstanceIDs    []string
	Profiles       map[string]RunnerProfile
	Labels         map[string]string
	ProviderParsed any
}

// RunnerProfile carries the reviewed per-instance guest sizing, network,
// naming, and login settings supplied by the driver.
type RunnerProfile struct {
	InstanceID  string
	GuestOS     string
	Name        string
	RunnerName  string
	IPv4Address string
	IPv4Gateway string
	UserName    string
	Cores       int
	MemoryMB    int
	Labels      map[string]string
}

// TerraformLayout identifies the driver-owned OpenTofu command and module contract.
type TerraformLayout struct {
	CommandWrapper       string
	EnvironmentDirectory string
	ModuleDirectory      string
	VMResourceType       string
	VMResourceName       string
	EndpointVariableName string
}

// NetworkLifecycle manages the provider-owned network for a runner reservation.
type NetworkLifecycle struct {
	Present func(ctx context.Context, runID string, instanceID string) (bool, error)
	Up      func(ctx context.Context, runID string, instanceID string) error
	Down    func(ctx context.Context, runID string, instanceID string) error
}

// GuestSSHTarget describes a ready SSH endpoint for bootstrapping a guest.
type GuestSSHTarget struct {
	Host  string
	Port  int
	User  string
	Close func()
}

// TerraformVariablesInput carries the engine reservation fields handed to a
// driver to construct provider-specific tfvars JSON for OpenTofu.
type TerraformVariablesInput struct {
	EndpointVariableName string
	ProviderEndpoint     string
	OpenBaoAddress       string
	OpenBaoKVMount       string
	OpenBaoSecretPath    string
	ReservationID        string
	CreationOperationID  string
	RunID                string
	InstanceID           string
	TemplateID           string
	TemplateName         string
	Location             string
	Scope                string
	Storage              string
	Network              string
	Profile              RunnerProfile
	SSHPublicKey         string
	Started              bool
	NetworkEnabled       bool
}

// TerraformStateVerifyInput carries the expected reservation identity checked
// against a provider resource's attributes inside decrypted OpenTofu state.
type TerraformStateVerifyInput struct {
	ReservationID       string
	CreationOperationID string
	RunID               string
	InstanceID          string
	Name                string
}

// Runtime carries the gathered endpoints, credentials, and driver callbacks for
// one active controller stack.
type Runtime struct {
	Endpoint                     string
	CAFile                       string
	TokenFile                    string
	OperationTimeout             time.Duration
	DirectProvision              bool
	Terraform                    TerraformLayout
	Network                      NetworkLifecycle
	InstanceAllowed              func(instanceID string) bool
	PrepareGuestSSH              func(ctx context.Context, instanceID string, profile RunnerProfile) (GuestSSHTarget, error)
	SetReservationSSHPublicKey   func(reservationID string, sshPublicKey string) error
	ProviderRuntime              any
	CheckBudget                  func(ctx context.Context) (BudgetSnapshot, error)
	AvailableSlots               func(ctx context.Context) (int, error)
	ReapOrphans                  func(ctx context.Context, maxAge time.Duration) (any, error)
	BuildTerraformVariables      func(in TerraformVariablesInput) (map[string]any, error)
	VerifyTerraformStateResource func(attributes map[string]json.RawMessage, in TerraformStateVerifyInput) error
}
