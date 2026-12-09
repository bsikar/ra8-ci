// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaleset

import "context"

// Controller is the adapter surface the controller runtime consumes beyond
// Provider: the lifecycle extras (template reads, instance occupancy, network
// presence, inherited-protection release) a scale-set provider does not owe
// every consumer. The engine defines the interface; an integration supplies
// the implementation.
type Controller interface {
	Provider
	GetTemplate(ctx context.Context, templateID string) (Template, error)
	OccupiedInstances(ctx context.Context) ([]string, error)
	NetworkPresent(ctx context.Context, name string) (bool, error)
	ClearInheritedProtection(ctx context.Context, identity Identity) error
}
