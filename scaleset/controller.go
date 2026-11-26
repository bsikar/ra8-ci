// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaleset

import "context"

// Controller is the adapter surface the controller runtime consumes beyond
// Provider: the lifecycle extras (template reads, VMID occupancy, bridge
// presence, inherited-protection release) a scale-set provider does not owe
// every consumer. The engine defines the interface; an integration supplies
// the implementation.
type Controller interface {
	Provider
	GetTemplate(ctx context.Context, vmid int) (Template, error)
	OccupiedVMIDs(ctx context.Context) ([]int, error)
	BridgePresent(ctx context.Context, name string) (bool, error)
	ClearInheritedProtection(ctx context.Context, identity Identity) error
}
