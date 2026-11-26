// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package proxmox

import (
	"context"

	"benchci/labsupply"
	"benchci/scaleset"
)

// Supplier builds the Proxmox controller adapter from the engine's spec, so
// the integration, not the engine, constructs the lab controller.
func Supplier(_ context.Context, spec labsupply.Spec) (scaleset.Controller, error) {
	return New(Config{
		Endpoint:         spec.Endpoint,
		CAFile:           spec.CAFile,
		TokenFile:        spec.TokenFile,
		Node:             spec.Node,
		Pool:             spec.Pool,
		Storage:          spec.Storage,
		AllowedVMIDs:     spec.AllowedVMIDs,
		TemplateVMIDs:    spec.TemplateVMIDs,
		Bridges:          spec.Bridges,
		OperationTimeout: spec.OperationTimeout,
	})
}

func init() {
	labsupply.New = Supplier
	labsupply.VMIDAllowed = LifecycleVMIDAllowed
}
