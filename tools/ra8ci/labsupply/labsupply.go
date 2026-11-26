// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package labsupply is the seam the controller integration fills: it registers
// the scale-set adapter the controller runtime consumes, so the engine holds
// no adapter code of its own.
package labsupply

import (
	"context"
	"time"

	"benchci/scaleset"
)

// Spec carries the adapter construction inputs the controller runtime gathers.
type Spec struct {
	Endpoint         string
	CAFile           string
	TokenFile        string
	Node             string
	Pool             string
	Storage          string
	AllowedVMIDs     []int
	TemplateVMIDs    []int
	Bridges          []string
	OperationTimeout time.Duration
}

// New builds the controller's scale-set adapter. The integration sets it
// before the engine's CLI runs; the engine never imports an adapter.
var New func(ctx context.Context, spec Spec) (scaleset.Controller, error)

// VMIDAllowed reports whether a VMID sits inside the adapter's approved
// lifecycle range. The integration sets it alongside the adapter.
var VMIDAllowed func(vmid int) bool

// GatherInput names the engine-provided locations the adapter's spec gathering
// reads and writes.
type GatherInput struct {
	RepositoryRoot   string
	WrapperHome      string
	RuntimeDirectory string
}

// Gather builds the adapter construction inputs from the environment the
// controller runs in and returns a cleanup that releases whatever the gather
// step started, a loopback proxy or a token directory. The integration sets it
// alongside the adapter; the engine never gathers adapter inputs itself.
var Gather func(ctx context.Context, in GatherInput) (Spec, func(), error)
