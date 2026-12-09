// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package labsupply

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/bsikar/ra8-ci/engine/scaleset"
)

type stubTestDriver struct{}

func (stubTestDriver) ResolveConfig(json.RawMessage) (ResolvedTopology, error) {
	return ResolvedTopology{}, nil
}

func (stubTestDriver) Gather(context.Context, GatherInput, ResolvedTopology) (Runtime, func(), error) {
	return Runtime{}, func() {}, nil
}

func (stubTestDriver) NewController(context.Context, Runtime, ResolvedTopology) (scaleset.Controller, error) {
	return nil, nil
}

func assertPanics(t *testing.T, name string, fn func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatalf("%s: expected panic", name)
		}
	}()
	fn()
}

func TestDriverRegistry(t *testing.T) {
	registryMu.Lock()
	saved := drivers
	drivers = make(map[string]Driver)
	registryMu.Unlock()
	t.Cleanup(func() {
		registryMu.Lock()
		drivers = saved
		registryMu.Unlock()
	})

	assertPanics(t, "invalid provider name", func() { Register("Invalid_Name!", stubTestDriver{}) })
	assertPanics(t, "nil driver", func() { Register("unit-driver", nil) })

	Register("unit-beta", stubTestDriver{})
	Register("unit-alpha", stubTestDriver{})
	assertPanics(t, "duplicate registration", func() { Register("unit-alpha", stubTestDriver{}) })

	if d, ok := Lookup("unit-alpha"); !ok || d == nil {
		t.Fatalf("Lookup(unit-alpha) = %v, %t; want present", d, ok)
	}
	if _, ok := Lookup("missing"); ok {
		t.Fatal("Lookup(missing) succeeded")
	}
	got := Providers()
	if len(got) != 2 || got[0] != "unit-alpha" || got[1] != "unit-beta" {
		t.Fatalf("Providers() = %v, want [unit-alpha unit-beta]", got)
	}
}
