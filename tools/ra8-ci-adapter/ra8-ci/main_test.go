// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"testing"

	"github.com/bsikar/ra8-ci/engine/labsupply"
)

func TestAllDriversRegistered(t *testing.T) {
	for _, name := range []string{"azure", "gcp", "hyperv", "proxmox"} {
		d, ok := labsupply.Lookup(name)
		if !ok || d == nil {
			t.Fatalf("expected driver %q to be registered via blank import", name)
		}
	}
}
