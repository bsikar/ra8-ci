// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package github

import "testing"

func TestMintedAzureAndProxmoxRunnerNames(t *testing.T) {
	wantTrue := []string{
		"runner-9001",
		"runner-az-fw-1",
		"runner-az-emu-2",
		"runner-01",
		"ra8ci-123-1",
	}
	for _, name := range wantTrue {
		if !Minted(name) {
			t.Errorf("Minted(%q) = false, want true", name)
		}
	}

	wantFalse := []string{
		"star",
		"my-host",
		"runner-foreign",
	}
	for _, name := range wantFalse {
		if Minted(name) {
			t.Errorf("Minted(%q) = true, want false", name)
		}
	}
}
