// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package github

import "testing"

func TestMintedAllowsGCPScalerRunnerNames(t *testing.T) {
	for _, name := range []string{
		"runner-gcp-spot-01",
		"runner-gcp-1",
		"runner-az-stu-01",
		"runner-hv-01",
		"runner-9001",
	} {
		if !minted(name) {
			t.Errorf("minted(%q) = false, want true", name)
		}
	}
	for _, bad := range []string{
		"runner-foreign-1",
		"gcp-spot-01",
		"runner-gcp_bad",
	} {
		if minted(bad) {
			t.Errorf("minted(%q) = true, want false", bad)
		}
	}
}
