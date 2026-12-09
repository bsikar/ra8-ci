// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"errors"
	"strings"
	"testing"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
)

func digest256() string {
	return strings.Repeat("ab", 32)
}

// TestPinArtifactResolution judges the fail-closed half of the HIL claim:
// exactly one closed artifact row at the declared path may sit behind the
// succeeded producer, and anything else refuses the claim.
func TestPinArtifactResolution(t *testing.T) {
	declared := catalog.HILArtifact{FromTask: "build-ek-ra8d2", Path: "examples/ek_ra8d2/build/ek_ra8d2.elf"}
	chosen := pinnedArtifactRow{
		AttemptID:  "3f6a1c2e-0000-4000-8000-000000000001",
		Path:       "examples/ek_ra8d2/build/ek_ra8d2.elf",
		SHA256:     digest256(),
		TotalBytes: 4096,
	}
	row, err := pinArtifactResolution([]pinnedArtifactRow{chosen}, declared)
	if err != nil {
		t.Fatalf("pinArtifactResolution(one row) = %v, want nil", err)
	}
	if row.AttemptID != chosen.AttemptID || row.SHA256 != chosen.SHA256 || row.TotalBytes != chosen.TotalBytes {
		t.Fatal("pinArtifactResolution(one row) chose the wrong row")
	}
	if row, err := pinArtifactResolution(nil, declared); !errors.Is(err, ErrConflict) {
		t.Fatalf("pinArtifactResolution(no rows) = (%v, %v), want ErrConflict", row, err)
	}
	other := chosen
	other.Path = "examples/ek_ra8d2/build/symbols.map"
	if row, err := pinArtifactResolution([]pinnedArtifactRow{other}, declared); !errors.Is(err, ErrConflict) {
		t.Fatalf("pinArtifactResolution(only other paths) = (%v, %v), want ErrConflict", row, err)
	}
	if row, err := pinArtifactResolution([]pinnedArtifactRow{chosen, chosen}, declared); !errors.Is(err, ErrConflict) {
		t.Fatalf("pinArtifactResolution(two identical rows) = (%v, %v), want ErrConflict", row, err)
	}
	if row, err := pinArtifactResolution([]pinnedArtifactRow{chosen, other}, declared); err != nil || row.AttemptID != chosen.AttemptID {
		t.Fatalf("pinArtifactResolution(one match beside other paths) = (%v, %v), want the one match", row, err)
	}
}
