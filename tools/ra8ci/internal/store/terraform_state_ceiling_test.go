// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"errors"
	"strings"
	"testing"
)

func paddedStoreStateJSON(t *testing.T, size int) []byte {
	t.Helper()
	head := `{"version":4,"terraform_version":"1.9.0","serial":1,"lineage":"018f8b3a-1c2d-7e4f-8a1b-2c3d4e5f6a7b"`
	tail := `}`
	pad := size - len(head) - len(tail)
	if pad < 0 {
		t.Fatalf("size %d smaller than header JSON", size)
	}
	raw := []byte(head + strings.Repeat(" ", pad) + tail)
	if len(raw) != size {
		t.Fatalf("built %d bytes, want %d", len(raw), size)
	}
	return raw
}

func TestParseTerraformStateAtMaxAndOnePast(t *testing.T) {
	atLimit := paddedStoreStateJSON(t, maxTerraformStateBytes)
	header, digest, err := parseTerraformState(atLimit)
	if err != nil || header.Version != 4 || len(digest) != 64 {
		t.Fatalf("state at %d bytes refused: header=%+v digest=%q err=%v",
			maxTerraformStateBytes, header, digest, err)
	}

	onePast := paddedStoreStateJSON(t, maxTerraformStateBytes+1)
	_, _, err = parseTerraformState(onePast)
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("state at %d bytes got %v, want ErrInvalid", maxTerraformStateBytes+1, err)
	}
}
