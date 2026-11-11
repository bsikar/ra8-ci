// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"context"
	"io"
	"testing"
)

func TestRunDBPruneUsageErrors(t *testing.T) {
	ctx := context.Background()
	const wantUsage = "usage: ra8ci db migrate | ra8ci db prune [--dry-run]"

	if err := runDBPrune(ctx, []string{"--unknown"}, io.Discard); err == nil || err.Error() != wantUsage {
		t.Fatalf("unknown flag: got error %v, want %q", err, wantUsage)
	}

	if err := runDBPrune(ctx, []string{"--dry-run", "extra"}, io.Discard); err == nil || err.Error() != wantUsage {
		t.Fatalf("two arguments: got error %v, want %q", err, wantUsage)
	}
}

func TestRunDBPruneMissingDSN(t *testing.T) {
	ctx := context.Background()
	t.Setenv("RA8CI_MIGRATION_DATABASE_URL", "")
	const wantMissing = "RA8CI_MIGRATION_DATABASE_URL is required"

	if err := runDBPrune(ctx, nil, io.Discard); err == nil || err.Error() != wantMissing {
		t.Fatalf("missing dsn without flags: got error %v, want %q", err, wantMissing)
	}

	if err := runDBPrune(ctx, []string{"--dry-run"}, io.Discard); err == nil || err.Error() != wantMissing {
		t.Fatalf("missing dsn with --dry-run: got error %v, want %q", err, wantMissing)
	}
}
